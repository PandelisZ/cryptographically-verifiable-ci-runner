# frozen_string_literal: true

# Loaded with RUBYOPT for `vci plan` / `vci run` RSpec listing only.
# The full collector records a test process. Listing only needs RSpec's
# own file list, with the same option-file and SimpleCov rules as a run:
# `.rspec` is the only options file, the example status file stays in
# TMPDIR, and SimpleCov configuration outside the repository looks absent.
# The light probe loads `vci_probe.rb` when that file is present. Boot
# probes and test processes still load `vci_collector.rb`.
#
# RUBYOPT loads this file before RSpec. It must not require a gem:
# activating Ruby's default `json` here makes Bundler refuse a Gemfile
# that pins a different `json` (CI's Ruby 3.4.9 ships json 2.9.1; the
# demo app pins 3.0.2), and listing falls back to `bundler/setup` when a
# required file needs the rest of the bundle. The list line is encoded
# below, as the collector encodes its own JSON.

module VciCollector
  module RSpecSupport
    STATUS_FILE = "vci-rspec-example-statuses.txt"
    SIMPLECOV_CONFIG_FRAME = %r{/simplecov-[^/]+/lib/simplecov/(defaults|load_global_config)\.rb\z}

    module SimpleCovConfigGuard
      def exist?(path, *rest)
        return false if VciCollector::RSpecSupport.outside_simplecov_config?(path)

        super
      end
    end

    module ConfigHook
      def example_status_persistence_file_path=(value)
        super(value.nil? ? nil : VciCollector::RSpecSupport.status_file)
      end
    end

    class << self
      def tmpdir
        dir = ENV["TMPDIR"].to_s
        dir.empty? ? "/tmp" : dir
      end

      def status_file
        File.join(tmpdir, STATUS_FILE)
      end

      def coverage_dir
        dir = File.join(tmpdir, "vci-coverage")
        Dir.mkdir(dir) unless File.directory?(dir)
        dir
      end

      def outside_simplecov_config?(path)
        return false unless path.is_a?(String) && File.basename(path) == ".simplecov"

        abs = File.expand_path(path)
        repo = ENV["VCI_REPO"].to_s
        unless repo.empty?
          root = File.expand_path(repo)
          return false if abs == root || abs.start_with?("#{root}/")
        end
        frame = caller_locations(1, 12)&.map(&:path)&.find { |p| p&.include?("/simplecov-") }
        SIMPLECOV_CONFIG_FRAME.match?(frame.to_s)
      rescue StandardError
        false
      end

      def install_if_loaded
        if defined?(::RSpec::Core::Configuration) && !@configuration_hooked
          ::RSpec::Core::Configuration.prepend(ConfigHook)
          @configuration_hooked = true
        end
        if defined?(::SimpleCov) && ::SimpleCov.respond_to?(:coverage_path) && !@simplecov_hooked
          ::SimpleCov.singleton_class.prepend(Module.new do
            def coverage_path
              VciCollector::RSpecSupport.coverage_dir
            end
          end)
          @simplecov_hooked = true
        end
      end

      # The files `rspec` with no file arguments would run. `.rspec`
      # `--require`s are loaded by ConfigurationOptions, as in a run.
      #
      # Listing only needs RSpec and the files `.rspec` requires. Loading
      # the whole bundle (`bundler/setup`) activates every gem in the
      # lockfile and was most of the listing process. The lockfile versions
      # of `rspec-core`, `rspec-expectations`, `rspec-mocks` and their
      # runtime dependencies are activated first; if a required file needs
      # another gem, or a loaded gem is not the lockfile version, listing
      # falls back to `bundler/setup`.
      def list!(args)
        listed = false
        begin
          prepare_rspec_from_lockfile!
          listed = emit_list!(args, true)
        rescue LoadError, StandardError
          listed = false
        end
        return if listed

        require "bundler/setup"
        require "rspec/core"
        unless emit_list!(args, false)
          warn "vci_collector: RSpec could not load its configuration (see above)"
          exit 1
        end
      end

      def prepare_rspec_from_lockfile!
        versions, deps = lockfile_specs
        @lock_versions = versions
        raise LoadError, "no rspec-core in the lockfile" unless versions["rspec-core"]

        # `.rspec` usually loads spec_helper, which configures expectations
        # and mocks. rspec-rails is left out: activating it would pull Rails.
        need = ["rspec-core"]
        %w[rspec-expectations rspec-mocks diff-lcs].each do |name|
          need << name if versions[name]
        end
        seen = {}
        until need.empty?
          name = need.pop
          next if seen[name]

          seen[name] = true
          (deps[name] || []).each { |dep| need << dep }
        end
        roots = gem_lib_roots
        seen.each_key do |name|
          ver = versions[name]
          raise LoadError, "#{name} is not in the lockfile" unless ver

          activate_locked_gem!(name, ver)
          lib = find_gem_lib(name, ver, roots)
          raise LoadError, "#{name} #{ver} is not installed" unless lib

          $LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
        end
        require "rspec/core"
      end

      def activate_locked_gem!(name, ver)
        gem name, "=#{locked_gem_version(ver)}"
      rescue Gem::LoadError => e
        raise LoadError, e.message
      end

      def locked_gem_version(locked)
        return locked if Gem::Version.correct?(locked)

        locked.split("-", 2).first
      end

      def loaded_gems_match_lockfile?
        versions = @lock_versions || {}
        Gem.loaded_specs.each do |name, spec|
          locked = versions[name]
          if locked
            ver = spec.version.to_s
            return false unless locked == ver || locked.start_with?("#{ver}-")
          elsif !spec.default_gem?
            return false
          end
        end
        true
      end

      def lockfile_specs
        gemfile = ENV["BUNDLE_GEMFILE"].to_s
        gemfile = File.expand_path("Gemfile") if gemfile.empty?
        lock = "#{gemfile}.lock"
        lock = File.expand_path("Gemfile.lock") unless File.file?(lock)
        lock = File.expand_path("gems.locked") unless File.file?(lock)
        raise LoadError, "no lockfile" unless File.file?(lock)

        versions = {}
        deps = Hash.new { |h, k| h[k] = [] }
        section = nil
        current = nil
        File.foreach(lock) do |line|
          if line =~ /^(GEM|GIT|PATH)\s*$/
            section = $1
            current = nil
            next
          end
          if line =~ /^\S/
            section = nil
            current = nil
            next
          end
          next unless section

          if line =~ /^    ([^ ].*?) \(([^)]+)\)\s*$/
            current = $1
            versions[current] = $2
          elsif current && line =~ /^      ([^ (]+)/
            deps[current] << $1
          end
        end
        [versions, deps]
      end

      def gem_lib_roots
        roots = []
        %w[BUNDLE_PATH GEM_HOME].each do |key|
          value = ENV[key].to_s
          roots << value unless value.empty?
        end
        config = File.expand_path(".bundle/config")
        if File.file?(config)
          File.foreach(config) do |line|
            if line =~ /BUNDLE_PATH:\s*["']?([^"'\s]+)/
              roots << File.expand_path($1)
            end
          end
        end
        roots.concat(Gem.path)
        roots << File.expand_path("vendor/bundle")
        roots.uniq
      end

      def find_gem_lib(name, ver, roots)
        roots.each do |root|
          direct = File.join(root, "gems", "#{name}-#{ver}", "lib")
          return direct if File.directory?(direct)

          Dir.glob(File.join(root, "gems", "#{name}-#{ver}-*", "lib")).each do |path|
            return path if File.directory?(path)
          end
          Dir.glob(File.join(root, "ruby", "*", "gems", "#{name}-#{ver}*", "lib")).each do |path|
            return path if File.directory?(path)
          end
        end
        nil
      end

      def emit_list!(args, check_lock)
        install_if_loaded
        opts = ::RSpec::Core::ConfigurationOptions.new(args)
        config = ::RSpec.configuration
        opts.configure(config)
        world = ::RSpec.world
        if world.wants_to_quit || world.non_example_failure
          return false
        end
        return false if check_lock && !loaded_gems_match_lockfile?

        files = config.files_to_run.map { |f| File.expand_path(f) }
        $stdout.puts "VCI-RSPEC-LIST #{list_json(files, config)}"
        true
      end

      def list_json(files, config)
        +"{\"files\":[#{files.map { |f| json_str(f) }.join(",")}]," \
          "\"defaultPath\":#{json_str(config.default_path)}," \
          "\"pattern\":#{json_str(config.pattern)}," \
          "\"excludePattern\":#{json_str(config.exclude_pattern)}}"
      end

      def json_str(value)
        s = value.to_s
        unless (s.encoding == Encoding::UTF_8 && s.valid_encoding?) || (s.encoding.ascii_compatible? && s.ascii_only?)
          s = s.encode("UTF-8", invalid: :replace, undef: :replace)
        end
        out = +"\""
        s.each_char do |c|
          out << case c
                 when "\"" then "\\\""
                 when "\\" then "\\\\"
                 when "\n" then "\\n"
                 when "\r" then "\\r"
                 when "\t" then "\\t"
                 else c.ord < 0x20 ? format("\\u%04x", c.ord) : c
                 end
        end
        out << "\""
        out
      end
    end
  end
end

[File.singleton_class, FileTest.singleton_class].each do |target|
  target.prepend(VciCollector::RSpecSupport::SimpleCovConfigGuard)
end

module Kernel
  alias_method :__vci_list_require, :require

  def require(path)
    loaded = __vci_list_require(path)
    VciCollector::RSpecSupport.install_if_loaded
    loaded
  end
end
