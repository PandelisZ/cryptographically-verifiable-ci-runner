# frozen_string_literal: true

# Loaded with RUBYOPT for `vci plan` / `vci run` RSpec listing only.
# The full collector records a test process. Listing only needs RSpec's
# own file list, with the same option-file and SimpleCov rules as a run:
# `.rspec` is the only options file, the example status file stays in
# TMPDIR, and SimpleCov configuration outside the repository looks absent.
# The light probe loads `vci_probe.rb` when that file is present. Boot
# probes and test processes still load `vci_collector.rb`.
#
# RUBYOPT loads this file before `require "bundler/setup"`. It must not
# require a gem: activating Ruby's default `json` here makes Bundler refuse
# a Gemfile that pins a different `json` (CI's Ruby 3.4.9 ships json 2.9.1;
# the demo app pins 3.0.2). The list line is encoded below, as the
# collector encodes its own JSON.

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
      def list!(args)
        install_if_loaded
        opts = ::RSpec::Core::ConfigurationOptions.new(args)
        config = ::RSpec.configuration
        opts.configure(config)
        world = ::RSpec.world
        if world.wants_to_quit || world.non_example_failure
          warn "vci_collector: RSpec could not load its configuration (see above)"
          exit 1
        end
        files = config.files_to_run.map { |f| File.expand_path(f) }
        $stdout.puts "VCI-RSPEC-LIST #{list_json(files, config)}"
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
