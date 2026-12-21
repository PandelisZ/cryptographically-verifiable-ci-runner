# frozen_string_literal: true

require "rbconfig"

# Loaded with RUBYOPT for the toolchain probe that does not boot the
# application (`vci plan`, and what `vci run` records as the toolchain).
# The full collector records a test process and boots the application for
# native libraries. This helper prints the same `VCI-PROBE` JSON as
# `VciCollector::Probe.print!` after `light!`, without the recording hooks:
# the plan waits for that process, and those hooks are not part of the
# identity. Boot probes and test processes still load `vci_collector.rb`.
# When this file is absent, the light probe loads the collector.
#
# RUBYOPT loads this file before `require "bundler/setup"`. It must not
# require a gem: activating Ruby's default `json` here makes Bundler refuse
# a Gemfile that pins a different `json` (CI's Ruby 3.4.9 ships json 2.9.1;
# the demo app pins 3.0.2). The probe line is encoded below, as the
# collector encodes its own JSON. `VERSION` is the collector's: it is part
# of `libs`.

module VciCollector
  VERSION = "0.5.0"
  MODE = ENV.fetch("VCI_RAILS_MODE", "collect")
  RUNNER = ENV["VCI_RAILS_RUNNER"] == "rspec" ? "rspec" : "minitest"
  OUT = ENV["VCI_OUT"]
  TMP = ENV["TMPDIR"]
  TMP_ROOT = TMP

  class << self
    def quiet
      yield
    end

    def root
      @root ||= File.realpath(ENV["VCI_ROOT"] || Dir.pwd)
    end

    def repo
      @repo ||= File.realpath(ENV["VCI_REPO"] || root)
    end

    def inside?(abs, dir)
      abs == dir || abs.start_with?(dir.end_with?("/") ? dir : "#{dir}/")
    end

    def expanded_load_path
      $LOAD_PATH.map do |e|
        s = e.respond_to?(:to_path) ? e.to_path : e.to_s
        File.expand_path(s)
      end
    rescue StandardError
      []
    end
  end

  module Json
    module_function

    ESCAPED = /["\\\x00-\x1f]/

    def str(s)
      s = s.to_s
      unless (s.encoding == Encoding::UTF_8 && s.valid_encoding?) || (s.encoding.ascii_compatible? && s.ascii_only?)
        s = s.encode("UTF-8", invalid: :replace, undef: :replace)
      end
      return "\"#{s}\"" unless ESCAPED.match?(s)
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
    end

    def dump(v)
      case v
      when Hash then "{" + v.map { |k, x| "#{str(k)}:#{dump(x)}" }.join(",") + "}"
      when Array then "[" + v.map { |x| dump(x) }.join(",") + "]"
      when Integer then v.to_s
      when true then "true"
      when false then "false"
      when nil then "null"
      else str(v)
      end
    end
  end

  module Gems
    module_function

    def specs
      n = ::Gem.loaded_specs.size
      unless @specs && @specs_n == n
        @specs = ::Gem.loaded_specs.values.uniq(&:full_name)
        @specs_n = n
        @dirs = @dir_index = nil
      end
      @specs
    end

    def bundle
      if defined?(::Bundler) && ::Bundler.respond_to?(:load)
        ::Bundler.load.specs.to_a.uniq(&:full_name)
      else
        specs
      end
    rescue StandardError
      specs
    end

    def dirs
      specs
      @dirs ||= specs.flat_map do |s|
        d = []
        d << [File.expand_path(s.full_gem_path), s] if s.full_gem_path
        d << [File.expand_path(s.extension_dir), s] if s.respond_to?(:extension_dir) && s.extension_dir
        d
      end.sort_by { |p, _| -p.length }
    end

    def dir_index
      dirs
      @dir_index ||= dirs.each_with_object({}) { |(d, s), h| h[d] ||= s }
    end

    def spec_for(abs)
      return nil unless abs.is_a?(String) && !abs.empty?
      idx = dir_index
      p = abs
      loop do
        s = idx[p]
        return s if s
        i = p.rindex("/")
        break if i.nil? || i.zero?
        p = p[0, i]
      end
      abs.start_with?("/") ? idx["/"] : nil
    end

    def roots
      @roots ||= begin
        r = ::Gem.path.dup
        r << ::Gem.default_dir
        r << ::Gem.user_dir if ::Gem.respond_to?(:user_dir)
        r << ::Gem.spec_cache_dir if ::Gem.respond_to?(:spec_cache_dir)
        r << ::Bundler.bundle_path.to_s if defined?(::Bundler) && ::Bundler.respond_to?(:bundle_path)
        r << bundle_base
        r << ::Bundler.user_cache.to_s if defined?(::Bundler) && ::Bundler.respond_to?(:user_cache)
        r.compact.map { |x| File.expand_path(x) }.uniq
      rescue StandardError
        ::Gem.path
      end
    end

    def bundle_base
      return nil unless defined?(::Bundler) && ::Bundler.respond_to?(:configured_bundle_path)
      cfg = ::Bundler.configured_bundle_path
      return nil if cfg.respond_to?(:use_system_gems?) && cfg.use_system_gems?
      base = File.expand_path(cfg.base_path.to_s, ::Bundler.root.to_s)
      vc = VciCollector
      return nil if vc.inside?(vc.repo, base) || vc.inside?(vc.root, base)
      base
    rescue StandardError
      nil
    end

    def under_root?(abs)
      roots.any? { |r| VciCollector.inside?(abs, r) }
    end

    def source_of(s)
      src = s.respond_to?(:source) ? s.source : nil
      n = src.class.name.to_s
      if n.end_with?("::Git")
        "git #{src.revision}"
      elsif n.end_with?("::Path") || n.end_with?("::Gemspec")
        "path #{src.respond_to?(:expanded_original_path) ? src.expanded_original_path : src.path}"
      else
        ""
      end
    rescue StandardError => e
      "unknown #{e.class}"
    end

    def version_of(s)
      src = source_of(s)
      src.start_with?("git ") ? "#{s.version} #{src}" : s.version.to_s
    end
  end

  module Tz
    module_function

    SYSTEM_DIRS = %w[/usr/share/zoneinfo /usr/share/lib/zoneinfo /etc/zoneinfo /usr/share/misc/iso3166.tab
                     /usr/share/misc/iso3166].freeze

    def dirs
      d = SYSTEM_DIRS.dup
      if defined?(::TZInfo::DataSource) && (ds = (::TZInfo::DataSource.get rescue nil)) && ds.respond_to?(:zoneinfo_dir)
        d << ds.zoneinfo_dir.to_s
      end
      d.uniq
    end

    def source
      @source ||= compute_source
    end

    def compute_source
      return "" unless defined?(::TZInfo::DataSource)
      ds = ::TZInfo::DataSource.get
      return "tzinfo-data" unless ds.respond_to?(:zoneinfo_dir)
      dir = ds.zoneinfo_dir.to_s
      v = (File.read(File.join(dir, "+VERSION")).strip rescue nil)
      v ||= (File.foreach(File.join(dir, "tzdata.zi")).first.to_s[/version\s+(\S+)/, 1] rescue nil)
      "zoneinfo #{v || "unknown"}"
    rescue StandardError => e
      "unknown #{e.class}"
    end
  end

  module DB
    class << self
      def env_name
        ENV["RAILS_ENV"] || ENV["RACK_ENV"] || "development"
      end

      # Same as the collector: adapters of the booted application's test
      # configurations. The light probe sets `@light` and reports `@light_db`
      # instead; a plain Ruby project never loads Active Record, so this is "".
      def adapters(load: false)
        return "" unless defined?(::ActiveRecord::Base)
        return "" unless load || ::ActiveRecord.autoload?(:Base).nil?
        configs = begin
          ::ActiveRecord::Base.configurations.configs_for(env_name: env_name, include_hidden: true)
        rescue ArgumentError
          ::ActiveRecord::Base.configurations.configs_for(env_name: env_name)
        end
        configs.map { |c| c.adapter.to_s }.reject(&:empty?).uniq.sort.join(";")
      rescue StandardError, LoadError
        ""
      end
    end
  end

  module Output
    module_function

    def both(dir)
      d = File.expand_path(dir)
      [d, (File.realpath(d) rescue d)].uniq
    end

    def ignored_prefixes
      @ignored_prefixes ||= [TMP_ROOT, OUT].compact.reject(&:empty?).flat_map do |p|
        both(p)
      end.uniq
    end

    def ruby_dirs
      @ruby_dirs ||= %w[rubylibdir rubyarchdir rubyhdrdir].map do |k|
        RbConfig::CONFIG[k]
      end.compact.reject(&:empty?).flat_map { |d| both(d) }.uniq
    end

    def ruby_load_dirs
      @ruby_load_dirs ||= (ruby_dirs + %w[sitedir sitelibdir sitearchdir vendordir vendorlibdir vendorarchdir].map do |k|
        RbConfig::CONFIG[k]
      end.compact.reject(&:empty?).map { |d| File.expand_path(d) }).uniq
    end
  end

  module Checks
    module_function

    def run
      out = []
      if RubyVM::InstructionSequence.respond_to?(:load_iseq)
        out << "ruby:iseq-cache (RubyVM::InstructionSequence.load_iseq is defined, e.g. by Bootsnap's compile cache: code may not be compiled from the hashed source; set DISABLE_BOOTSNAP=1)"
      end
      if defined?(::Bootsnap::LoadPathCache) && ::Bootsnap::LoadPathCache.respond_to?(:enabled?) && ::Bootsnap::LoadPathCache.enabled?
        out << "ruby:bootsnap-load-path-cache (requires are answered from a cache; set DISABLE_BOOTSNAP=1)"
      end
      bs = bootsnap_patched
      unless bs.empty?
        out << "ruby:bootsnap-compile-cache (#{bs.join(", ")}: YAML, JSON or compiled code is served from Bootsnap's cache, read in C, not from the file vci hashes; do not call Bootsnap.setup with a compile cache in the test environment)"
      end
      out << "rails:spring (Spring preloads the application in another process)" if defined?(::Spring::Client) || defined?(::Spring::Application)
      VciCollector.expanded_load_path.each do |e|
        next if VciCollector.inside?(e, VciCollector.repo)
        next if Output.ruby_load_dirs.any? { |d| VciCollector.inside?(e, d) }
        next if Gems.spec_for(e) || Gems.under_root?(e)
        next if Output.ignored_prefixes.any? { |p| VciCollector.inside?(e, p) }
        out << "ruby:load-path-outside-repository:#{e}"
      end
      if defined?(::Bundler) && ::Bundler.respond_to?(:default_gemfile)
        gf = (::Bundler.default_gemfile.to_s rescue "")
        unless [File.join(VciCollector.root, "Gemfile"), File.join(VciCollector.root, "gems.rb")].include?(gf)
          out << "ruby:gemfile:#{gf} (the bundle must be the project's Gemfile)"
        end
      else
        out << "ruby:no-bundler (the test did not run under Bundler)"
      end
      Gems.specs.each do |s|
        src = Gems.source_of(s)
        next unless src.start_with?("path ")
        dir = File.expand_path(s.full_gem_path)
        out << "ruby:path-gem-outside-repository:#{s.name} (#{dir})" unless VciCollector.inside?(dir, VciCollector.repo)
      end
      out
    rescue StandardError => e
      ["vci:checks:#{e.class}: #{e.message}"]
    end

    def bootsnap_patched
      targets = []
      targets << ["YAML", ::YAML] if defined?(::YAML)
      targets << ["Psych", ::Psych] if defined?(::Psych)
      targets << ["JSON", ::JSON] if defined?(::JSON)
      targets << ["RubyVM::InstructionSequence", ::RubyVM::InstructionSequence]
      out = targets.filter_map do |name, mod|
        name if mod.singleton_class.ancestors.any? { |a| a.name.to_s.start_with?("Bootsnap") }
      end
      if defined?(::Bootsnap::CompileCache)
        %i[ISeq YAML JSON].each do |k|
          next unless ::Bootsnap::CompileCache.const_defined?(k, false)
          c = ::Bootsnap::CompileCache.const_get(k, false)
          out << "Bootsnap::CompileCache::#{k}" if c.respond_to?(:cache_dir) && c.cache_dir
        end
      end
      out.uniq
    rescue StandardError => e
      ["bootsnap check failed: #{e.class}"]
    end
  end

  module Native
    @libs = {}

    class << self
      attr_reader :libs

      def loaded(lib, requested)
        name = (lib.name rescue nil) || requested
        return if name.nil?
        n = name.to_s
        real = n.start_with?("/") ? (File.realpath(n) rescue nil) : nil
        key = "native:#{File.basename(real || n)}"
        @libs[key] = real if real || !@libs.key?(key)
      rescue StandardError
        nil
      end

      def versions
        require "digest/sha2"
        @libs.to_h do |key, real|
          v = real && File.file?(real) ? "sha256:#{Digest::SHA256.file(real).hexdigest}" : "unresolved"
          [key, v]
        end
      end
    end

    module OpenHook
      def open(*args, **kw, &blk)
        lib = super
        VciCollector::Native.loaded(lib, args[0])
        lib
      end
    end
  end

  module Probe
    module_function

    def ruby_version
      "#{RUBY_VERSION}p#{RUBY_PATCHLEVEL}"
    end

    def engine
      "#{RUBY_ENGINE} #{RUBY_ENGINE_VERSION}"
    end

    def rails_version
      return ::Rails::VERSION::STRING if defined?(::Rails::VERSION::STRING)
      spec_version("railties") || ""
    end

    def bundler_version
      defined?(::Bundler::VERSION) ? ::Bundler::VERSION : ""
    end

    RSPEC_GEMS = %w[rspec-core rspec-expectations rspec-mocks rspec-rails rspec-support].freeze

    def spec_version(name)
      s = ::Gem.loaded_specs[name]
      s&.version&.to_s
    rescue StandardError
      nil
    end

    def runner_version
      parts = []
      mt = defined?(::Minitest::VERSION) ? ::Minitest::VERSION : spec_version("minitest")
      parts << "minitest #{mt}" if mt
      rs = RSPEC_GEMS.filter_map { |n| (v = spec_version(n)) && "#{n} #{v}" }
      rs << "rspec-core #{::RSpec::Core::Version::STRING}" if rs.empty? && defined?(::RSpec::Core::Version::STRING)
      parts << rs.join(", ") unless rs.empty?
      parts.join("; ")
    end

    def libs
      l = []
      l << "sqlite=#{::SQLite3::SQLITE_LOADED_VERSION}" if defined?(::SQLite3::SQLITE_LOADED_VERSION)
      l << "yaml=#{::Psych::LIBYAML_VERSION}" if defined?(::Psych::LIBYAML_VERSION)
      l << "tz=#{Tz.source}"
      l << "encoding=#{Encoding.default_external}/#{Encoding.default_internal || "none"}"
      l << "collector=#{VERSION}"
      l.join(";")
    end

    def light!(rails_app)
      return unless rails_app
      @light = true
      verbose = $VERBOSE
      $VERBOSE = nil
      Encoding.default_external = Encoding::UTF_8
      Encoding.default_internal = Encoding::UTF_8
      $VERBOSE = verbose
      require "psych"
      begin
        require "tzinfo"
      rescue LoadError
        nil
      end
      @light_db = light_db
      begin
        require "sqlite3" if autorequired?("sqlite3")
      rescue LoadError
        nil
      end
    end

    def rails_groups
      g = [:default, DB.env_name.to_sym]
      g.concat(ENV["RAILS_GROUPS"].to_s.split(",").map(&:to_sym))
      g.uniq
    end

    def autorequired?(file)
      ::Bundler.definition.dependencies_for(rails_groups).any? do |d|
        Array(d.autorequire || d.name).map { |f| f == true ? d.name : f }.include?(file)
      end
    rescue StandardError
      false
    end

    def light_db
      path = File.join(VciCollector.root, "config", "database.yml")
      return "" unless File.exist?(path) || ENV["DATABASE_URL"]
      begin
        require "active_record"
      rescue LoadError
        return ""
      end
      require "active_support/configuration_file"
      require "active_record/database_configurations"
      config = File.exist?(path) ? database_configuration(path) : {}
      configs = ::ActiveRecord::DatabaseConfigurations.new(config)
      list = begin
        configs.configs_for(env_name: DB.env_name, include_hidden: true)
      rescue ArgumentError
        configs.configs_for(env_name: DB.env_name)
      end
      list.map { |c| c.adapter.to_s }.reject(&:empty?).uniq.sort.join(";")
    rescue StandardError, LoadError, SyntaxError => e
      @light_db_error = "#{e.class}: #{e.message}"
      nil
    end

    def database_configuration(path)
      loaded = ::ActiveSupport::ConfigurationFile.parse(path)
      if (shared = loaded.delete("shared"))
        loaded.each do |_env, config|
          if config.is_a?(Hash) && config.values.all?(Hash)
            if shared.is_a?(Hash) && shared.values.all?(Hash)
              config.map { |name, sub| sub.reverse_merge!(shared[name]) }
            else
              config.map { |_name, sub| sub.reverse_merge!(shared) }
            end
          else
            config.reverse_merge!(shared)
          end
        end
      end
      Hash.new(shared).merge(loaded)
    end

    def print!
      begin
        require "minitest"
      rescue LoadError
        nil
      end
      gems = Gems.bundle.map do |s|
        { name: s.name, version: Gems.version_of(s), platform: s.platform.to_s, source: Gems.source_of(s) }
      end
      out = {
        ruby: ruby_version, engine: engine, rails: rails_version, bundler: bundler_version,
        runner: runner_version, platform: RUBY_PLATFORM, libs: libs,
        db: @light ? @light_db : DB.adapters(load: true),
        gems: gems, gemfile: (::Bundler.default_gemfile.to_s rescue ""), taints: Checks.run,
        natives: Native.versions.map { |name, version| { name: name, version: version } }
      }
      out[:dbError] = @light_db_error if @light && @light_db.nil?
      $stdout.puts "VCI-PROBE #{Json.dump(out)}"
    end
  end
end

# FFI opens during light! must still be recorded, as the collector does in
# probe mode. Only this hook: the collector's require wrapper is for recording.
module Kernel
  alias_method :__vci_probe_require, :require

  def require(path)
    loaded = __vci_probe_require(path)
    if defined?(::FFI::DynamicLibrary) && !::FFI::DynamicLibrary.singleton_class.ancestors.include?(VciCollector::Native::OpenHook)
      ::FFI::DynamicLibrary.singleton_class.prepend(VciCollector::Native::OpenHook)
    end
    loaded
  end
end

if defined?(::FFI::DynamicLibrary)
  ::FFI::DynamicLibrary.singleton_class.prepend(VciCollector::Native::OpenHook)
end

at_exit { VciCollector::Probe.print! }
