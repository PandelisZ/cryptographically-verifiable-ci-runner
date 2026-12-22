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

    # The light probe reports the same source TZInfo would choose, without
    # loading tzinfo: the plan waits for that process, and `require "tzinfo"`
    # is most of the light probe after Bundler.
    def read_without_tzinfo!
      @without_tzinfo = true
      @source = nil
    end

    def compute_source
      if defined?(::TZInfo::DataSource)
        ds = ::TZInfo::DataSource.get
        return "tzinfo-data" unless ds.respond_to?(:zoneinfo_dir)
        return zoneinfo_version(ds.zoneinfo_dir.to_s)
      end
      return "" unless @without_tzinfo
      return "" unless tzinfo_available?
      return "tzinfo-data" if tzinfo_data_available?
      dir = zoneinfo_dir
      return "unknown TZInfo::DataSourceNotFound" unless dir
      zoneinfo_version(dir)
    rescue StandardError => e
      "unknown #{e.class}"
    end

    def tzinfo_available?
      requirable?("tzinfo.rb", "tzinfo")
    end

    # TZInfo::DataSource.create_default_data_source: Ruby data when
    # `require "tzinfo/data"` would succeed, else zoneinfo. Under Bundler
    # that is the bundle's load path, not every installed gem.
    def tzinfo_data_available?
      requirable?("tzinfo/data.rb", "tzinfo-data")
    end

    def requirable?(rel, spec_name)
      return true if ::Gem.loaded_specs[spec_name]
      return true if $LOAD_PATH.any? { |d| File.file?(File.join(d.to_s, rel)) }
      bundler = defined?(::Bundler) && (::Bundler.default_gemfile rescue nil)
      return false if bundler
      ::Gem.find_files(rel).any?
    rescue StandardError
      false
    end

    def zoneinfo_dir
      iso = File.file?("/usr/share/misc/iso3166.tab") || File.file?("/usr/share/misc/iso3166")
      %w[/usr/share/zoneinfo /usr/share/lib/zoneinfo /etc/zoneinfo].find do |d|
        File.directory?(d) && (File.file?(File.join(d, "zone1970.tab")) || File.file?(File.join(d, "zone.tab"))) && (File.file?(File.join(d, "iso3166.tab")) || iso)
      end
    end

    def zoneinfo_version(dir)
      v = (File.read(File.join(dir, "+VERSION")).strip rescue nil)
      v ||= (File.foreach(File.join(dir, "tzdata.zi")).first.to_s[/version\s+(\S+)/, 1] rescue nil)
      "zoneinfo #{v || "unknown"}"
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
      return s.version.to_s if s
      if defined?(::Bundler) && ::Bundler.respond_to?(:load)
        specs = (::Bundler.load.specs[name] rescue nil)
        return specs.first.version.to_s if specs && specs.first
      end
      nil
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

    # A later plan of the same bundle can print the previous light-probe
    # line without `bundler/setup`. The cache key is the lockfile, the
    # Gemfile, the database config, this helper, and the interpreter.
    # Every recorded gem path must still exist. A miss runs the same
    # setup and `light!` as before, and stores that line.
    def cached_light!(rails_app)
      if (line = read_light_cache(rails_app))
        $stdout.puts line
        @light_cache_hit = true
        return
      end
      require "bundler/setup"
      @light_cache_rails = rails_app
      light!(rails_app)
    end

    def light_cache_hit?
      @light_cache_hit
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
      Tz.read_without_tzinfo!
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

    # The test environment's database adapters as DB.adapters reports them
    # after booting: config/database.yml read as
    # Rails::Application::Configuration#database_configuration reads it, with
    # DATABASE_URL merged in as Active Record's DatabaseConfigurations does.
    # The same adapter list, without loading Active Record: the plan waits
    # for this process, and `require "active_record"` is most of the light
    # probe after Bundler. "" without Active Record available, or without
    # config/database.yml and DATABASE_URL (an application that does not use
    # Active Record).
    PROTOCOL_ADAPTERS = { "sqlite" => "sqlite3", "mysql" => "mysql2", "postgres" => "postgresql" }.freeze

    def light_db
      path = File.join(VciCollector.root, "config", "database.yml")
      return "" unless File.exist?(path) || ENV["DATABASE_URL"]
      return "" unless active_record_available?
      config = File.exist?(path) ? database_configuration(path) : {}
      adapters_for_env(config, DB.env_name)
    rescue StandardError, LoadError, SyntaxError => e
      @light_db_error = "#{e.class}: #{e.message}"
      nil
    end

    # Active Record is what the booted probe needs to report adapters. The
    # light probe only needs to know it is there: loading it is the cost.
    def active_record_available?
      if defined?(::Bundler) && ::Bundler.respond_to?(:definition)
        specs = (::Bundler.definition.specs["activerecord"] rescue nil)
        return true if specs && !specs.empty?
      end
      return true if ::Gem.loaded_specs["activerecord"]
      ::Gem.find_files("active_record.rb").any?
    rescue StandardError
      false
    end

    def activerecord_version
      if defined?(::Bundler) && ::Bundler.respond_to?(:definition)
        specs = (::Bundler.definition.specs["activerecord"] rescue nil)
        return specs.first.version.to_s if specs && specs.first
      end
      s = ::Gem.loaded_specs["activerecord"]
      return s.version.to_s if s
      path = ::Gem.find_files("active_record.rb").first
      path && path[%r{activerecord-([^/]+)/}, 1]
    rescue StandardError
      nil
    end

    # Rails 6.1 added `include_hidden:`. Older `configs_for` hides replicas
    # and `database_tasks: false`.
    def include_hidden_configs?
      v = activerecord_version
      return true if v.nil? || v.empty?
      ::Gem::Version.new(v) >= ::Gem::Version.new("6.1.0")
    rescue StandardError
      true
    end

    # Rails::Application::Configuration#database_configuration (Rails 8.1),
    # without Active Support: same ERB and YAML as ConfigurationFile.parse,
    # same `shared` merge.
    def database_configuration(path)
      loaded = parse_configuration_file(path)
      shared = loaded.delete("shared") if loaded.is_a?(Hash)
      shared = loaded.delete(:shared) if shared.nil? && loaded.is_a?(Hash) && loaded.key?(:shared)
      if shared
        loaded.each do |_env, config|
          if config.is_a?(Hash) && config.values.all?(Hash)
            if shared.is_a?(Hash) && shared.values.all?(Hash)
              config.each do |name, sub|
                reverse_merge!(sub, shared[name] || shared[name.to_s] || (name.respond_to?(:to_sym) ? shared[name.to_sym] : nil))
              end
            else
              config.each { |_name, sub| reverse_merge!(sub, shared) }
            end
          else
            reverse_merge!(config, shared)
          end
        end
      end
      loaded
    end

    def reverse_merge!(hash, other)
      return hash unless hash.is_a?(Hash) && other.is_a?(Hash)
      other.each { |k, v| hash[k] = v unless hash.key?(k) }
      hash
    end

    def parse_configuration_file(path)
      require "yaml" unless defined?(::YAML)
      content = File.read(path)
      source = content.include?("<%") ? render_erb(content, path) : content
      loaded = if source == content
        if ::YAML.respond_to?(:unsafe_load_file)
          ::YAML.unsafe_load_file(path) || {}
        else
          ::YAML.load_file(path) || {}
        end
      elsif ::YAML.respond_to?(:unsafe_load)
        ::YAML.unsafe_load(source) || {}
      else
        ::YAML.load(source) || {}
      end
      loaded
    rescue ::Psych::SyntaxError => error
      raise "YAML syntax error occurred while parsing #{path}. " \
            "Please note that YAML must be consistently indented using spaces. Tabs are not allowed. " \
            "Error: #{error.message}"
    end

    def render_erb(content, path)
      require "erb" unless defined?(::ERB)
      ::ERB.new(content).tap { |e| e.filename = path }.result
    end

    def hash_value(hash, key)
      return nil unless hash.is_a?(Hash)
      return hash[key] if hash.key?(key)
      s = key.to_s
      return hash[s] if hash.key?(s)
      sym = key.to_sym
      hash.key?(sym) ? hash[sym] : nil
    end

    def hash_key?(hash, key)
      hash.is_a?(Hash) && (hash.key?(key) || hash.key?(key.to_s) || hash.key?(key.to_sym))
    end

    # Active Record's DEFAULT_ENV: RAILS_ENV, else RACK_ENV, else
    # "default_env". Empty values are treated as unset (`presence`).
    def ar_current_env
      e = ENV["RAILS_ENV"]
      e = nil if e.nil? || e.empty?
      unless e
        e = ENV["RACK_ENV"]
        e = nil if e.nil? || e.empty?
      end
      e || "default_env"
    end

    def blank_url?(url)
      url.nil? || url.to_s.empty? || url.to_s.match?(/\A[[:space:]]*\z/)
    end

    def environment_value_for(name)
      url = ENV["#{name.to_s.upcase}_DATABASE_URL"]
      url ||= ENV["DATABASE_URL"] if name.to_s == "primary"
      url
    end

    def url_query(url)
      require "uri" unless defined?(::URI)
      uri = ::URI.parse(url.to_s)
      uri.opaque ? uri.opaque.to_s.split("?", 2)[1] : uri.query
    rescue StandardError
      nil
    end

    def query_value(query, key)
      (query || "").split("&").each do |pair|
        k, v = pair.split("=", 2)
        return v if k == key
      end
      nil
    end

    # Adapter of a database URL, as ConnectionUrlResolver: protocol mapping
    # (postgres → postgresql, …), query `adapter=` wins, jdbc/http/https keep
    # the hash adapter (nil here).
    def url_adapter(url)
      raise "Database URL cannot be empty" if blank_url?(url)
      s = url.to_s
      return nil if s.start_with?("jdbc:", "http:", "https:")
      require "uri" unless defined?(::URI)
      uri = ::URI.parse(s)
      from_query = query_value(uri.opaque ? uri.opaque.to_s.split("?", 2)[1] : uri.query, "adapter")
      return from_query unless from_query.nil? || from_query.empty?
      adapter = uri.scheme && uri.scheme.tr("-", "_")
      PROTOCOL_ADAPTERS[adapter] || adapter
    end

    def validate_pool!(hash)
      pool = hash_value(hash, :pool)
      max_connections = hash_value(hash, :max_connections)
      min_connections = hash_value(hash, :min_connections)
      if pool && max_connections && pool.to_i != max_connections.to_i
        raise "Ambiguous configuration: 'pool' (#{pool.to_i}) and 'max_connections' (#{max_connections.to_i}) are set to different values. Prefer just 'max_connections'."
      end
      if pool && min_connections
        raise "Ambiguous configuration: when setting 'min_connections', use 'max_connections' instead of 'pool'."
      end
    end

    def hidden_config?(replica, database_tasks)
      replica || !database_tasks
    end

    def url_flag(query, key, current)
      v = query_value(query, key)
      return current if v.nil?
      v != "false"
    end

    def config_adapter_and_hidden(raw)
      case raw
      when String
        adapter = url_adapter(raw)
        query = url_query(raw)
        replica = url_flag(query, "replica", false)
        database_tasks = url_flag(query, "database_tasks", true)
        [adapter.to_s, hidden_config?(replica, database_tasks)]
      when Hash
        validate_pool!(raw)
        url = hash_value(raw, :url)
        replica = hash_value(raw, :replica)
        database_tasks = hash_key?(raw, :database_tasks) ? hash_value(raw, :database_tasks) : true
        adapter = hash_value(raw, :adapter)
        if url
          from_url = url_adapter(url)
          adapter = from_url unless from_url.nil?
          unless url.to_s.start_with?("jdbc:", "http:", "https:")
            query = url_query(url)
            replica = url_flag(query, "replica", replica)
            database_tasks = url_flag(query, "database_tasks", database_tasks)
          end
        end
        [adapter.nil? ? "" : adapter.to_s, hidden_config?(replica, database_tasks)]
      else
        raise "'#{raw}' is not a valid configuration. Expected '#{raw}' to be a URL string or a Hash."
      end
    end

    def merge_url(raw, url)
      if raw.is_a?(Hash)
        h = raw.dup
        h.delete("url")
        h.delete(:url)
        h["url"] = url
        h
      else
        { "url" => url }
      end
    end

    def build_one(env, name, raw)
      urlconfig = raw.is_a?(String) || (raw.is_a?(Hash) && hash_value(raw, :url))
      if raw.is_a?(String)
        require "uri" unless defined?(::URI)
        uri = ::URI.parse(raw)
        unless uri.scheme
          raise "'{ #{env} => #{raw} }' is not a valid configuration. Expected '#{raw}' to be a URL string or a Hash."
        end
      elsif !raw.is_a?(Hash)
        raise "'{ #{env} => #{raw} }' is not a valid configuration. Expected '#{raw}' to be a URL string or a Hash."
      end
      adapter, hidden = config_adapter_and_hidden(raw)
      { env: env, name: name, adapter: adapter, hidden: hidden, urlconfig: urlconfig, raw: raw }
    end

    def adapters_for_env(config, env_name)
      current = ar_current_env
      built = []
      config.each do |ename, raw|
        ename = ename.to_s
        if raw.is_a?(Hash) && raw.values.all?(Hash)
          raw.each { |name, sub| built << build_one(ename, name.to_s, sub) }
        else
          built << build_one(ename, "primary", raw)
        end
      end
      unless built.any? { |c| c[:env] == current }
        url = environment_value_for("primary")
        built << build_one(current, "primary", url) if url
      end
      built.map! do |c|
        next c if c[:urlconfig] || c[:env] != current
        url = environment_value_for(c[:name])
        url ? build_one(c[:env], c[:name], merge_url(c[:raw], url)) : c
      end
      list = built.select { |c| c[:env] == env_name.to_s }
      list = list.reject { |c| c[:hidden] } unless include_hidden_configs?
      list.map { |c| c[:adapter] }.reject(&:empty?).uniq.sort.join(";")
    end

    def print!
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
      line = "VCI-PROBE #{Json.dump(out)}"
      $stdout.puts line
      write_light_cache(line) if @light_cache_rails == true || @light_cache_rails == false
    end

    def light_cache_dir
      base = ENV["XDG_CACHE_HOME"].to_s
      base = File.join(ENV["HOME"].to_s, ".cache") if base.empty?
      File.join(base, "vci", "rails-light")
    end

    def light_cache_key(rails_app)
      require "digest/sha2"
      h = Digest::SHA256.new
      h.update(rails_app ? "rails" : "plain")
      h.update("\0")
      h.update(RUBY_DESCRIPTION)
      h.update("\0")
      h.update(VERSION)
      h.update("\0")
      h.update(File.read(__FILE__))
      %w[BUNDLE_GEMFILE BUNDLE_WITHOUT BUNDLE_WITH RAILS_ENV RACK_ENV RAILS_GROUPS].each do |k|
        h.update(k)
        h.update("=")
        h.update(ENV[k].to_s)
        h.update("\0")
      end
      root = VciCollector.root
      %w[Gemfile gems.rb Gemfile.lock config/database.yml].each do |rel|
        path = File.join(root, rel)
        h.update(rel)
        h.update("\0")
        h.update(File.file?(path) ? File.read(path) : "")
        h.update("\0")
      end
      h.hexdigest
    rescue StandardError
      nil
    end

    def read_light_cache(rails_app)
      return nil if ENV["VCI_RAILS_PROBE_CACHE"] == "0"
      key = light_cache_key(rails_app)
      return nil unless key
      path = File.join(light_cache_dir, key)
      return nil unless File.file?(path)
      lines = File.readlines(path, chomp: true)
      return nil if lines.length < 2
      paths = lines[0].split("\0")
      return nil unless paths.all? { |p| p.empty? || File.exist?(p) }
      line = lines[1]
      return nil unless line.start_with?("VCI-PROBE ")
      line
    rescue StandardError
      nil
    end

    def write_light_cache(line)
      return if ENV["VCI_RAILS_PROBE_CACHE"] == "0"
      key = light_cache_key(@light_cache_rails)
      return unless key
      dir = light_cache_dir
      require "fileutils"
      FileUtils.mkdir_p(dir)
      paths = Gems.bundle.filter_map do |s|
        p = s.full_gem_path
        File.expand_path(p) if p && !p.to_s.empty?
      end
      tmp = File.join(dir, "#{key}.#{Process.pid}")
      File.write(tmp, paths.join("\0") + "\n" + line + "\n")
      File.rename(tmp, File.join(dir, key))
    rescue StandardError
      nil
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

at_exit { VciCollector::Probe.print! unless VciCollector::Probe.light_cache_hit? }
