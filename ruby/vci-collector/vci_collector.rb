# frozen_string_literal: true

# vci_collector: records what one Rails test file (one Ruby process) reads,
# for `vci run` (crates/vci-adapter/src/rails.rs); in batch mode
# (VCI_RAILS_BATCH, see Batch) one process boots once for several files and
# forks one such process per file. Findings behind it: docs/spike-rails.md.
#
# Loaded with RUBYOPT=-r<abs>/vci_collector.rb, so it runs before bin/rails,
# Bundler, Rails and the test file. Pure Ruby; it requires no gem while the
# tests run (a default gem required early could clash with the version the
# bundle activates later).
#
# Modes (VCI_RAILS_MODE):
#   collect  record everything, write $VCI_OUT/<sha256(VCI_TEST_ID)>.jsonl at exit
#            (batch mode: each file's process writes its own, and
#            $VCI_OUT/batch/files.jsonl says how each one ended)
#   plain    no recording, only the run conditions `vci run` uses (a fresh
#            local secret, RSpec's seed and status file); used by `vci ci`
#   probe    print one "VCI-PROBE <json>" line with the toolchain at exit
#   engine   nothing at all: a child process Active Record's own schema
#            maintenance starts (`bin/rails db:test:prepare`, see
#            VciCollector.engine_child?), which only sets up the test database
#
# The test database is the test engine's business: vci neither redirects,
# prepares, purges nor loads it. Rails' maintain_test_schema!, transactional
# tests and fixtures give each test its starting state, as in a plain
# `bin/rails test` or `rspec`. Its contents are not an input (see DB).
#
# VCI_RAILS_RUNNER=rspec: the process runs RSpec (`rspec <file>`) instead of
# `bin/rails test`; see RSpecSupport for what is neutralised (option files
# outside the repository, the example status file, a random seed, SimpleCov's
# output directory) and refused.
#
# Ruby has no audit hook: file access is observed by wrapping the Ruby entry
# points (File, FileTest, IO, Dir, File::Stat, Kernel#open/require/load,
# ENV). C extensions that open files themselves are not seen. Anything the
# collector cannot attribute becomes a taint (the file is not attested).

# A child process of Active Record's schema maintenance (VCI_RAILS_MODE=engine,
# set by the collector of its parent): not the test's, nothing to record.
return if ENV["VCI_RAILS_MODE"] == "engine"
# A boot vci started ahead of time (rails.rs, StartedProbe): VCI_RAILS_PROBE_PIPE
# names its run directory, and its stdin is a pipe vci holds open, never
# writes to and closes only by exiting, however it exits (a SIGTERM or a
# SIGKILL runs none of vci's own cleanup). Once the pipe ends the boot is
# nobody's: it removes its run directory and ends at once, instead of
# booting the application beside whatever runs next. (A Bundler restart
# keeps stdin and the variable; this runs again in the new process.)
if ENV["VCI_RAILS_MODE"] == "probe" && !ENV["VCI_RAILS_PROBE_PIPE"].to_s.empty?
  Thread.new(ENV["VCI_RAILS_PROBE_PIPE"]) do |dir|
    begin
      loop { STDIN.sysread(4096) }
    rescue Exception # rubocop:disable Lint/RescueException
      nil
    end
    if File.basename(dir).start_with?("vci-rails-")
      begin
        Process.spawn("/bin/rm", "-rf", dir, in: File::NULL, out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end
    end
    Process.exit!(1)
  end
end
# A process a test started (`ruby -e`, `bin/rails runner`) in batch mode: it
# inherits RUBYOPT and VCI_OUT but no test id (the batch gives a file's
# process its id, not its environment), and it is not the batch's own
# process (VciCollector::BATCH). Its parent's hooks recorded it as a taint
# ("process:spawn", "process:system", ...); here it is not the test's
# process, so the collector does nothing at all: no hooks, no output, and
# nothing on stderr (vex-api's batch_interaction_test.rb asserts that a
# child `ruby -e` prints nothing). Without VCI_OUT (the collector loaded by
# hand) it still says at exit that it wrote nothing.
if ENV.fetch("VCI_RAILS_MODE", "collect") == "collect" && ENV["VCI_OUT"] && !ENV["VCI_TEST_ID"] &&
   !(ENV["VCI_RAILS_BATCH"] && [nil, Process.pid.to_s].include?(ENV["VCI_RAILS_BATCH_PID"]))
  return
end

module VciCollector
  # When the collector was loaded (the Ruby process's start, near enough):
  # a batch reports its boot time from here.
  LOADED_AT = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  # Part of the toolchain (Probe.libs): bumped whenever what the collector
  # records or refuses changes, so an attestation made by an older collector
  # (which may have missed an input) is not accepted where a newer one runs.
  VERSION = "0.5.0"
  MODE = ENV.fetch("VCI_RAILS_MODE", "collect")
  # The test framework vci started this process for: "minitest" (default,
  # `bin/rails test <file>`) or "rspec" (`rspec <file>`, see RSpecSupport).
  RUNNER = ENV["VCI_RAILS_RUNNER"] == "rspec" ? "rspec" : "minitest"
  OUT = ENV["VCI_OUT"]
  # vci's own program (a probe or the RSpec runner, run from a file so that
  # Bundler may switch to the locked version, 2.7.20): not an input.
  SCRIPT = ENV["VCI_SCRIPT"].to_s.freeze
  TEST_ID = ENV["VCI_TEST_ID"]
  # Fused boot-probe handoff (collect mode): path where the collector writes
  # the booted application's VCI-PROBE line once Rails::Application#initialize!
  # completes, and (for batch mode) the light probe's expected fields so a
  # mismatch or boot taint aborts before running test files. Read here before
  # any ENV hook is installed.
  BOOT_PROBE_FILE = ENV["VCI_BOOT_PROBE_FILE"]
  LIGHT_PROBE_FILE = ENV["VCI_LIGHT_PROBE_FILE"]
  # Fail-closed cached Bundler setup fast-path (rails_probe::resolve_fast_bundle).
  # Read here before any ENV hook is installed.
  FAST_BUNDLE_PATH = ENV["VCI_FAST_BUNDLE"]
  FAST_BUNDLE_WRITE = ENV["VCI_FAST_BUNDLE_WRITE"]
  # Batch mode (collect mode with VCI_RAILS_BATCH): one process for several
  # test files (`bin/rails test <files>`, `rspec <files>`); the variable names
  # a file listing their test ids, one per line. Read here, before any hook
  # is installed. See Batch.
  # The batch is the process vci started (or what it execs: the same
  # process id, as a binstub or wrapper that execs Ruby again), never a
  # child process a test starts (`ruby bin/rails runner`, `ruby -e`): it
  # inherits RUBYOPT and VCI_RAILS_BATCH, and would otherwise take itself
  # for the batch's driver: at its exit it said that every file of the
  # batch must run again on its own, and a child `bin/rails test` of a file
  # of the batch drove the whole batch again (vex-api's
  # solid_queue_shutdown_test.rb runs `bin/rails runner`). The first process
  # to load the collector names itself in VCI_RAILS_BATCH_PID; a process
  # with another id is a process without a test id, which writes nothing.
  # (Removing VCI_RAILS_BATCH instead lost the batch in a runner that execs
  # Ruby again.)
  ENV["VCI_RAILS_BATCH_PID"] ||= Process.pid.to_s if ENV["VCI_RAILS_BATCH"]
  BATCH = (ENV["VCI_RAILS_BATCH"] if ENV["VCI_RAILS_BATCH_PID"] == Process.pid.to_s)
  BATCH_IDS = if BATCH && !BATCH.empty? && MODE == "collect"
                begin
                  File.read(BATCH).split("\n").reject(&:empty?).freeze
                rescue StandardError
                  [].freeze
                end
              end
  # Batch mode: how many slots run a group's files at once (VCI_RAILS_SLOTS,
  # set by vci: VCI_RAILS_JOBS, else PARALLEL_WORKERS above 1, else
  # VCI_JOBS, else the processor count; 1 when vci's PARALLEL_WORKERS is 1),
  # and what decided that number (VCI_RAILS_SLOTS_ASKED): "1", VCI_RAILS_JOBS
  # (any project); "workers", PARALLEL_WORKERS (as in Rails, it overrides
  # the project's `parallelize(workers:)`). See Batch.slots_for.
  SLOTS = [ENV["VCI_RAILS_SLOTS"].to_i, 1].max
  # Batch mode (2.3.0): the files vci asks to run as several processes
  # each, its shards, when a slot runs them (Minitest only): shard s of k
  # runs the file's test methods whose place in their class's sorted list
  # (offset by the class) is s modulo k. VCI_RAILS_SHARDS: lines
  # "<k>\t<test id>", set by vci for a file whose last run took long (one
  # vex file took 258 s in one process, the end of its job's batch). vci
  # attests the file only when every shard's output is there and passed.
  SHARDS = begin
    (ENV["VCI_RAILS_SHARDS"] || "").split("\n").each_with_object({}) do |l, h|
      k, id = l.split("\t", 2)
      h[id] = k.to_i if id && !id.empty? && k.to_i > 1
    end.freeze
  rescue StandardError
    {}.freeze
  end
  SLOTS_ASKED = ENV["VCI_RAILS_SLOTS_ASKED"] == "1"
  # Batch mode, Minitest, slots (2.12.0): how many test files one process
  # of a slot runs one after the other, a worker (VCI_RAILS_WORKER_FILES,
  # set by vci from the project's `rails_worker_files`; 1, the default: one
  # process per file, as before). Each file's output holds everything its
  # worker observed from its fork to the end of that file, the earlier
  # files of the worker included (Batch.run_worker).
  WORKER_FILES = [Integer(ENV.fetch("VCI_RAILS_WORKER_FILES", "1"), exception: false) || 1, 1].max
  # The process's arguments as it started (`bin/rails test <files> --seed
  # 0`): a worker runs each of its files with the same seed.
  ARGV_AT_START = ARGV.dup.freeze
  # policy.rails_autoload_lookups (2.6.0, set by vci): a directory Zeitwerk
  # lists to define autoloads is recorded as an autoload directory (its
  # listing is not an input), and the constant names looked up without
  # loading them (const_missing, const_defined?) as names: the unit runs
  # again only when an autoload directory gains a child defining one. See
  # AutoloadLookups.
  AUTOLOAD_LOOKUPS = ENV["VCI_RAILS_AUTOLOAD_LOOKUPS"] == "1"

  # Batch mode: experiments (VCI_RAILS_EXPERIMENT, a comma-separated list,
  # read here before any hook is installed): "eager" eager-loads the
  # application and draws its routes in the group's process before the
  # slots fork (every file then records them as inputs: a measurement, not
  # a mode to attest with); "routes" draws the routes only; "warmup" calls
  # Process.warmup in each slot once it is set up, before its first file's
  # process forks; "nomajor" (2.12.0) turns off the garbage collector's full
  # marks in each file's process (GC.config).
  # Batch mode: what a group's process loads after its boot, before its
  # files' processes fork, so that each of them does not load it on its own
  # (VCI_RAILS_PRELOAD, set by vci, a comma-separated list; 2.11.0):
  # "routes" draws the application's routes (Batch.preload_routes!).
  PRELOAD = ENV["VCI_RAILS_PRELOAD"].to_s.split(",").map(&:strip).reject(&:empty?).freeze
  EXPERIMENT = ENV["VCI_RAILS_EXPERIMENT"].to_s.split(",").map(&:strip).reject(&:empty?).freeze

  # A profile of each file's process (VCI_RAILS_PROFILE=1): how long its
  # top-level requires took (autoloads included), the routes' first draw,
  # the garbage collector, and the process from the fork to its exit, one
  # `vci-profile` line on stdout per process.
  # Batch mode (2.7.2): seconds a file's process may run in a slot before
  # it is stopped (VCI_RAILS_FILE_TIMEOUT, default 600; 0: no limit). A file
  # past it is reported as timed out (not attested, not run again); a file
  # still running after two minutes is named on stderr. Before, one hung
  # file held a job with no output until the job's own timeout (vex's
  # master attest, Oct 22: 75 minutes).
  FILE_TIMEOUT = Integer(ENV.fetch("VCI_RAILS_FILE_TIMEOUT", "600"), exception: false) || 600
  SLOTS_WORKERS = ENV["VCI_RAILS_SLOTS_ASKED"] == "workers"
  # Batch mode: whether the lines every file of a boot (or slot) shares are
  # written once for them all (Batch.share!; VCI_RAILS_SHARED_OUTPUT=0:
  # each file's process writes all of its output, as a one-file run does).
  SHARED_OUTPUT = ENV["VCI_RAILS_SHARED_OUTPUT"] != "0"
  # Batch mode (2.11.0): whether a file's process whose boot or slot wrote
  # the shared lines makes only its own lines, from what it recorded after
  # the fork (Output.lines_of's `base`), instead of all of its lines, split
  # afterwards (VCI_RAILS_OWN_OUTPUT=0: as before).
  OWN_OUTPUT = ENV["VCI_RAILS_OWN_OUTPUT"] != "0"
  # Batch mode (2.12.0): what a slot's zygote preloads (Batch::Zygote;
  # VCI_RAILS_ZYGOTE, set by vci from the project's `rails_zygote`): "gems"
  # the gem files many of the batch's files loaded, "common" those and the
  # application files almost every one of them loaded, "off" none (each
  # file's process forks from its slot, as before).
  ZYGOTE = %w[gems common].include?(ENV["VCI_RAILS_ZYGOTE"].to_s) ? ENV["VCI_RAILS_ZYGOTE"].to_s.dup.freeze : nil
  # The fresh temp dir vci gave this process (TMPDIR), read once here: a test
  # that later sets ENV["TMPDIR"] (to "/tmp", HOME, "/") changes where its
  # own temp files go, never which reads the collector treats as vci's
  # scratch space (it would otherwise hide every read under that directory).
  TMP = ENV["TMPDIR"]
  # vci's temp dir itself: TMP, unless a group running beside others
  # (Batch#drive_together!) points TMP at a directory of its own inside it.
  # Reads anywhere under it are vci's scratch space, never inputs.
  TMP_ROOT = TMP
  DLEXTS = %w[.so .bundle].freeze
  RBEXTS = %w[.rb .so .bundle].freeze
  # Code of RubyGems and Bundler. What they look up decides which gems are
  # loaded and from where; that outcome is recorded (the resolved bundle,
  # every loaded gem's version), so their own bookkeeping is not an input:
  # their reads of TOOLING_ENV variables, their existence and type checks
  # and listings outside the repository (~/.gem, ~/.bundle, HOME), and under
  # a gem root what Gems.bookkeeping? lists (never anything else they read,
  # list or check there for a caller).
  RUBYLIBDIR = RbConfig::CONFIG["rubylibdir"].to_s
  TOOLING_FILES = [
    "#{RUBYLIBDIR}/rubygems.rb", "#{RUBYLIBDIR}/bundled_gems.rb", "#{RUBYLIBDIR}/bundler.rb"
  ].freeze
  TOOLING_DIRS = ["#{RUBYLIBDIR}/rubygems/", "#{RUBYLIBDIR}/bundler/"].freeze
  TOOLING_GEM = %r{/gems/bundler-\d[^/]*/(lib|exe)/}
  TOOLING_ENV = /\A(HOME|PATH|USER|LOGNAME|SHELL|TMPDIR|TMP|TEMP|MANPATH|RB_USER_INSTALL|SOURCE_DATE_EPOCH|DEBUG|NO_COLOR|TERM|GEM_[A-Z0-9_]*|BUNDLE_[A-Z0-9_]*|BUNDLER_[A-Z0-9_]*|RUBYOPT|RUBYLIB|RUBYGEMS_[A-Z0-9_]*|THOR_[A-Z0-9_]*|XDG_[A-Z0-9_]*)\z/
  # Globs whose result reaches no test, made at boot by: rspec-rails 8's
  # "rspec_rails.code_statistics" initializer, which globs
  # spec/**/*_spec.rb to register `bin/rails stats` directories
  # (Rails::CodeStatistics). Recorded, its listings would make every new spec
  # file anywhere in spec/ run every spec that boots Rails. A test that reads
  # Rails::CodeStatistics' directories is refused instead (install_code_stats).
  GLOB_NOT_INPUT = %r{/rspec-rails-[^/]+/lib/rspec-rails\.rb\z}
  # See VciCollector.resolv_loading?.
  RESOLV_CONF = %w[/etc/resolv.conf /private/etc/resolv.conf].freeze

  # The file system primitives the collector itself uses, captured before
  # anything (its own hooks, a test's stubs) can replace them: a test that
  # stubs File.exist?, File.directory?, Dir.children or File.expand_path
  # (rspec-mocks' `allow(File).to receive(...)`, Minitest's `File.stub`)
  # changes what the test sees, never what the collector records about the
  # real file system (a stubbed File.directory? would otherwise hide the
  # listings of a real Dir.glob).
  module Real
    FS = ::File.singleton_class
    DS = ::Dir.singleton_class
    FILE = %i[exist? directory? symlink? file? expand_path realpath stat lstat join dirname basename extname
              fnmatch binread].to_h { |m| [m, FS.instance_method(m)] }.freeze
    FILE_OPEN = FS.instance_method(:open)
    DIR = %i[children pwd].to_h { |m| [m, DS.instance_method(m)] }.freeze
    # IO.popen, for the collector's own `git check-ignore` at exit
    # (Output.ignored_children).
    POPEN = ::IO.singleton_class.instance_method(:popen)

    class << self
      def popen(*args, **kw, &blk)
        POPEN.bind_call(::IO, *args, **kw, &blk)
      end

      def open(*args, **kw, &blk)
        FILE_OPEN.bind_call(::File, *args, **kw, &blk)
      end

      FILE.each_key do |m|
        define_method(m) { |*args| FILE[m].bind_call(::File, *args) }
      end
      DIR.each_key do |m|
        define_method(:"dir_#{m}") { |*args| DIR[m].bind_call(::Dir, *args) }
      end
    end
  end

  # Single-file lazy section loader: cold collector subsystems live after
  # `__END__` so Ruby does not lex, parse, or compile them on startup unless
  # the active mode/runner/feature actually invokes them.
  module Lazy
    @loaded = {}
    @sections = nil

    class << self
      def loaded?(name)
        @loaded[name] == true
      end

      def load!(name)
        return false if @loaded[name]
        VciCollector.quiet do
          parse_sections! unless @sections
          entry = @sections[name]
          raise "vci_collector: missing lazy section #{name.inspect}" unless entry
          @loaded[name] = true
          code, line = entry
          TOPLEVEL_BINDING.eval(code, __FILE__, line)
        end
        true
      end

      def parse_sections!
        src = Real.binread(__FILE__)
        marker = "\n__END__\n"
        idx = src.index(marker)
        raise "vci_collector: missing __END__ marker" unless idx
        pos = idx + marker.bytesize
        base_line = src.byteslice(0, pos).count("\n") + 1
        sections = {}
        tag = "# === VCI_LAZY: "
        cur_name = nil
        cur_body_start = nil
        cur_start_line = base_line
        line_no = base_line
        counted_pos = pos
        scan = pos
        while (hit = src.index(tag, scan))
          if hit == pos || src.getbyte(hit - 1) == 10
            nl = src.index("\n", hit)
            break unless nl
            if nl >= hit + 20 && src.byteslice(nl - 4, 4) == " ==="
              if cur_name
                sections[cur_name] = [src.byteslice(cur_body_start, hit - cur_body_start), cur_start_line]
              end
              line_no += src.byteslice(counted_pos, hit - counted_pos).count("\n")
              cur_name = src.byteslice(hit + 16, nl - hit - 20).to_sym
              cur_body_start = nl + 1
              cur_start_line = line_no + 1
              line_no += 1
              counted_pos = nl + 1
              scan = nl + 1
              next
            end
          end
          scan = hit + 1
        end
        if cur_name
          sections[cur_name] = [src.byteslice(cur_body_start, src.bytesize - cur_body_start), cur_start_line]
        end
        @sections = sections
      end

      def stub(mod, *sections)
        mod.singleton_class.class_eval do
          define_method(:method_missing) do |mid, *a, **kw, &b|
            loaded_any = false
            sections.each do |sec|
              next if Lazy.loaded?(sec)
              Lazy.load!(sec)
              loaded_any = true
              break if respond_to?(mid, true)
            end
            if loaded_any && respond_to?(mid, true)
              send(mid, *a, **kw, &b)
            else
              super(mid, *a, **kw, &b)
            end
          end

          define_method(:respond_to_missing?) do |mid, include_private = false|
            sections.each do |sec|
              next if Lazy.loaded?(sec)
              Lazy.load!(sec)
              return true if respond_to?(mid, include_private)
            end
            super(mid, include_private)
          end

          define_method(:const_missing) do |cname|
            loaded_any = false
            sections.each do |sec|
              next if Lazy.loaded?(sec)
              Lazy.load!(sec)
              loaded_any = true
              break if const_defined?(cname, false)
            end
            if loaded_any && const_defined?(cname, false)
              const_get(cname)
            else
              super(cname)
            end
          end
        end
      end
    end
  end

  module Profile
    ON = ENV["VCI_RAILS_PROFILE"] == "1"
    Lazy.stub(self, :profile)
  end

  module IseqCache
    Lazy.stub(self, :iseq_cache)
  end

  module Batch
    def self.on?
      !VciCollector::BATCH_IDS.nil?
    end

    def self.slot
      @slot
    end

    def self.own_fork?
      @own_fork == true
    end

    def self.close_tests_done!
      nil
    end

    def self.tests_done_pending?
      !@tests_done_w.nil?
    end

    def self.target
      @target
    end

    def self.forked_at
      @forked_at
    end

    Lazy.stub(self, :batch_core, :batch_slots)
  end

  module FastBundle
    def self.active?
      @active == true
    end

    def self.pending_write?
      !@pending_write.nil?
    end

    def self.clear_pending_write!
      @pending_write = nil
    end

    Lazy.stub(self, :fast_bundle)
  end

  module Native
    def self.libs
      @libs ||= {}
    end

    def self.versions
      return {} if @libs.nil? || @libs.empty?
      Lazy.load!(:native)
      versions
    end

    Lazy.stub(self, :native)
  end

  module OpenSSLHooks
    Lazy.stub(self, :openssl_hooks)
  end

  module DB
    Lazy.stub(self, :db)
  end

  module MinitestPlugin
    Lazy.stub(self, :minitest)
  end

  module RSpecSupport
    STARTED = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    SIMPLECOV_CONFIG_FRAME = %r{/simplecov-[^/]+/lib/simplecov/(defaults|load_global_config)\.rb\z}

    module SimpleCovConfigGuard
      def exist?(path, *rest)
        return false if VciCollector::RSpecSupport.outside_simplecov_config?(path)
        super
      end
    end

    class << self
      def outside_simplecov_config?(path)
        return false if VciCollector.busy?
        p = VciCollector.pathify(path)
        return false unless p && Real.basename(p) == ".simplecov"
        abs = VciCollector.expand(p)
        return false if abs.nil? || VciCollector.inside?(VciCollector.resolve(abs), VciCollector.repo)
        SIMPLECOV_CONFIG_FRAME.match?(VciCollector.quiet { VciCollector.frame })
      rescue StandardError
        false
      end
    end


    Lazy.stub(self, :rspec)
  end

  module Json
    module_function

    # What str escapes.
    ESCAPED = /["\\\x00-\x1f]/

    def str(s)
      s = s.to_s
      # ASCII is the same bytes in UTF-8 (most paths come as US-ASCII or
      # binary strings).
      unless (s.encoding == Encoding::UTF_8 && s.valid_encoding?) || (s.encoding.ascii_compatible? && s.ascii_only?)
        s = s.encode("UTF-8", invalid: :replace, undef: :replace)
      end
      # Nothing to escape (nearly every path): the string as it is.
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

    def append_str(out, s)
      s = s.to_s
      unless (s.encoding == Encoding::UTF_8 && s.valid_encoding?) || (s.encoding.ascii_compatible? && s.ascii_only?)
        s = s.encode("UTF-8", invalid: :replace, undef: :replace)
      end
      out << "\""
      if ESCAPED.match?(s)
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
      else
        out << s
      end
      out << "\""
    end

    def append(out, v)
      case v
      when Hash
        out << "{"
        first = true
        v.each do |k, x|
          if first
            first = false
          else
            out << ","
          end
          append_str(out, k)
          out << ":"
          append(out, x)
        end
        out << "}"
      when Array
        out << "["
        first = true
        v.each do |x|
          if first
            first = false
          else
            out << ","
          end
          append(out, x)
        end
        out << "]"
      when Integer then out << v.to_s
      when true then out << "true"
      when false then out << "false"
      when nil then out << "null"
      else append_str(out, v)
      end
    end

    def dump(v)
      if v.is_a?(Hash) && v.size == 2 && (k = v[:kind]).is_a?(String) && (p = v[:path]).is_a?(String) &&
         v.each_key { |key| break key == :kind } &&
         !ESCAPED.match?(k) && !ESCAPED.match?(p) &&
         ((p.encoding == Encoding::UTF_8 && p.valid_encoding?) || (p.encoding.ascii_compatible? && p.ascii_only?))
        return "{\"kind\":\"#{k}\",\"path\":\"#{p}\"}"
      end
      append(+"", v)
    end

    def append_line(out, v)
      if v.is_a?(Hash) && v.size == 2 && (k = v[:kind]).is_a?(String) && (p = v[:path]).is_a?(String) &&
         v.each_key { |key| break key == :kind } &&
         !ESCAPED.match?(k) && !ESCAPED.match?(p) &&
         ((p.encoding == Encoding::UTF_8 && p.valid_encoding?) || (p.encoding.ascii_compatible? && p.ascii_only?))
        out << "{\"kind\":\"" << k << "\",\"path\":\"" << p << "\"}\n"
        return out
      end
      append(out, v)
      out << "\n"
    end
  end

  module Gems
    module_function

    def extension_dir_of(s)
      if defined?(::Bundler::StubSpecification) && s.is_a?(::Bundler::StubSpecification) &&
         (st = s.stub) && st.respond_to?(:extension_dir)
        return st.extension_dir
      end
      s.respond_to?(:extension_dir) ? s.extension_dir : nil
    end

    def source_of(s)
      cache = (@sources ||= {}.compare_by_identity)
      hit = cache[s]
      return hit unless hit.nil?
      src = s.respond_to?(:source) ? s.source : nil
      n = src.class.name.to_s
      res = if n.end_with?("::Git")
              "git #{src.revision}"
            elsif n.end_with?("::Path") || n.end_with?("::Gemspec")
              "path #{src.respond_to?(:expanded_original_path) ? src.expanded_original_path : src.path}"
            else
              ""
            end
      cache[s] = res
    rescue StandardError => e
      "unknown #{e.class}"
    end

    def path_spec?(s)
      cache = (@path_specs ||= {}.compare_by_identity)
      hit = cache[s]
      return hit unless hit.nil?
      cache[s] = source_of(s).start_with?("path ")
    end

    Lazy.stub(self, :output_core)
  end

  module Tz
    Lazy.stub(self, :output_core)
  end

  module Env
    Lazy.stub(self, :output_core)
  end

  module Output
    module_function

    def both(dir)
      d = Real.expand_path(dir)
      [d, (Real.realpath(d) rescue d)].uniq
    end

    def ignored_prefixes
      @ignored_prefixes ||= [TMP_ROOT, OUT].compact.reject(&:empty?).flat_map { |p| both(p) }.uniq
    end

    def any_ignored_in_repo?
      repo = VciCollector.repo
      return @any_ignored_in_repo if @any_ignored_in_repo_for == repo
      @any_ignored_in_repo_for = repo
      @any_ignored_in_repo = ignored_prefixes.any? { |p| VciCollector.inside?(p, repo) || VciCollector.inside?(repo, p) }
    end

    def learn_ignore_rules(rules)
      @ignore_rules = rules.is_a?(Hash) ? rules : nil
      @ignore_rules_compiled = nil
    end

    def write!(status)
      if Batch.on? && Batch.tests_done_pending?
        Batch.disconnect
        VciCollector.quiet do
          $stdout.flush
          $stderr.flush
        rescue StandardError
          nil
        end
        Batch.signal_tests_done!
      end
      # Disable GC before loading `:output_core` and hydrating shared data so a
      # child that exits right after writing its JSONL never pauses on a major
      # GC spike during teardown.
      regc = !::GC.disable
      begin
        Lazy.load!(:output_core)
        write_impl!(status)
      ensure
        ::GC.enable if regc
      end
    end

    Lazy.stub(self, :output_core, :ignore_rules)
  end

  module GemVerify
    @done = { gems: {}, files: {} }
    @clean_by_gem = {}
    @archive_sha256 = {}
    @preverified = {}
    STUB_STAT_PACK = "q>q>Q>q>L>q>L>L>"
    STUB_CLEAN_RESULT = [nil, nil].freeze

    module_function

    def learn(found)
      return unless found.is_a?(Hash)
      @done[:gems].merge!(found[:gems] || {})
      @done[:files].merge!(found[:files] || {})
      if found[:compact] && (cbg = found[:clean_by_gem]).is_a?(Hash) && !cbg.empty?
        cbg.each do |fn, pair|
          prev = @clean_by_gem[fn]
          if prev.nil?
            @clean_by_gem[fn] = pair
          elsif prev[0] == pair[0]
            prev_set = unpack_clean_set(prev[1])
            add_clean_set(prev_set, pair[1])
            @clean_by_gem[fn] = [prev[0], prev_set]
          else
            prefix = "#{pair[0]}/"
            each_clean_rel(pair[1]) { |r| @done[:files][[fn, "#{prefix}#{r}"]] = STUB_CLEAN_RESULT }
          end
        end
      end
    end

    def unpack_clean_set(rels)
      return rels if rels.is_a?(Hash)
      h = {}
      if rels.is_a?(String)
        rels.split("\0").each { |r| h[r] = true } unless rels.empty?
      elsif rels.is_a?(Array)
        rels.each { |r| h[r] = true }
      end
      h
    end

    def add_clean_set(dest, rels)
      if rels.is_a?(Hash)
        dest.merge!(rels)
      elsif rels.is_a?(String)
        rels.split("\0").each { |r| dest[r] = true } unless rels.empty?
      elsif rels.is_a?(Array)
        rels.each { |r| dest[r] = true }
      end
    end

    def each_clean_rel(rels, &blk)
      if rels.is_a?(Hash)
        rels.each_key(&blk)
      elsif rels.is_a?(String)
        rels.split("\0").each(&blk) unless rels.empty?
      elsif rels.is_a?(Array)
        rels.each(&blk)
      end
    end

    def materialize_clean!
      return if @clean_by_gem.nil? || @clean_by_gem.empty?
      files = @done[:files]
      @clean_by_gem.each do |fn, (root, rels)|
        prefix = "#{root}/"
        each_clean_rel(rels) { |r| files[[fn, "#{prefix}#{r}"]] = STUB_CLEAN_RESULT }
      end
      @clean_by_gem.clear
    end

    def learn_archives(shas)
      @archive_sha256.merge!(shas) if shas.is_a?(Hash)
    end

    def learn_preverified(pv)
      @preverified.merge!(pv) if pv.is_a?(Hash) && !pv.empty?
    end

    def preverified_for_children(exclude_known: false)
      @preverified
    end

    def done_for_children
      { compact: true, gems: @done[:gems], clean_by_gem: @clean_by_gem, files: @done[:files] }
    end

    def racy_clean_stat_bytes_stub(st, now_ns)
      mt = st.mtime
      ct = st.ctime
      mt_sec = mt.tv_sec
      mt_nsec = mt.tv_nsec
      ct_sec = ct.tv_sec
      ct_nsec = ct.tv_nsec
      margin = (ct_nsec == 0 && mt_nsec == 0) ? 2_000_000_000 : 50_000_000
      return nil if (now_ns - (ct_sec * 1_000_000_000 + ct_nsec)) < margin
      return nil if (now_ns - (mt_sec * 1_000_000_000 + mt_nsec)) < margin
      [st.dev, st.ino, st.size, mt_sec, mt_nsec, ct_sec, ct_nsec, st.mode].pack(STUB_STAT_PACK)
    end

    def check(specs, files_by_gem)
      return [] if specs.empty?
      if !@done[:gems].empty?
        gems_done = @done[:gems]
        files_done = @done[:files]
        clean_by_gem = @clean_by_gem
        pv = @preverified
        pv_ok = !pv.empty?
        if pv_ok && !VciCollector.written.empty?
          written = VciCollector.written
          pv_ok = !pv.each_value.any? do |entry|
            root = entry[0]
            written.each_key.any? { |w| VciCollector.inside?(w, root) }
          end
        end
        now_ns = nil
        all_clean = specs.all? do |s|
          next true if s.respond_to?(:default_gem?) && s.default_gem?
          src = Gems.source_of(s)
          next true if src.start_with?("path ")
          next false if src.start_with?("git ")
          fn = s.full_name
          files = files_by_gem[fn]
          next true if files.nil? || files.empty?
          gt = gems_done[fn]
          next false unless gt && gt.empty?
          cbg_entry = clean_by_gem[fn]
          cbg_prefix = cbg_entry ? "#{cbg_entry[0]}/" : nil
          cbg_prefix_len = cbg_prefix ? cbg_prefix.bytesize : 0
          pv_entry = pv_ok ? pv[fn] : nil
          pv_prefix = pv_entry ? "#{pv_entry[0]}/" : nil
          pv_prefix_len = pv_prefix ? pv_prefix.bytesize : 0
          files.all? do |f|
            r = files_done[[fn, f]]
            next true if r && r[0].nil?
            if cbg_entry && f.start_with?(cbg_prefix)
              cset = cbg_entry[1]
              unless cset.is_a?(Hash)
                cbg_entry[1] = cset = unpack_clean_set(cset)
              end
              next true if cset.key?(f.byteslice(cbg_prefix_len, f.bytesize - cbg_prefix_len))
            end
            next false unless pv_entry && f.start_with?(pv_prefix)
            want_st = pv_entry[1][f.byteslice(pv_prefix_len, f.bytesize - pv_prefix_len)]
            next false unless want_st
            fst = begin
              VciCollector.quiet { Real.lstat(f) }
            rescue SystemCallError
              nil
            end
            next false unless fst && !fst.symlink? && fst.file?
            unless now_ns
              t = Time.now
              now_ns = t.tv_sec * 1_000_000_000 + t.tv_nsec
            end
            fst_bin = racy_clean_stat_bytes_stub(fst, now_ns)
            if fst_bin && fst_bin == want_st
              files_done[[fn, f]] = [nil, nil]
              true
            else
              false
            end
          end
        end
        return [] if all_clean
      end
      Lazy.load!(:gem_verify)
      check(specs, files_by_gem)
    end

    Lazy.stub(self, :gem_verify, :gem_verify_cold)
  end

  module Checks
    Lazy.stub(self, :output_core)
  end

  module Probe
    module_function

    # Snapshot boot-time state right after Rails.application.initialize! with
    # zero extra requires and without lazy-loading :output_core or :probe.
    def capture_boot!
      return if @boot_probe
      VciCollector.quiet do
        has_bundler = !!(defined?(::Bundler) && ::Bundler.respond_to?(:default_gemfile))
        @boot_probe = {
          rails: defined?(::Rails::VERSION::STRING) ? ::Rails::VERSION::STRING : :resolve,
          sqlite: defined?(::SQLite3::SQLITE_LOADED_VERSION) ? ::SQLite3::SQLITE_LOADED_VERSION.to_s : nil,
          yaml: defined?(::Psych::LIBYAML_VERSION) ? ::Psych::LIBYAML_VERSION.to_s : nil,
          tz_loaded: !!defined?(::TZInfo::DataSource),
          encoding: "#{Encoding.default_external}/#{Encoding.default_internal || "none"}",
          load_path: $LOAD_PATH.dup,
          has_bundler: has_bundler,
          gemfile: has_bundler ? (::Bundler.default_gemfile.to_s rescue "") : nil,
          iseq_load: RubyVM::InstructionSequence.respond_to?(:load_iseq),
          bootsnap_lpc: !!(defined?(::Bootsnap::LoadPathCache) &&
                           ::Bootsnap::LoadPathCache.respond_to?(:enabled?) &&
                           ::Bootsnap::LoadPathCache.enabled?),
          spring: !!(defined?(::Spring::Client) || defined?(::Spring::Application)),
          natives: Native.libs.dup
        }
      end
    end

    def boot_captured?
      !@boot_probe.nil?
    end

    def boot_probe_natives_empty?
      @boot_probe.nil? || @boot_probe[:natives].nil? || @boot_probe[:natives].empty?
    end

    Lazy.stub(self, :output_core, :probe)
  end


  # Only the process vci started writes output (a forked child inherits the
  # collector, and its "process:fork" taint), or in batch mode the process
  # Batch forked for a file (it sets @pid and @test_id).
  @pid = Process.pid
  @test_id = TEST_ID
  @busy_key = :__vci_collector_busy
  @records = {}      # [kind, abs] => true, insertion ordered
  @rec_true = {}     # kind => { abs => true } fast mirror for @records[[kind, abs]] == true
  @delta = nil       # [kind, abs] => true: keys added/changed since Batch.share! base
  @env_keys = {}     # key => {where => true}
  @taints = []
  @written = {}      # abs => true: written, created, deleted or renamed by this process
  # abs => true: what the path holds now is this process's own output (it
  # created it, truncated it, or renamed its own file onto it). Reads and
  # checks of it from then on are not inputs; earlier ones are.
  @produced = {}
  @inodes = {}       # dev => { ino => abs } of files opened through File
  # abs => real path, for paths outside the repository that led elsewhere
  # (through a symlink) when they were used: the link may be gone by exit.
  @reals = {}
  @parent_reals = {}
  @enumerations = [] # [where, method]
  @lp_memo = {}
  @lp_real_dir = {}
  @lp_children = {}
  @collapsed_probes = {}
  @collapsed_by_e = {}
  @collapsed_all = {}
  @hooks_done = {}
  @hooks_dirty = true
  @recheck_hooks = []
  @db_client_seen = false
  @ext_gem_n = -1
  @ext_gem_seen = {}.compare_by_identity
  @ext_gem_index = {}
  @ext_gem_dir_cache = {}
  @ext_gem_fast_ok = nil
  @autoload_ns = {}     # autoload directory (abs) => namespace name
  @autoload_names = {}  # constant name looked up without loading => true
  @autoload_listed = {} # namespace name whose constants were enumerated => true

  class << self
    attr_reader :records, :delta, :taints, :written, :produced, :env_keys, :enumerations, :reals, :pid, :test_id,
                :autoload_ns, :autoload_names, :autoload_listed, :collapsed_probes

    def start_delta!(seed = nil)
      @delta = {}
      seed.each_key { |k| @delta[k] = true } if seed
    end

    def record!(key, val)
      if @delta && @records[key] != val
        @delta[key] = true
      end
      @records[key] = val
      if val == true
        (@rec_true[key[0]] ||= {})[key[1]] = true
      elsif (m = @rec_true[key[0]])
        m.delete(key[1])
      end
      val
    end

    def record_true!(kind, abs)
      rt = (@rec_true[kind] ||= {})
      return true if rt[abs]
      rt[abs] = true
      key = [kind, abs]
      @delta[key] = true if @delta && @records[key] != true
      @records[key] = true
    end

    def delete_record(key)
      @records.delete(key)
      m = @rec_true[key[0]]
      m.delete(key[1]) if m
    end

    def cached_lp_children(dir)
      hit = @lp_children[dir]
      hit.is_a?(Array) ? hit : nil
    end

    # Replay records, resolved realpaths, env keys, and collapsed probes
    # captured during a real `require "bundler/setup"` into this process.
    def merge_fast_bundle_state!(recs, reals_delta, env_delta, collapsed_delta)
      recs.each do |key, val|
        cur = @records[key]
        if cur.nil? || val == true
          record!(key, val)
        elsif cur != true && cur != val
          record!(key, val)
        end
      end
      reals_delta.each { |k, v| @reals[k] ||= v } if reals_delta
      if env_delta
        env_delta.each do |k, wheres|
          h = (@env_keys[k] ||= {})
          wheres.each { |w| h[w] = true }
        end
      end
      if collapsed_delta
        collapsed_delta.each do |k, pair|
          @collapsed_probes[k] ||= [pair[0], pair[1].each_with_object({}) { |x, m| m[x] = true }]
        end
      end
    end

    def collect?
      MODE == "collect"
    end

    def busy?
      Thread.current[@busy_key]
    end

    # Run a block without recording (the collector's own file system calls).
    def quiet
      was = Thread.current[@busy_key]
      Thread.current[@busy_key] = true
      yield
    ensure
      Thread.current[@busy_key] = was
    end

    def root
      @root ||= quiet { Real.realpath(ENV["VCI_ROOT"] || Real.dir_pwd) }
    end

    def repo
      @repo ||= quiet { Real.realpath(ENV["VCI_REPO"] || root) }
    end

    def taint(reason)
      return unless collect?
      r = reason.to_s
      @taints << r unless @taints.include?(r)
    end

    # A path argument as a String, or nil (an IO, an fd, anything else).
    def pathify(x)
      case x
      when String then x
      when Integer, IO then nil
      else
        if x.respond_to?(:to_path)
          x.to_path
        elsif x.respond_to?(:to_str)
          x.to_str
        end
      end
    rescue StandardError
      nil
    end

    # The absolute path a File, IO, Dir or File::Stat entry point opens for
    # `p`. They take every name literally, relative to the working
    # directory: "~note.txt" and "~/x" are not expanded (only
    # File.expand_path and require do that), and "|x" is a file named "|x"
    # (only Kernel#open and IO.read/readlines/foreach/write run a command for
    # it, and those taint). A name the collector cannot resolve when the
    # operation it was given to succeeded would be a read vci did not
    # record: it refuses the file (fail closed). A name with a NUL byte is
    # rejected by Ruby before it reaches the file system.
    def expand(p)
      return nil unless p.is_a?(String) && !p.empty?
      return nil if p.include?("\0")
      # Fast-path already-canonical absolute paths (covers vendor/bundle,
      # stdlib, and absolute repository paths without entering quiet or
      # calling File.expand_path).
      if p.getbyte(0) == 47
        n = p.bytesize
        if n == 1 || (p.getbyte(n - 1) != 47 && !p.include?("//") &&
                      !p.include?("/./") && !p.include?("/../") &&
                      !p.end_with?("/.", "/.."))
          return p
        end
      end
      quiet { literal_path(p) }
    rescue StandardError => e
      taint("vci:unresolvable-path:#{p.inspect} (#{e.class}: vci could not tell which file this names)")
      nil
    end

    # File.expand_path without its "~" expansion: what the file system entry
    # points open for `p` (relative to `dir`, default the working directory).
    def literal_path(p, dir = nil)
      p = "./#{p}" if p.start_with?("~")
      dir ? Real.expand_path(p, dir) : Real.expand_path(p)
    end

    def inside?(abs, dir)
      return true if abs == dir
      n = dir.bytesize
      return abs.start_with?("/") if n.zero?
      return false unless abs.bytesize > n && abs.start_with?(dir)
      dir.getbyte(n - 1) == 47 || abs.getbyte(n) == 47
    end

    def frame
      me = __FILE__
      loc = caller_locations(3, 6)&.find { |l| (l.absolute_path || l.path) != me } ||
            caller_locations(9, 54)&.find { |l| (l.absolute_path || l.path) != me }
      loc ? (loc.absolute_path || loc.path).to_s : "?"
    end

    def fast_external_gem?(abs)
      return false unless defined?(::Gem) && ::Gem.respond_to?(:loaded_specs)
      specs = ::Gem.loaded_specs
      n = specs.size
      return false if n.zero?
      if @ext_gem_n != n
        quiet do
          if @ext_gem_fast_ok.nil?
            # Bail out if TMP_ROOT/OUT overlaps the repo (rare edge case).
            @ext_gem_fast_ok = !Output.any_ignored_in_repo?
          end
          if @ext_gem_fast_ok
            if n < @ext_gem_n || @ext_gem_seen.size > n
              @ext_gem_seen.clear
              @ext_gem_index.clear
              @ext_gem_dir_cache.clear
            end
            added = false
            specs.each_value do |s|
              next if @ext_gem_seen[s]
              @ext_gem_seen[s] = true
              next if Gems.path_spec?(s)
              if (gp = s.full_gem_path)
                d = expand(gp) || Real.expand_path(gp)
                if d && !@ext_gem_index[d]
                  @ext_gem_index[d] = true
                  added = true
                end
              end
              if (!s.respond_to?(:extensions) || !s.extensions.empty?) && (ed = Gems.extension_dir_of(s))
                d = expand(ed) || Real.expand_path(ed)
                if d && !@ext_gem_index[d]
                  @ext_gem_index[d] = true
                  added = true
                end
              end
            end
            @ext_gem_dir_cache.delete_if { |_, v| !v } if added && !@ext_gem_dir_cache.empty?
          end
        end
        @ext_gem_n = n
      end
      return false unless @ext_gem_fast_ok && !@ext_gem_index.empty?
      return true if @ext_gem_index[abs]
      i = abs.rindex("/")
      return false if i.nil?
      dir = i.zero? ? "/" : abs[0, i]
      hit = @ext_gem_dir_cache[dir]
      return hit unless hit.nil?
      p = dir
      found = false
      idx = @ext_gem_index
      loop do
        if idx[p]
          found = true
          break
        end
        j = p.rindex("/")
        break if j.nil? || j.zero?
        p = p[0, j]
      end
      @ext_gem_dir_cache[dir] = found
    rescue StandardError
      false
    end

    def tooling?(where)
      return false if inside?(where, repo)
      TOOLING_FILES.include?(where) || TOOLING_DIRS.any? { |d| where.start_with?(d) } || TOOLING_GEM.match?(where)
    end

    # Record an observation. RubyGems' and Bundler's own reads, existence
    # and type checks and listings (see TOOLING_FILES) are marked as theirs
    # (:tooling), inside the repository as outside it: whether a path is
    # part of a bundle installed in the repository (BUNDLE_PATH=vendor/bundle,
    # as ruby/setup-ruby's bundler-cache sets it) is only known once Bundler
    # has set the bundle up, so Output.write_records decides at exit. Under
    # a gem root only their bookkeeping (Gems.bookkeeping?) is not an input;
    # anywhere else outside the repository their checks and listings are
    # not, and their reads are; anywhere else in the repository (Gemfile, a
    # path gem's gemspec) all of it is. A read of a .gemspec that
    # Gem::Specification.load evaluates for code that is not theirs (a test)
    # is marked :gemspec_load, which replaces an earlier :tooling (their
    # read of the stub line at the top of the same file, made at boot):
    # evaluating one is running its code (Output.bundle_bookkeeping?).
    # realpath's checks of each component of a path (walk: the path) are
    # marked with the path and who asked (walked, Output.bundle_bookkeeping?).
    # A read or check of a path whose content is this process's own output
    # is not an input (one made before the process replaced it is).
    def add(kind, abs, walk: nil, where: nil, resolved: false)
      return unless abs
      abs = resolve(abs) unless resolved
      return if !@produced.empty? && (kind == :read || kind == :stat || kind == :readdir) && @produced[abs]
      # Already recorded as an unconditional input: skip caller_locations +
      # tooling? unless batch loader tracking or Zeitwerk autoload listing needs
      # to inspect this observation.
      if walk.nil? && (rt = @rec_true[kind]) && rt[abs] &&
         !(Batch.on? && Batch.loader_candidate?(abs)) &&
         !(kind == :readdir && AUTOLOAD_LOOKUPS && Thread.current[:vci_autoload_ns])
        return
      end
      # Fast-path paths inside an already-activated non-path gem (e.g.
      # vendor/bundle/ruby/*/gems/*): Output.lines_of ignores :stat/:probe
      # there and never inspects `by` for :read/:readdir, so we can skip
      # caller_locations + tooling? safely (preserving .gemspec, /.bundle/,
      # path gems, batch loader checks, and autoload directories).
      if walk.nil? && (kind == :stat || kind == :probe || kind == :read || kind == :readdir) &&
         !abs.end_with?(".gemspec") && !abs.include?("/.bundle/") &&
         !(Batch.on? && Batch.loader_candidate?(abs)) &&
         !(kind == :readdir && AUTOLOAD_LOOKUPS && Thread.current[:vci_autoload_ns]) &&
         fast_external_gem?(abs)
        record_true!(kind, abs) if kind == :read || kind == :readdir
        return
      end
      return if !inside?(abs, repo) && RESOLV_CONF.include?(abs) && resolv_loading?
      if kind == :stat || kind == :probe || kind == :readdir || kind == :read
        where ||= quiet { frame }
        if tooling?(where)
          if kind == :read && abs.end_with?(".gemspec") && quiet { gemspec_load?(where) }
            key = [kind, abs]
            record!(key, :gemspec_load) unless @records[key] == true
          else
            key = [kind, abs]
            record!(key, :tooling) unless @records[key]
          end
          return
        end
        if walk
          walked(kind, abs, walk, where)
          return
        end
        Batch.loader_check(kind, abs, where) if Batch.on?
      end
      if kind == :readdir && AUTOLOAD_LOOKUPS && (ns = Thread.current[:vci_autoload_ns])
        # Zeitwerk listing a directory to define its autoloads.
        @autoload_ns[abs] ||= ns
        record_true!(:autoload_dir, abs)
        return
      end
      record_true!(kind, abs)
    end

    # A check realpath made of a component of `walk`, for code at `where`:
    # kept with every other path and caller (one per file of code) that
    # made the same check, unless the check is already an input (true).
    # It replaces RubyGems' own (:tooling), which a check of a path's type
    # under a gem root is not an input for.
    def walked(kind, abs, walk, where)
      key = [kind, abs]
      cur = @records[key]
      if cur.is_a?(Array) && cur[0] == :realpath
        unless cur[1].size >= 64 || cur[1].any? { |_, w| w == where }
          cur[1] << [walk, where]
          @delta[key] = true if @delta
        end
      elsif cur.nil? || cur == :tooling
        record!(key, [:realpath, [[walk, where]]])
      end
    end

    # Gem::Specification.load (which evaluates the file) is on the stack,
    # called by code that is not RubyGems' or Bundler's (a test, a gem): not
    # their own stub lookups (Gem::StubSpecification#to_spec, which
    # Gem::Specification.find_all_by_name and Bundler's setup use).
    def gemspec_load?(where = nil)
      # Gem::StubSpecification#data only parses stub headers and never
      # evaluates Gem::Specification.load.
      return false if where && where.end_with?("/rubygems/stub_specification.rb")
      locs = caller_locations(3, 40).to_a
      i = locs.index do |l|
        l.base_label == "load" && (l.absolute_path || l.path).to_s.end_with?("/rubygems/specification.rb")
      end
      return false unless i
      by = locs[(i + 1)..].find { |l| (l.absolute_path || l.path) != __FILE__ }
      !by || !tooling?((by.absolute_path || by.path).to_s)
    end

    # The real path of `abs`, or of its nearest existing ancestor joined
    # with the rest (an absent path).
    def real_of(abs)
      rest = []
      cur = abs
      quiet do
        until cur == "/" || cur.empty?
          begin
            return File.join(Real.realpath(cur), *rest.reverse)
          rescue SystemCallError
            rest << Real.basename(cur)
            cur = Real.dirname(cur)
          end
        end
      end
      abs
    end

    # A path outside the repository is resolved when it is used: through a
    # symlink (in a temp dir, Ruby's own or a gem's directory, the
    # collector's), it can name a repository file, which is then what is
    # recorded. The link may be gone by the time the records are written
    # (a test that makes one and removes it), so this cannot wait until
    # then. Where it led otherwise is kept for Output.classify.
    def resolve(abs)
      return abs if inside?(abs, repo)
      real = quiet do
        slash = abs.rindex("/")
        if slash && slash < abs.bytesize - 1
          dir = slash.zero? ? "/" : abs[0, slash]
          rdir = @parent_reals[dir]
          if rdir.nil? && Real.directory?(dir)
            rdir = @parent_reals[dir] = real_of(dir)
          end
          if rdir
            st = begin
              Real.lstat(abs)
            rescue SystemCallError
              nil
            end
            if st && !st.symlink?
              rdir == dir ? abs : (rdir == "/" ? "/#{abs[(slash + 1)..]}" : "#{rdir}/#{abs[(slash + 1)..]}")
            end
          end
        end
      end
      real ||= real_of(abs)
      return abs if real == abs
      return real if inside?(real, repo)
      @reals[abs] ||= real
      abs
    rescue StandardError
      abs
    end

    # resolve for the directory holding `abs`, not `abs` itself.
    def resolve_parent(abs)
      return abs if inside?(abs, repo)
      dir = quiet { Real.dirname(abs) }
      r = resolve(dir)
      r == dir ? abs : File.join(r, quiet { Real.basename(abs) })
    end

    # Ruby's resolv.rb (Ruby's own library or the resolv gem) creating its
    # DefaultResolver while it loads (`DefaultResolver = self.new` in the
    # body of class Resolv), which reads /etc/resolv.conf: `require
    # "net/http"` does this at boot (Capybara, which rspec-rails loads
    # whenever it is in the bundle). Not an input: those DNS settings are
    # only used by lookups, which open sockets (refused). Any other read of
    # the file (Resolv::DNS::Config called by a test) is recorded.
    def resolv_loading?
      quiet do
        caller_locations(2, 40).to_a.any? do |l|
          p = (l.absolute_path || l.path).to_s
          l.label == "<class:Resolv>" && p.end_with?("/resolv.rb") && !inside?(p, repo)
        end
      end
    rescue StandardError
      false
    end

    def rec(kind, path)
      return unless collect? && !busy?
      add(kind, expand(pathify(path)))
    end

    # A file that is an input whoever reads it (DB.schema_files): its
    # content, or that it is absent.
    def schema_input(abs)
      abs = resolve(abs)
      return if @produced[abs]
      record!([exists_quietly?(abs) ? :read : :probe, abs], true)
    end

    # Type (and, for a file, content) observed: absent -> probe, else stat.
    # `exists` avoids redundant stat/lstat syscalls when the caller already
    # knows the outcome (:check_symlink means exist? returned false, so only
    # symlink? must be checked; :check_exist means symlink? returned false).
    def observe_stat(path, walk: nil, exists: nil, where: nil)
      return unless collect? && !busy?
      abs = expand(pathify(path))
      return unless abs
      present = case exists
                when true then true
                when false then false
                when :check_symlink then quiet { Real.symlink?(abs) }
                when :check_exist then quiet { Real.exist?(abs) }
                else quiet { Real.exist?(abs) || Real.symlink?(abs) }
                end
      add(present ? :stat : :probe, abs, walk: walk, where: where)
    end

    def env_read(key)
      return unless collect? && !busy?
      k = key.to_s
      return if k.empty?
      where = quiet { frame }
      return if TOOLING_ENV.match?(k) && tooling?(where)
      (@env_keys[k] ||= {})[where] = true
    rescue StandardError
      nil
    end

    def env_enumerated(meth)
      return unless collect? && !busy?
      @enumerations << [quiet { frame }, meth.to_s]
    end

    # A write to `path`. produced: its content is now wholly this
    # process's output; gone: it no longer exists.
    # follow: false for an operation on the path itself (unlink, rename,
    # lchmod, creating a link): a symlink there is not followed.
    def wrote(path, produced: false, gone: false, follow: true)
      return unless collect? && !busy?
      abs = expand(pathify(path))
      return unless abs
      abs = follow ? resolve(abs) : resolve_parent(abs)
      @parent_reals.clear if !@parent_reals.empty? && !inside?(abs, repo)
      record!([:write, abs], true)
      @written[abs] = true
      invalidate_lp_cache(abs)
      Batch.slot_wrote(abs) if Batch.slot
      if produced
        @produced[abs] = true
      elsif gone
        @produced.delete(abs)
      end
    end

    def self_produced?(abs)
      @produced.key?(abs)
    end

    # Before an operation that fails unless `path` exists (delete, rename,
    # chmod, ...): its existence is observed, unless it is the process's own.
    def before_change(path)
      return unless collect? && !busy?
      observe_stat(path)
    end

    # A file was created or opened for writing: its directory had to exist.
    def parent_observed(abs)
      dir = quiet { Real.dirname(abs) }
      add(:stat, dir) if inside?(dir, repo) && dir != abs
    end

    # File-open mode -> [reads, writes, truncates, creates]
    def mode_info(mode, flags)
      reads = true
      writes = false
      trunc = false
      creat = false
      case mode
      when nil
        nil
      when Integer
        acc = mode & 3
        reads = acc != File::WRONLY
        writes = acc != File::RDONLY
        trunc = (mode & File::TRUNC) != 0
        creat = (mode & File::CREAT) != 0
      else
        m = mode.to_s.split(":").first.to_s.delete("bt")
        case m
        when "r", "" then nil
        when "r+" then writes = true
        when "w" then reads = false; writes = true; trunc = true; creat = true
        when "w+" then writes = true; trunc = true; creat = true
        when "a" then reads = false; writes = true; creat = true
        when "a+" then writes = true; creat = true
        when "wx", "x" then reads = false; writes = true; creat = true
        else writes = true
        end
      end
      if flags.is_a?(Integer)
        writes ||= (flags & 3) != File::RDONLY
        trunc ||= (flags & File::TRUNC) != 0
        creat ||= (flags & File::CREAT) != 0
      end
      [reads, writes, trunc, creat]
    end

    # A path was opened (ok) or failed to open (ENOENT/ENOTDIR).
    def opened(path, mode, flags, existed, ok, io: nil)
      return unless collect? && !busy?
      abs = expand(pathify(path))
      return unless abs
      abs = resolve(abs)
      reads, writes, trunc, creat = mode_info(mode, flags)
      unless ok
        add(:probe, abs, resolved: true) if reads || !creat
        return
      end
      remember_inode(abs, io)
      if writes
        @parent_reals.clear if !@parent_reals.empty? && !inside?(abs, repo)
        record!([:write, abs], true)
        @written[abs] = true
        invalidate_lp_cache(abs)
        Batch.slot_wrote(abs) if Batch.slot
        parent_observed(abs)
        # Truncated or created: what it holds from now on is the process's
        # own. A read before this point (recorded then) stays an input.
        @produced[abs] = true if trunc || !existed
      end
      add(:read, abs, resolved: true) if reads
    end

    def remember_inode(abs, io = nil)
      st = quiet { io ? io.stat : Real.stat(abs) }
      (@inodes[st.dev] ||= {})[st.ino] = abs
    rescue StandardError
      nil
    end

    # An IO built from a file descriptor (File.new(fd), IO.for_fd(fd)): fine
    # when it is a file vci saw opened (by dev/ino), a pipe, a socket pair or
    # a terminal; otherwise the file was opened where vci cannot see it.
    def fd_reopened(io)
      return unless collect? && !busy?
      st = quiet { io.stat }
      return if st.nil? || !st.file?
      dev_map = @inodes[st.dev]
      return if dev_map && dev_map.key?(st.ino)
      taint("ruby:fd-open:#{io.fileno} at #{quiet { frame }} (a file opened where vci cannot see it)")
    rescue StandardError => e
      taint("ruby:fd-open:#{e.class}")
    end

    def exists_quietly?(p)
      quiet { Real.exist?(p) }
    rescue StandardError
      false
    end

    # --- require / load ------------------------------------------------

    def relative_feature?(f)
      b = f.getbyte(0)
      return true if b != 47 && b != 46 && b != 126
      return false if b == 47 || b == 126
      !(f.start_with?("./") || f.start_with?("../"))
    end

    def snapshot_load_path
      lp = $LOAD_PATH
      prev = @lp_prev_raw
      prev && @lp_prev_size == lp.size && prev == lp ? prev : lp.dup
    end

    ASCII_UPPER_RE = /[A-Z]/

    # The suffixes Ruby tries for `feature` in one load path entry, in order.
    def candidate_suffixes(feature)
      return ["#{feature}.rb", "#{feature}.so", "#{feature}.bundle"] unless feature.include?(".")
      ext = Real.extname(feature)
      case ext
      when ".rb" then [feature]
      when ".so", ".bundle", ".o", ".dll"
        stem = feature.delete_suffix(ext)
        ([feature] + DLEXTS.map { |x| "#{stem}#{x}" }).uniq
      else ["#{feature}.rb", "#{feature}.so", "#{feature}.bundle"]
      end
    end

    # The files Ruby tries for `feature` in one load path entry, in order.
    def candidates(base, feature)
      base_slash = base.end_with?("/") ? base : "#{base}/"
      candidate_suffixes(feature).map { |s| "#{base_slash}#{s}" }
    end

    def expanded_load_path(raw = $LOAD_PATH)
      raw.map do |e|
        s = e.respond_to?(:to_path) ? e.to_path : e.to_s
        @lp_memo[s] ||= quiet { Real.expand_path(s) }
      end
    rescue StandardError
      []
    end

    # Compiled view of `lp_raw` up to and including the last repository load
    # path entry: `[mine_entries, eslash_to_idx, all_prefix_in_repo, repo_slash, eslash_lens]`,
    # where `mine_entries` holds `[idx, expanded, slash_prefix]` for repository
    # entries only, `eslash_to_idx` maps `slash_prefix => first_idx` for
    # entries `0..last_mine`, and `eslash_lens` holds the byte lengths of keys
    # in `eslash_to_idx` to avoid allocating prefix slices for non-matching hits.
    # Cached while `lp_raw`, `Gem.path`, and (when any entry is non-absolute)
    # `Dir.pwd` are unchanged.
    EMPTY_LP_COMPILED = [[].freeze, {}.freeze, false, nil, {}.freeze].freeze

    def compiled_load_path(lp_raw)
      gp = defined?(::Gem) && ::Gem.respond_to?(:path) ? ::Gem.path : nil
      gp_same = @lp_gem_path.equal?(gp) && @lp_gem_path_n == gp&.size
      if gp_same && (@lp_prev_raw.equal?(lp_raw) || (@lp_prev_size == lp_raw.size && @lp_prev_raw == lp_raw))
        return @lp_compiled if @lp_all_abs || Real.dir_pwd == @lp_prev_pwd
      end
      all_abs = true
      pwd = nil
      expanded = lp_raw.map do |e|
        s = e.respond_to?(:to_path) ? e.to_path : e.to_s
        if s.start_with?("/") && !s.include?("/./") && !s.include?("/../") && !s.end_with?("/.", "/..")
          @lp_memo[s] ||= Real.expand_path(s)
        else
          all_abs = false
          Real.expand_path(s)
        end
      end
      pwd = Real.dir_pwd unless all_abs
      mine_entries = []
      eslash_to_idx = {}
      last_mine = -1
      expanded.each_with_index do |e, i|
        e_slash = e.end_with?("/") ? e : "#{e}/"
        eslash_to_idx[e_slash] ||= i
        if repo_entry?(e)
          mine_entries << [i, e, e_slash]
          last_mine = i
        end
      end
      compiled = if last_mine >= 0
                   eslash_to_idx.delete_if { |_, idx| idx > last_mine }
                   eslash_lens = {}
                   eslash_to_idx.each_key { |k| eslash_lens[k.bytesize] = true }
                   r = repo
                   repo_slash = r.end_with?("/") ? r : "#{r}/"
                   [mine_entries, eslash_to_idx, mine_entries.size == last_mine + 1, repo_slash, eslash_lens]
                 else
                   EMPTY_LP_COMPILED
                 end
      @collapsed_all.clear unless @collapsed_all.empty?
      @lp_prev_raw = lp_raw
      @lp_prev_size = lp_raw.size
      @lp_all_abs = all_abs
      @lp_prev_pwd = pwd
      @lp_gem_path = gp
      @lp_gem_path_n = gp&.size
      @lp_compiled = compiled
    rescue StandardError
      EMPTY_LP_COMPILED
    end

    # A load path entry of the repository's own code: inside the
    # repository, and not an installed gem's directory under a gem root
    # there (a bundle installed in the repository, BUNDLE_PATH=vendor/bundle:
    # its gems are externals, identified by version, as when the bundle is
    # installed outside the repository, and probing every one of their
    # directories for every require costs seconds per file). Gem.path holds
    # the bundle's directory once Bundler has set it up; a path gem inside
    # the repository is not under it and stays repository code.
    def repo_entry?(e)
      return false unless inside?(e, repo)
      gp = defined?(::Gem) && ::Gem.respond_to?(:path) ? ::Gem.path : nil
      # Remembered per entry while Gem.path stays the same (2.11.0: asked
      # for every entry ahead of the one holding each required file).
      @repo_entries = {} unless @repo_entries_of.equal?(gp) && @repo_entries_n == gp&.size
      @repo_entries_of = gp
      @repo_entries_n = gp&.size
      @repo_entries.fetch(e) do
        @repo_entries[e] = !(gp && gp.any? { |r| inside?(e, r.to_s) })
      end
    rescue StandardError
      true
    end

    # Whether `e` and every ancestor up to `repo` is a real non-symlink
    # directory. Cached until a write inside the repository invalidates it.
    def lp_real_dir?(e)
      hit = @lp_real_dir[e]
      return hit unless hit.nil?
      r = repo
      return @lp_real_dir[e] = false unless inside?(e, r)
      cur = e
      loop do
        st = Real.lstat(cur)
        return @lp_real_dir[e] = false unless st.directory? && !st.symlink?
        break if cur == r
        parent = Real.dirname(cur)
        return @lp_real_dir[e] = false if parent == cur
        cur = parent
      end
      @lp_real_dir[e] = true
    rescue SystemCallError
      @lp_real_dir[e] = false
    end

    # Cached direct children of a real repository $LOAD_PATH directory `e`,
    # indexed both exactly and case-folded (for case-insensitive filesystems).
    def lp_children(e)
      hit = @lp_children[e]
      return hit unless hit.nil?
      return @lp_children[e] = false unless lp_real_dir?(e)
      exact = {}
      down = {}
      Real.dir_children(e).each do |name|
        exact[name] = true
        down[name.downcase] = true
      end
      @lp_children[e] = [exact, down]
    rescue SystemCallError
      @lp_children[e] = false
    end

    # Keep cached $LOAD_PATH directory snapshots and collapsed missing-subdir
    # probes sound when a test creates, writes, renames, or deletes under `repo`.
    def invalidate_lp_cache(abs)
      return unless inside?(abs, repo)
      unless @lp_children.empty?
        @lp_children.delete_if { |e, _| inside?(abs, e) || inside?(e, abs) }
      end
      unless @lp_real_dir.empty?
        @lp_real_dir.delete_if { |e, _| inside?(e, abs) || inside?(abs, e) }
      end
      @collapsed_by_e.clear unless @collapsed_by_e.empty?
      @collapsed_all.clear unless @collapsed_all.empty?
      return if @collapsed_probes.empty?
      expand = nil
      @collapsed_probes.each_key do |child|
        next unless inside?(abs, child) || inside?(child, abs)
        (expand ||= []) << child
      end
      return unless expand
      quiet do
        expand.each do |child|
          e_slash, features = @collapsed_probes.delete(child)
          next unless features
          features.each_key do |feat|
            candidate_suffixes(feat).each do |s|
              c = "#{e_slash}#{s}"
              next if @produced[c]
              record_true!(Real.exist?(c) ? :read : :probe, c)
            end
          end
        end
      end
    end

    # A relative feature was required and found at `hit` (nil: unknown).
    # Every repository load path entry Ruby searched before the one holding
    # it gets a probe per candidate, so a file created there later (which
    # Ruby would load instead) invalidates.
    def lookup(feature, hit, lp_raw)
      return unless collect?
      quiet do
        mine_entries, eslash_to_idx, all_prefix_in_repo, repo_slash, eslash_lens = compiled_load_path(lp_raw)
        return if mine_entries.empty?
        suffixes = nil
        hit_idx = nil
        if hit && (!all_prefix_in_repo || hit.start_with?(repo_slash))
          hlen = hit.bytesize
          flen = feature.bytesize
          if hit.end_with?(".rb") && !feature.end_with?(".rb", ".so", ".bundle", ".o", ".dll")
            plen = hlen - flen - 3
            if plen.positive? && eslash_lens[plen] && hit.getbyte(plen - 1) == 47 &&
               hit.byteslice(plen, flen) == feature
              hit_idx = eslash_to_idx[hit.byteslice(0, plen)]
            end
          elsif feature.end_with?(".rb") && flen > 3 && !feature.end_with?("/.rb")
            plen = hlen - flen
            if plen.positive? && eslash_lens[plen] && hit.end_with?(feature)
              hit_idx = eslash_to_idx[hit.byteslice(0, plen)]
            end
          else
            suffixes = candidate_suffixes(feature)
            suffixes.each do |s|
              slen = s.bytesize
              plen = hlen - slen
              next unless plen.positive? && eslash_lens[plen] && hit.end_with?(s)
              idx = eslash_to_idx[hit.byteslice(0, plen)]
              hit_idx = idx if idx && (hit_idx.nil? || idx < hit_idx)
            end
          end
        end
        return if hit_idx && mine_entries[0][0] > hit_idx

        first_slash = feature.index("/")
        if first_slash
          safe_ascii = feature.ascii_only? && !feature.include?("\\") && !feature.include?("//") && !feature.include?("/.")
          first_seg = first_slash.positive? && safe_ascii ? feature.byteslice(0, first_slash) : nil
          first_seg = nil if first_seg == "." || first_seg == ".."
          if hit_idx.nil? && first_seg && (all_feats = @collapsed_all[first_seg])
            i = 0
            while i < all_feats.size
              all_feats[i][feature] = true
              i += 1
            end
            return
          end
        else
          safe_ascii = feature.ascii_only? && !feature.include?("\\")
          first_seg = nil
        end

        rt_probe = (@rec_true[:probe] ||= {})
        recs = @records
        delta = @delta
        parent_rel = nil
        parent_rel_computed = false
        first_seg_down = nil
        top_safe = !first_slash && safe_ascii && feature != "." && feature != ".."
        suffixes_down = nil
        all_collapsed = hit_idx.nil? && !first_seg.nil?
        collapsed_feats = all_collapsed ? [] : nil
        mine_entries.each do |idx, e, e_slash|
          if hit_idx
            return if idx > hit_idx
            if idx == hit_idx
              suffixes ||= candidate_suffixes(feature)
              suffixes.each do |s|
                c = "#{e_slash}#{s}"
                break if c == hit
                unless rt_probe[c]
                  rt_probe[c] = true
                  key = [:probe, c]
                  delta[key] = true if delta && recs[key] != true
                  recs[key] = true
                end
              end
              return
            end
          end
          if first_seg
            by_e = (@collapsed_by_e[e] ||= {})
            if (feats = by_e[first_seg])
              feats[feature] = true
              collapsed_feats << feats if collapsed_feats
              next
            end
          end
          children = lp_children(e)
          if children
            down = children[1]
            if first_seg
              first_seg_down ||= (ASCII_UPPER_RE.match?(first_seg) ? first_seg.downcase : first_seg)
              unless down.key?(first_seg_down)
                # `e` and all ancestors up to `repo` are real non-symlink
                # directories and `e/first_seg` is absent: no nested path
                # `e/first_seg/...` can exist without creating `e/first_seg`
                # first, so probing `e/first_seg` once is sound and avoids
                # thousands of redundant deep probes under spec/ / lib/.
                child = "#{e_slash}#{first_seg}"
                entry = @collapsed_probes[child]
                if entry
                  feats = entry[1]
                  feats[feature] = true
                else
                  feats = { feature => true }
                  @collapsed_probes[child] = [e_slash, feats]
                  unless rt_probe[child]
                    rt_probe[child] = true
                    key = [:probe, child]
                    delta[key] = true if delta && recs[key] != true
                    recs[key] = true
                  end
                end
                (@collapsed_by_e[e] ||= {})[first_seg] = feats
                collapsed_feats << feats if collapsed_feats
                next
              end
            end
            all_collapsed = false
            collapsed_feats = nil
            suffixes ||= candidate_suffixes(feature)
            if top_safe
              suffixes_down ||= (ASCII_UPPER_RE.match?(feature) ? suffixes.map(&:downcase) : suffixes)
              if suffixes_down.none? { |sd| down.key?(sd) }
                suffixes.each do |s|
                  c = "#{e_slash}#{s}"
                  next if rt_probe[c]
                  rt_probe[c] = true
                  key = [:probe, c]
                  delta[key] = true if delta && recs[key] != true
                  recs[key] = true
                end
                next
              end
            end
          else
            all_collapsed = false
            collapsed_feats = nil
            suffixes ||= candidate_suffixes(feature)
          end
          unless parent_rel_computed
            parent_rel_computed = true
            slash_idx = feature.rindex("/")
            parent_rel = slash_idx ? feature[0, slash_idx] : nil
          end
          if parent_rel && suffixes.size > 1 && !Real.directory?("#{e_slash}#{parent_rel}")
            suffixes.each do |s|
              c = "#{e_slash}#{s}"
              next if rt_probe[c]
              rt_probe[c] = true
              key = [:probe, c]
              delta[key] = true if delta && recs[key] != true
              recs[key] = true
            end
          else
            suffixes.each do |s|
              c = "#{e_slash}#{s}"
              record_true!(Real.exist?(c) ? :read : :probe, c)
            end
          end
        end
        @collapsed_all[first_seg] = collapsed_feats if all_collapsed && collapsed_feats && collapsed_feats.size == mine_entries.size
      end
    end

    # A failed require / require_relative / load / autoload.
    def missing_feature(path)
      return unless collect? && path.is_a?(String) && !path.empty?
      if relative_feature?(path)
        expanded_load_path.each do |e|
          next unless repo_entry?(e)
          candidates(e, path).each { |c| record!([:probe, c], true) unless exists_quietly?(c) }
        end
        # `load "x"` falls back to the working directory.
        c = Real.expand_path(path)
        record!([:probe, c], true) if inside?(c, repo) && !exists_quietly?(c)
      else
        abs = Real.expand_path(path)
        candidates(Real.dirname(abs), Real.basename(abs)).each do |c|
          add(:probe, c) unless exists_quietly?(c)
        end
      end
    end

    # --- glob ---------------------------------------------------------

    def expand_braces(pat)
      i = pat.index("{")
      return [pat] unless i
      depth = 0
      j = i
      parts = []
      start = i + 1
      while j < pat.length
        c = pat[j]
        if c == "\\"
          j += 2
          next
        end
        if c == "{"
          depth += 1
        elsif c == "}"
          depth -= 1
          if depth.zero?
            parts << pat[start...j]
            break
          end
        elsif c == "," && depth == 1
          parts << pat[start...j]
          start = j + 1
        end
        j += 1
      end
      return [pat] unless depth.zero?
      pre = pat[0...i]
      post = pat[(j + 1)..].to_s
      parts.flat_map { |p| expand_braces(pre + p + post) }
    end

    def wild?(c)
      c.match?(/[*?\[]/)
    end

    # Record what `Dir.glob(pattern)` depends on: the listing of every
    # directory it reads, and every literal path it checks.
    def glob_record(patterns, base, flags)
      return unless collect? && !busy?
      where = quiet { frame }
      return if GLOB_NOT_INPUT.match?(where)
      quiet do
        start_base = base ? literal_path(pathify(base) || base.to_s) : Real.dir_pwd
        fl = flags.is_a?(Integer) ? flags : 0
        Array(patterns).each do |raw|
          pat = pathify(raw)
          next unless pat
          expand_braces(pat).each do |p|
            start = p.start_with?("/") ? "/" : start_base
            comps = p.split("/")
            comps.reject!(&:empty?)
            comps.shift while comps[0] == "."
            glob_walk(start, comps, fl, 0, where, 0) unless comps.empty?
          end
        end
      end
    rescue StandardError => e
      taint("ruby:glob:#{e.class}: #{e.message}")
    end

    def glob_walk(dir, comps, flags, depth, where = nil, idx = 0)
      return if idx >= comps.size || depth > 64
      c = comps[idx]
      next_idx = idx + 1
      dotmatch = (flags & File::FNM_DOTMATCH) != 0
      dir_slash = dir == "/" ? "/" : "#{dir}/"
      if c == "**"
        return unless Real.directory?(dir)
        add(:readdir, dir, where: where)
        glob_walk(dir, comps, flags, depth + 1, where, next_idx) if next_idx < comps.size
        children(dir).each do |n|
          next if !dotmatch && n.getbyte(0) == 46
          p = "#{dir_slash}#{n}"
          st = begin
            Real.lstat(p)
          rescue SystemCallError
            nil
          end
          next unless st && !st.symlink? && st.directory?
          glob_walk(p, comps, flags, depth + 1, where, idx)
        end
      elsif wild?(c)
        unless Real.directory?(dir)
          add(:probe, dir, where: where) unless Real.exist?(dir)
          return
        end
        add(:readdir, dir, where: where)
        return if next_idx >= comps.size
        fl = File::FNM_PATHNAME | File::FNM_EXTGLOB | (dotmatch ? File::FNM_DOTMATCH : 0)
        children(dir).each do |n|
          next unless Real.fnmatch(c, n, fl)
          p = "#{dir_slash}#{n}"
          glob_walk(p, comps, flags, depth + 1, where, next_idx) if Real.directory?(p)
        end
      else
        seg = c.include?("\\") ? c.gsub(/\\(.)/, '\1') : c
        p = "#{dir_slash}#{seg}"
        if next_idx >= comps.size
          present = begin
            Real.lstat(p)
            true
          rescue SystemCallError
            false
          end
          add(present ? :stat : :probe, p, where: where)
        elsif Real.directory?(p)
          glob_walk(p, comps, flags, depth + 1, where, next_idx)
        else
          add(:probe, p, where: where) unless Real.exist?(p)
        end
      end
    end

    def children(dir)
      Real.dir_children(dir)
    rescue StandardError
      []
    end

    # realpath() reveals the type of every component: record each one inside
    # the repository (a symlink with its target).
    def realpath_walk(path, dir, all_exist: false)
      return unless collect? && !busy?
      p = pathify(path)
      return unless p
      abs = quiet { literal_path(p, dir && (pathify(dir) || dir.to_s)) }
      where = nil
      cur = ""
      abs.split("/").reject(&:empty?).each do |c|
        cur = "#{cur}/#{c}"
        next unless inside?(cur, repo)
        where ||= quiet { frame }
        observe_stat(cur, walk: abs, exists: all_exist ? true : nil, where: where)
      end
    end

    # The exit status the process is leaving with, from `$!` as this (the
    # last) at_exit handler starts: every handler registered after the
    # collector (RSpec's, minitest/autorun's, SimpleCov's minimum_coverage
    # check, a test's own `at_exit { exit 1 }`) has run and set it. Read it
    # first thing: Ruby resets `$!` inside some of the collector's own calls
    # (`defined?` on a constant, rescued exceptions), so a later read would
    # see nil and report 0. `vci run` also checks the exit code it gets.
    def exit_status(e = $!)
      if e.is_a?(SystemExit)
        e.status
      elsif e
        1
      else
        0
      end
    end
  end
end

module VciCollector
    # `require` of a feature: record the lookup (see VciCollector.lookup),
    # then hook libraries that appeared. The block does the require. In
    # batch mode the test runner's request for a test file is where the run
    # forks (Batch.gate).
    def self.around_require(path)
      return yield if busy?
      return false if Batch.on? && Batch.gate(path) == :skip
      if collect?
        f = pathify(path)
        if !@fast_bundle_handled && f == "bundler/setup"
          if FAST_BUNDLE_PATH && !FAST_BUNDLE_PATH.empty?
            @fast_bundle_handled = true
            lp_raw = relative_feature?(f) ? snapshot_load_path : nil
            if (hit = FastBundle.try_apply!(FAST_BUNDLE_PATH))
              lookup(f, hit, lp_raw) if lp_raw
              after_require
              return true
            end
          elsif FAST_BUNDLE_WRITE && !FAST_BUNDLE_WRITE.empty?
            @fast_bundle_handled = true
            pre = FastBundle.snapshot_before
            lp_raw = relative_feature?(f) ? snapshot_load_path : nil
            n = $LOADED_FEATURES.size
            r = Profile::ON ? Profile.require { yield } : yield
            if r
              if lp_raw
                hit = $LOADED_FEATURES.size > n ? $LOADED_FEATURES.last : nil
                lookup(f, hit, lp_raw)
              end
              FastBundle.capture_and_write!(FAST_BUNDLE_WRITE, pre)
              after_require
            end
            return r
          end
        end
        lp_raw = f && relative_feature?(f) ? snapshot_load_path : nil
        n = $LOADED_FEATURES.size
        r = Profile::ON ? Profile.require { yield } : yield
        if r
          if lp_raw
            hit = $LOADED_FEATURES.size > n ? $LOADED_FEATURES.last : nil
            lookup(f, hit, lp_raw)
          end
          after_require
        end
        r
      else
        r = Profile::ON ? Profile.require { yield } : yield
        after_require if r
        r
      end
    end

    # `load` of a relative path also searches the load path.
    def self.around_load(path)
      return true if !busy? && Batch.on? && Batch.gate(path) == :skip
      unless busy?
        f = pathify(path)
        if f && relative_feature?(f)
          expanded_load_path.each do |e|
            next unless inside?(e, repo)
            c = File.join(e, f)
            rec(exists_quietly?(c) ? :read : :probe, c)
          end
        end
      end
      r = yield
      after_require
      r
    end

    # Active Record's own schema maintenance, which `rails/test_help` (and
    # rspec-rails' `maintain_test_schema!` in rails_helper) runs before the
    # tests: when the test database's schema is not the current one
    # (`schema_up_to_date?`: a fresh checkout has no database yet, or
    # db/schema.rb changed), ActiveRecord::Migration.load_schema! shells out
    # to `bin/rails db:test:prepare`. That child is the engine's, not the
    # test's: it only sets up the test database, whose contents are not an
    # input. Only the `system("bin/rails db:test:prepare")` call made
    # directly by that method of the activerecord gem the bundle loaded, in
    # the project directory (where it changes to, Rails.root), is this child:
    # a test's own child processes stay refused, and so does that command
    # run anywhere else (a stubbed Rails.root would run another bin/rails).
    ENGINE_LABELS = %w[load_schema! load_schema_if_pending!].freeze
    ENGINE_COMMAND = ["bin/rails db:test:prepare"].freeze

    def self.engine_child?(args = ENGINE_COMMAND, kw = {})
      return false if busy?
      return false unless args == ENGINE_COMMAND && kw.empty?
      quiet do
        next false unless Real.realpath(Real.dir_pwd) == root
        me = __FILE__
        loc = caller_locations(2, 12)&.find { |l| (l.absolute_path || l.path) != me }
        path = loc && (loc.absolute_path || loc.path).to_s
        next false unless path&.end_with?("/lib/active_record/migration.rb")
        next false unless ENGINE_LABELS.include?(loc.base_label.to_s)
        spec = defined?(::Gem) && ::Gem.respond_to?(:loaded_specs) ? ::Gem.loaded_specs["activerecord"] : nil
        next false if spec.nil?
        # Either spelling: a frame's path is the real one, a gem's directory
        # may be spelt through a symlink (/var -> /private/var).
        dir = Real.expand_path(spec.full_gem_path)
        inside?(path, dir) || inside?(real_of(path), real_of(dir))
      end
    rescue StandardError
      false
    end

    # The arguments of that child's `system` call with VCI_RAILS_MODE=engine
    # in its environment: the collector its RUBYOPT loads does nothing there
    # (no recording, no output file that would replace the parent's).
    def self.engine_args(args)
      if args[0].is_a?(Hash)
        [args[0].merge("VCI_RAILS_MODE" => "engine"), *args[1..]]
      else
        [{ "VCI_RAILS_MODE" => "engine" }, *args]
      end
    end

    # Kernel is patched the way RubyGems, bundled_gems.rb and Zeitwerk patch
    # it (alias + redefine), not with prepend: they alias Kernel#require into
    # Kernel's singleton class, where a prepended method's `super` finds
    # nothing. Both copies are patched: Kernel#require and Kernel.require
    # (a module function). Under Bundler on Ruby 3.4, bundled_gems.rb
    # redefines Kernel#require to call Kernel.no_warning_require, an alias
    # of Kernel.require, so every plain `require` goes through the
    # singleton copy.
    def self.install_kernel_hooks
      ::Kernel.module_eval do
        alias_method :__vci_require, :require
        alias_method :__vci_load, :load
        alias_method :__vci_open, :open
        alias_method :__vci_system, :system
        alias_method :__vci_spawn, :spawn
        alias_method :__vci_exec, :exec
        alias_method :__vci_backtick, :`

        def require(path)
          VciCollector.around_require(path) { __vci_require(path) }
        end

        def load(path, *rest)
          VciCollector.around_load(path) { __vci_load(path, *rest) }
        end

        def open(*args, **kw, &blk)
          p = args[0].is_a?(String) ? args[0] : nil
          VciCollector.taint("process:Kernel#open(|cmd)") if p&.start_with?("|") && !VciCollector.busy?
          __vci_open(*args, **kw, &blk)
        end

        def system(*args, **kw)
          return __vci_system(*VciCollector.engine_args(args), **kw) if VciCollector.engine_child?(args, kw)
          VciCollector.taint("process:system") unless VciCollector.busy?
          __vci_system(*args, **kw)
        end

        def spawn(*args, **kw)
          VciCollector.taint("process:spawn") unless VciCollector.busy?
          __vci_spawn(*args, **kw)
        end

        def exec(*args, **kw)
          VciCollector.taint("process:exec") unless VciCollector.busy?
          __vci_exec(*args, **kw)
        end

        def `(cmd)
          VciCollector.taint("process:backtick") unless VciCollector.busy?
          __vci_backtick(cmd)
        end

        # Kernel#test(?e, path) and friends check files in C.
        alias_method :__vci_test, :test

        def test(cmd, *paths)
          paths.each { |p| VciCollector.observe_stat(p) } unless VciCollector.busy?
          __vci_test(cmd, *paths)
        end

        private :require, :load, :open, :system, :spawn, :exec, :`, :test,
                :__vci_require, :__vci_load, :__vci_open, :__vci_system, :__vci_spawn, :__vci_exec,
                :__vci_backtick, :__vci_test
      end
      ::Kernel.singleton_class.class_eval do
        alias_method :__vci_s_require, :require
        alias_method :__vci_s_load, :load

        def require(path)
          VciCollector.around_require(path) { __vci_s_require(path) }
        end

        def load(path, *rest)
          VciCollector.around_load(path) { __vci_s_load(path, *rest) }
        end
      end
      # Kernel.system, Kernel.spawn, ... (module functions: separate copies).
      ::Kernel.singleton_class.class_eval do
        %i[system spawn exec ` open].each do |m|
          next unless ::Kernel.respond_to?(m, true)
          orig = :"__vci_s_#{m == :` ? "backtick" : m}"
          alias_method orig, m
          define_method(m) do |*args, **kw, &blk|
            return send(orig, *VciCollector.engine_args(args), **kw, &blk) if m == :system && VciCollector.engine_child?(args, kw)
            p = args[0].is_a?(String) ? args[0] : nil
            if m != :open || p&.start_with?("|")
              VciCollector.taint("process:Kernel.#{m}") unless VciCollector.busy?
            end
            send(orig, *args, **kw, &blk)
          end
        end
      end
    end

end

# ---------------------------------------------------------------------------
# A hooked method a test redefines in the class the hook is prepended to
# (every mode).
# ---------------------------------------------------------------------------
module VciCollector
  # A test that captures a hooked method as an object and then redefines the
  # method calls the object for what its redefinition does not fake:
  #
  #   original_env = ENV.method(:[])
  #   ENV.stub(:[], ->(key) { key == "X" ? "x" : original_env.call(key) })
  #
  # (vex-api's manual_image_deploy_service_test.rb; also a lasting
  # `define_singleton_method`; rspec-mocks puts its stubs in a module
  # prepended in front of the hook, which does not loop). Without the
  # collector the object is Ruby's own method. Under it, it is the collector's hook (a module prepended to
  # the class that defines the method, so what `ENV.method(:[])` finds),
  # whose `super` is whatever the class defines now: the redefinition, which
  # called the object, which called the hook again, until SystemStackError.
  #
  # So a redefinition of a hooked name in the hooked class itself (seen by
  # method_added / singleton_method_added) is wrapped: the wrapper runs the
  # redefinition, and when the hook is re-entered from inside it on the same
  # thread through a captured object (Method#call, Method#[], Method#===,
  # UnboundMethod#bind_call: the frame that called the hook), it calls the
  # method the class defined before the collector hooked it instead. The
  # hook still records that call (the captured object is the hook). A direct
  # call from inside the redefinition (`ENV[k]` in the stub, or in a block a
  # stubbed `File.open` yields) runs the redefinition again, as it does
  # without the collector. A captured object called some other way
  # (`&original`, `original.to_proc`, `curry`) is not told apart from a
  # direct call: after MAX_DEPTH nested runs of the redefinition on one
  # thread the original is called (the recursion ends, where it would
  # otherwise overflow the stack). Restoring the original (Minitest's
  # `alias_method` back, AliasGuard) is not wrapped. Anything unexpected
  # leaves the redefinition as the test made it.
  module Redefined
    # target => {name => the method the target itself defined before it was
    # hooked (UnboundMethod), or nil (inherited, or none)}
    WATCH = {}.compare_by_identity
    ACTIVE = :__vci_collector_redefined
    WRAPPING = :__vci_collector_wrapping
    CAPTURED = /\A(Method#(call|\[\]|===)|UnboundMethod#bind_call)\z/
    MAX_DEPTH = 16
    HERE = __FILE__

    # Prepended to the class whose method_added (instance methods of a
    # hooked class) or singleton_method_added (a hooked singleton class: its
    # object's) Ruby calls.
    module Watch
      private

      def method_added(name)
        VciCollector::Redefined.added(self, name)
        super
      end

      def singleton_method_added(name)
        VciCollector::Redefined.added(singleton_class, name)
        super
      end
    end

    class << self
      # Watch the methods `mod` (a hook prepended to `target`) defines.
      def watch(target, mod)
        names = WATCH[target] ||= {}
        (mod.instance_methods(false) + mod.private_instance_methods(false)).each do |m|
          names[m] = own(target, m) unless names.key?(m)
        end
        (target.singleton_class? ? target : target.singleton_class).prepend(Watch)
      rescue StandardError
        nil
      end

      # The method `t` itself defines for `name` (behind what is prepended
      # to it), or nil.
      def own(t, name)
        um = t.instance_method(name)
        pre = t.ancestors.take_while { |a| !a.equal?(t) }
        um = um.super_method while um && !um.owner.equal?(t) && pre.any? { |a| a.equal?(um.owner) }
        um if um&.owner.equal?(t)
      rescue NameError
        nil
      end

      def added(t, name)
        names = WATCH[t]
        return unless names&.key?(name) && !Thread.current[WRAPPING]
        user = own(t, name)
        return if user.nil? || user == names[name]
        wrap(t, name, user, names[name])
      rescue StandardError
        nil
      end

      def wrap(t, name, user, orig)
        key = [t, name].freeze
        vis = if t.private_instance_methods(false).include?(name) then :private
              elsif t.protected_instance_methods(false).include?(name) then :protected
              else :public
              end
        Thread.current[WRAPPING] = true
        t.send(:define_method, name) do |*args, **kw, &blk|
          VciCollector::Redefined.run(key, orig, user, self, args, kw, blk)
        end
        t.send(vis, name)
      ensure
        Thread.current[WRAPPING] = false
      end

      def run(key, orig, user, recv, args, kw, blk)
        active = (Thread.current[ACTIVE] ||= {}.compare_by_identity)
        depth = active[key] || 0
        if depth.positive? && (depth >= MAX_DEPTH || captured?)
          target = orig || inherited(*key)
          return target.bind_call(recv, *args, **kw, &blk) if target
        end
        active[key] = depth + 1
        begin
          user.bind_call(recv, *args, **kw, &blk)
        ensure
          depth.zero? ? active.delete(key) : active[key] = depth
        end
      end

      # Whether the hook that led here was called through a captured method
      # object: the first frame outside the collector.
      def captured?
        caller_locations(2).each do |l|
          next if l.path == HERE
          return CAPTURED.match?(l.label)
        end
        false
      end

      def inherited(t, name)
        t.superclass&.instance_method(name)
      rescue NameError
        nil
      end
    end
  end
end

# ---------------------------------------------------------------------------
# File system, process and ENV hooks (collect mode only).
# ---------------------------------------------------------------------------
if VciCollector.collect?
  module VciCollector
    # Process methods answering who the process runs as.
    IDENTITY_METHODS = %i[uid gid euid egid groups].freeze

    STAT_METHODS = %i[
      exist? file? directory? readable? readable_real? world_readable? writable? writable_real?
      world_writable? executable? executable_real? size? size zero? empty? symlink? pipe? socket?
      blockdev? chardev? setuid? setgid? sticky? owned? grpowned? ftype atime mtime ctime birthtime
      stat lstat readlink
    ].freeze

    # Metadata git does not keep: a checkout's file times are when it was
    # checked out, and its permission bits are 644 or 755 (umask aside) and
    # its owner the runner's user. Reading them refuses the file (see
    # VciCollector.metadata_read).
    TIME_METHODS = %i[atime mtime ctime birthtime].freeze
    PERM_METHODS = %i[
      world_readable? world_writable? readable? readable_real? writable? writable_real? setuid? setgid? sticky?
      owned? grpowned?
    ].freeze

    STAT_RAISE_IF_ABSENT = %i[stat lstat ftype size atime mtime ctime birthtime readlink].freeze

    module FileStatHooks
      STAT_METHODS.each do |m|
        raises_if_absent = STAT_RAISE_IF_ABSENT.include?(m)
        is_lstat = (m == :lstat)
        is_exist = (m == :exist?)
        is_symlink = (m == :symlink?)
        is_time = TIME_METHODS.include?(m)
        is_perm = PERM_METHODS.include?(m)
        is_stat_obj = (m == :stat || m == :lstat)
        define_method(m) do |*args, **kw, &blk|
          return super(*args, **kw, &blk) if VciCollector.busy?
          begin
            r = super(*args, **kw, &blk)
          rescue SystemCallError => e
            ex = is_lstat && (e.is_a?(Errno::ENOENT) || e.is_a?(Errno::ENOTDIR)) ? false : nil
            VciCollector.observe_stat(args[0], exists: ex)
            raise
          end
          ex = if raises_if_absent || r
                 true
               elsif is_exist
                 :check_symlink
               elsif is_symlink
                 :check_exist
               end
          VciCollector.observe_stat(args[0], exists: ex)
          if is_time
            VciCollector.metadata_read(args[0], "File.#{m}", :time)
          elsif is_perm
            VciCollector.metadata_read(args[0], "File.#{m}", :perm)
          elsif is_stat_obj && r.is_a?(File::Stat)
            VciCollector.tag_stat(r, args[0])
          end
          r
        end
      end

      def identical?(a, b)
        unless VciCollector.busy?
          VciCollector.observe_stat(a)
          VciCollector.observe_stat(b)
        end
        super
      end

      def realpath(path, *rest)
        return super if VciCollector.busy?
        begin
          r = super
        rescue SystemCallError
          VciCollector.realpath_walk(path, rest[0])
          raise
        end
        VciCollector.realpath_walk(path, rest[0], all_exist: true)
        r
      end

      def realdirpath(path, *rest)
        return super if VciCollector.busy?
        r = super
        VciCollector.realpath_walk(path, rest[0])
        r
      end

      def expand_path(path, *rest)
        unless VciCollector.busy?
          p = VciCollector.pathify(path)
          VciCollector.env_read("HOME") if p&.start_with?("~")
        end
        super
      end
    end

    # Each of these fails unless its path exists (mkfifo: unless it does
    # not): the path's existence is observed first (see before_change).
    module FileWriteHooks
      %i[delete unlink].each do |m|
        define_method(m) do |*paths|
          return super(*paths) if VciCollector.busy?
          paths.each { |p| VciCollector.before_change(p) }
          r = super(*paths)
          paths.each { |p| VciCollector.wrote(p, gone: true, follow: false) }
          r
        end
      end

      %i[chmod lchmod].each do |m|
        define_method(m) do |mode, *paths|
          return super(mode, *paths) if VciCollector.busy?
          paths.each { |p| VciCollector.before_change(p) }
          r = super(mode, *paths)
          paths.each { |p| VciCollector.wrote(p, follow: m == :chmod) }
          r
        end
      end

      %i[chown lchown utime lutime].each do |m|
        define_method(m) do |a, b, *paths|
          return super(a, b, *paths) if VciCollector.busy?
          paths.each { |p| VciCollector.before_change(p) }
          r = super(a, b, *paths)
          paths.each { |p| VciCollector.wrote(p, follow: !m.start_with?("l")) }
          r
        end
      end

      %i[truncate mkfifo].each do |m|
        define_method(m) do |path, *rest|
          return super(path, *rest) if VciCollector.busy?
          VciCollector.before_change(path)
          r = super(path, *rest)
          VciCollector.wrote(path, follow: m == :truncate)
          r
        end
      end

      # The destination holds the source's content afterwards: the
      # process's own only if the source was (File.atomic_write).
      def rename(from, to)
        return super if VciCollector.busy?
        f = VciCollector.expand(VciCollector.pathify(from))
        produced = f && VciCollector.self_produced?(VciCollector.resolve(f))
        VciCollector.before_change(from)
        r = super
        VciCollector.wrote(from, gone: true, follow: false)
        VciCollector.wrote(to, produced: produced, gone: !produced, follow: false)
        t = VciCollector.expand(VciCollector.pathify(to))
        VciCollector.parent_observed(VciCollector.resolve(t)) if t
        r
      end

      def symlink(target, link)
        unless VciCollector.busy?
          # Reading through the link reads the target.
          t = VciCollector.pathify(target)
          l = VciCollector.expand(VciCollector.pathify(link))
          VciCollector.rec(:read, VciCollector.quiet { VciCollector.literal_path(t, Real.dirname(l)) }) if t && l
          VciCollector.wrote(link, follow: false)
        end
        super
      end

      def link(src, dst)
        unless VciCollector.busy?
          VciCollector.rec(:read, src)
          VciCollector.wrote(dst, follow: false)
        end
        super
      end
    end

    # IO.read/binread/readlines/foreach/write/binwrite("|cmd") run a command
    # when called on IO itself (not on File or another subclass, which open
    # a file named "|cmd" like every other entry point).
    module IOHooks
      def self.command?(klass, p)
        p&.start_with?("|") && klass.equal?(::IO)
      end

      %i[read binread readlines].each do |m|
        define_method(m) do |*args, **kw, &blk|
          return super(*args, **kw, &blk) if VciCollector.busy?
          p = VciCollector.pathify(args[0])
          if IOHooks.command?(self, p)
            VciCollector.taint("process:IO.#{m}(|cmd)")
            return super(*args, **kw, &blk)
          end
          begin
            r = super(*args, **kw, &blk)
          rescue Errno::ENOENT, Errno::ENOTDIR
            VciCollector.rec(:probe, p) if p
            raise
          end
          VciCollector.read_path(p) if p
          r
        end
      end

      def foreach(*args, **kw, &blk)
        unless VciCollector.busy?
          p = VciCollector.pathify(args[0])
          if IOHooks.command?(self, p)
            VciCollector.taint("process:IO.foreach(|cmd)")
          elsif p
            VciCollector.exists_quietly?(p) ? VciCollector.read_path(p) : VciCollector.rec(:probe, p)
          end
        end
        super
      end

      %i[write binwrite].each do |m|
        define_method(m) do |*args, **kw, &blk|
          return super(*args, **kw, &blk) if VciCollector.busy?
          p = VciCollector.pathify(args[0])
          if IOHooks.command?(self, p)
            VciCollector.taint("process:IO.#{m}(|cmd)")
            return super(*args, **kw, &blk)
          end
          existed = p && VciCollector.exists_quietly?(p)
          r = super(*args, **kw, &blk)
          if p
            # IO.write truncates unless given an offset or a mode.
            if kw[:mode].nil? && args[2].nil?
              VciCollector.opened(p, "w", nil, existed, true)
            else
              VciCollector.opened(p, kw[:mode] || "r+", kw[:flags], existed, true)
            end
          end
          r
        end
      end

      def copy_stream(src, dst, *rest)
        return super if VciCollector.busy?
        s = VciCollector.pathify(src)
        VciCollector.read_path(s) if s
        d = VciCollector.pathify(dst)
        existed = d && VciCollector.exists_quietly?(d)
        r = super
        VciCollector.opened(d, "w", nil, existed, true) if d
        r
      end

      def sysopen(path, *rest)
        return super if VciCollector.busy?
        p = VciCollector.pathify(path)
        _, writes, = VciCollector.mode_info(rest[0], nil)
        existed = p && writes ? VciCollector.exists_quietly?(p) : true
        begin
          r = super
        rescue Errno::ENOENT, Errno::ENOTDIR
          VciCollector.opened(p, rest[0], nil, existed, false) if p
          raise
        end
        VciCollector.opened(p, rest[0], nil, existed, true) if p
        r
      end

      def popen(*args, **kw, &blk)
        VciCollector.taint("process:IO.popen") unless VciCollector.busy?
        super
      end

      def for_fd(*args, **kw, &blk)
        io = super
        VciCollector.fd_reopened(io) unless VciCollector.busy?
        io
      end
    end

    module FileInitHook
      def initialize(*args, **kw, &blk)
        return super if VciCollector.busy?
        target = args[0]
        if target.is_a?(Integer)
          super
          VciCollector.fd_reopened(self)
          return
        end
        p = VciCollector.pathify(target)
        return super unless p
        mode = args[1] || kw[:mode]
        flags = kw[:flags]
        _, writes, = VciCollector.mode_info(mode, flags)
        existed = writes ? VciCollector.exists_quietly?(p) : true
        begin
          super
        rescue Errno::ENOENT, Errno::ENOTDIR
          VciCollector.opened(p, mode, flags, existed, false)
          raise
        end
        VciCollector.opened(p, mode, flags, existed, true, io: self)
      end

      %i[truncate chmod chown].each do |m|
        define_method(m) do |*args|
          VciCollector.wrote(path) if !VciCollector.busy? && path
          super(*args)
        end
      end
    end

    module IOInitHook
      def initialize(*args, **kw, &blk)
        super
        VciCollector.fd_reopened(self) if instance_of?(IO) && args[0].is_a?(Integer) && !VciCollector.busy?
      end

      # IO#reopen(path) opens the file in C.
      def reopen(*args, **kw)
        p = args[0].is_a?(IO) ? nil : VciCollector.pathify(args[0])
        return super unless p && !VciCollector.busy?
        _, writes, = VciCollector.mode_info(args[1] || kw[:mode], kw[:flags])
        existed = writes ? VciCollector.exists_quietly?(p) : true
        begin
          r = super
        rescue Errno::ENOENT, Errno::ENOTDIR
          VciCollector.opened(p, args[1] || kw[:mode], kw[:flags], existed, false)
          raise
        end
        VciCollector.opened(p, args[1] || kw[:mode], kw[:flags], existed, true)
        r
      end
    end

    # Compiling a file without loading it reads its source in C.
    module ISeqHooks
      %i[compile_file compile_file_prism].each do |m|
        define_method(m) do |path, *rest, **kw|
          VciCollector.read_path(VciCollector.pathify(path)) unless VciCollector.busy?
          super(path, *rest, **kw)
        end
      end
    end

    # ARGF (Kernel#gets/readline/readlines and ARGF.read) reads the files
    # named in ARGV, in C.
    module ArgfHooks
      %i[read readlines readline gets each_line each_char each_byte getc getbyte readchar readbyte
         file filename lineno skip binmode].each do |m|
        define_method(m) do |*args, **kw, &blk|
          VciCollector.taint("ruby:ARGF.#{m} (reads the files named in ARGV)") unless VciCollector.busy? || ARGV.empty?
          super(*args, **kw, &blk)
        end
      end
    end

    module FileStatInit
      def initialize(path)
        VciCollector.observe_stat(path) unless VciCollector.busy?
        super
        VciCollector.tag_stat(self, path) unless VciCollector.busy?
      end

      # A File::Stat of a repository path (File.stat, File#stat, ...): its
      # times, mode and owner are metadata git does not keep.
      TIME_METHODS.each do |m|
        define_method(m) do
          VciCollector.stat_metadata_read(self, "File::Stat##{m}", :time) unless VciCollector.busy?
          super()
        end
      end

      def <=>(other)
        VciCollector.stat_metadata_read(self, "File::Stat#<=> (compares mtimes)", :time) unless VciCollector.busy?
        super
      end

      (PERM_METHODS + %i[mode uid gid]).each do |m|
        define_method(m) do
          VciCollector.stat_metadata_read(self, "File::Stat##{m}", :perm) unless VciCollector.busy?
          super()
        end
      end
    end

    # File#mtime, File#stat, ... on an open file.
    module FileMetaHooks
      TIME_METHODS.each do |m|
        define_method(m) do
          VciCollector.metadata_read(path, "File##{m}", :time) unless VciCollector.busy?
          super()
        end
      end

      def lstat
        r = super
        VciCollector.tag_stat(r, path) unless VciCollector.busy?
        r
      end
    end

    module IOStatHook
      def stat
        r = super
        VciCollector.tag_stat(r, path) if !VciCollector.busy? && is_a?(File)
        r
      end
    end

    module DirHooks
      %i[children entries each_child foreach].each do |m|
        define_method(m) do |*args, **kw, &blk|
          return super(*args, **kw, &blk) if VciCollector.busy?
          p = VciCollector.pathify(args[0])
          begin
            r = super(*args, **kw, &blk)
          rescue Errno::ENOENT, Errno::ENOTDIR
            VciCollector.rec(:probe, p) if p
            raise
          end
          VciCollector.rec(:readdir, p) if p
          r
        end
      end

      # Dir.open builds the Dir in C without Dir#initialize (Ruby 3.4's
      # <internal:dir>): its listing, or the absent path, is recorded here.
      # The block is run here so an error raised inside it is not taken for
      # a failed open.
      def open(path, *rest, **kw, &blk)
        return super if VciCollector.busy?
        p = VciCollector.pathify(path)
        begin
          d = super(path, *rest, **kw, &nil)
        rescue Errno::ENOENT, Errno::ENOTDIR
          VciCollector.rec(:probe, p) if p
          raise
        end
        VciCollector.rec(:readdir, p) if p
        return d unless blk
        begin
          yield d
        ensure
          d.close
        end
      end

      def for_fd(*args, **kw, &blk)
        VciCollector.taint("ruby:Dir.for_fd (a directory opened where vci cannot see it)") unless VciCollector.busy?
        super
      end

      def glob(pattern, *rest, **kw, &blk)
        VciCollector.glob_record(pattern, kw[:base], rest[0]) unless VciCollector.busy?
        super
      end

      def [](*patterns, **kw)
        VciCollector.glob_record(patterns, kw[:base], 0) unless VciCollector.busy?
        super
      end

      def exist?(path)
        r = super
        VciCollector.observe_stat(path, exists: r ? true : nil) unless VciCollector.busy?
        r
      end

      def empty?(path)
        r = super
        unless VciCollector.busy?
          p = VciCollector.pathify(path)
          if p && VciCollector.quiet { Real.directory?(p) }
            VciCollector.rec(:readdir, p)
          else
            VciCollector.observe_stat(path)
          end
        end
        r
      end

      # Fails if the path exists (EEXIST, observed by its stat) or its
      # parent does not.
      def mkdir(path, *rest)
        return super if VciCollector.busy?
        begin
          r = super
        rescue SystemCallError
          VciCollector.observe_stat(path)
          raise
        end
        VciCollector.wrote(path, produced: true)
        a = VciCollector.expand(VciCollector.pathify(path))
        VciCollector.parent_observed(VciCollector.resolve(a)) if a
        r
      end

      %i[rmdir delete unlink].each do |m|
        define_method(m) do |path|
          return super(path) if VciCollector.busy?
          VciCollector.before_change(path)
          r = super(path)
          VciCollector.wrote(path, gone: true, follow: false)
          r
        end
      end

      def chdir(*args, **kw, &blk)
        VciCollector.env_read("HOME") if args.empty? && !VciCollector.busy?
        super
      end

      def home(*args)
        VciCollector.env_read("HOME") if args.empty? && !VciCollector.busy?
        super
      end
    end

    module DirInitHook
      def initialize(path, *rest, **kw)
        return super if VciCollector.busy?
        p = VciCollector.pathify(path)
        begin
          super
        rescue Errno::ENOENT, Errno::ENOTDIR
          VciCollector.rec(:probe, p) if p
          raise
        end
        VciCollector.rec(:readdir, p) if p
      end
    end

    module ProcessHooks
      def spawn(*args, **kw)
        VciCollector.taint("process:Process.spawn") unless VciCollector.busy?
        super
      end

      def exec(*args, **kw)
        VciCollector.taint("process:Process.exec") unless VciCollector.busy?
        super
      end

      # Every fork (Kernel#fork, Process.fork, IO.popen("-")) goes through
      # Process._fork (Ruby 3.1+), including Rails' parallel test workers.
      def _fork
        VciCollector.taint("process:fork") unless VciCollector::Batch.own_fork?
        pid = super
        VciCollector::Batch.close_tests_done! if pid.nil? && !VciCollector::Batch.own_fork?
        pid
      end

      def daemon(*args)
        VciCollector.taint("process:daemon")
        super
      end

      IDENTITY_METHODS.each do |m|
        define_method(m) do |*args, **kw, &blk|
          VciCollector.identity_read("Process.#{m}") unless VciCollector.busy?
          super(*args, **kw, &blk)
        end
      end
    end

    # Who the process runs as: Process::UID/GID and Process::Sys, and Etc
    # (install_etc). See VciCollector.identity_read.
    def self.identity_hook(prefix, methods)
      Module.new do
        methods.each do |m|
          define_method(m) do |*args, **kw, &blk|
            VciCollector.identity_read("#{prefix}.#{m}") unless VciCollector.busy?
            super(*args, **kw, &blk)
          end
        end
      end
    end

    # ENV: reads by key are recorded; anything that walks the environment is
    # an enumeration (see Env.allowed_enumeration?).
    module EnvHooks
      %i[[] fetch key? has_key? include? member? assoc].each do |m|
        define_method(m) do |key, *rest, &blk|
          VciCollector.env_read(key) unless VciCollector.busy?
          super(key, *rest, &blk)
        end
      end

      %i[values_at slice].each do |m|
        define_method(m) do |*keys|
          keys.each { |k| VciCollector.env_read(k) } unless VciCollector.busy?
          super(*keys)
        end
      end

      %i[
        each each_pair each_key each_value keys values to_h to_hash to_a inspect size length empty?
        select filter reject filter_map key rassoc value? has_value? invert except any? find detect
        count sort sort_by min max sum find_all group_by partition each_with_object inject reduce
        map flat_map collect delete_if keep_if select! filter! reject! clear replace update merge!
        dup clone to_s
      ].each do |m|
        next unless ENV.respond_to?(m, true)
        define_method(m) do |*args, **kw, &blk|
          VciCollector.env_enumerated(m) unless VciCollector.busy? || m == :to_s
          super(*args, **kw, &blk)
        end
      end
    end

    # Frames whose metadata reads are not inputs: ActiveSupport's file
    # watchers compare mtimes only to decide whether to reload code, routes
    # and locales (which vci's runs never do: one process per file).
    METADATA_ALLOWED = %r{/active_support/(evented_)?file_update_checker\.rb\z}
    # Ruby's standard library reads permission bits for its own purposes
    # (FileUtils copies a file's mode, Dir.tmpdir checks writability).
    # So does ActiveSupport's File.atomic_write (it gives the new file the
    # old one's owner and mode).
    STDLIB_PERM = %r{/(fileutils|tmpdir|tempfile|pathname)(-[\d.]+)?/lib/|/active_support/core_ext/file/atomic\.rb\z}

    class << self
      def read_path(p)
        abs = expand(p)
        add(:read, abs) if abs
      end

      # Remember which repository file a File::Stat describes, unless the
      # process produced that file (its metadata is then the process's own,
      # even if the file is deleted before the Stat is read).
      def tag_stat(st, path)
        return unless collect?
        abs = expand(pathify(path))
        abs = resolve(abs) if abs
        st.instance_variable_set(:@__vci_path, abs) if abs && !@produced[abs]
      rescue StandardError
        nil
      end

      def stat_metadata_read(st, what, kind)
        abs = st.instance_variable_get(:@__vci_path)
        metadata_read(abs, what, kind) if abs
      end

      # The user or group the process runs as (Process.uid, Etc.getpwuid,
      # Etc.getlogin, ...): a laptop's user is not CI's (a root container
      # job, a runner's uid 1001), and nothing records it, so a test reading
      # it is refused. Not refused: RubyGems and Bundler, and Ruby's standard
      # library asking for itself (FileUtils.remove_entry_secure's owner
      # check, pp printing a File::Stat), like permission bits.
      def identity_read(what)
        return unless collect? && !busy?
        where = quiet { frame }
        return if tooling?(where) || where.start_with?("#{RUBYLIBDIR}/") || STDLIB_PERM.match?(where)
        taint("ruby:process-identity:#{what} at #{where} (the user and groups the tests run as differ between machines; vci does not record them)")
      end

      def metadata_read(path, what, kind)
        return unless collect? && !busy?
        abs = expand(pathify(path))
        abs = resolve(abs) if abs
        return unless abs && inside?(abs, repo) && !@produced[abs]
        where = quiet { frame }
        return if METADATA_ALLOWED.match?(where) || tooling?(where)
        return if kind == :perm && (where.start_with?("#{RUBYLIBDIR}/") || STDLIB_PERM.match?(where))
        rel = abs.delete_prefix("#{repo}/")
        taint("ruby:file-metadata:#{what} of #{rel} at #{where} (git does not keep file times, permission bits other than the executable bit, or owners: a checkout's differ)")
      end
    end
  end

  module VciCollector
    # The modules the collector prepends to Ruby's file, process and ENV
    # entry points (AliasGuard).
    HOOK_MODULES = {}.compare_by_identity
    HOOKED_TARGETS = {}.compare_by_identity

    # A test's stub that saves a method by alias and restores it the same way
    # (Minitest's `stub`, an `alias_method` + `define_method` helper such as
    # `ENV.stub(:[], ...)`) would save the collector's hook, which is what
    # the name resolves to, instead of the method; restoring it put a copy of
    # the hook in the class, whose `super` called itself: every later call
    # of the method recursed until the stack overflowed (vex-api's
    # `Object#stub` of `ENV[]`: the process wrote no output). Aliasing a hooked method aliases the method the hook
    # wraps, so the stub replaces and restores that one, and the hook keeps
    # recording around it.
    # Only for a hook prepended to this very class: an alias in a subclass
    # (`File.read`, hooked on IO's singleton class) is a copy whose `super`
    # goes on to the superclass, as it should.
    module AliasGuard
      def alias_method(new_name, old_name)
        um = (instance_method(old_name) rescue nil)
        return super unless um && VciCollector::HOOK_MODULES.key?(um.owner)
        mine = ancestors.take_while { |a| !a.equal?(self) }
        return super unless mine.any? { |a| a.equal?(um.owner) }
        um = um.super_method while um && VciCollector::HOOK_MODULES.key?(um.owner)
        return super unless um
        define_method(new_name, um)
        new_name.to_sym
      end
    end

    def self.hook(target, mod)
      HOOK_MODULES[mod] = true
      unless HOOKED_TARGETS[target]
        HOOKED_TARGETS[target] = true
        target.singleton_class.prepend(AliasGuard)
      end
      Redefined.watch(target, mod)
      target.prepend(mod)
    end
  end

  VciCollector.hook(File.singleton_class, VciCollector::FileStatHooks)
  VciCollector.hook(File.singleton_class, VciCollector::FileWriteHooks)
  VciCollector.hook(FileTest.singleton_class, VciCollector::FileStatHooks)
  VciCollector.hook(IO.singleton_class, VciCollector::IOHooks)
  VciCollector.hook(File, VciCollector::FileInitHook)
  VciCollector.hook(File, VciCollector::FileMetaHooks)
  VciCollector.hook(IO, VciCollector::IOInitHook)
  VciCollector.hook(IO, VciCollector::IOStatHook)
  VciCollector.hook(File::Stat, VciCollector::FileStatInit)
  VciCollector.hook(Dir.singleton_class, VciCollector::DirHooks)
  VciCollector.hook(Dir, VciCollector::DirInitHook)
  VciCollector.hook(Process.singleton_class, VciCollector::ProcessHooks)
  VciCollector.hook(Process::UID.singleton_class, VciCollector.identity_hook("Process::UID", %i[rid eid]))
  VciCollector.hook(Process::GID.singleton_class, VciCollector.identity_hook("Process::GID", %i[rid eid]))
  VciCollector.hook(Process::Sys.singleton_class, VciCollector.identity_hook("Process::Sys", %i[getuid geteuid getgid getegid]))
  VciCollector.hook(ENV.singleton_class, VciCollector::EnvHooks)
  VciCollector.hook(RubyVM::InstructionSequence.singleton_class, VciCollector::ISeqHooks)
  VciCollector.hook(ARGF.singleton_class, VciCollector::ArgfHooks)
  VciCollector::IseqCache.install! if VciCollector::BATCH && VciCollector::EXPERIMENT.include?("iseq")

  # Every Ruby source compiled from a file (require, require_relative, load,
  # autoload, Zeitwerk) is a module input.
  VciCollector::TP_COMPILED = TracePoint.new(:script_compiled) do |tp|
    next if VciCollector.busy? || tp.eval_script
    iseq = tp.instruction_sequence
    path = iseq.absolute_path || iseq.path
    next if !VciCollector::SCRIPT.empty? && path == VciCollector::SCRIPT
    VciCollector.record_true!(:module, path) if path.is_a?(String) && path.start_with?("/")
    VciCollector.after_require
  end
  VciCollector::TP_COMPILED.enable

  # A failed require/require_relative/load/autoload: every candidate it
  # tried is a probe (creating one would change what loads).
  VciCollector::TP_RAISE = TracePoint.new(:raise) do |tp|
    e = tp.raised_exception
    next unless e.is_a?(LoadError) && !VciCollector.busy?
    VciCollector.quiet { VciCollector.missing_feature(e.path) }
  end
  VciCollector::TP_RAISE.enable
end

# require/load are hooked in every mode: they install the Rails and Minitest
# integration as those libraries load (recording only in collect mode).
# policy.rails_autoload_lookups (2.6.0). Zeitwerk lists a directory to set
# up an autoload for each constant it defines; with this policy that listing
# is not an input. What a test depends on instead is the constant names it
# looked up without loading them, which a file added to an autoload
# directory could start to define: a miss (const_missing, which a reference,
# const_get and constantize reach) and const_defined? answering false, or
# true for an autoload not loaded yet. Names are kept whatever namespace
# asked (a lookup from Api::V1::FooController that misses `Bar` would find a
# new app/models/bar.rb lexically). A namespace whose constants are listed
# (Module#constants) keeps its directories' listings as inputs. Ruby's
# `defined?(Constant)` is answered without any method vci can hook: the gap
# the policy documents.
module VciCollector
  # Captured before AutoloadLookups prepends ConstHooks onto Module so
  # collector-internal checks (after_require, AutoloadLookups) bypass the hook.
  RAW_CONST_DEFINED = Module.instance_method(:const_defined?)
  RAW_CONST_GET = Module.instance_method(:const_get)
  RAW_AUTOLOAD_P = Module.instance_method(:autoload?)
  RAW_MOD_NAME = Module.instance_method(:name)

  module AutoloadLookups
    module ConstHooks
      def const_missing(name)
        AutoloadLookups.looked_up(name)
        super
      end

      def const_defined?(name, inherit = true)
        found = super
        AutoloadLookups.asked(self, name, found, inherit)
        found
      end

      def constants(*args)
        AutoloadLookups.listed(self)
        super
      end
    end

    module ZeitwerkHook
      private

      def define_autoloads_for_dir(*args, **kw, &blk)
        prev = Thread.current[:vci_autoload_ns]
        mod = args[1]
        Thread.current[:vci_autoload_ns] =
          VciCollector.quiet { mod.is_a?(Module) ? (RAW_MOD_NAME.bind_call(mod) || "?") : "?" }
        super
      ensure
        Thread.current[:vci_autoload_ns] = prev
      end
    end

    class << self
      def recording?
        AUTOLOAD_LOOKUPS && VciCollector.collect? && !VciCollector.busy?
      end

      def install
        return unless AUTOLOAD_LOOKUPS && VciCollector.collect?
        Module.prepend(ConstHooks)
      end

      def install_zeitwerk
        return true unless VciCollector.collect?
        return false unless ::Zeitwerk::Loader.private_method_defined?(:define_autoloads_for_dir)
        ::Zeitwerk::Loader.prepend(ZeitwerkHook)
        true
      end

      def looked_up(name)
        return unless recording?
        VciCollector.quiet { keep(name) }
      end

      def asked(mod, name, found, inherit = true)
        return unless recording?
        n = name.is_a?(Symbol) ? name.name : name.to_s
        if !found
          b = n.getbyte(0)
          return unless (b && b >= 65 && b <= 90) || (n.start_with?("::") && (b2 = n.getbyte(2)) && b2 >= 65 && b2 <= 90)
          VciCollector.quiet { keep(n) }
        else
          b = n.getbyte(0)
          return unless b && b >= 65 && b <= 90 && !n.include?("::")
          sym = name.is_a?(Symbol) ? name : n.to_sym
          return unless RAW_AUTOLOAD_P.bind_call(mod, sym, inherit)
          VciCollector.quiet { keep(n) }
        end
      rescue StandardError
        nil
      end

      # Each segment of a constant path, as a name looked up.
      def keep(name)
        name.to_s.split("::").each { |seg| VciCollector.autoload_names[seg] = true unless seg.empty? }
      end

      def listed(mod)
        return unless recording?
        VciCollector.quiet do
          n = RAW_MOD_NAME.bind_call(mod)
          VciCollector.autoload_listed[n] = true if n
        end
      end
    end
  end
end
VciCollector::AutoloadLookups.install

VciCollector.install_kernel_hooks

# ---------------------------------------------------------------------------
# Rails / Minitest integration (every mode).
# ---------------------------------------------------------------------------
module VciCollector
  # Libraries whose entry points are hooked when they appear (after
  # every require/load, every compiled file, and whenever one of the
  # constants they define is set, which also catches a library loaded
  # where no require hook sees it, such as from C).
  HOOKS = {
    minitest: ->(vc) { defined?(::Minitest) && ::Minitest.respond_to?(:register_plugin) && vc.install_minitest },
    rspec: lambda { |_|
      defined?(::RSpec::Core::Runner) && defined?(::RSpec::Core::Reporter) &&
        defined?(::RSpec::Core::ConfigurationOptions) && defined?(::RSpec::Core::Configuration) &&
        defined?(::RSpec::Core::Ordering::ConfigurationManager) && defined?(::RSpec::Core::World) &&
        defined?(::RSpec::Core::Example) && RSpecSupport.install
    },
    simplecov: ->(_) { defined?(::SimpleCov) && ::SimpleCov.respond_to?(:coverage_path) && RSpecSupport.install_simplecov },
    # Loaded after SimpleCov answers coverage_path (see install_simplecov_git).
    simplecov_history: lambda { |_|
      defined?(::SimpleCov::History) && RSpecSupport.install_simplecov_git(::SimpleCov::History, :git)
    },
    simplecov_json_commit: lambda { |_|
      defined?(::SimpleCov::Formatter::JSONFormatter::ResultHashFormatter) &&
        RSpecSupport.install_simplecov_git(::SimpleCov::Formatter::JSONFormatter::ResultHashFormatter, :git_commit)
    },
    code_stats: ->(vc) { defined?(::Rails::CodeStatistics) && ::Rails::CodeStatistics.respond_to?(:directories) && vc.install_code_stats },
    rails_config: ->(vc) { defined?(::Rails::Application) && ::Rails::Application.const_defined?(:Configuration, false) && defined?(::Rails::Application::Configuration) && vc.install_rails_config },
    rails_app: ->(vc) { defined?(::Rails::Application) && ::Rails::Application.method_defined?(:initialize!) && vc.install_rails_app },
    parallelize: ->(_) { Batch.on? ? Batch.install_parallelize : true },
    socket: ->(vc) { defined?(::BasicSocket) && vc.install_socket },
    pty: ->(vc) { defined?(::PTY) && vc.install_pty },
    fiddle: ->(vc) { defined?(::Fiddle::Function) && defined?(::Fiddle::Handle) && vc.install_fiddle },
    zeitwerk: ->(_) { !AUTOLOAD_LOOKUPS || (defined?(::Zeitwerk::Loader) && AutoloadLookups.install_zeitwerk) },
    ffi: ->(vc) { defined?(::FFI::Library) && defined?(::FFI::DynamicLibrary) && vc.install_ffi },
    ffi_variadic: ->(vc) { defined?(::FFI::VariadicInvoker) && vc.install_ffi_variadic },
    vips: lambda { |vc|
      defined?(::Vips::Operation) && ::Vips::Operation.respond_to?(:call) && defined?(::Vips::Image) && vc.install_vips
    },
    zlib: ->(vc) { defined?(::Zlib::GzipReader) && vc.install_zlib },
    etc: ->(vc) { defined?(::Etc) && ::Etc.respond_to?(:getpwuid) && ::Etc.respond_to?(:getlogin) && vc.install_etc },
    openssl: lambda { |vc|
      defined?(::OpenSSL::X509::Store) && defined?(::OpenSSL::X509::StoreContext) &&
        defined?(::OpenSSL::SSL::SSLContext) && defined?(::OpenSSL::SSL::SSLSocket) && defined?(::OpenSSL::Config) &&
        ::OpenSSL::X509::Store.method_defined?(:add_file) && vc.install_openssl
    },
    openssl_provider: ->(vc) { defined?(::OpenSSL::Provider) && ::OpenSSL::Provider.respond_to?(:load) && vc.install_openssl_modules(::OpenSSL::Provider) },
    openssl_engine: ->(vc) { defined?(::OpenSSL::Engine) && ::OpenSSL::Engine.respond_to?(:by_id) && vc.install_openssl_modules(::OpenSSL::Engine) },
    prism: ->(vc) { defined?(::Prism) && ::Prism.respond_to?(:parse_file) && vc.install_prism },
    sqlite3: ->(vc) { defined?(::SQLite3::Database) && vc.install_sqlite3 },
    nokogiri: lambda { |vc|
      defined?(::Nokogiri::XML::Document) && defined?(::Nokogiri::XML::Node) && defined?(::Nokogiri::XML::Reader) &&
        defined?(::Nokogiri::XML::Schema) && defined?(::Nokogiri::XML::RelaxNG) &&
        defined?(::Nokogiri::XML::SAX::ParserContext) && defined?(::Nokogiri::XSLT::Stylesheet) &&
        defined?(::Nokogiri::XML::ParseOptions) && vc.install_nokogiri
    }
  }.freeze

  # Present once the library is loaded, whether or not it was hooked.
  LOADED = {
    socket: -> { defined?(::BasicSocket) },
    pty: -> { defined?(::PTY) },
    fiddle: -> { defined?(::Fiddle) },
    ffi: -> { defined?(::FFI::Library) },
    ffi_variadic: -> { defined?(::FFI::VariadicInvoker) },
    vips: -> { defined?(::Vips::Operation) && ::Vips::Operation.respond_to?(:call) },
    zlib: -> { defined?(::Zlib::GzipReader) },
    etc: -> { defined?(::Etc) && ::Etc.respond_to?(:getpwuid) },
    openssl: -> { defined?(::OpenSSL::X509::Store) && ::OpenSSL::X509::Store.method_defined?(:add_file) },
    prism: -> { defined?(::Prism) && ::Prism.respond_to?(:parse_file) },
    sqlite3: -> { defined?(::SQLite3::Database) },
    nokogiri: -> { defined?(::Nokogiri::XML::Document) }
  }.freeze

  # Database clients: [constant path, name]. Every way to open a
  # connection is wrapped as it appears (aliases may be defined later).
  DB_CLIENTS = [[%w[PG Connection], "postgresql"], [%w[Mysql2 Client], "mysql2"], [%w[Trilogy], "trilogy"]].freeze
  DB_OPENERS = %i[new connect open connect_start async_connect sync_connect setdb setdblogin].freeze
  DB_OPENING = :__vci_db_opening

  # [name, top_const, sub_const, proc]: `after_require` checks `Object.const_defined?(top_const, false)`
  # (and `sub_const` when given) in C before entering `quiet` or invoking the proc.
  HOOK_SPECS = [
    [:minitest, :Minitest, nil, HOOKS[:minitest]],
    [:rspec, :RSpec, :Core, HOOKS[:rspec]],
    [:simplecov, :SimpleCov, nil, HOOKS[:simplecov]],
    [:simplecov_history, :SimpleCov, :History, HOOKS[:simplecov_history]],
    [:simplecov_json_commit, :SimpleCov, :Formatter, HOOKS[:simplecov_json_commit]],
    [:code_stats, :Rails, :CodeStatistics, HOOKS[:code_stats]],
    [:rails_config, :Rails, :Application, HOOKS[:rails_config]],
    [:rails_app, :Rails, :Application, HOOKS[:rails_app]],
    [:parallelize, Batch.on? ? :ActiveSupport : nil, Batch.on? ? :TestCase : nil, HOOKS[:parallelize]],
    [:socket, :BasicSocket, nil, HOOKS[:socket]],
    [:pty, :PTY, nil, HOOKS[:pty]],
    [:fiddle, :Fiddle, nil, HOOKS[:fiddle]],
    [:zeitwerk, AUTOLOAD_LOOKUPS ? :Zeitwerk : nil, nil, HOOKS[:zeitwerk]],
    [:ffi, :FFI, nil, HOOKS[:ffi]],
    [:ffi_variadic, :FFI, :VariadicInvoker, HOOKS[:ffi_variadic]],
    [:vips, :Vips, nil, HOOKS[:vips]],
    [:zlib, :Zlib, nil, HOOKS[:zlib]],
    [:etc, :Etc, nil, HOOKS[:etc]],
    [:openssl, :OpenSSL, :SSL, HOOKS[:openssl]],
    [:openssl_provider, :OpenSSL, :Provider, HOOKS[:openssl_provider]],
    [:openssl_engine, :OpenSSL, :Engine, HOOKS[:openssl_engine]],
    [:prism, :Prism, nil, HOOKS[:prism]],
    [:sqlite3, :SQLite3, nil, HOOKS[:sqlite3]],
    [:nokogiri, :Nokogiri, :XSLT, HOOKS[:nokogiri]]
  ].freeze

  # Constant names whose definition may ready one of HOOK_SPECS or DB_CLIENTS.
  # Mapping each constant to its target hook(s) lets `on_const_added` ignore
  # common names (`:Configuration`, `:Node`, `:Config`, `:Document`, `:Store`,
  # `:TestCase`) once their hooks are already installed.
  WATCHED_CONSTANTS = {
    Minitest: %i[minitest].freeze,
    Rails: %i[code_stats rails_config rails_app].freeze,
    Application: %i[rails_config rails_app].freeze,
    Configuration: %i[rails_config rspec].freeze,
    ActiveSupport: %i[parallelize].freeze,
    TestCase: %i[parallelize].freeze,
    BasicSocket: %i[socket].freeze,
    Socket: %i[socket].freeze,
    PTY: %i[pty].freeze,
    Fiddle: %i[fiddle].freeze,
    Function: %i[fiddle].freeze,
    Handle: %i[fiddle].freeze,
    Zeitwerk: %i[zeitwerk].freeze,
    Loader: %i[zeitwerk].freeze,
    FFI: %i[ffi ffi_variadic].freeze,
    Library: %i[ffi].freeze,
    DynamicLibrary: %i[ffi].freeze,
    VariadicInvoker: %i[ffi_variadic].freeze,
    Zlib: %i[zlib].freeze,
    GzipReader: %i[zlib].freeze,
    SQLite3: %i[sqlite3].freeze,
    Database: %i[sqlite3].freeze,
    PG: :db_client,
    Mysql2: :db_client,
    Trilogy: :db_client,
    Connection: :db_client_sub,
    Client: :db_client_sub,
    Nokogiri: %i[nokogiri].freeze,
    XML: %i[nokogiri].freeze,
    Document: %i[nokogiri].freeze,
    Node: %i[nokogiri].freeze,
    Reader: %i[nokogiri].freeze,
    Schema: %i[nokogiri].freeze,
    RelaxNG: %i[nokogiri].freeze,
    SAX: %i[nokogiri].freeze,
    ParserContext: %i[nokogiri].freeze,
    XSLT: %i[nokogiri].freeze,
    Stylesheet: %i[nokogiri].freeze,
    ParseOptions: %i[nokogiri].freeze,
    RSpec: %i[rspec].freeze,
    Core: %i[rspec].freeze,
    Runner: %i[rspec].freeze,
    Reporter: %i[rspec].freeze,
    ConfigurationOptions: %i[rspec].freeze,
    ConfigurationManager: %i[rspec].freeze,
    World: %i[rspec].freeze,
    Example: %i[rspec].freeze,
    SimpleCov: %i[simplecov simplecov_history simplecov_json_commit].freeze,
    History: %i[simplecov_history].freeze,
    Formatter: %i[simplecov_json_commit].freeze,
    JSONFormatter: %i[simplecov_json_commit].freeze,
    ResultHashFormatter: %i[simplecov_json_commit].freeze,
    CodeStatistics: %i[code_stats].freeze,
    Prism: %i[prism].freeze,
    Vips: %i[vips].freeze,
    Operation: %i[vips].freeze,
    Image: %i[vips].freeze,
    Etc: %i[etc].freeze,
    OpenSSL: %i[openssl openssl_provider openssl_engine].freeze,
    X509: %i[openssl].freeze,
    Store: %i[openssl].freeze,
    StoreContext: %i[openssl].freeze,
    SSL: %i[openssl].freeze,
    SSLContext: %i[openssl].freeze,
    SSLSocket: %i[openssl].freeze,
    Config: %i[openssl].freeze,
    Provider: %i[openssl_provider].freeze,
    Engine: %i[openssl_engine].freeze
  }.freeze

  class << self
    def on_const_added(name)
      targets = WATCHED_CONSTANTS[name]
      if targets == :db_client
        @db_client_seen = true
        @hooks_dirty = true
        after_require
      elsif targets == :db_client_sub
        if @db_client_seen ||
           (AUTOLOAD_LOOKUPS ? (RAW_CONST_DEFINED.bind_call(::Object, :PG, false) || RAW_CONST_DEFINED.bind_call(::Object, :Mysql2, false))
                             : (::Object.const_defined?(:PG, false) || ::Object.const_defined?(:Mysql2, false)))
          @db_client_seen = true
          @hooks_dirty = true
          after_require
        end
      elsif targets
        i = 0
        while i < targets.size
          unless @hooks_done[targets[i]]
            @hooks_dirty = true
            after_require
            return
          end
          i += 1
        end
      end
    end

    # Called after every require/load: hook libraries as they appear.
    def after_require
      return if @in_after_require || (!@hooks_dirty && @recheck_hooks.empty? && !@db_client_seen)
      @in_after_require = true
      begin
        if @hooks_dirty
          @hooks_dirty = false
          pending = (@pending_hooks ||= HOOK_SPECS.dup)
          @recheck_hooks.clear
          i = 0
          removed = false
          while i < pending.size
            entry = pending[i]
            name = entry[0]
            if @hooks_done[name]
              pending[i] = nil
              removed = true
              i += 1
              next
            end
            top = entry[1]
            if top
              if AUTOLOAD_LOOKUPS
                unless RAW_CONST_DEFINED.bind_call(::Object, top, false)
                  i += 1
                  next
                end
                sub = entry[2]
                if sub
                  unless RAW_AUTOLOAD_P.bind_call(::Object, top).nil?
                    i += 1
                    next
                  end
                  top_mod = RAW_CONST_GET.bind_call(::Object, top, false)
                  unless top_mod.is_a?(Module) &&
                         RAW_CONST_DEFINED.bind_call(top_mod, sub, false) &&
                         RAW_AUTOLOAD_P.bind_call(top_mod, sub).nil?
                    i += 1
                    next
                  end
                end
              else
                unless ::Object.const_defined?(top, false)
                  i += 1
                  next
                end
                sub = entry[2]
                if sub
                  unless ::Object.autoload?(top).nil?
                    i += 1
                    next
                  end
                  top_mod = ::Object.const_get(top, false)
                  unless top_mod.is_a?(Module) &&
                         top_mod.const_defined?(sub, false) &&
                         top_mod.autoload?(sub).nil?
                    i += 1
                    next
                  end
                end
              end
            end
            done = false
            quiet do
              done = entry[3].call(self)
            rescue StandardError => e
              taint("vci:hook-failed:#{name}:#{e.class}: #{e.message}")
              done = true
            end
            if done
              @hooks_done[name] = true
              pending[i] = nil
              removed = true
            else
              # Top/sub constant is present and not an autoload, so its file
              # may still be defining methods/inner constants: recheck only
              # this hook on the next require/compile boundary.
              @recheck_hooks << entry
            end
            i += 1
          end
          pending.compact! if removed
          if !@db_client_seen && collect?
            has_db = if AUTOLOAD_LOOKUPS
                       RAW_CONST_DEFINED.bind_call(::Object, :PG, false) ||
                         RAW_CONST_DEFINED.bind_call(::Object, :Mysql2, false) ||
                         RAW_CONST_DEFINED.bind_call(::Object, :Trilogy, false)
                     else
                       ::Object.const_defined?(:PG, false) ||
                         ::Object.const_defined?(:Mysql2, false) ||
                         ::Object.const_defined?(:Trilogy, false)
                     end
            @db_client_seen = true if has_db
          end
        elsif !@recheck_hooks.empty?
          recheck = @recheck_hooks
          j = 0
          removed = false
          while j < recheck.size
            entry = recheck[j]
            name = entry[0]
            if @hooks_done[name]
              recheck[j] = nil
              removed = true
              j += 1
              next
            end
            done = false
            quiet do
              done = entry[3].call(self)
            rescue StandardError => e
              taint("vci:hook-failed:#{name}:#{e.class}: #{e.message}")
              done = true
            end
            if done
              @hooks_done[name] = true
              recheck[j] = nil
              removed = true
            end
            j += 1
          end
          recheck.compact! if removed
        end
        if @db_client_seen && collect?
          quiet { install_db_clients }
        end
      ensure
        @in_after_require = false
      end
    end

    def const_path(names)
      names.inject(::Object) do |m, n|
        return nil unless m.is_a?(Module) && RAW_CONST_DEFINED.bind_call(m, n, false)
        RAW_CONST_GET.bind_call(m, n, false)
      end
    end

    def install_db_clients
      return unless collect?
      @db_wrapped ||= {}
      DB_CLIENTS.each do |path, name|
        klass = const_path(path)
        next unless klass.is_a?(Class)
        DB_OPENERS.each do |m|
          next if @db_wrapped[[klass, m]] || !klass.respond_to?(m)
          @db_wrapped[[klass, m]] = true
          klass.singleton_class.prepend(Module.new do
            define_method(m) do |*args, **kw, &blk|
              # Only the outermost opener is checked: PG::Connection.new
              # calls connect_start itself, with the options it resolved.
              key = VciCollector::DB_OPENING
              return super(*args, **kw, &blk) if VciCollector.busy? || Thread.current[key]
              VciCollector.db_client_opened(name, args, kw)
              # A block (PG::Connection.new { |conn| ... }) is the caller's
              # code again: what it opens is checked.
              inner = blk && proc do |*a|
                Thread.current[key] = false
                blk.call(*a)
              ensure
                Thread.current[key] = true
              end
              begin
                Thread.current[key] = true
                super(*args, **kw, &inner)
              ensure
                Thread.current[key] = false
              end
            end
          end)
        end
      end
    rescue StandardError => e
      taint("vci:hook-failed:db-client:#{e.class}: #{e.message}")
    end

    # At exit, before anything else is hooked: a library that is loaded but
    # whose hooks were never installed (or a database client with a way to
    # connect that was never wrapped) may have been used unseen.
    def unhooked
      out = []
      LOADED.each do |name, cond|
        out << "vci:not-hooked:#{name} (loaded where vci could not hook it)" if !@hooks_done[name] && cond.call
      end
      out.concat(prism_unhooked) if collect?
      if collect?
        DB_CLIENTS.each do |path, name|
          klass = const_path(path)
          next unless klass.is_a?(Class)
          DB_OPENERS.each do |m|
            next if (@db_wrapped || {})[[klass, m]] || !klass.respond_to?(m)
            out << "vci:not-hooked:#{name}.#{m} (a way to connect vci did not wrap)"
          end
        end
      end
      out
    rescue StandardError => e
      ["vci:not-hooked:#{e.class}: #{e.message}"]
    end

    def install_minitest
      Lazy.load!(:minitest)
      ::Minitest.register_plugin(MinitestPlugin)
      true
    end

    def install_rails_config
      ::Rails::Application::Configuration.prepend(RailsConfigHooks)
      true
    end

    def install_rails_app
      return true unless collect? && BOOT_PROBE_FILE
      ::Rails::Application.prepend(RailsAppBootHook)
      true
    end

    # Rails::CodeStatistics' directory list includes what rspec-rails found
    # with a glob vci does not record (GLOB_NOT_INPUT): reading it anywhere
    # but in Rails::CodeStatistics itself refuses the file.
    def install_code_stats
      return true unless collect?
      ::Rails::CodeStatistics.singleton_class.prepend(Module.new do
        %i[directories test_types].each do |m|
          define_method(m) do |*args, **kw, &blk|
            unless VciCollector.busy?
              where = VciCollector.quiet { VciCollector.frame }
              unless where.end_with?("/lib/rails/code_statistics.rb")
                VciCollector.taint("rails:code-statistics:#{m} at #{where} (its directories come from a listing of spec/ vci does not record)")
              end
            end
            super(*args, **kw, &blk)
          end
        end
      end)
      true
    end

    def install_socket
      return true unless collect?
      [::TCPSocket, ::TCPServer, ::UDPSocket, ::UNIXSocket, ::UNIXServer, ::Socket].each do |k|
        k.prepend(SocketInit)
      end
      ::Socket.singleton_class.prepend(SocketClassHooks)
      ::Addrinfo.singleton_class.prepend(AddrinfoHooks) if defined?(::Addrinfo)
      true
    rescue NameError
      false
    end

    def install_pty
      return true unless collect?
      hook = Module.new do
        %i[spawn getpty].each do |m|
          define_method(m) do |*args, **kw, &blk|
            VciCollector.taint("process:PTY.spawn")
            super(*args, **kw, &blk)
          end
        end
      end
      ::PTY.singleton_class.prepend(hook)
      ::PTY.prepend(hook)
      true
    end

    # Calling C through Fiddle (any Fiddle::Function, which is how a
    # library's or libc's functions are called) or opening a library with it
    # (Fiddle.dlopen, also of nil: the process's own symbols, libc's fopen).
    def install_fiddle
      return true unless collect?
      ::Fiddle::Function.prepend(Module.new do
        def initialize(*args, **kw, &blk)
          VciCollector.taint("native:Fiddle::Function (C code called through Fiddle)")
          super
        end
      end)
      ::Fiddle::Handle.prepend(Module.new do
        def initialize(*args, **kw, &blk)
          VciCollector.taint("native:Fiddle::Handle(#{args[0].inspect}) (Fiddle.dlopen)")
          super
        end
      end)
      true
    end

    # FFI. Opening a library (ffi_lib, DynamicLibrary.open) is not a read of
    # test inputs: the library is recorded (Native.loaded) as an external
    # "native:<file name>" whose version is the sha256 of the file it
    # resolved to, in every mode (the probe reports what the application
    # loads at boot). A failed open records nothing. Calling into a library
    # is what can read files vci cannot see: every function attached with
    # attach_function (and attach_variable's accessors, an FFI::Function or
    # VariadicInvoker called directly) refuses the file when it is called,
    # unless the library has a policy that sees its file inputs at the Ruby
    # level (Native::Vips, for ruby-vips).
    def install_ffi
      return true if MODE == "plain"
      ::FFI::DynamicLibrary.singleton_class.prepend(Native::OpenHook)
      return true unless collect?
      ::FFI::Library.prepend(Native::LibraryHook)
      ::FFI::Function.prepend(Native::FunctionHook) if defined?(::FFI::Function)
      true
    end

    def install_ffi_variadic
      return true unless collect?
      ::FFI::VariadicInvoker.prepend(Native::VariadicHook)
      true
    end

    # ruby-vips' Ruby entry point to libvips operations (Image.new_from_file,
    # #write_to_file, .thumbnail, .new_from_buffer, every image method):
    # see Native::Vips.
    def install_vips
      return true unless collect?
      ::Vips::Operation.singleton_class.prepend(Native::VipsOperationCall)
      true
    end

    # libxml2 (Nokogiri) reads files in C: external entities and DTDs
    # (parse options NOENT, DTDLOAD, DTDATTR), XInclude, schema and RelaxNG
    # includes and imports, XSLT includes, imports and document(), and a SAX
    # parse of a file by name. Each of these refuses the file, except a SAX
    # parse of a named file without entity substitution, which records it.
    def install_nokogiri
      return true unless collect?
      # ParseOptions' constants are set after the class (when this runs).
      opts = lambda do |where, o|
        po = ::Nokogiri::XML::ParseOptions
        ext = po::NOENT | po::DTDLOAD | po::DTDATTR | po::XINCLUDE
        n = o.respond_to?(:to_i) ? o.to_i : 0
        VciCollector.taint("native:libxml2:#{where} with options #{n} (external entities, DTDs or XInclude are read in C)") if (n & ext) != 0
      end
      ::Nokogiri::XML::Document.singleton_class.prepend(Module.new do
        %i[read_memory read_io].each do |m|
          define_method(m) do |*args, **kw, &blk|
            opts.call("Document.#{m}", args[3]) unless VciCollector.busy?
            super(*args, **kw, &blk)
          end
        end
      end)
      ::Nokogiri::XML::Reader.singleton_class.prepend(Module.new do
        %i[from_memory from_io].each do |m|
          define_method(m) do |*args, **kw, &blk|
            opts.call("Reader.#{m}", args[3]) unless VciCollector.busy?
            super(*args, **kw, &blk)
          end
        end
      end)
      ::Nokogiri::XML::Node.prepend(Module.new do
        define_method(:do_xinclude) do |*args, **kw, &blk|
          VciCollector.taint("native:libxml2:XInclude (included files are read in C)") unless VciCollector.busy?
          super(*args, **kw, &blk)
        end

        define_method(:in_context) do |str, o|
          opts.call("Node#parse", o) unless VciCollector.busy?
          super(str, o)
        end
        private :in_context
      end)
      refs = /schemaLocation|include|import|redefine|override|externalRef|href/
      [::Nokogiri::XML::Schema, ::Nokogiri::XML::RelaxNG].each do |k|
        k.singleton_class.prepend(Module.new do
          define_method(:from_document) do |doc, *rest, **kw, &blk|
            unless VciCollector.busy?
              text = VciCollector.quiet { doc.respond_to?(:to_xml) ? doc.to_xml : doc.to_s }
              VciCollector.taint("native:libxml2:#{k.name.split("::").last} with includes or imports (read in C)") if refs.match?(text)
            end
            super(doc, *rest, **kw, &blk)
          end
        end)
        k.prepend(Module.new do
          define_method(:validate_file) do |path, *rest|
            VciCollector.taint("native:libxml2:#{k.name.split("::").last}#validate of a file by name (read in C)") unless VciCollector.busy?
            super(path, *rest)
          end
          private :validate_file
        end)
      end
      ::Nokogiri::XSLT::Stylesheet.singleton_class.prepend(Module.new do
        def parse_stylesheet_doc(*args, **kw, &blk)
          VciCollector.taint("native:libxml2:XSLT (xsl:include, xsl:import and document() read files in C)") unless VciCollector.busy?
          super
        end
      end)
      ::Nokogiri::XML::SAX::ParserContext.singleton_class.prepend(Module.new do
        def file(path, *rest, **kw, &blk)
          VciCollector.read_path(VciCollector.pathify(path)) unless VciCollector.busy?
          super
        end
      end)
      ::Nokogiri::XML::SAX::ParserContext.prepend(Module.new do
        def replace_entities=(v)
          VciCollector.taint("native:libxml2:SAX replace_entities (external entities are read in C)") if v && !VciCollector.busy?
          super
        end
      end)
      true
    end

    # SQLite opens, writes and attaches database files in C. A database
    # other than the test environment's (config/database.yml) or one in
    # vci's temp dir is not attestable (DB.taints, at exit), and so is ATTACH
    # (an authorizer refuses it) and loading an extension.
    def install_sqlite3
      return true unless collect?
      ::SQLite3::Database.prepend(Module.new do
        def initialize(file, *rest, **kw, &blk)
          super
          VciCollector::DB.sqlite_opened(file, self) unless VciCollector.busy?
        end

        def enable_load_extension(*args)
          VciCollector.taint("rails:sqlite-load-extension")
          super
        end

        def load_extension(*args)
          VciCollector.taint("rails:sqlite-load-extension")
          super
        end
      end)
      true
    end

    # A database server connection (PG::Connection, Mysql2::Client,
    # Trilogy). Accepted only when Active Record's own adapter code (in the
    # activerecord gem the bundle loaded) opens it to one of the test
    # environment's databases in config/database.yml (DB.configured_server?):
    # what that server holds is not an input (see DB). Refused like any
    # other socket: a client a test opens itself (PG.connect,
    # Mysql2::Client.new, Trilogy.new), and an Active Record connection to
    # any other server or database (establish_connection with another host,
    # port or database, another environment's configuration).
    def db_client_opened(name, args = [], kw = {})
      unless quiet { active_record_adapter_frame? }
        taint("network:#{name} client (a database connection the test opened itself)")
        return
      end
      why = quiet { DB.configured_server?(name, args, kw) }
      return if why == true
      taint("network:#{name} (an Active Record connection to #{why}, not one of the test environment's " \
            "databases in config/database.yml)")
    rescue StandardError => e
      taint("network:#{name} (vci could not tell which server this connects to: #{e.class})")
    end

    # A frame of the 30 callers is in lib/active_record/connection_adapters/
    # of the activerecord gem the bundle loaded (not a file of the
    # repository or of another gem that happens to have such a path).
    def active_record_adapter_frame?
      spec = defined?(::Gem) && ::Gem.respond_to?(:loaded_specs) ? ::Gem.loaded_specs["activerecord"] : nil
      return false if spec.nil?
      dir = Real.expand_path(File.join(spec.full_gem_path, "lib/active_record/connection_adapters"))
      rdir = real_of(dir)
      me = __FILE__
      caller_locations(1, 60).to_a.reject { |l| (l.absolute_path || l.path) == me }.first(30).any? do |l|
        path = (l.absolute_path || l.path).to_s
        path.start_with?("/") && (inside?(path, dir) || inside?(real_of(path), rdir))
      end
    end

    # Prism's file entry points (parse_file, parse_file_success?,
    # parse_file_failure?, parse_file_comments, lex_file, parse_lex_file,
    # dump_file, profile_file, and any other `*_file*` method) read the
    # source in C, like RubyVM::InstructionSequence.compile_file (ISeqHooks).
    # The first argument is the path.
    def install_prism
      return true unless collect?
      names = ::Prism.singleton_methods.select { |m| m.to_s.include?("_file") }
      ::Prism.singleton_class.prepend(Module.new do
        names.each do |m|
          define_method(m) do |path, *rest, **kw, &blk|
            VciCollector.read_path(VciCollector.pathify(path)) unless VciCollector.busy?
            super(path, *rest, **kw, &blk)
          end
        end
      end)
      @prism_hooked = names
      true
    end

    # A Prism `*_file*` method defined after the hook was installed (another
    # Prism backend loaded later) is not hooked.
    def prism_unhooked
      return [] unless defined?(::Prism) && ::Prism.respond_to?(:parse_file) && @prism_hooked
      (::Prism.singleton_methods.select { |m| m.to_s.include?("_file") } - @prism_hooked).map do |m|
        "vci:not-hooked:Prism.#{m} (reads a file in C)"
      end
    end

    # Etc answers who the process runs as (see VciCollector.identity_read).
    def install_etc
      return true unless collect?
      ms = %i[getlogin getpwuid getpwnam getgrgid getgrnam passwd group getpwent getgrent].select { |m| ::Etc.respond_to?(m) }
      ::Etc.singleton_class.prepend(VciCollector.identity_hook("Etc", ms))
      true
    end

    # OpenSSL (Ruby's openssl extension) reads certificates and its
    # configuration in C:
    # - X509::Store#add_file reads the file it names: recorded;
    # - X509::Store#set_default_paths (which openssl/ssl.rb calls for
    #   DEFAULT_CERT_STORE when it loads) and #add_path make the store read
    #   the system CA bundle, SSL_CERT_FILE and SSL_CERT_DIR, the directory
    #   lazily by certificate hash: the store is marked, and verifying with
    #   it (Store#verify, StoreContext.new, a TLS handshake) refuses the file;
    # - SSLContext's ca_file (read when the context is set up: recorded) and
    #   ca_path (a hashed directory, refused);
    # - Config.new/load of a file (recorded; refused when it has .include
    #   directives), Random.load_random_file (recorded) and
    #   write_random_file (a write).
    # OPENSSL_* variables (OPENSSL_CONF, read when the library loads) are
    # hashed whenever present (RAILS_HASHED_ENV).
    def install_openssl
      return true unless collect?
      ::OpenSSL::X509::Store.prepend(OpenSSLHooks::Store)
      ::OpenSSL::X509::StoreContext.prepend(OpenSSLHooks::StoreContext)
      ::OpenSSL::SSL::SSLContext.prepend(OpenSSLHooks::SSLContext)
      ::OpenSSL::SSL::SSLSocket.prepend(OpenSSLHooks::SSLSocket)
      ::OpenSSL::Config.prepend(OpenSSLHooks::Config)
      ::OpenSSL::Random.singleton_class.prepend(OpenSSLHooks::Random) if defined?(::OpenSSL::Random)
      true
    end

    # Loading an OpenSSL provider or engine loads a module (native code)
    # from OpenSSL's directories.
    def install_openssl_modules(mod)
      return true unless collect?
      name = mod.name
      ms = %i[load by_id load_private_key load_public_key].select { |m| mod.respond_to?(m) }
      mod.singleton_class.prepend(Module.new do
        ms.each do |m|
          define_method(m) do |*args, **kw, &blk|
            VciCollector.taint("native:#{name}.#{m} (loads OpenSSL module code vci does not see)") unless VciCollector.busy?
            super(*args, **kw, &blk)
          end
        end
      end)
      true
    end

    # Zlib::GzipReader.open/GzipWriter.open open their file in C.
    def install_zlib
      return true unless collect?
      ::Zlib::GzipReader.singleton_class.prepend(Module.new do
        def open(path, *rest, **kw, &blk)
          VciCollector.read_path(VciCollector.pathify(path)) unless VciCollector.busy?
          super
        end
      end)
      ::Zlib::GzipWriter.singleton_class.prepend(Module.new do
        def open(path, *rest, **kw, &blk)
          VciCollector.wrote(path, produced: true) unless VciCollector.busy?
          super
        end
      end)
      true
    end
  end

  # Native libraries reached through FFI (see install_ffi).
  module SocketInit
    def initialize(*args, **kw, &blk)
      VciCollector.taint("network:#{self.class.name}.new") unless VciCollector.busy?
      super
    end
  end

  module SocketClassHooks
    # ip_address_list and getifaddrs: the machine's network interfaces.
    %i[tcp udp_server_sockets tcp_server_sockets unix unix_server_socket getaddrinfo gethostbyname
       gethostbyaddr getservbyname getnameinfo ip_address_list getifaddrs].each do |m|
      define_method(m) do |*args, **kw, &blk|
        VciCollector.taint("network:Socket.#{m}") unless VciCollector.busy?
        super(*args, **kw, &blk)
      end
    end
  end

  module AddrinfoHooks
    %i[getaddrinfo tcp udp foreach].each do |m|
      define_method(m) do |*args, **kw, &blk|
        VciCollector.taint("network:Addrinfo.#{m}") unless VciCollector.busy?
        super(*args, **kw, &blk)
      end
    end
  end

  # The development/test local secret is generated fresh in memory, as on a
  # fresh checkout, instead of being kept in tmp/local_secret.txt (whose
  # random content would otherwise be an input). The database configuration
  # Rails reads from config/database.yml is remembered, never changed (DB).
  module RailsConfigHooks
    def database_configuration
      VciCollector::DB.configured(super)
    end

    private

    def generate_local_secret
      VciCollector::DB.local_secret
    end
  end

  # Captures the booted application's probe snapshot right after
  # Rails::Application#initialize! finishes (collect mode, when
  # VCI_BOOT_PROBE_FILE is set), matching the timing of a standalone
  # `require "config/environment"` probe without requiring any extra library
  # inside the live test process.
  module RailsAppBootHook
    def initialize!(*args, **kw, &blk)
      res = super
      if VciCollector.collect? && VciCollector::BOOT_PROBE_FILE && defined?(::Rails) &&
         ::Rails.respond_to?(:application) && self == ::Rails.application
        VciCollector::Probe.capture_boot!
      end
      res
    end
  end

  # The test database is the test engine's business. vci does not redirect,
  # prepare, purge or load it: Rails' maintain_test_schema! (which may shell
  # out to `bin/rails db:test:prepare`, VciCollector.engine_child?),
  # transactional tests and fixtures give each test its starting state, as
  # in a plain `bin/rails test` or `rspec`. Its contents are never an input:
  #
  # - the SQLite files config/database.yml configures for the test
  #   environment (every database of a multi-database app, Rails 8's
  #   storage/*.sqlite3 included) and their -wal, -shm and -journal siblings:
  #   opening them is accepted, and no read, stat, probe, listing entry or
  #   write of them is recorded (Output.write_records), as long as what is
  #   there is a SQLite database (DB.exempt): another file an entry names
  #   (one Rails never opens) is recorded like any file;
  # - a database server: Active Record's own connections to the test
  #   environment's databases are accepted (VciCollector.db_client_opened).
  #
  # What the test sees is recorded where Ruby reads it, and the schema files
  # every test database is loaded from (DB.schema_files) are inputs whether
  # or not this process reads them: db/schema.rb or structure.sql,
  # db/cache_schema.rb and the like, config/database.yml, the fixture files,
  # the code. Still refused: a SQLite file that is not one of those (SQLite
  # reads and writes it in C, where vci cannot see it), ATTACH, SQLite
  # extensions, a database client a test opens itself, and an Active Record
  # connection to any other server or database.
end

at_exit do
  exc = $!
  status = VciCollector.exit_status(exc)
  fast_exit = false
  begin
    next unless Process.pid == VciCollector.pid
    case VciCollector::MODE
    when "collect"
      # A batch whose runner never asked for one of its files through the
      # runner's own loader (Batch.gate): nothing here is attributable.
      next VciCollector::Batch.undriven! if VciCollector::Batch.on? && !VciCollector::Batch.target
      VciCollector::Output.write!(status)
      VciCollector::Batch::Zygote.note!(VciCollector::Batch.forked_at) if VciCollector::Batch.on? && !VciCollector::Batch.slot.nil?
      fast_exit = exc.nil? || exc.is_a?(SystemExit)
    when "probe" then VciCollector::Probe.print!
    end
  rescue Exception => e # rubocop:disable Lint/RescueException
    fast_exit = false
    $stderr.puts "vci_collector: #{e.class}: #{e.message}"
    $stderr.puts e.backtrace.first(8)
  end
  if fast_exit
    # Every other at_exit handler (test framework, SimpleCov, user hooks) has
    # already run and output is on disk; skip Ruby VM teardown of the large
    # CoW heap (~25 ms per process).
    begin
      VciCollector::Batch.disconnect if VciCollector::Batch.on?
      $stdout.flush
      $stderr.flush
    rescue StandardError
      nil
    end
    Process.exit!(status)
  end
end

# RSpec processes: SimpleCov's configuration files outside the repository
# look absent (every mode; prepended last, so in front of the collect-mode
# hooks, which therefore record nothing for them).
if VciCollector::RUNNER == "rspec"
  # Pathname#exist? asks FileTest, load_global_config.rb asks File.
  [File.singleton_class, FileTest.singleton_class].each do |t|
    VciCollector::Redefined.watch(t, VciCollector::RSpecSupport::SimpleCovConfigGuard)
    t.prepend(VciCollector::RSpecSupport::SimpleCovConfigGuard)
  end
end

# Whenever a constant one of the hooked libraries defines is set (from Ruby
# or from C, by a require vci saw or not), hook what has appeared.
module VciCollector
  module ConstAdded
    def const_added(name)
      super
      VciCollector.on_const_added(name) if VciCollector::WATCHED_CONSTANTS[name]
    end
  end
end
Module.prepend(VciCollector::ConstAdded)

VciCollector.after_require

__END__
# === VCI_LAZY: profile ===
module VciCollector
  module Profile
    @req_ns = 0
    @nreq = 0
    @depth = 0
    @routes_ns = 0
    class << self
      attr_accessor :req_ns, :nreq, :depth, :routes_ns, :started, :gc_ms0, :gc_n0

      # Time `yield` as a require (nested requires count in the outermost).
      def require
        return yield unless ON
        self.depth += 1
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        yield
      ensure
        if ON
          self.depth -= 1
          if depth.zero?
            self.req_ns += Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - t
            self.nreq += 1
          end
        end
      end

      # In a file's process: start counting from here, print at exit.
      def start!(id)
        return unless ON
        self.req_ns = 0
        self.nreq = 0
        self.routes_ns = 0
        self.started = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        self.gc_ms0 = (::GC.stat(:time) rescue 0)
        self.gc_n0 = ::GC.stat(:count)
        major0 = ::GC.stat(:major_gc_count)
        minor0 = ::GC.stat(:minor_gc_count)
        if defined?(::Rails::Application::RoutesReloader) && !::Rails::Application::RoutesReloader.ancestors.include?(Routes)
          ::Rails::Application::RoutesReloader.prepend(Routes)
        end
        n0 = VciCollector.records.size
        ::Kernel.at_exit do
          # A worker's process (Batch.run_worker) started a profile per
          # file: each file's own process prints its own.
          next unless VciCollector.test_id == id
          if (dir = ENV["VCI_RAILS_PROFILE_LOADS"]) && !dir.empty?
            VciCollector.quiet do
              mods = VciCollector.records.keys.drop(n0).filter_map { |(k, p)| p if k == :module && p.is_a?(String) }
              File.write(File.join(dir, "#{id.tr("/", "_")}.txt"), mods.join("\n"))
            end
          end
          ms = ->(ns) { (ns / 1_000_000.0).round(1) }
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
          $stdout.puts "vci-profile id=#{id} proc_ms=#{ms.call(now - started)} req_ms=#{ms.call(req_ns)} nreq=#{nreq} " \
                       "routes_ms=#{ms.call(routes_ns)} gc_ms=#{((::GC.stat(:time) rescue 0) - gc_ms0)} " \
                       "gc_n=#{::GC.stat(:count) - gc_n0} major=#{::GC.stat(:major_gc_count) - major0} " \
                       "minor=#{::GC.stat(:minor_gc_count) - minor0} utime=#{(Process.times.utime * 1000).round} " \
                       "stime=#{(Process.times.stime * 1000).round} iseq_hit=#{IseqCache.hits.to_i} " \
                       "iseq_miss=#{IseqCache.misses.to_i}"
          $stdout.flush
        end
      end
    end

    # Times the routes' draw (Rails loads them lazily, on first use, when
    # it does not eager-load).
    module Routes
      def execute(*args, **kw, &blk)
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        super
      ensure
        Profile.routes_ns += Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - t
      end
    end
  end

  # A compile cache for the processes of a batch (VCI_RAILS_EXPERIMENT
  # "iseq"): the instruction sequence Ruby compiles a source file to is kept
  # under vci's output directory of this run, keyed by the file's path, size
  # and modification time, so that a file every process requires (an app
  # file Zeitwerk autoloads, a gem file required lazily) is parsed and
  # compiled once per batch instead of once per process. Only this run's
  # processes see the directory, which is made empty for each run, and the
  # checkout must not change during a run (vci refuses a unit whose input
  # changed), so an entry can only be the compilation of the very bytes vci
  # hashed. What is recorded is unchanged: a require is recorded by the
  # require hook, not by how its bytes were read. Bootsnap's compile cache
  # stays refused (Checks): it lives across runs, and its YAML and JSON
  # caches read files in C.
end
# === VCI_LAZY: iseq_cache ===
module VciCollector
  module IseqCache
    DIR = OUT && !OUT.empty? ? File.join(OUT, "iseq") : nil

    module Hook
      def load_iseq(path)
        IseqCache.load(path) { |p| compile_file(p) }
      end
    end

    class << self
      attr_accessor :hits, :misses

      def install!
        return false if DIR.nil?
        return false unless defined?(::RubyVM::InstructionSequence) &&
                            ::RubyVM::InstructionSequence.respond_to?(:load_from_binary)
        VciCollector.quiet { Dir.mkdir(DIR) unless Real.directory?(DIR) }
        self.hits = 0
        self.misses = 0
        ::RubyVM::InstructionSequence.singleton_class.prepend(Hook)
        true
      rescue StandardError
        false
      end

      # Whether the load_iseq Ruby sees is this cache's.
      def own?
        ::RubyVM::InstructionSequence.respond_to?(:load_iseq) &&
          ::RubyVM::InstructionSequence.method(:load_iseq).owner == Hook
      rescue StandardError
        false
      end

      # FNV-1a (64 bits) of `s`: a stable name for a path (String#hash is
      # seeded per process).
      def fnv(s)
        h = 0xcbf29ce484222325
        s.each_byte { |b| h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff }
        h.to_s(16)
      end

      def load(path)
        st = VciCollector.quiet { Real.stat(path) }
        file = File.join(DIR, "#{fnv(path)}-#{st.size}-#{st.mtime.to_i}#{st.mtime.nsec}.bin")
        bin = VciCollector.quiet { Real.exist?(file) ? Real.binread(file) : nil }
        if bin
          iseq = begin
            ::RubyVM::InstructionSequence.load_from_binary(bin)
          rescue StandardError
            nil
          end
          if iseq
            self.hits += 1
            return iseq
          end
        end
        self.misses += 1
        iseq = yield(path)
        begin
          bin = iseq.to_binary
          VciCollector.quiet do
            tmp = "#{file}.#{Process.pid}"
            File.binwrite(tmp, bin)
            File.rename(tmp, file)
          end
        rescue StandardError
          nil
        end
        iseq
      rescue StandardError
        nil
      end
    end
  end

end
# === VCI_LAZY: batch_core ===
# ---------------------------------------------------------------------------
# Batch mode: several test files, one boot (BATCH_IDS).
# ---------------------------------------------------------------------------
module VciCollector
  # `vci run` of several files of one runner starts one process
  # (`bin/rails test <files>`, `rspec <files>`) with VCI_RAILS_BATCH naming
  # their test ids. When the runner's loader asks for the first of them
  # (Rails' Runner.load_tests requires each file, RSpec's load_spec_files
  # loads each), that process (the driver) loads none of them: for each
  # group of files whose first statement requires the same helper
  # (test_helper, rails_helper: the boot), it forks a process that requires
  # that helper, which then forks one process per file of the group, one at
  # a time (they share the test database, as one-file runs do). From the
  # fork on, a file's process is a one-file run of that file: the loader's
  # requests for the other files of the batch are skipped, its own file
  # loads (and whatever it requires, other test files included), its tests
  # run, and at exit it writes its output as a one-file run does
  # (VciCollector.test_id: its file), holding what the boot observed before
  # the fork, which a one-file run observes too. Nothing one file's process
  # does reaches another's: classes, monkey patches, constants, shared
  # examples, memoized data, loaded code, threads, native libraries,
  # results. What they share is what one process per file shares: the file
  # system and the database, plus vci's temp dir, from which what a file's
  # process left is removed before the next one starts (see tmp_cleanup).
  #
  # The boot is the file's own first statement, so a file's process has
  # run exactly what its one-file run runs, in the same order. A file whose
  # first statement is not a plain require of a helper (`require "x"`,
  # `require_relative "x"`, `require File.expand_path("x", __dir__)`) has
  # no boot in common with others: its process requires everything itself.
  #
  # Slots: when the project runs its tests in Rails' parallel worker
  # processes (`parallelize`, with: :processes), or VCI_RAILS_JOBS asks for
  # it, a group of several files runs in W slots at once (SLOTS, at most one
  # per file). After the boot, the group's process runs Rails' before-fork
  # hooks and forks one long-lived process per slot, which does what a Rails
  # parallel worker does after its fork: `parallel_worker_id = i` and every
  # after-fork hook with its index (Rails' own creates and loads the
  # database `<db>_<i>` and reconnects to it; `parallelize_setup` blocks,
  # Oaken's `load_seed`). Then the slot forks one process per file, one at a
  # time: slot i's first file is the group's i-th, the rest come from a
  # queue the slots share, in the group's order. A file's process is the
  # same one-file run as above, against its slot's database, which it does
  # not seed again: Minitest's executor says the run is parallel
  # (`should_parallelize?`, which Oaken's first `before_setup` asks), as in
  # a Rails worker. Each slot has a temp dir of its own (TMPDIR), cleaned
  # after each file's process as above; at its end the slot runs the
  # cleanup hooks (`parallelize_teardown`). What the files of different
  # slots share is what Rails' workers share: the file system, the database
  # server, and vci's temp dir outside the slots' own (any change there
  # sends every file of the group back to run on its own).
  #
  # $VCI_OUT/batch/files.jsonl gets a line per file: {id, exit} (its
  # process's exit status; null: a signal killed it; with `slot`: the slot
  # that ran it), or {id, why}: vci must run it again on its own (a later
  # {id, why} overrides an earlier {id, exit}). A slot that could not set up
  # or stopped says so in a line {slot, why} with no id. The driver ends
  # with {done: true}.
  module Batch
    # The loaders of the test runners (the frame that asks for a test file).
    LOADERS = %r{/(rails/test_unit/runner|rspec/core/configuration)\.rb\z}
    # Frames between a loader and the collector's hook: require wrappers
    # (Zeitwerk's Kernel#require, Ruby's bundled_gems replace_require,
    # RSpec's __send__).
    WRAPPERS = /require|load|\A(__send__|send|public_send)\z/
    LEADING = [
      [/\Arequire\s*\(?\s*(["'])([^"'\\#]+)\1\s*\)?\s*(?:#.*)?\z/, :require],
      [/\Arequire_relative\s*\(?\s*(["'])([^"'\\#]+)\1\s*\)?\s*(?:#.*)?\z/, :relative],
      [/\Arequire\s*\(?\s*File\.expand_path\(\s*(["'])([^"'\\#]+)\1\s*,\s*(__dir__|__FILE__|File\.dirname\(__FILE__\))\s*\)\s*\)?\s*(?:#.*)?\z/,
       :expand]
    ].freeze

    # Extends Minitest's executor in a slot (Batch.parallel_executor!):
    # `should_parallelize?` is true, except to the executor's own `start`
    # (Rails' ParallelizeExecutor forks its workers when it says so).
    module ParallelizeCall
      def parallelize(*args, **kw, &blk)
        VciCollector::Batch.parallelize_called(kw.fetch(:workers, :number_of_processors))
        super
      end
    end

    # A slot's zygote (2.12.0, ZYGOTE): a process the slot forks once its
    # files have shown what they load, which loads first what many of them
    # loaded on their own and then runs the slot's remaining files, each
    # forked from it instead of from the slot. Everything it loads is
    # recorded in it before any file's process forks from it, as the boot's
    # own loads are, so it is an input of each of those files: a superset of
    # what each file would have recorded (the files learnt from are hints;
    # whatever is preloaded is recorded, whoever suggested it). What it
    # preloads:
    # - gem files (of the bundle, under a gem root) and Ruby's own library
    #   files that at least GEM_SHARE of the files sampled loaded. They cost
    #   no precision: a gem is recorded by name and version, and the
    #   toolchain already records the whole bundle and Ruby's version, so a
    #   change to any of them already runs every file again;
    # - with "common", also the application's files (autoloaded by Rails'
    #   Zeitwerk loaders, outside the test directory) that at least
    #   APP_SHARE of the files sampled loaded: each becomes an input of every
    #   later file of the slot, a file that did not load it runs again when
    #   it changes.
    # The samples are the module loads of the batch's first files, each run
    # from its bare slot (loads-<group>-<slot>.txt in $VCI_OUT/batch, by
    # the pid of the group's process: groups running at once boot
    # differently and learn apart): a zygote
    # forms once there are at least min_samples of them, or at once from
    # VCI_RAILS_ZYGOTE_HINTS (a file of paths, one a line: a diagnostic
    # switch). A preload that raises, or takes longer than a minute, ends
    # the zygote before it takes any file, and the slot runs its files as
    # before.
    class << self
      # The test id this process runs (a file's process), or nil.
      attr_reader :target
      # The index of the slot this process belongs to (a slot's process or
      # a file's process forked from it), or nil; its temp dir, or nil.
      attr_reader :slot, :slot_tmp
      # In a shard's process: [s, k] (shard s of k of its file), else nil.
      attr_reader :shard

      # Whether this process is a slot running Rails' after-fork hooks
      # (creating and loading its database).
      def slot_setup?
        @slot_setup == true
      end

      # Whether this process is a slot's zygote, or a file's process forked
      # from one.
      def zygote?
        @zygote == true
      end

      # How many records this file's process had when it forked; the pid of
      # the group's process its slots forked from (run_slots).
      attr_reader :forked_at, :group_pid

      def on?
        !BATCH_IDS.nil?
      end

      # Whether the running fork is the batch's own (not a test's).
      def own_fork?
        @own_fork
      end

      # Absolute path (as given and real) => test id.
      def ids
        @ids ||= VciCollector.quiet do
          h = {}
          BATCH_IDS.each do |id|
            abs = Real.expand_path(id, VciCollector.root)
            h[abs] ||= id
            h[VciCollector.real_of(abs)] ||= id
          end
          h
        end
      end

      # The base names (without .rb) of the batch's files: most requires are
      # none of them.
      def names
        @names ||= VciCollector.quiet { BATCH_IDS.to_h { |id| [Real.basename(id, ".rb"), true] } }
      end

      # The test id of a file (absolute, or relative to the project), or nil.
      def id_of(path)
        p = VciCollector.pathify(path)
        return nil unless p.is_a?(String) && !p.empty?
        VciCollector.quiet do
          abs = Real.expand_path(p, VciCollector.root)
          ids[abs] || ids[abs.end_with?(".rb") ? abs : "#{abs}.rb"] || ids[VciCollector.real_of(abs)]
        end
      rescue StandardError
        nil
      end

      # Whether the runner's loader makes the require or load being hooked.
      def loader_call?
        me = __FILE__
        (caller_locations(2, 40) || []).each do |l|
          p = (l.absolute_path || l.path).to_s
          return true if LOADERS.match?(p)
          next if p == me || WRAPPERS.match?(l.base_label.to_s)
          return false
        end
        false
      end

      # A require or load of `path`: :skip when, in a file's process, the
      # loader asks for another file of the batch; else :load. The first
      # request of the loader for a file of the batch forks the run (drive!,
      # which returns only in a file's process).
      def gate(path)
        p = VciCollector.pathify(path)
        return :load unless p.is_a?(String) && names.key?(VciCollector.quiet { Real.basename(p, ".rb") })
        id = id_of(p)
        return :load if @preloading
        unless id && loader_call?
          worker_required(id) if id && @worker
          return :load
        end
        drive! if @target.nil?
        id == @target ? :load : :skip
      end

      # --- the driver ---------------------------------------------------------

      def drive!
        status_dir = File.join(OUT.to_s, "batch")
        VciCollector.quiet { Dir.mkdir(status_dir) unless Real.directory?(status_dir) }
        groups = BATCH_IDS.uniq.group_by { |f| boot_of(f) }
        code = 0
        why = nil
        # Several groups run at once (2.2.12), each with a temp directory of
        # its own (so no group sees another's files): on
        # vex one file with a boot of its own ran 94 s after the main
        # group's 255 s. VCI_RAILS_GROUPS_IN_TURN=1 runs them one after the
        # other, as before.
        if groups.size > 1 && VciCollector.quiet { ENV["VCI_RAILS_GROUPS_IN_TURN"] }.to_s != "1"
          return drive_together!(groups)
        end
        groups.each_with_index do |(boot, files), gi|
          last = gi == groups.size - 1
          if why
            files.each { |f| status(id: f, why: why) }
            next
          end
          # What a group's processes leave in vci's temp dir (its boot's
          # files, its slots' dirs and what their hooks wrote there) is
          # removed before the next group boots, as each one-file run gets
          # a fresh temp dir; a change to what was there before it (the
          # runner's own files) would be seen by the next groups: they run
          # on their own.
          before = tmp_entries
          group_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          pid = fork_own
          return become(run_group(boot, files)) if pid.nil?
          _, st = Process.wait2(pid)
          status(group: { boot: boot.nil? ? "" : Array(boot).last.to_s, files: files.size,
                          ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - group_started) * 1000).round })
          c = st.exitstatus || 1
          code = c if code.zero?
          unsaid(files, st)
          # The last group's leftovers need no removal here: no group runs
          # after it, and vci removes the whole temp directory when the batch
          # ends (2.2.10: walking and unlinking a full vex job's leftovers
          # one entry at a time took about 80 s).
          next if last
          t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          changed = tmp_cleanup(before)
          status(group_cleanup_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round)
          unless changed.empty?
            why = "the group of #{files.first} changed #{changed.first(3).join(", ")} in vci's temp directory, " \
                  "which the files of the groups after it would see: they run on their own"
          end
        end
        status(done: true)
        flush
        Process.exit!(code)
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise if @target
        $stderr.puts "vci_collector: batch driver: #{e.class}: #{e.message}"
        Process.exit!(1)
      end

      # drive! with every group running at once, each in a temp directory of
      # its own under vci's (TMPDIR and the collector's own view of it, in
      # that group's processes only): groups share only an empty parent.
      def drive_together!(groups)
        running = []
        groups.each_with_index do |(boot, files), gi|
          own = File.join(TMP, "vci-group-#{gi}")
          VciCollector.quiet { Dir.mkdir(own) unless Real.directory?(own) }
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          pid = fork_own
          if pid.nil?
            VciCollector.quiet { ENV["TMPDIR"] = own }
            VciCollector.send(:remove_const, :TMP)
            VciCollector.const_set(:TMP, own)
            # RSpec's example status file, configured before the fork in
            # vci's temp dir, moves to the group's: the groups' processes
            # would otherwise read what the others wrote there.
            RSpecSupport.slot_moved!
            return become(run_group(boot, files))
          end
          running << [pid, boot, files, started]
        end
        code = 0
        # Each group as it ends (its own time, not the slowest's).
        until running.empty?
          pid, st = Process.wait2(-1)
          i = running.index { |r| r[0] == pid }
          next if i.nil?
          _, boot, files, started = running.delete_at(i)
          status(group: { boot: boot.nil? ? "" : Array(boot).last.to_s, files: files.size, at_once: true,
                          ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round })
          c = st.exitstatus || 1
          code = c if code.zero?
          unsaid(files, st)
        end
        status(done: true)
        flush
        Process.exit!(code)
      end

      # In a group's process: the boot, then one process per file (returns
      # the file in that file's process; exits in the group's).
      def run_group(boot, files)
        why = nil
        if boot
          begin
            preload(boot)
          rescue ScriptError, StandardError, SystemExit => e
            why = "its first statement failed in the batch's boot (#{e.class}: #{e.message.to_s.lines.first.to_s.strip}): " \
                  "it runs on its own"
          end
        end
        why = preload_routes! if why.nil? && boot && files.size > 1
        if why.nil? && (w = slots_for(files, boot)) > 1
          return run_slots(files, w)
        end
        pending_share = nil
        if why.nil? && files.size > 1
          if SHARED_OUTPUT && OWN_OUTPUT && OUT
            pending_share = share_async!
            if pending_share == :boot_probe_failed
              flush
              Process.exit!(1)
            end
          else
            if share!(write: true) == :boot_probe_failed
              flush
              Process.exit!(1)
            end
            collect_garbage! if should_gc_for_fork?(files.size)
          end
        end
        results = Array.new(files.size)
        inflight = []
        share_data_path = nil
        share_pid = nil
        parent_warmed = false
        boot_probe_ok = !pending_share.nil?
        complete_share = lambda do
          return unless pending_share
          pending_share[:f_done_r].close unless pending_share[:f_done_r].closed?
          share_pid = finish_share_async(pending_share, warmed: parent_warmed)
          share_data_path = pending_share[:data_path]
          pending_share = nil
        end
        reap_child = lambda do |cidx, cpid, cf|
          _, st = Process.wait2(cpid)
          results[cidx] = { id: cf, exit: st.exitstatus, ok: st.success? }
        end
        files.each_with_index do |f, idx|
          if why
            results[idx] = { id: f, why: why }
            next
          end
          before = idx < files.size - 1 ? tmp_entries : nil
          disconnect
          pipeline = (pending_share || boot_probe_ok || BOOT_PROBE_FILE.nil? || VciCollector.quiet { Real.file?(BOOT_PROBE_FILE) }) &&
                     (ZYGOTE.nil? || !Zygote.on?) && idx < files.size - 1
          done_r, done_w = pipeline ? VciCollector.quiet { IO.pipe } : [nil, nil]
          pid = fork_own
          if pid.nil?
            if done_r
              done_r.close
              @tests_done_w = done_w
            end
            if pending_share
              pending_share[:p_done_r].close
              @pending_share = { done_r: pending_share[:f_done_r], data_path: pending_share[:data_path],
                                 name: pending_share[:name], dl: pending_share[:dl] }
            end
            return f
          end
          done_w.close if done_w
          if pending_share && !parent_warmed
            parent_warmed = true
            # Overlap Output.warm! + parent GC with share_pid and File #1 so
            # subsequent files inherit warmed caches and a swept, CoW-ready
            # heap without adding parent GC latency before File #1.
            VciCollector.quiet { Output.warm!(warm_db_tasks: false) }
            gc_mode = gc_mode_for_fork(files.size - 1)
            gc_mode = :minor if gc_mode.nil? && files.size >= 3
            case gc_mode
            when :major
              collect_garbage!(full_mark: true, immediate_sweep: true)
            when :major_lazy
              collect_garbage!(full_mark: true, immediate_sweep: false)
            when :minor
              collect_garbage!(full_mark: false, immediate_sweep: true)
            end
          end
          if done_r
            while pending_share
              ready, = VciCollector.quiet { IO.select([done_r, pending_share[:p_done_r]]) }
              if ready&.include?(pending_share[:p_done_r])
                complete_share.call
              end
              break if ready&.include?(done_r)
            end
            sig = VciCollector.quiet { done_r.read(1) }
            done_r.close
            if sig == "D"
              inflight << [idx, pid, f]
            else
              reap_child.call(idx, pid, f)
            end
          else
            reap_child.call(idx, pid, f)
          end
          if before
            changed = tmp_cleanup(before)
            unless changed.empty?
              why = "the process of #{f} changed #{changed.first(3).join(", ")} in vci's temp directory, which the " \
                    "files after it in the batch would see: they run on their own"
            end
          end
        end
        inflight.each { |cidx, cpid, cf| reap_child.call(cidx, cpid, cf) }
        complete_share.call if pending_share
        if share_pid
          VciCollector.quiet { Process.wait2(share_pid) rescue nil }
        end
        if share_data_path
          VciCollector.quiet { File.unlink(share_data_path) rescue nil }
        end
        first = 0
        results.each do |r|
          next unless r
          if r.key?(:why)
            status(id: r[:id], why: r[:why])
          else
            status(id: r[:id], exit: r[:exit])
            first = r[:exit] || 1 if first.zero? && !r[:ok]
          end
        end
        flush
        Process.exit!(first)
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise if @target
        $stderr.puts "vci_collector: batch boot: #{e.class}: #{e.message}"
        Process.exit!(1)
      end

      # --- slots --------------------------------------------------------------

      # How many slots run the group's `files` (1: one file at a time, as
      # above): SLOTS, at most one per piece of work (a file, or a shard of
      # one; slots_for), when the project runs its tests
      # in Rails' parallel worker processes (at most as many as its
      # `parallelize(workers:)` asks for, unless vci's PARALLEL_WORKERS says
      # how many: `workers: 1` is a project whose tests must not run at
      # once) or VCI_RAILS_JOBS asked for it. Never for a group without a
      # boot (`boot` nil): nothing is loaded when the slots fork, so no
      # after-fork hook gives a slot its database (the files' own
      # `require "test_helper"` registers Rails' only after the fork), and
      # its files would run at once on one database.
      # At most one slot per piece of work: a file, or each shard of a file
      # vci asked to shard (2.7.34: a job that ran 8 files, four of them as
      # 3 to 5 shards each, ran its 20 pieces on 8 slots).
      # Whether this batch runs workers.
      def worker_files?
        WORKER_FILES > 1 && RUNNER == "minitest"
      end

      def slots_for(files, boot)
        return 1 if SLOTS < 2 || boot.nil?
        work = files.sum { |f| RUNNER == "rspec" ? 1 : [SHARDS[f].to_i, 1].max }
        if worker_files?
          singles = files.count { |f| SHARDS[f].to_i < 2 }
          work = work - singles + singles.fdiv(WORKER_FILES).ceil
        end
        w = [SLOTS, work].min
        return 1 if w < 2 || boot.nil?
        return w if SLOTS_ASKED
        return 1 unless rails_parallel?
        return w if SLOTS_WORKERS
        n = workers_asked
        n.nil? ? w : [w, n].min.clamp(1, w)
      end

      # The number of workers the boot's `parallelize(workers:)` asked for
      # (an Integer), or nil (`:number_of_processors`, the default, or not
      # seen). Recorded by ParallelizeCall: under vci's PARALLEL_WORKERS=1,
      # Rails' executor always has size 1.
      def workers_asked
        v = @workers
        return nil if v.nil? || v == :number_of_processors
        Integer(v.is_a?(String) ? v.strip : v)
      rescue ArgumentError, TypeError
        nil
      end

      # ActiveSupport::TestCase.parallelize was called with `workers`.
      def parallelize_called(workers)
        @workers = workers
      end

      # Hook ActiveSupport::TestCase.parallelize (VciCollector::HOOKS), in
      # batch mode only: what it was asked for decides the slots
      # (workers_asked).
      def install_parallelize
        return true unless on?
        return false unless defined?(::ActiveSupport::TestCase)
        return false if ::ActiveSupport.respond_to?(:autoload?) && !::ActiveSupport.autoload?(:TestCase).nil?
        return false unless ::ActiveSupport::TestCase.respond_to?(:parallelize)
        ::ActiveSupport::TestCase.singleton_class.prepend(ParallelizeCall)
        true
      end

      # Whether the boot called Rails' `parallelize` with processes (its
      # executor is Rails' and forks workers): the project's test setup is
      # made for processes with a database each.
      def rails_parallel?
        return false unless defined?(::Minitest) && ::Minitest.respond_to?(:parallel_executor)
        return false unless defined?(::ActiveSupport::Testing::ParallelizeExecutor)
        ex = ::Minitest.parallel_executor
        ex.is_a?(::ActiveSupport::Testing::ParallelizeExecutor) && ex.parallelize_with == :processes
      rescue StandardError
        false
      end

      # Rails' parallelization hooks of `kind` (:before_fork_hooks,
      # :after_fork_hooks, :run_cleanup_hooks), or none.
      def rails_hooks(kind)
        return [] unless defined?(::ActiveSupport::Testing::Parallelization)
        p = ::ActiveSupport::Testing::Parallelization
        p.respond_to?(kind) ? Array(p.public_send(kind)) : []
      rescue StandardError
        []
      end

      # The directory holding the slots' temp dirs, in vci's temp dir.
      def loader_candidate?(abs)
        @target.nil? && ids.key?(abs)
      end

      # The runner's handling of its arguments (Rails' extract_filters,
      # RSpec's files_to_run) checks each file of the batch before the run
      # forks; a one-file run checks its own file only (become).
      def loader_check(kind, abs, where)
        return unless @target.nil? && LOADERS.match?(where) && ids.key?(abs)
        (@loader_checks ||= {})[[kind, abs]] = true
      end

      # After a group's process: a line for each of its files it said
      # nothing of (it died: a signal, a crash in the boot).
      def unsaid(files, st)
        said = VciCollector.quiet do
          File.readlines(File.join(OUT.to_s, "batch", "files.jsonl")).map { |l| l[/"id":"((?:[^"\\]|\\.)*)"/, 1] }
        rescue StandardError
          []
        end
        how = st.signaled? ? "signal #{st.termsig}" : "exit #{st.exitstatus}"
        files.each do |f|
          next if said.include?(Json.str(f)[1..-2])
          status(id: f, why: "the process that booted its group ended (#{how}) before it ran it")
        end
      end

      # A file's process: from now on a one-file run of `id`.
      def become(id)
        @target = id
        (@loader_checks || {}).each_key { |k| VciCollector.delete_record(k) unless ids[k[1]] == id }
        @forked_at = VciCollector.records.size
        VciCollector.instance_variable_set(:@pid, Process.pid)
        VciCollector.instance_variable_set(:@test_id, id)
        # Minitest's at_exit (registered by the driver) sets the exit status
        # only in the process that registered it, unless forks may.
        ::Minitest.allow_fork = true if defined?(::Minitest) && ::Minitest.respond_to?(:allow_fork=)
        if !@worker && ::GC.respond_to?(:config) &&
           VciCollector.quiet { ENV["VCI_RAILS_CHILD_FULL_GC"] }.to_s != "1"
          VciCollector.quiet { ::GC.config(rgengc_allow_full_mark: false) }
        end
        Profile.start!(id) if Profile::ON
        id
      end

      # VCI_RAILS_EXPERIMENT "eager" or "routes" (see EXPERIMENT): load in
      # the group's process what every file's process would otherwise load
      # on its own. What is loaded here is recorded as read by the boot.
      def experiment_preload!
        return unless defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if EXPERIMENT.include?("eager")
          ::Rails.application.eager_load!
        end
        if (EXPERIMENT.include?("eager") || EXPERIMENT.include?("routes")) &&
           ::Rails.application.respond_to?(:routes_reloader)
          rr = ::Rails.application.routes_reloader
          rr.respond_to?(:execute_unless_loaded) ? rr.execute_unless_loaded : rr.execute
        end
        status(experiment: EXPERIMENT.join(","), preload_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round)
      rescue Exception => e # rubocop:disable Lint/RescueException
        $stderr.puts "vci_collector: experiment preload: #{e.class}: #{e.message}"
      end

      # Before the files' processes of a slot (or of a group without slots)
      # fork from it: a full garbage collection, swept at once (2.11.0).
      # Ruby sweeps lazily, so each file's process otherwise swept the heap
      # its parent left unswept, writing to pages it shares with its parent
      # (each one copied): on vex-api the files' processes spent 40% less
      # time in the garbage collector, 0.04 s each. Nothing a test sees
      # changes but when garbage is collected.
      def should_gc_for_fork?(n_files)
        !gc_mode_for_fork(n_files).nil?
      end

      def gc_mode_for_fork(n_files)
        return :major if n_files >= 6
        return nil if n_files < 2
        st = ::GC.stat
        oldmalloc_limit = st[:oldmalloc_increase_bytes_limit].to_i
        over_oldmalloc = oldmalloc_limit.positive? && st[:oldmalloc_increase_bytes].to_i >= oldmalloc_limit
        old_limit = st[:old_objects_limit].to_i
        near_old = old_limit.positive? && st[:old_objects].to_i * 4 >= old_limit * 3
        return :major if near_old && over_oldmalloc
        malloc_limit = st[:malloc_increase_bytes_limit].to_i
        near_malloc = malloc_limit.positive? && st[:malloc_increase_bytes].to_i * 2 >= malloc_limit
        low_free = st[:heap_free_slots].to_i < 8_000
        (near_malloc || low_free) ? :minor : nil
      rescue StandardError
        nil
      end

      def tests_done_pending?
        !@tests_done_w.nil?
      end

      def signal_tests_done!
        w = @tests_done_w
        return unless w
        @tests_done_w = nil
        VciCollector.quiet do
          w.write("D")
          w.close
        end
      rescue StandardError
        nil
      end

      def close_tests_done!
        w = @tests_done_w
        return unless w
        @tests_done_w = nil
        VciCollector.quiet { w.close }
      rescue StandardError
        nil
      end

      def collect_garbage!(full_mark: true, immediate_sweep: true, **line)
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        ::GC.start(full_mark: full_mark, immediate_sweep: immediate_sweep)
        status(**line, gc_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round)
      rescue StandardError
        nil
      end

      # What a slot's zygote would preload, once there is something to plan
      # from (Zygote): from VCI_RAILS_ZYGOTE_HINTS, else from `need` files'
      # samples; nil when there is not, or nothing to preload.
      def disconnect
        return unless defined?(::ActiveRecord::Base) && ::ActiveRecord::Base.respond_to?(:connection_handler)
        VciCollector.quiet { ::ActiveRecord::Base.connection_handler.clear_all_connections! }
      rescue StandardError
        nil
      end

      def flush
        [$stdout, $stderr].each { |io| io.flush rescue nil }
      end

      def fork_own
        flush
        @own_fork = true
        Process.fork
      ensure
        @own_fork = false
      end

      # A line of $VCI_OUT/batch/files.jsonl.
      def status(line)
        VciCollector.quiet do
          # One write of the whole line: the slots' processes append to the
          # same file.
          File.open(File.join(OUT.to_s, "batch", "files.jsonl"), "a") { |f| f.write("#{Json.dump(line)}\n") }
        end
      end

      # The driver's process ran the tests itself: the loader never asked
      # for a file of the batch (a runner vci does not know). Every file
      # runs again on its own.
      def undriven!
        return unless OUT
        VciCollector.quiet { Dir.mkdir(File.join(OUT, "batch")) unless Real.directory?(File.join(OUT, "batch")) }
        why = "the test runner did not load the batch's files through its own loader (Rails' Runner.load_tests, " \
              "RSpec's load_spec_files)"
        BATCH_IDS.uniq.each { |f| status(id: f, why: why) }
        status(done: true)
        Probe.write_boot_probe! if BOOT_PROBE_FILE && !BOOT_PROBE_FILE.empty? && Probe.boot_captured?
      end

      # --- the boot -----------------------------------------------------------

      # What the first statement of file `id` requires ([kind, name]), or
      # nil (comments, blank lines and magic comments before it).
      def boot_of(id)
        abs = VciCollector.quiet { Real.expand_path(id, VciCollector.root) }
        text = VciCollector.quiet { Real.binread(abs) }.dup.force_encoding(Encoding::UTF_8).scrub
        in_doc = false
        text.each_line do |raw|
          line = raw.strip
          if in_doc
            in_doc = false if raw.start_with?("=end")
            next
          end
          if raw.start_with?("=begin")
            in_doc = true
            next
          end
          next if line.empty? || line.start_with?("#")
          LEADING.each do |re, kind|
            m = re.match(line) or next
            return [:require, m[2]] if kind == :require
            dir = VciCollector.quiet { Real.dirname(VciCollector.real_of(abs)) }
            return [:path, VciCollector.quiet { Real.expand_path(m[2], dir) }] if kind == :relative
            base = m[3] == "__FILE__" ? abs : VciCollector.quiet { Real.dirname(abs) }
            base = VciCollector.quiet { Real.dirname(VciCollector.real_of(abs)) } if m[3] == "__dir__"
            return [:path, VciCollector.quiet { Real.expand_path(m[2], base) }]
          end
          return nil
        end
        nil
      rescue StandardError
        nil
      end

      # In a group's process after its boot (PRELOAD "routes", 2.11.0): draw
      # the application's routes and build their router's tables, which a
      # Rails application that does not eager-load leaves to the first
      # request or URL helper of each process: on vex-api a third of the
      # files' processes did it on their own, 0.3 s each, a fifth of the
      # batch. Everything the draw reads or loads (config/routes.rb, the
      # files it loads, the classes it autoloads: a route's constraint) is
      # recorded here, before any file's process forks, so it is an input
      # of every file of the group, as the boot is: a superset of what each
      # file's own draw would have recorded. What a file's process then
      # loads, reads or looks up is recorded as before. vci asks for it with
      # rails_inputs = "loose" (the default), which leaves the routes files
      # out of every file's inputs anyway; with "strict" the routes would
      # become an input of every file, so vci does not ask.
      #
      # Returns nil, or why the group's files run on their own: a draw that
      # raises would raise in the files' processes too, and what it left
      # half done must not be what they start from.
      def preload_routes!
        return nil unless PRELOAD.include?("routes")
        return nil unless defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application
        app = ::Rails.application
        return nil unless app.respond_to?(:routes_reloader)
        rr = app.routes_reloader
        return nil unless rr.respond_to?(:execute_unless_loaded) && rr.respond_to?(:route_sets)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        before = VciCollector.records.size
        rr.execute_unless_loaded
        # A RouteSet's eager_load! (what eager_load = true does after the
        # draw) builds the router's recognition tables from the routes
        # drawn: no file is read, no constant is looked up.
        rr.route_sets.each { |rs| rs.eager_load! if rs.respond_to?(:eager_load!) }
        repo = VciCollector.repo
        added = VciCollector.records.keys.drop(before).count { |(_, abs)| abs.is_a?(String) && VciCollector.inside?(abs, repo) }
        status(preload: { what: "routes", ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round,
                          records: VciCollector.records.size - before, repo: added })
        nil
      rescue ScriptError, StandardError, SystemExit => e
        "drawing the application's routes in the batch's boot failed (#{e.class}: " \
          "#{e.message.to_s.lines.first.to_s.strip}): it runs on its own"
      end

      # Run a boot as the file's first statement does (recorded as anything
      # else the process loads). A boot may be another test file of the
      # batch (`require_relative "queue_result_reuse_test"`, vex-api's
      # ci/batch_queue_result_reuse_test.rb): it loads as the first
      # statement loads it in a one-file run (its tests with it), and is not
      # the runner's request for a file of the batch, which the boot runs
      # inside of (gate: before this, the group's process drove the whole
      # batch again from there).
      def preload(boot)
        @preloading = true
        require boot[1]
      ensure
        @preloading = false
      end

      # --- the output its files share ---------------------------------------

      # The shared output this process's files' processes refer to (see
      # share!), or nil: {name:, sha256:, index: {line => its index}}.
      attr_reader :shared

      # In a group's or slot's process, before it forks its files'
      # processes: everything recorded so far is in each of them, and most
      # of what each writes at exit is the same (on vex-api ~14,000 lines a
      # file, 2 to 4 s of classifying them, checking the gems' files against
      # their archives and writing them). A child process writes those lines
      # once (`write`), as Output.lines_of makes them in a process that ends
      # now (`shared: true`), to $VCI_OUT/batch/shared-<pid>.jsonl, and gives
      # this process back how it classified each path and what it found in
      # the gems' archives (inherited by every file's process, so its own
      # output costs only what it observed itself) and the lines (this
      # process keeps their index, see split). The child does all of it:
      # what Output and GemVerify load or remember (the zone data source,
      # Active Record's database tasks, rubygems/package) must not be in
      # the processes of the files, whose own runs load it themselves, or
      # not.
      #
      # Sound by construction: the shared lines hold only what this process
      # recorded before any file's process forked from it, which every one
      # of them inherits; each file's process still makes all of its lines
      # at exit and writes those that are not shared, and the shared lines
      # that are not its own (split), so the two together are its lines
      # whatever happened after the fork. Anything that fails here leaves
      # each file's process writing all of its output.
      def share!(write:)
        @shared = nil
        @base = nil
        @pending_share = nil
        return unless SHARED_OUTPUT && OUT
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        name = "shared-#{Process.pid}.jsonl"
        r, w = VciCollector.quiet { IO.pipe }
        disconnect
        # What the shared lines are made from, as the child below has it.
        if write && OWN_OUTPUT
          VciCollector.start_delta!(@loader_checks)
          dl = snapshot_dl
        else
          dl = nil
        end
        pid = fork_own
        if pid.nil?
          code = 1
          begin
            ::GC.disable
            r.close
            w.binmode
            w.write(Marshal.dump(VciCollector.quiet { shared_output(write ? name : nil) }))
            w.close
            code = 0
          rescue Exception => e # rubocop:disable Lint/RescueException
            $stderr.puts "vci_collector: batch: the files' shared output: #{e.class}: #{e.message}"
          ensure
            Process.exit!(code)
          end
        end
        w.close
        r.binmode
        blob = r.read
        r.close
        _, st = Process.wait2(pid)
        raise "its process ended (#{st.signaled? ? "signal #{st.termsig}" : "exit #{st.exitstatus}"})" unless st.success?
        data = Marshal.load(blob) # rubocop:disable Security/MarshalLoad
        return :boot_probe_failed if data[:boot_probe_failed]
        apply_share_data(data, name: name, dl: dl, write: write, started: started)
      rescue StandardError => e
        @shared = nil
        @base = nil
        $stderr.puts "vci_collector: batch: the lines its files share were not written once (#{e.class}: " \
                     "#{e.message}); each file's process writes all of its output"
      end

      # Snapshot `lstat` and `dir_children` for directories touched by in-repo
      # `:probe` records before any test file forks, without loading
      # `:output_core`. Passed into Phase 2 `prepare_fold_probes` so concurrent
      # File #1 writes cannot perturb boot-time probe folding.
      def snapshot_probe_fs(repo)
        return nil unless repo && !repo.empty?
        lstats = {}
        dir_children = {}
        vc = VciCollector
        repo_prefix = repo.end_with?("/") ? repo : "#{repo}/"
        lstat_of = lambda do |p|
          lstats.fetch(p) do
            lstats[p] = begin
              Real.lstat(p)
            rescue SystemCallError
              nil
            end
          end
        end
        can_reuse_lp = vc.written.empty?
        snap_dir = lambda do |d|
          return if dir_children.key?(d)
          cur = d
          chain = []
          while cur == repo || cur.start_with?(repo_prefix)
            break if dir_children.key?(cur)
            chain << cur
            break if cur == repo
            slash = cur.rindex("/")
            break unless slash
            cur = slash.zero? ? "/" : cur[0, slash]
          end
          chain.reverse_each do |dir|
            st = lstat_of.call(dir)
            if !st&.directory?
              dir_children[dir] = :not_dir
              break
            end
            if can_reuse_lp && !st.symlink? && (cached = vc.cached_lp_children(dir))
              dir_children[dir] = cached
              next
            end
            dir_children[dir] = begin
              exact = {}
              folded = {}
              Real.dir_children(dir).each do |name|
                exact[name] = true
                folded[name.downcase] = true
              end
              [exact, folded]
            rescue SystemCallError
              :fallback
            end
          end
        end
        vc.records.each_key do |kind, abs|
          next unless kind == :probe
          next unless abs != repo && abs.start_with?(repo_prefix)
          if !abs.ascii_only? || abs.end_with?("/") || abs.include?("//") ||
             (abs.include?("/.") && (abs.include?("/./") || abs.include?("/../") || abs.end_with?("/.", "/..")))
            lstat_of.call(abs)
            cur = Real.dirname(abs)
            while cur == repo || cur.start_with?(repo_prefix)
              st = lstat_of.call(cur)
              break if st
              parent = Real.dirname(cur)
              break if parent == cur
              cur = parent
            end
            next
          end
          slash = abs.rindex("/")
          next unless slash
          dir = slash.zero? ? "/" : abs.byteslice(0, slash)
          snap_dir.call(dir)
          ent = dir_children[dir]
          if ent.is_a?(Array)
            base = abs.byteslice(slash + 1, abs.bytesize - slash - 1)
            unless ent[0].key?(base)
              base_down = VciCollector::ASCII_UPPER_RE.match?(base) ? base.downcase : base
              lstat_of.call(abs) if ent[1].key?(base_down)
            end
          end
        end
        [lstats, dir_children]
      rescue StandardError
        nil
      end

      # Overlap boot/slot shared-output classification, `GemVerify.check`, and
      # writing `shared-<pid>.jsonl` with File #1 (single-slot or per-slot) or
      # slot setup (`write: false` in `run_slots`).
      # Phase 1 only checks boot-probe parity (fast fail-fast on mismatch) and
      # snapshots in-repo `:probe` directories (~0.3-3 ms, zero `:output_core`
      # lazy load), then immediately signals `"K"` so File #1 / slots fork
      # without waiting for shared-output serialization. Phase 2 runs
      # concurrently and signals completion by closing its done pipes after
      # atomically renaming `share-data-<pid>.bin`.
      def share_async!(write: true, check_boot_probe: true)
        @shared = nil
        @base = nil
        @pending_share = nil
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        name = write ? "shared-#{Process.pid}.jsonl" : nil
        data_path = File.join(OUT, "batch", "share-data-#{Process.pid}.bin")
        if write && OWN_OUTPUT
          VciCollector.start_delta!(@loader_checks)
          dl = snapshot_dl
        else
          dl = nil
        end
        need_boot_probe = check_boot_probe && BOOT_PROBE_FILE && !BOOT_PROBE_FILE.empty? &&
                          !VciCollector.quiet { Real.file?(BOOT_PROBE_FILE) } && Probe.boot_captured?
        # When no fail-fast boot-probe parity check is pending, snapshot the
        # repo probe filesystem once in the parent before forking so `share_pid`
        # inherits `pre_fs` via CoW and the parent forks File #1 immediately
        # without a synchronous pipe round-trip.
        pre_fs = need_boot_probe ? nil : VciCollector.quiet { snapshot_probe_fs(VciCollector.repo) }
        go_r, go_w = need_boot_probe ? VciCollector.quiet { IO.pipe } : [nil, nil]
        p_done_r, p_done_w = VciCollector.quiet { IO.pipe }
        f_done_r, f_done_w = VciCollector.quiet { IO.pipe }
        disconnect
        pid = fork_own
        if pid.nil?
          code = 1
          deferred_boot_probe = false
          begin
            ::GC.disable
            go_r&.close
            p_done_r.close
            f_done_r.close
            if need_boot_probe
              unless VciCollector.quiet { Probe.check_boot_probe_fast! }
                go_w.write("F")
                go_w.close
                code = 0
                Process.exit!(code)
              end
              # Phase 1 already confirmed light-probe parity and empty taints;
              # when no native FFI libs were opened during boot, write_boot_probe!
              # cannot fail parity and can run after unblocking File #1 & Parent.
              deferred_boot_probe = Probe.boot_probe_natives_empty?
              pre_fs = VciCollector.quiet { snapshot_probe_fs(VciCollector.repo) }
              go_w.write("K")
              go_w.close
            end
            data = VciCollector.quiet do
              shared_output(name, pre_fs: pre_fs, write_boot_probe: need_boot_probe && !deferred_boot_probe)
            end
            if data[:boot_probe_failed]
              code = 1
            else
              data[:share_ms] = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round
              VciCollector.quiet do
                File.binwrite("#{data_path}.tmp", Marshal.dump(data))
                File.rename("#{data_path}.tmp", data_path)
              end
              p_done_w.close unless p_done_w.closed?
              f_done_w.close unless f_done_w.closed?
              VciCollector.quiet { Probe.write_boot_probe! } if deferred_boot_probe
              FastBundle.flush_pending_write! if FastBundle.pending_write?
              code = 0
            end
          rescue Exception => e # rubocop:disable Lint/RescueException
            $stderr.puts "vci_collector: batch: the files' shared output: #{e.class}: #{e.message}"
          ensure
            go_w.close if go_w && !go_w.closed?
            p_done_w.close unless p_done_w.closed?
            f_done_w.close unless f_done_w.closed?
            Process.exit!(code)
          end
        end
        pre_fs = nil
        p_done_w.close
        f_done_w.close
        if go_r
          go_w.close
          sig = VciCollector.quiet { go_r.read(1) }
          go_r.close
          if sig == "F"
            p_done_r.close
            f_done_r.close
            Process.wait2(pid)
            return :boot_probe_failed
          end
          unless sig == "K"
            p_done_r.close
            f_done_r.close
            _, st = Process.wait2(pid)
            raise "its process ended (#{st.signaled? ? "signal #{st.termsig}" : "exit #{st.exitstatus}"})"
          end
        end
        FastBundle.clear_pending_write!
        { pid: pid, p_done_r: p_done_r, f_done_r: f_done_r, data_path: data_path,
          name: name, dl: dl, started: started, write: write }
      rescue StandardError => e
        @shared = nil
        @base = nil
        $stderr.puts "vci_collector: batch: the lines its files share were not written once (#{e.class}: " \
                     "#{e.message}); each file's process writes all of its output"
        nil
      end

      # Parent side of `share_async!`: warm `Output` in parallel with `share_pid`
      # and File #1, then load `@base` as soon as `share-data.bin` is published
      # so Files #2..N fork without waiting on post-publish boot-probe /
      # FastBundle disk flushes. Returns `share_pid` when still running so the
      # caller reaps it before batch exit (ensuring `BOOT_PROBE_FILE` is written).
      def finish_share_async(pending, warmed: false)
        VciCollector.quiet { Output.warm! } unless warmed
        VciCollector.quiet { pending[:p_done_r].read }
        pending[:p_done_r].close
        apply_t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        unless VciCollector.quiet { Real.file?(pending[:data_path]) }
          _, st = Process.wait2(pending[:pid])
          raise "its process ended (#{st.signaled? ? "signal #{st.termsig}" : "exit #{st.exitstatus}"})"
        end
        blob = VciCollector.quiet { File.binread(pending[:data_path]) }
        data = Marshal.load(blob) # rubocop:disable Security/MarshalLoad
        apply_share_data(data, name: pending[:name], dl: pending[:dl], write: pending[:write],
                         started: pending[:started], apply_t0: apply_t0, warm: false)
        pending[:pid]
      rescue StandardError => e
        @shared = nil
        @base = nil
        $stderr.puts "vci_collector: batch: the lines its files share were not written once (#{e.class}: " \
                     "#{e.message}); each file's process writes all of its output"
        VciCollector.quiet { Process.wait2(pending[:pid]) rescue nil } if pending
        nil
      end

      # Slot side of `run_slots`'s boot `share_async!(write: false)`: wait for
      # `boot_share_pid` to finish writing its classification + GemVerify data,
      # then learn it before the slot forks its own shared output or File #1.
      def await_boot_share!(boot_share)
        return unless boot_share
        VciCollector.quiet do
          boot_share[:f_done_r].read
          boot_share[:f_done_r].close
          return unless Real.file?(boot_share[:data_path])
          data = Marshal.load(File.binread(boot_share[:data_path])) # rubocop:disable Security/MarshalLoad
          apply_share_data(data, name: nil, dl: nil, write: false, warm: false)
        end
      rescue StandardError
        nil
      end

      # File #1 side of `share_async!`: wait for `share_pid` to finish writing
      # `shared-<pid>.jsonl` and `share-data-<pid>.bin` before emitting records.
      def await_share!
        pending = @pending_share
        return unless pending
        @pending_share = nil
        VciCollector.quiet do
          pending[:done_r].read
          pending[:done_r].close
          return unless Real.file?(pending[:data_path])
          data = Marshal.load(File.binread(pending[:data_path])) # rubocop:disable Security/MarshalLoad
          apply_share_data(data, name: pending[:name], dl: pending[:dl], write: true, warm: false)
        end
      rescue StandardError => e
        @shared = nil
        @base = nil
        $stderr.puts "vci_collector: batch: #{e.class}: #{e.message}; the file's process writes all of its output"
      end

      def apply_share_data(data, name:, dl:, write:, started: nil, apply_t0: nil, warm: true)
        Output.learn(data[:classified])
        Output.learn_ignored(data[:ignored])
        Output.learn_ignore_rules(data[:ignore_rules])
        DB.learn_schema_files(data[:schema_files])
        GemVerify.learn(data[:gems])
        GemVerify.learn_archives(data[:archive_shas])
        GemVerify.learn_preverified(data[:preverified])
        VciCollector.quiet { Output.warm! } if warm
        return unless write
        if data[:base_index] && dl && data[:extra].is_a?(Hash)
          @base = Output.hydrate_base(name, data[:sha256], data[:base_index], data[:extra], dl)
          line_count = data[:base_index][:line_count]
        else
          index = {}
          data[:lines].each_with_index { |l, i| index[l] = i }
          @shared = { name: name, sha256: data[:sha256], index: index, size: data[:lines].size }
          line_count = index.size
        end
        if started
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          ms = if data[:share_ms] && apply_t0
                 data[:share_ms] + ((now - apply_t0) * 1000).round
               else
                 ((now - started) * 1000).round
               end
          output_line(shared: name, lines: line_count, ms: ms)
        end
      end

      # In share!'s child: the shared lines (written to `name` in
      # $VCI_OUT/batch, if given), with what the child learnt making them.
      # The runner's checks of the batch's files (loader_check) are left
      # out: each file's process keeps its own file's only.
      def shared_output(name, on_ready: nil, pre_fs: nil, write_boot_probe: true)
        vc = VciCollector
        (@loader_checks || {}).each_key { |k| vc.delete_record(k) }
        sf = DB.schema_files_if_loaded
        (sf || []).each { |f| vc.schema_input(f) }
        if write_boot_probe && BOOT_PROBE_FILE && !BOOT_PROBE_FILE.empty? &&
           Probe.boot_captured? && !Probe.write_boot_probe!
          return { boot_probe_failed: true }
        end
        lines = Output.lines_of(0, shared: true, on_ready: on_ready, pre_fs: pre_fs)
        send_classified = name.nil? || !OWN_OUTPUT
        out = {
          classified: send_classified ? Output.classified : nil,
          gems: GemVerify.done_for_children,
          archive_shas: GemVerify.archive_sha256s,
          preverified: GemVerify.preverified_for_children(exclude_known: true),
          ignored: Output.ignore_memo_for_children,
          ignore_rules: Output.ignore_rules_for_children,
          schema_files: sf
        }
        return out unless name
        path = File.join(OUT, "batch", name)
        sha256, base_index = Output.write_shared_jsonl(path, lines, build_index: OWN_OUTPUT)
        if OWN_OUTPUT
          out.merge(sha256: sha256, base_index: base_index, extra: Output.shared_extra)
        else
          out.merge(lines: lines, sha256: sha256)
        end
      end

      # In a file's process whose boot or slot wrote the shared lines with
      # what it takes to add to them (share!): that, for Output.lines_of's
      # `base`; else nil (the process makes all of its lines and splits them,
      # split).
      def base
        @target ? @base : nil
      end

      # Native extensions already loaded when `share!` forked (`lines_of`
      # records newly loaded native extensions from `$LOADED_FEATURES`).
      def snapshot_dl
        dl = {}
        lf = $LOADED_FEATURES
        lf.each { |f| dl[f] = true if f.is_a?(String) && DLEXTS.any? { |x| f.end_with?(x) } }
        { map: dl, size: lf.size, first: lf.first, last: lf.last }
      end

      # What the shared lines are made from (share!, before its child
      # forks): every record but the runner's checks of the batch's files
      # (shared_output leaves them out), each by sig; and the native
      # extensions loaded (lines_of records them from $LOADED_FEATURES).
      def snapshot
        checks = @loader_checks || {}
        snap = {}
        VciCollector.records.each { |k, v| snap[k] = sig(v) unless checks.key?(k) }
        [snap, snapshot_dl]
      end

      # What a record's value says, for telling whether it changed since a
      # snapshot: the value, or for a list of who made a check (walked:
      # [:realpath, [...]], which only grows) its kind and length.
      def sig(v)
        v.is_a?(Array) ? v.map { |x| x.is_a?(Array) ? x.size : x } : v
      end

      # A file's process at exit, its output's `lines` (Output.lines_of):
      # when its boot or slot wrote the shared lines, the lines to write
      # instead: meta, {kind: "shared", base: <its name>, sha256: <of its
      # content>, drop: [the indexes of its lines that are not this file's]},
      # then every line of `lines` that is not one of the shared lines (a
      # line twice: once more). vci reads the shared lines but those
      # dropped, and these (read_batch). nil: write `lines` as they are.
      def split(lines)
        sh = @shared
        return nil unless sh && @target
        index = sh[:index]
        used = Array.new(sh[:size], false)
        own = []
        lines.each do |l|
          i = index[l]
          if i.nil? || used[i]
            own << l
          else
            used[i] = true
          end
        end
        meta = own.shift
        raise "no meta line first" unless meta.is_a?(Hash) && meta[:kind] == "meta"
        drop = []
        used.each_with_index { |u, i| drop << i unless u }
        [meta, { kind: "shared", base: sh[:name], sha256: sh[:sha256], drop: drop }, *own]
      rescue StandardError => e
        $stderr.puts "vci_collector: batch: #{e.class}: #{e.message}; the file's process writes all of its output"
        nil
      end

      # A file's process wrote its output: how long that took (from the
      # start of Output.write!), and how much of it was its own.
      def wrote_output(lines, split, started, parts = nil)
        return unless on? && @target
        line = { file: @target, ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round,
                 lines: lines }
        line.merge!(parts) if parts
        if split
          line[:own] = split.size - 2
          line[:drop] = split[1][:drop].size
        end
        output_line(line)
      end

      # A line of $VCI_OUT/batch/output.jsonl (timings of the files'
      # output; read by vci for its log only).
      def output_line(line)
        VciCollector.quiet do
          File.open(File.join(OUT.to_s, "batch", "output.jsonl"), "a") { |f| f.write("#{Json.dump(line)}\n") }
        end
      rescue StandardError
        nil
      end

      # --- vci's temp dir -----------------------------------------------------

      # Everything under vci's temp dir (or `dir` in it): path => [type,
      # size, mtime].
      def tmp_entries(dir = TMP)
        out = {}
        return out if dir.nil? || dir.empty?
        VciCollector.quiet do
          walk = lambda do |d|
            (Real.dir_children(d) rescue []).each do |c|
              p = Real.join(d, c)
              st = (Real.lstat(p) rescue nil) or next
              out[p] = [st.ftype, st.size, st.mtime.to_r]
              walk.call(p) if st.directory?
            end
          end
          walk.call(dir)
        end
        out
      end

      # Remove what a file's process added to vci's temp dir (a fresh temp
      # dir per process, as one-file runs get). Returns the files it found
      # there before and changed or removed (the next file's process would
      # see that).
      def tmp_cleanup(before, dir = TMP)
        after = tmp_entries(dir)
        VciCollector.quiet do
          (after.keys - before.keys).sort_by { |p| -p.length }.each do |p|
            after[p][0] == "directory" ? (Dir.rmdir(p) rescue nil) : (File.unlink(p) rescue nil)
          end
        end
        before.filter_map do |p, (type, size, mtime)|
          next if type == "directory"
          a = after[p]
          p if a.nil? || a != [type, size, mtime]
        end
      end
    end
  end
end

# === VCI_LAZY: batch_slots ===
module VciCollector
  module Batch
    module SlotExecutor
      def start(*args, **kw, &blk)
        @vci_own_start = true
        super if defined?(super)
      ensure
        @vci_own_start = false
      end

      def should_parallelize?
        return super if @vci_own_start && defined?(super)
        true
      end
    end

    # Records what ActiveSupport::TestCase.parallelize was asked for
    # (Batch.install_parallelize).
    module Zygote
      GEM_SHARE = 0.1
      APP_SHARE = 0.9
      # Seconds a zygote's preload may take.
      WAIT = 60
      HINTS = ENV["VCI_RAILS_ZYGOTE_HINTS"].to_s.dup.freeze
      SAMPLES = ENV["VCI_RAILS_ZYGOTE_SAMPLES"].to_s.dup.freeze

      module_function

      def on?
        !ZYGOTE.nil? && !OUT.nil? && Batch.on?
      end

      # Files each slot must still have to run after the samples for a
      # zygote to form: its preload and its own garbage collection cost 0.7
      # to 1.7 s a slot on vex-api, which about 6 files a slot did not repay
      # (100 files over 12 slots used 4% more CPU than no zygote) and 13 to
      # 16 repaid with nothing to spare (200 files: the same CPU).
      FILES_PER_SLOT = 20

      # How many files' loads a zygote is planned from: twice the slots, at
      # least 16 (VCI_RAILS_ZYGOTE_SAMPLES: that many, a diagnostic switch),
      # in a batch that leaves each slot FILES_PER_SLOT files after them (a
      # smaller batch gets no zygote; with the switch, fewer than the work).
      def min_samples(work)
        asked = SAMPLES.to_i
        return (asked < work ? asked : nil) if asked.positive?
        n = [2 * SLOTS, 16].max
        work - n >= FILES_PER_SLOT * SLOTS ? n : nil
      end

      # The first `need` pieces of `work` spread over it (each the next of
      # `need` equal stretches), then the rest in order: the files sampled
      # are not all of one directory.
      def spread(work, need)
        return work if need.nil? || need >= work.size
        picks = (0...need).map { |j| (j * work.size) / need }.uniq
        taken = picks.to_h { |j| [j, true] }
        picks.map { |j| work[j] } + work.each_index.reject { |j| taken[j] }.map { |j| work[j] }
      end

      def dir
        File.join(OUT.to_s, "batch")
      end

      # In a file's process run from its bare slot, at exit: the Ruby files
      # it loaded itself (after the fork), in the order it loaded them.
      #
      # In a worker (rails_worker_files), only its first file notes: a later
      # file of the worker does not load again what an earlier one loaded,
      # so its loads would understate what a file loads on its own (and
      # with it the share of files that load an application file).
      def note!(from)
        return unless on? && Batch.target && !Batch.zygote? && !Batch.slot.nil? && from
        return if Batch.worker_later_file?
        VciCollector.quiet do
          mods = []
          VciCollector.records.each_key.with_index do |(k, p), j|
            next unless j >= from && k == :module && p.is_a?(String) && p.end_with?(".rb")
            mods << p unless p.include?("\t") || p.include?("\n")
          end
          File.open(File.join(dir, "loads-#{Batch.group_pid}-#{Batch.slot}.txt"), "a") do |f|
            f.write("#{mods.join("\t")}\n")
          end
        end
      rescue StandardError
        nil
      end

      # The samples so far ([[path, ...], ...]), or nil when there are not
      # enough yet.
      def samples(need)
        VciCollector.quiet do
          mine = "loads-#{Batch.group_pid}-"
          files = Dir.children(dir).select { |n| n.start_with?(mine) && n.end_with?(".txt") }
          texts = files.sort.map { |n| File.read(File.join(dir, n)) }
          return nil if texts.sum { |t| t.count("\n") } < need
          texts.flat_map { |t| t.split("\n").map { |l| l.split("\t") } }
        end
      rescue StandardError
        nil
      end

      # The hints of VCI_RAILS_ZYGOTE_HINTS as one sample, or nil.
      def hinted
        return nil if HINTS.empty?
        [VciCollector.quiet { File.read(HINTS).split("\n").map(&:strip).reject(&:empty?) }]
      rescue StandardError
        nil
      end

      # What to preload from `samples`: [[path, cpath or nil, :gem | :app]],
      # in the order the files first loaded them (a file loaded by a file
      # loaded before it comes after it).
      def plan(samples)
        n = samples.size
        count = Hash.new(0)
        samples.each { |s| s.uniq.each { |p| count[p] += 1 } }
        loaders = autoloaders
        test_dirs = %w[test spec].map { |d| File.join(VciCollector.root.to_s, d) }
        out = []
        count.each do |p, c|
          next unless p.is_a?(String) && p.end_with?(".rb") && p.start_with?("/")
          next if test_dirs.any? { |d| VciCollector.inside?(p, d) } || Batch.id_of(p)
          kind = VciCollector.quiet { free?(p) } ? :gem : :app
          share = kind == :gem ? GEM_SHARE : APP_SHARE
          next if kind == :app && ZYGOTE != "common"
          next unless c >= 2 || n == 1
          next unless c >= share * n
          cpath = VciCollector.quiet { cpath_of(p, loaders) }
          next if kind == :app && (cpath.nil? || !VciCollector.inside?(p, VciCollector.repo))
          out << [p, cpath, kind]
        end
        out
      end

      # A gem's file (of the bundle, under a gem root) or Ruby's own.
      def free?(p)
        return true if Gems.under_root?(p) && Gems.spec_for(p)
        lib = RbConfig::CONFIG["rubylibdir"].to_s
        !lib.empty? && VciCollector.inside?(p, lib)
      rescue StandardError
        false
      end

      def autoloaders
        return [] unless defined?(::Rails) && ::Rails.respond_to?(:autoloaders)
        ::Rails.autoloaders.to_a.select { |l| l.respond_to?(:cpath_expected_at) }
      rescue StandardError
        []
      end

      # The constant path Rails' loaders expect `p` to define, or nil (not
      # theirs).
      def cpath_of(p, loaders)
        loaders.each do |l|
          c = begin
            l.cpath_expected_at(p)
          rescue StandardError
            nil
          end
          return c if c.is_a?(String) && !c.empty?
        end
        nil
      end

      # Load each planned file as the files loaded it: a constant Rails'
      # loaders define by autoloading it, any other file by requiring it.
      # Raises what a load raises.
      def preload!(plan)
        plan.each do |p, cpath, _|
          if cpath
            Object.const_get(cpath)
          else
            require p
          end
        end
      end
    end

    @target = nil
    @own_fork = false
    @slot = nil
    @slot_tmp = nil
    @shard = nil
    @zygote = false

    class << self
      def slots_root
        TMP.nil? || TMP.empty? ? nil : File.join(TMP, "vci-slots")
      end

      # In a group's process after the boot: `w` slots run the files (returns
      # the file in that file's process; exits in the group's). The group's
      # process waits for every slot, then says why of each file no slot ran,
      # and sends every file back when something changed in vci's temp dir
      # outside the slots' own (a file the boot opened there, a cache another
      # file's process could have read: who changed it, and who saw it, is
      # unknown).
      def run_slots(files, w)
        root = slots_root
        VciCollector.quiet do
          Dir.mkdir(root) unless Real.directory?(root)
          w.times { |i| Dir.mkdir(File.join(root, i.to_s)) unless Real.directory?(File.join(root, i.to_s)) }
        end if root
        queue = File.join(OUT.to_s, "batch", "queue-#{Process.pid}")
        VciCollector.quiet { File.write(queue, w.to_s) }
        # What the slots take, in order: a file, or each shard of a file
        # vci asked to shard ([file, s, k]).
        work = files.flat_map do |f|
          k = RUNNER == "rspec" ? 0 : SHARDS[f].to_i
          k > 1 ? (0...k).map { |sh| [f, sh, k] } : [[f, nil, nil]]
        end
        work = worker_work(work)
        work = Zygote.spread(work, Zygote.min_samples(work.size)) if Zygote.on?
        # Every slot's lines say when they were written, from here (ms).
        @batch_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @group_pid = Process.pid
        status(boot_ms: ((@batch_started - VciCollector::LOADED_AT) * 1000).round)
        spawned = VciCollector.quiet { ENV["VCI_BATCH_SPAWNED_MS"] }.to_s
        if spawned.match?(/\A\d+\z/)
          status(spawn_to_slots_ms: [(Time.now.to_f * 1000).round - spawned.to_i, 0].max)
        end
        if root
          @tmp_mark = File.join(OUT.to_s, "batch", "tmp-shared-#{Process.pid}")
          @shared_dirs = VciCollector.quiet { Output.both(TMP) }
        end
        experiment_preload!
        begin
          rails_hooks(:before_fork_hooks).each(&:call)
        rescue Exception => e # rubocop:disable Lint/RescueException
          why = "Rails' before-fork hooks failed in the batch's boot (#{e.class}: " \
                "#{e.message.to_s.lines.first.to_s.strip}): it runs on its own"
          files.each { |f| status(id: f, why: why) }
          flush
          Process.exit!(0)
        end
        # What the boot recorded, classified and GemVerified once for every
        # slot in parallel with the slots' own `after_fork_hooks` setup.
        boot_share = nil
        if SHARED_OUTPUT && OUT
          boot_share = share_async!(write: false, check_boot_probe: true)
          if boot_share == :boot_probe_failed
            flush
            Process.exit!(1)
          end
        elsif share!(write: false) == :boot_probe_failed
          flush
          Process.exit!(1)
        end
        disconnect
        shared = shared_tmp_entries
        pids = []
        w.times do |i|
          pid = fork_own
          if pid.nil?
            boot_share[:p_done_r].close if boot_share
            return run_slot(i, work, queue, shared, w, boot_share)
          end
          pids << pid
        end
        if boot_share
          boot_share[:f_done_r].close
          VciCollector.quiet { boot_share[:p_done_r].read }
          boot_share[:p_done_r].close
          Process.wait2(boot_share[:pid]) rescue nil
        end
        first = 0
        died = []
        pids.each_with_index do |pid, i|
          _, st = Process.wait2(pid)
          first = st.exitstatus || 1 if first.zero? && !st.success?
          died << "slot #{i} ended (signal #{st.termsig})" if st.signaled?
        end
        if boot_share
          VciCollector.quiet { File.unlink(boot_share[:data_path]) rescue nil }
        end
        waited_at = batch_at
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        said, stopped = said_lines
        said_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round
        stopped += died
        # A change there that is gone by now (written and removed while
        # other slots ran) was seen by a slot after a file, or noted when a
        # process of a slot wrote there (slot_wrote).
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        changed = (shared_tmp_changes(shared) | tmp_marked).sort
        status(after_slots: { waited_at: waited_at, said_ms: said_ms,
                              tmp_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round })
        shards_said = shard_lines
        files.each do |f|
          k = work.count { |w| w[0] == f && w[2] }
          if !changed.empty?
            status(id: f, why: "a process of the batch changed #{changed.first(3).join(", ")} in vci's temp " \
                               "directory, outside its slot's, which any file of its group could have read: " \
                               "it runs on its own")
          elsif !said.include?(Json.str(f)[1..-2])
            how = stopped.empty? ? "every slot stopped" : stopped.uniq.first(2).join("; ")
            status(id: f, why: "no slot of the batch ran it (#{how}): it runs on its own")
          elsif k > 1 && (shards_said[Json.str(f)[1..-2]] || []).uniq.size != k
            how = stopped.empty? ? "" : " (#{stopped.uniq.first(2).join("; ")})"
            status(id: f, why: "#{k - (shards_said[Json.str(f)[1..-2]] || []).uniq.size} of its #{k} shards " \
                               "did not run#{how}: it runs on its own")
          end
        end
        flush
        Process.exit!(first)
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise if @target
        $stderr.puts "vci_collector: batch slots: #{e.class}: #{e.message}"
        Process.exit!(1)
      end

      # A slot's process: set up as a Rails parallel worker `i` is, then one
      # process per file (returns the file in that file's process; exits in
      # the slot's).
      def run_slot(i, files, queue, shared, w = 1, boot_share = nil)
        @slot = i
        if (root = slots_root)
          @slot_tmp = File.join(root, i.to_s)
          VciCollector.quiet { ENV["TMPDIR"] = @slot_tmp }
          @own_dirs = VciCollector.quiet { Output.both(@slot_tmp) }
          RSpecSupport.slot_moved!
        end
        begin
          if defined?(::ActiveSupport::TestCase) && ::ActiveSupport::TestCase.respond_to?(:parallel_worker_id=)
            ::ActiveSupport::TestCase.parallel_worker_id = i
          end
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          @slot_setup = true
          rails_hooks(:after_fork_hooks).each { |cb| cb.call(i) }
          @slot_setup = false
          status(slot: i, setup_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round,
                 at: batch_at)
          if EXPERIMENT.include?("warmup") && Process.respond_to?(:warmup)
            t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            Process.warmup
            status(slot: i, warmup_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000).round)
          end
        rescue Exception => e # rubocop:disable Lint/RescueException
          boot_share[:f_done_r].close if boot_share && !boot_share[:f_done_r].closed?
          status(slot: i, why: "slot #{i}'s setup (Rails' after-fork hooks: its database, parallelize_setup) " \
                               "failed: #{e.class}: #{e.message.to_s.lines.first.to_s.strip}")
          take(queue, files.size, back: i)
          cleanup_slot(i)
          flush
          Process.exit!(0)
        end
        parallel_executor!
        await_boot_share!(boot_share)
        pending_share = nil
        share_data_path = nil
        share_pid = nil
        est_per_slot = (files.size + [w, 1].max - 1) / [w, 1].max
        if worker_files? || files.size > w
          if !worker_files? && SHARED_OUTPUT && OWN_OUTPUT && OUT
            pending_share = share_async!(write: true, check_boot_probe: false)
          else
            share!(write: true)
            collect_garbage!(slot: i) if should_gc_for_fork?(est_per_slot)
          end
        end
        first = 0
        nxt = [i, 0]
        need = Zygote.on? ? Zygote.min_samples(files.size) : nil
        while nxt && nxt[0] < files.size
          if Zygote.on? && !@zygote && !@zygote_tried && (plan = zygote_plan(need))
            @zygote_tried = true
            z = zygote!(i, plan)
            if z.is_a?(Process::Status)
              # The zygote ran the slot's remaining files and its cleanup.
              if z.signaled?
                status(slot: i, why: "slot #{i}'s zygote ended (signal #{z.termsig})")
              end
              if share_pid
                VciCollector.quiet { Process.wait2(share_pid) rescue nil }
              end
              if share_data_path
                VciCollector.quiet { File.unlink(share_data_path) rescue nil }
              end
              flush
              Process.exit!(first.nonzero? || z.exitstatus || 1)
            end
          end
          idx, off = nxt
          f, sh, k = files[idx]
          before = tmp_entries(@slot_tmp)
          disconnect
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if f.is_a?(Array)
            # A worker: several files in one process (run_worker).
            chunk = f[off..] || []
            progress = File.join(OUT.to_s, "batch", "worker-#{i}-#{idx}-#{off}")
            pid = fork_own
            run_worker(chunk, progress, idx, off) if pid.nil?
            watch = watch_worker(pid, chunk, progress, off)
            _, st = Process.wait2(pid)
            watch&.dig(:thread)&.kill
            first = 1 if first.zero? && !st.success?
            worker_ended(st, chunk, progress, idx, off, queue, files.size, watch&.dig(:fired))
          else
            pid = fork_own
            if pid.nil?
              if pending_share
                pending_share[:p_done_r].close
                @pending_share = { done_r: pending_share[:f_done_r], data_path: pending_share[:data_path],
                                   name: pending_share[:name], dl: pending_share[:dl] }
              end
              if k
                @shard = [sh, k]
                shard_methods!
              end
              return f
            end
            if pending_share
              pending_share[:f_done_r].close
              VciCollector.quiet { Output.warm!(warm_db_tasks: false) }
              case gc_mode_for_fork(est_per_slot - 1)
              when :major
                collect_garbage!(full_mark: true, immediate_sweep: true, slot: i)
              when :major_lazy
                collect_garbage!(full_mark: true, immediate_sweep: false, slot: i)
              when :minor
                collect_garbage!(full_mark: false, immediate_sweep: true, slot: i)
              end
              share_pid = finish_share_async(pending_share, warmed: true)
              share_data_path = pending_share[:data_path]
              pending_share = nil
            end
            watch = watch_file(pid, f)
            c0 = Process.times
            _, st = Process.wait2(pid)
            c1 = Process.times
            watch&.dig(:thread)&.kill
            line = { id: f, exit: st.exitstatus, slot: i,
                     ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round, at: batch_at,
                     cpu: [((c1.cutime - c0.cutime) * 1000).round, ((c1.cstime - c0.cstime) * 1000).round] }
            line[:timed_out] = FILE_TIMEOUT if watch&.dig(:fired)
            line[:shard] = [sh, k] if k
            status(line)
            first = st.exitstatus || 1 if first.zero? && !st.success?
          end
          changed = @slot_tmp ? tmp_cleanup(before, @slot_tmp) : []
          unless changed.empty?
            status(slot: i, why: "the process of #{f} changed #{changed.first(3).join(", ")} in slot #{i}'s temp " \
                                 "directory: the slot takes no more files")
            break
          end
          seen = shared_tmp_changes(shared)
          unless seen.empty? && tmp_marked.empty?
            # The group's process sends every file back for this, even when
            # the change is gone by the time the slots end.
            seen.each { |p| mark_tmp(p) }
            status(slot: i, why: "vci's temp directory changed outside the slots' own: slot #{i} takes no more files")
            break
          end
          nxt = take(queue, files.size)
        end
        if share_pid
          VciCollector.quiet { Process.wait2(share_pid) rescue nil }
        end
        if share_data_path
          VciCollector.quiet { File.unlink(share_data_path) rescue nil }
        end
        cleanup_slot(i)
        flush
        Process.exit!(first)
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise if @target
        $stderr.puts "vci_collector: batch slot #{i}: #{e.class}: #{e.message}"
        Process.exit!(1)
      end

      # A thread that names the file `pid` runs after two minutes and stops
      # it after FILE_TIMEOUT seconds (TERM, then KILL ten seconds later);
      # `fired` says it did. Nil without a limit.
      def watch_file(pid, f)
        return nil unless FILE_TIMEOUT.positive?

        state = { fired: false }
        slot = @slot
        state[:thread] = Thread.new do
          warn_at = [120, FILE_TIMEOUT].min
          sleep warn_at
          if warn_at < FILE_TIMEOUT
            $stderr.puts "vci_collector: #{f} still running after #{warn_at}s (slot #{slot})"
            sleep FILE_TIMEOUT - warn_at
          end
          state[:fired] = true
          $stderr.puts "vci_collector: #{f} ran past #{FILE_TIMEOUT}s (VCI_RAILS_FILE_TIMEOUT) in slot #{slot}; stopping it"
          begin
            Process.kill("TERM", pid)
            sleep 10
            Process.kill("KILL", pid)
          rescue Errno::ESRCH
            nil
          end
        end
        state
      end

      # watch_file for a worker running `chunk` (from place `off`): the limit
      # is each file's, from when the file before it said its result in the
      # worker's progress file (worker_progress), so that a worker of K files
      # is stopped as soon as one of them runs past FILE_TIMEOUT, as that
      # file's own process would be. Nil without a limit.
      def watch_worker(pid, chunk, progress, off)
        return nil unless FILE_TIMEOUT.positive?

        state = { fired: false }
        slot = @slot
        state[:thread] = Thread.new do
          seen = -1
          since = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          warned = false
          loop do
            sleep 1
            size = VciCollector.quiet { Real.exist?(progress) ? Real.stat(progress).size : 0 }
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            if size != seen
              seen = size
              since = now
              warned = false
              next
            end
            done = VciCollector.quiet do
              Real.exist?(progress) ? File.read(progress).scan(/^done (\d+)$/).map { |(d)| d.to_i }.max : nil
            end
            f = chunk[(done.nil? ? off : done + 1) - off] || chunk.last
            if !warned && now - since >= [120, FILE_TIMEOUT].min && FILE_TIMEOUT > 120
              warned = true
              $stderr.puts "vci_collector: #{f} still running after 120s (slot #{slot}, in a worker)"
            end
            next if now - since < FILE_TIMEOUT

            state[:fired] = true
            $stderr.puts "vci_collector: #{f} ran past #{FILE_TIMEOUT}s (VCI_RAILS_FILE_TIMEOUT) in slot #{slot}; " \
                         "stopping its worker"
            begin
              Process.kill("TERM", pid)
              sleep 10
              Process.kill("KILL", pid)
            rescue Errno::ESRCH
              nil
            end
            break
          end
        end
        state
      end

      # --- workers (2.12.0) ---------------------------------------------------
      #
      # With WORKER_FILES = K > 1 (`rails_worker_files`, Minitest, slots), a
      # slot runs up to K files in one process, a worker, one after the
      # other, as a Rails parallel worker runs many: what one file loaded
      # (the application's classes Zeitwerk autoloads, gems required lazily)
      # is loaded once for the worker, not once per file.
      #
      # What makes it sound: a file's output is written by a process forked
      # from the worker at the end of that file's tests (finish_worker_file!),
      # so it holds everything the worker recorded from its fork to that
      # point: the boot's and slot's records, each earlier file of the worker
      # (its source: it was required) and everything those files loaded,
      # read, listed, looked up or were tainted by, then the file's own. A
      # later file's result can depend on what an earlier one left behind
      # (loaded constants, patches, memoized reads, global state); all of
      # that came from what the earlier files observed, which are the later
      # file's inputs too. The price is precision: a file runs again when
      # anything an earlier file of its worker read changes.
      #
      # Each file runs as a one-file run's Minitest.run does: Minitest.run
      # with the batch's seed and that file alone (srand again, fresh
      # reporters, Rails' plugin loads the file through its loader), its
      # tests being the boot's test classes and the classes its own load
      # defined (WorkerSuites), in Minitest's order for that list. The
      # worker stops, and gives the rest of its files back to the slots'
      # queue for a fresh worker, when that would not hold: a file whose
      # source an earlier file of the worker already loaded (its classes
      # ran with that file), a file that requires a file of the batch an
      # earlier file loaded, or that adds test methods to a test class an
      # earlier file defined. It also stops after a file that failed (whose
      # process exited non-zero): the files after it run in a fresh worker,
      # never in a process a failure went through, and vci runs the failed
      # file again on its own. A worker that ends any other way (a crash, a
      # signal) gives no result for the file it was running (it runs on its
      # own) and gives the rest back.
      #
      # Which files share a worker: the group's unsharded files, sorted by
      # test id, cut into runs of K (sharded files run as before). The files
      # before a file in its worker, in order, are in its line of
      # files.jsonl (`worker`: [its worker's first file, its place]); what
      # the plan compares is their content and everything they observed, as
      # inputs of the file.

      # Whether this process runs, or ends, a file of a worker that is not
      # the worker's first (Zygote.note!).
      def worker_later_file?
        !@worker.nil? && @worker[:place].to_i.positive?
      end

      # The slots' work with workers: sharded files' shards as before, then
      # the other files, sorted, cut into runs of WORKER_FILES ([files, nil,
      # nil]; a run of one file is that file).
      def worker_work(work)
        return work unless worker_files?
        singles = work.select { |w| w[1].nil? }.map(&:first)
        return work if singles.size < 2
        work.reject { |w| w[1].nil? } +
          singles.sort.each_slice(WORKER_FILES).map { |c| c.size == 1 ? [c[0], nil, nil] : [c, nil, nil] }
      end

      # Extends Minitest's singleton in a worker: run_all_suites runs the
      # suites a one-file run of the current file runs (worker_suites).
      module WorkerSuites
        def run_all_suites(reporter, options)
          keep = VciCollector::Batch.worker_suites
          return super if keep.nil?
          all = ::Minitest::Runnable.runnables
          saved = all.dup
          all.replace(keep)
          begin
            super
          ensure
            added = all - keep
            all.replace(saved + added)
          end
        end
      end

      # In a worker, from a slot: runs `chunk` (files from place `off` of the
      # slots' work item `idx`), writes each file's line, notes progress in
      # the file `progress` for the slot (worker_ended), and exits. Never
      # returns: each file's output is written by a process forked at its
      # end (finish_worker_file!), which leaves through the at_exit handlers.
      def run_worker(chunk, progress, idx, off)
        @worker = { boot: {}, own: {}, mismatch: nil, args: worker_args,
                    boot_features: $LOADED_FEATURES.size, file_features: $LOADED_FEATURES.size }
        ::Minitest::Runnable.runnables.each { |r| @worker[:boot][r] = true }
        ::Minitest.singleton_class.prepend(WorkerSuites) unless ::Minitest.singleton_class.include?(WorkerSuites)
        failed = false
        chunk.each_with_index do |f, j|
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          c0 = Process.times
          @worker[:file_features] = $LOADED_FEATURES.size
          if j.positive? && (loaded_by_worker?(f) || requires_worker_file?(f))
            worker_progress(progress, "back #{off + j}")
            break
          end
          @worker[:pre] = ::Minitest::Runnable.runnables.to_h { |r| [r, true] }
          @worker[:mismatch] = nil
          @worker[:place] = j
          become(f)
          arg = f.start_with?("-") ? "./#{f}" : f
          res = catch(:vci_worker) { [:ran, ::Minitest.run(@worker[:args] + [arg])] }
          if res == :mismatch
            worker_progress(progress, "back #{off + j}")
            break
          end
          code = res[1]
          pid = fork_own
          finish_worker_file!(code) if pid.nil?
          _, st = Process.wait2(pid)
          # The file's CPU: the worker's own while it ran the file, and its
          # output process's (cpu, as a file's own process has it).
          c1 = Process.times
          cpu = [((c1.utime - c0.utime + c1.cutime - c0.cutime) * 1000).round,
                 ((c1.stime - c0.stime + c1.cstime - c0.cstime) * 1000).round]
          status(id: f, exit: st.exitstatus, slot: @slot,
                 ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round, at: batch_at,
                 worker: [chunk.first, off + j], cpu: cpu)
          worker_progress(progress, "done #{off + j}")
          unless st.success?
            failed = true
            worker_progress(progress, "back #{off + j + 1}") if j + 1 < chunk.size
            break
          end
          ::Minitest::Runnable.runnables.each do |r|
            @worker[:own][r] = own_tests(r) unless @worker[:boot].key?(r) || @worker[:pre].key?(r)
          end
        end
        flush
        Process.exit!(failed ? 1 : 0)
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise if @finisher
        $stderr.puts "vci_collector: batch worker: #{e.class}: #{e.message}"
        flush
        Process.exit!(1)
      end

      # The arguments of a worker's Minitest.run besides the file: the seed
      # the batch was started with (`--seed 0`).
      def worker_args
        a = ARGV_AT_START
        i = a.index("--seed")
        return ["--seed", a[i + 1].to_s] if i && a[i + 1]
        s = a.find { |x| x.start_with?("--seed=") }
        s ? [s] : []
      end

      # A test class's own test methods (what a file that reopens it adds).
      def own_tests(r)
        r.public_instance_methods(false).grep(/\Atest/).sort
      rescue StandardError
        []
      end

      # Whether test file `id`, or a feature of the same path, was loaded by
      # an earlier file of this worker (not by the boot or the slot).
      def loaded_by_worker?(id)
        abs = VciCollector.quiet { Real.expand_path(id, VciCollector.root) }
        real = VciCollector.real_of(abs)
        lf = $LOADED_FEATURES
        (@worker[:boot_features]...[@worker[:file_features], lf.size].min).any? do |i|
          lf[i] == abs || lf[i] == real
        end
      rescue StandardError
        true
      end

      # Whether test file `id`'s source names, in a `require` or
      # `require_relative` of a string, a file of the batch (by its base
      # name) that an earlier file of this worker loaded. A require_relative
      # is not seen by the require hook (worker_required); this reads the
      # source instead, and takes any file of the batch of that name.
      def requires_worker_file?(id)
        abs = VciCollector.quiet { Real.expand_path(id, VciCollector.root) }
        src = VciCollector.quiet { Real.binread(abs) }.dup.force_encoding(Encoding::UTF_8).scrub
        src.scan(/\brequire(?:_relative)?[\s(]*["']([^"'#]+)["']/).any? do |(name)|
          base = VciCollector.quiet { Real.basename(name, ".rb") }
          next false unless names.key?(base)
          BATCH_IDS.any? do |other|
            other != id && VciCollector.quiet { Real.basename(other, ".rb") } == base && loaded_by_worker?(other)
          end
        end
      rescue StandardError
        true
      end

      # In a worker: the current file requires `id`, a file of the batch,
      # itself (not through the runner's loader). Loaded by an earlier file
      # of the worker, its tests ran there, where a one-file run of the
      # current file runs them: the worker stops (worker_suites).
      def worker_required(id)
        return if @worker.nil? || @finisher || id == @target
        @worker[:mismatch] ||= id if loaded_by_worker?(id)
      end

      # In a worker's Minitest.run: the test classes to run, as a one-file
      # run of the current file has them (the boot's, then those its load
      # defined, in the order they were defined), or nil (not a worker).
      # Throws :vci_worker, :mismatch when the worker cannot run the file as
      # a one-file run does (run_worker).
      def worker_suites
        w = @worker
        return nil if w.nil? || @finisher
        throw :vci_worker, :mismatch if w[:mismatch]
        w[:own].each { |r, tests| throw :vci_worker, :mismatch if own_tests(r) != tests }
        pre = w[:pre]
        boot = w[:boot]
        ::Minitest::Runnable.runnables.select { |r| boot.key?(r) || !pre.key?(r) }
      end

      # Append `line` to a worker's progress file (worker_ended reads it).
      def worker_progress(path, line)
        VciCollector.quiet { File.open(path, "a") { |f| f.write("#{line}\n") } }
      rescue StandardError
        nil
      end

      # In the process forked from a worker at the end of a file's tests:
      # end as that file's one-file run ends (Minitest's after_run hooks,
      # then exit with Minitest's result, through the at_exit handlers,
      # the collector's last: it writes the file's output). The worker's
      # database connections are left to it (discarded here, not closed).
      def finish_worker_file!(code)
        @finisher = true
        VciCollector.instance_variable_set(:@pid, Process.pid)
        if defined?(::ActiveRecord::Base) && ::ActiveRecord::Base.respond_to?(:connection_handler)
          h = ::ActiveRecord::Base.connection_handler
          if h.respond_to?(:connection_pool_list)
            VciCollector.quiet { h.connection_pool_list.each { |pool| pool.discard! if pool.respond_to?(:discard!) } }
          end
        end
        # Minitest's own at_exit (from the batch's first process) would run
        # them again and exit with its own (unset) result.
        ::Minitest.allow_fork = false if ::Minitest.respond_to?(:allow_fork=)
        hooks = ::Minitest.class_variable_defined?(:@@after_run) ? ::Minitest.class_variable_get(:@@after_run) : []
        hooks.reverse_each(&:call)
        exit(code || false)
      end

      # In a slot after its worker ended (`st`): what it said in its
      # progress file decides what the slots' queue gets back. A worker
      # that stopped gave back where to go on from; one that ended
      # otherwise (a crash, a signal, past its time) leaves the file it was
      # running without a result (timed out: as a one-file process; else it
      # runs on its own) and the rest goes back.
      def worker_ended(st, chunk, progress, idx, off, queue, n, fired)
        lines = VciCollector.quiet { Real.exist?(progress) ? File.read(progress).split("\n") : [] }
        done = lines.filter_map { |l| l[/\Adone (\d+)\z/, 1]&.to_i }.max
        back = lines.filter_map { |l| l[/\Aback (\d+)\z/, 1]&.to_i }.max
        full = off + chunk.size
        if back
          take(queue, n, back: [idx, back]) if back < full
          return
        end
        nxt = done.nil? ? off : done + 1
        return if nxt >= full
        f = chunk[nxt - off]
        how = st.signaled? ? "signal #{st.termsig}" : "exit #{st.exitstatus}"
        if fired
          status(id: f, exit: nil, slot: @slot, timed_out: FILE_TIMEOUT, at: batch_at)
        else
          status(id: f, why: "the worker process of slot #{@slot} that ran it ended (#{how}) before it said its " \
                             "result: it runs on its own")
        end
        take(queue, n, back: [idx, nxt + 1]) if nxt + 1 < full
      rescue StandardError => e
        $stderr.puts "vci_collector: batch slot #{@slot}: a worker's end: #{e.class}: #{e.message}"
      end

      # Milliseconds since the slots were started (`run_slots`).
      def batch_at
        ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - (@batch_started || 0)) * 1000).round
      end

      # Rails' cleanup hooks (parallelize_teardown), as a worker runs them
      # before it exits.
      def cleanup_slot(i)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        rails_hooks(:run_cleanup_hooks).each { |cb| cb.call(i) }
        status(slot: i, cleanup_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round,
               cleanup_end_at: batch_at)
      rescue Exception => e # rubocop:disable Lint/RescueException
        $stderr.puts "vci_collector: slot #{i}'s cleanup hooks (parallelize_teardown): #{e.class}: #{e.message}"
      end

      # The slots' shared queue (a file: the index of the next file, then
      # those given back): the next file's index, or nil. With `back`:
      # gives that index back instead (a slot that cannot run its first
      # file), for the next slot that asks.
      #
      # An entry is [index, offset]: a worker's files from `offset` on
      # (2.12.0: the rest of a worker that stopped, run_worker), else
      # offset 0. Given back as "index.offset".
      def take(queue, n, back: nil)
        VciCollector.quiet do
          File.open(queue, File::RDWR) do |q|
            q.flock(File::LOCK_EX)
            nxt, *given = q.read.split(",")
            nxt = nxt.nil? ? n : nxt.to_i
            i = nil
            if back
              given << (back.is_a?(Array) ? "#{back[0]}.#{back[1]}" : back.to_s)
            elsif !given.empty?
              i = given.shift
            elsif nxt < n
              i = nxt.to_s
              nxt += 1
            end
            q.rewind
            q.truncate(0)
            q.write([nxt, *given].join(","))
            q.flush
            i && i.split(".", 2).then { |a, b| [a.to_i, b.to_i] }
          end
        end
      rescue StandardError
        nil
      end

      # Minitest's executor in a slot says the run is parallel (Oaken's
      # TestSetup asks `should_parallelize?` in the first `before_setup` of a
      # process and reseeds the database unless it is: the slot seeded it
      # once, as a Rails worker does). The executor is left as it is
      # otherwise: Rails' own (`is_a?` as before; under vci's
      # PARALLEL_WORKERS=1 it forks no worker, and its own `start` still gets
      # its own answer) or Minitest's.
      def parallel_executor!
        return unless defined?(::Minitest) && ::Minitest.respond_to?(:parallel_executor)
        ex = ::Minitest.parallel_executor or return
        ex.extend(SlotExecutor)
      rescue StandardError
        nil
      end

      # In a slot's process, or a file's process forked from it: the process
      # wrote `abs` (VciCollector.wrote, .opened). In vci's temp dir outside
      # its slot's own (a path computed before the slots forked, as
      # `BOOT_TMP = Dir.tmpdir` in a helper), a process of another slot
      # running at the same time could have read it, which nothing records
      # (reads in vci's temp dir are not inputs): noted for the group's
      # process, which sends every file of the group back, even when the
      # write is undone before any snapshot of the temp dir sees it. Writes
      # vci cannot see (a C extension's) are caught only by the snapshots.
      def slot_wrote(abs)
        return if @slot.nil? || @tmp_mark.nil? || @shared_dirs.nil?
        return unless @shared_dirs.any? { |d| VciCollector.inside?(abs, d) }
        return if (@own_dirs || []).any? { |d| VciCollector.inside?(abs, d) }
        mark_tmp(abs)
      end

      # Note `path` (a change in vci's temp dir outside the slots' own) for
      # the group's process.
      def mark_tmp(path)
        return if @tmp_mark.nil? || (@marked ||= {}).key?(path)
        @marked[path] = true
        VciCollector.quiet { File.open(@tmp_mark, "a") { |f| f.write("#{path}\n") } }
      rescue StandardError
        nil
      end

      # What the slots' processes noted (mark_tmp) so far.
      def tmp_marked
        return [] if @tmp_mark.nil?
        VciCollector.quiet { Real.exist?(@tmp_mark) ? File.read(@tmp_mark).split("\n").reject(&:empty?).uniq : [] }
      rescue StandardError
        []
      end

      # Every entry of vci's temp dir outside the slots' temp dirs.
      def shared_tmp_entries
        root = slots_root
        tmp_entries.reject { |p, _| root && (p == root || p.start_with?("#{root}/")) }
      end

      # The entries of vci's temp dir outside the slots' that are not what
      # they were in `before` (a directory's mtime aside).
      def shared_tmp_changes(before)
        after = shared_tmp_entries
        (before.keys | after.keys).select do |p|
          b = before[p]
          a = after[p]
          b.nil? || a.nil? || (b[0] != "directory" && a != b)
        end.sort
      end

      # What files.jsonl says so far: the ids it has a line of (as Json.str
      # spells them, without the quotes) and the slots' {slot, why} lines.
      # A shard's test methods (Batch.shard: [s, k]): of each Minitest class,
      # the methods whose place in the sorted list, offset by a hash of the
      # class's name, is s modulo k (the k shards of a file run each method
      # once between them). In Minitest's own order.
      module ShardMethods
        def runnable_methods
          all = super
          sh = Batch.shard
          return all unless sh && all.is_a?(Array)
          s, k = sh
          off = name.to_s.each_byte.reduce(0) { |a, b| ((a * 31) + b) % 1_000_003 } % k
          keep = all.sort.each_with_index.filter_map { |m, i| m if (i + off) % k == s }
          all & keep
        end
      end

      # In a shard's process: Minitest runs only its share of the file's
      # test methods. Without Minitest::Test (nothing to filter) every shard
      # runs every method: redundant, never short.
      def shard_methods!
        return unless defined?(::Minitest::Test) && ::Minitest::Test.respond_to?(:runnable_methods)
        ::Minitest::Test.singleton_class.prepend(ShardMethods)
      end

      # The shards each sharded file's processes said they ran, by id (as in
      # the lines: JSON-escaped): {id => [s, ...]}.
      def shard_lines
        out = Hash.new { |h, k| h[k] = [] }
        VciCollector.quiet do
          File.readlines(File.join(OUT.to_s, "batch", "files.jsonl")).each do |l|
            next unless (id = l[/"id":"((?:[^"\\]|\\.)*)"/, 1]) && (sh = l[/"shard":\[(\d+),\d+\]/, 1])
            out[id] << sh.to_i
          end
        end
        out
      rescue StandardError
        {}
      end

      def said_lines
        ids = []
        stops = []
        VciCollector.quiet do
          File.readlines(File.join(OUT.to_s, "batch", "files.jsonl")).each do |l|
            if (id = l[/"id":"((?:[^"\\]|\\.)*)"/, 1])
              ids << id
            elsif l.include?("\"slot\":") && (why = l[/"why":"((?:[^"\\]|\\.)*)"/, 1])
              stops << why
            end
          end
        end
        [ids, stops]
      rescue StandardError
        [ids || [], stops || []]
      end

      def zygote_plan(need)
        s = Zygote.hinted || (need && Zygote.samples(need))
        return nil if s.nil? || s.empty?
        p = Zygote.plan(s)
        @zygote_samples = s.size
        p.empty? ? nil : p
      rescue StandardError
        nil
      end

      # In slot `i`: fork its zygote, which preloads `plan` (Zygote). In the
      # zygote: :zygote, once the preload is done and recorded (it then runs
      # the slot's remaining files). In the slot: the zygote's
      # Process::Status once it ended (it ran them), or nil when the preload
      # failed before it took any file (the slot runs them, as before).
      #
      # The zygote says its preload is done (`r`), then waits for the slot's
      # go (`go_r`) before it takes a file: a slot that gave up on it (past
      # Zygote::WAIT) kills it before it can have forked any file's process,
      # and runs the files itself.
      def zygote!(i, plan)
        begin
          r, w = VciCollector.quiet { IO.pipe }
          go_r, go_w = VciCollector.quiet { IO.pipe }
          disconnect
          pid = fork_own
        rescue StandardError => e
          $stderr.puts "vci_collector: batch slot #{i}'s zygote: #{e.class}: #{e.message}"
          return nil
        end
        if pid.nil?
          begin
            r.close
            go_w.close
            @zygote = true
            started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            before = VciCollector.records.size
            begin
              @preloading = true
              Zygote.preload!(plan)
            ensure
              @preloading = false
            end
            added = VciCollector.records.keys.drop(before)
            repo = VciCollector.repo
            in_repo = added.select do |(_, abs)|
              abs.is_a?(String) && VciCollector.inside?(abs, repo) && !VciCollector.quiet { Zygote.free?(abs) }
            end
            in_repo = in_repo.size
            load_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round
            disconnect
            share!(write: true)
            collect_garbage!
            status(slot: i, zygote: { samples: @zygote_samples, gems: plan.count { |x| x[2] == :gem },
                                      app: plan.count { |x| x[2] == :app }, records: added.size,
                                      repo: in_repo, load_ms: load_ms,
                                      ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round })
            w.write("1")
            w.close
            go = go_r.read(1)
            go_r.close
            Process.exit!(0) unless go == "1"
            return :zygote
          rescue Exception => e # rubocop:disable Lint/RescueException
            status(slot: i, zygote: { failed: "#{e.class}: #{e.message.to_s.lines.first.to_s.strip}"[0, 300] })
            flush
            Process.exit!(0)
          end
        end
        w.close
        go_r.close
        ok = VciCollector.quiet { IO.select([r], nil, nil, Zygote::WAIT) && r.read(1) == "1" }
        r.close
        if ok
          begin
            go_w.write("1")
          rescue StandardError
            ok = false
          end
        end
        go_w.close
        unless ok
          begin
            Process.kill("KILL", pid)
          rescue Errno::ESRCH
            nil
          end
          Process.wait2(pid)
          status(slot: i, zygote: { failed: "it did not finish its preload in #{Zygote::WAIT} s" }) if ok.nil?
          return nil
        end
        # From here the zygote runs the slot's files: the slot only waits.
        loop do
          _, st = Process.wait2(pid)
          return st
        rescue Errno::EINTR
          next
        end
      end

      # Close the boot's database connections before a file's process forks,
      # as Rails' `parallelize` does before it forks its workers: a forked
      # process that used them, and closed them at exit, would leave the
      # next one a dead socket ("Lost connection to MySQL server during
      # query" on vex-api). Each file's process connects anew, as its
      # one-file run connected at boot.
    end
  end
end
# === VCI_LAZY: native ===
module VciCollector
  module Native
    @libs = {}     # "native:<file name>" => real path, or nil when unresolved
    # FFI::Function objects attach_function returned => [policy, owner,
    # C name, library names]: ruby-vips keeps g_free's as a free function
    # (FFI::AutoPointer.new(ptr, GLib::G_FREE)) and calls it directly.
    @functions = {}.compare_by_identity
    FFI_OK = :__vci_ffi_variadic_ok

    class << self
      attr_reader :libs

      # A library FFI opened: recorded by the file it resolved to (hashed
      # when the records are written, so no gem is required now).
      def loaded(lib, requested)
        name = (lib.name rescue nil) || requested
        # nil: the process's own symbols (Ruby and what it links), which
        # the Ruby version identifies.
        return if name.nil?
        VciCollector.quiet do
          n = name.to_s
          real = n.start_with?("/") ? (Real.realpath(n) rescue nil) : nil
          key = "native:#{Real.basename(real || n)}"
          if real && @libs[key] && @libs[key] != real
            VciCollector.taint("native:FFI two libraries named #{Real.basename(real)} (#{@libs[key]}, #{real})")
          end
          @libs[key] = real if real || !@libs.key?(key)
        end
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:ffi-open:#{e.class}: #{e.message}")
      end

      # "sha256:<hex>" of each recorded library file ("unresolved" when FFI
      # gave no path, such as a system library in the dyld shared cache).
      def versions
        require "digest/sha2"
        @libs.to_h do |key, real|
          v = real && Real.file?(real) ? "sha256:#{Digest::SHA256.file(real).hexdigest}" : "unresolved"
          [key, v]
        end
      end

      def lib_names(mod)
        (mod.ffi_libraries.map { |l| Real.basename(l.name.to_s) } rescue [])
      end

      # The policy for functions `mod` attaches, called from `where`: Vips
      # for the modules ruby-vips defines (Vips, GLib, GObject) in its own
      # files, over libvips (or GLib and GObject); nil (every call refuses
      # the file) for everything else.
      def policy_for(mod, where)
        n = (mod.name rescue nil).to_s
        return nil unless %w[Vips GLib GObject].include?(n) || n.start_with?("Vips::")
        spec = ::Gem.loaded_specs["ruby-vips"]
        return nil unless spec&.full_gem_path
        dirs = [Real.expand_path(spec.full_gem_path)]
        dirs << (Real.realpath(dirs[0]) rescue dirs[0])
        return nil unless dirs.any? { |d| VciCollector.inside?(where, File.join(d, "lib")) }
        return nil if VciCollector.inside?(where, VciCollector.repo)
        libs = lib_names(mod)
        return nil if libs.empty?
        return nil unless libs.all? { |b| b.match?(/\A(lib)?(vips|glib-2\.0|gobject-2\.0)[.-]/) }
        Vips
      rescue StandardError
        nil
      end

      def remember(invoker, mod, cname, policy)
        return unless defined?(::FFI::Function) && invoker.is_a?(::FFI::Function)
        @functions[invoker] = [policy, ((mod.name rescue nil) || mod.inspect), cname, lib_names(mod)]
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:ffi-remember:#{cname}:#{e.class}: #{e.message}")
      end

      def function(fn)
        @functions[fn]
      end

      # Wrap the methods FFI defined for an attached function or variable
      # (on the module and its singleton class) so that a call is checked.
      # A variadic function's method calls VariadicInvoker#call (and so
      # #invoke), which is then not a direct call. The wrapper replaces
      # FFI's method in place (with its visibility) rather than being
      # prepended: FFI's method is then reachable only from inside the
      # wrapper, so `method(:f).super_method.call` (or an alias made after
      # attach_function) cannot call the C function past the check.
      def wrap(mod, mname, cname, policy, names = [mname], variadic: false)
        owner = (mod.name rescue nil) || mod.inspect
        libs = lib_names(mod)
        [mod.singleton_class, mod].each do |target|
          names.each do |n|
            vis = if target.private_method_defined?(n) then :private
                  elsif target.protected_method_defined?(n) then :protected
                  elsif target.method_defined?(n) then :public
                  end
            next unless vis
            orig = target.instance_method(n)
            target.send(:remove_method, n) if orig.owner == target
            target.send(:define_method, n) do |*a, &b|
              VciCollector::Native.called(policy, owner, cname, libs, a, variadic) { orig.bind_call(self, *a, &b) }
            end
            target.send(vis, n)
          end
        end
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:ffi-wrap:#{mname}:#{e.class}: #{e.message}")
      end

      def called(policy, owner, cname, libs, args, variadic = false)
        if !VciCollector.collect? || VciCollector.busy?
          Thread.current[FFI_OK] = variadic
          return yield
        end
        why = begin
          policy ? policy.check(cname, args) : :refuse
        rescue StandardError => e
          "vci:hook-failed:ffi-policy:#{cname}:#{e.class}: #{e.message}"
        end
        if why == :refuse
          VciCollector.taint("native:FFI call #{owner}.#{cname} (C code of #{libs.join(", ")}: vci cannot see what it reads)")
        elsif why
          VciCollector.taint(why)
        end
        Thread.current[FFI_OK] = variadic
        r = yield
        begin
          policy&.after(cname, args, r)
        rescue StandardError => e
          VciCollector.taint("vci:hook-failed:ffi-policy:#{cname}:#{e.class}: #{e.message}")
        end
        r
      ensure
        Thread.current[FFI_OK] = false
      end

      # A C function called without going through an attached method.
      def direct_call(what)
        if Thread.current[FFI_OK]
          Thread.current[FFI_OK] = false
          return
        end
        return if !VciCollector.collect? || VciCollector.busy?
        VciCollector.taint("native:FFI #{what} (a C function called directly: vci cannot see what it reads)")
      end
    end

    module OpenHook
      def open(*args, **kw, &blk)
        lib = super
        VciCollector::Native.loaded(lib, args[0])
        lib
      end
    end

    module LibraryHook
      def attach_function(*args, **kw, &blk)
        mname = args[0].to_s
        cname = args[3] && (args[1].is_a?(String) || args[1].is_a?(Symbol)) ? args[1].to_s : mname
        policy = VciCollector::Native.policy_for(self, VciCollector.quiet { VciCollector.frame })
        was = Thread.current[:__vci_ffi_attaching]
        Thread.current[:__vci_ffi_attaching] = true
        begin
          invoker = super
        ensure
          Thread.current[:__vci_ffi_attaching] = was
        end
        VciCollector::Native.wrap(self, mname, cname, policy,
                                  variadic: defined?(::FFI::VariadicInvoker) && invoker.is_a?(::FFI::VariadicInvoker))
        VciCollector::Native.remember(invoker, self, cname, policy)
        invoker
      end

      # Finding the library (FFI's search of LD_LIBRARY_PATH, its library
      # directories, ...) is not an input: the file it found is recorded.
      def ffi_lib(*args, **kw, &blk)
        VciCollector.quiet { super }
      end

      def attach_variable(*args, **kw, &blk)
        r = super
        mname = args[0].to_s
        VciCollector::Native.wrap(self, mname, "variable #{mname}", nil, [mname, "#{mname}="])
        r
      end
    end

    module FunctionHook
      # Function#attach outside attach_function (a Function made from a
      # pointer and attached by hand) is wrapped like attach_function's.
      def attach(mod, name)
        r = super
        unless Thread.current[:__vci_ffi_attaching]
          VciCollector::Native.wrap(mod, name.to_s, "#{name} (FFI::Function#attach)", nil)
        end
        r
      end

      def call(*args, &blk)
        f = VciCollector::Native.function(self)
        if f
          policy, owner, cname, libs = f
          return VciCollector::Native.called(policy, owner, cname, libs, args) { super }
        end
        VciCollector::Native.direct_call("FFI::Function#call")
        super
      end
    end

    # VariadicInvoker#invoke is the C entry point (#call, and the methods
    # VariadicInvoker#attach defines, go through it).
    module VariadicHook
      def invoke(*args, &blk)
        VciCollector::Native.direct_call("VariadicInvoker#invoke")
        super
      end
    end

    # ruby-vips over libvips. libvips reads and writes files in C, but only
    # through a few entry points whose file names the Ruby side passes: the
    # file loaders and savers, thumbnail, file sources and targets, and the
    # format sniffer. Those are recorded (a read of the file named, a write
    # of the file saved); everything else ruby-vips calls works on memory
    # (images, buffers, GObject properties). What is refused: a loader or
    # saver vci does not know reads only the file it is given (PDF, SVG,
    # ImageMagick, OpenSlide, ...), `system`, `text` (fonts), ICC profiles
    # that are files, descriptor sources and targets, a file operation built
    # anywhere but through Vips::Operation.call (where its file name is
    # seen), and any libvips function this list does not name.
    module Vips
      FMT = "(?:jpeg|png|webp|gif|tiff|heif|jp2k|jxl|rad|ppm|csv|matrix)"
      FILE_OPS = /\A#{FMT}(?:load|save)\z/
      STREAM_OPS = /\A#{FMT}(?:load_(?:buffer|source)|save_(?:buffer|target|mime))\z/
      THUMBNAIL_STREAM = %w[thumbnail_buffer thumbnail_source thumbnail_image].freeze
      ICC_OPS = %w[icc_import icc_export icc_transform profile_load].freeze
      DENY_OPS = %w[system text].freeze
      # ICC profiles compiled into libvips.
      BUILTIN_PROFILES = %w[srgb cmyk p3 none].freeze
      # Option names whose value is a file: always refused (FILE_OPTION), or
      # an ICC profile, a built-in name or a file (PROFILE_OPTION).
      FILE_OPTION = /\A(?:filename|fontfile|font)\z/
      PROFILE_OPTION = /\A(?:profile|input_profile|output_profile|import_profile|export_profile)\z/
      # libvips/GLib functions that never touch a file.
      SAFE = %w[
        g_free g_log_remove_handler g_log_set_handler g_malloc g_object_get_property g_object_ref
        g_object_set_property g_object_unref g_param_spec_get_blurb g_signal_connect_data g_type_from_name
        g_type_fundamental g_type_init g_type_name g_value_get_boolean g_value_get_double g_value_get_enum
        g_value_get_flags g_value_get_int g_value_get_object g_value_get_string g_value_get_uint64 g_value_init
        g_value_set_boolean g_value_set_double g_value_set_enum g_value_set_flags g_value_set_int
        g_value_set_object g_value_set_string g_value_set_uint64 g_value_unset
        vips_addalpha vips_argument_map vips_band_format_get_type vips_band_format_iscomplex
        vips_band_format_isfloat vips_blend_mode_get_type vips_block_untrusted_set vips_cache_drop_all
        vips_cache_get_max vips_cache_get_max_files vips_cache_get_max_mem vips_cache_print vips_cache_set_max
        vips_cache_set_max_files vips_cache_set_max_mem vips_coding_get_type vips_concurrency_get
        vips_concurrency_set vips_connection_filename vips_connection_nick vips_enum_from_nick vips_enum_nick
        vips_error_buffer vips_error_clear vips_error_freeze vips_error_thaw vips_filename_get_filename
        vips_filename_get_options vips_flags_from_nick vips_foreign_find_load_buffer
        vips_foreign_find_load_source vips_foreign_find_save vips_foreign_find_save_buffer
        vips_foreign_find_save_target vips_foreign_get_suffixes vips_image_copy_memory vips_image_get
        vips_image_get_bands vips_image_get_fields vips_image_get_gainmap vips_image_get_height
        vips_image_get_typeof vips_image_get_width vips_image_hasalpha vips_image_new_from_memory
        vips_image_new_from_memory_copy vips_image_new_matrix_from_array vips_image_remove vips_image_set
        vips_image_set_kill vips_image_set_progress vips_image_write_to_memory vips_init vips_interpolate_new
        vips_interpretation_get_type vips_leak_set vips_nickname_find vips_object_get_argument
        vips_object_get_description vips_object_print_all vips_object_unref_outputs vips_operation_block_set
        vips_operation_get_flags vips_operation_new vips_region_fetch vips_region_height vips_region_new
        vips_region_width vips_source_custom_new vips_source_new_from_memory vips_target_custom_new
        vips_target_new_to_memory vips_tracked_get_allocs vips_tracked_get_files vips_tracked_get_mem
        vips_tracked_get_mem_highwater vips_type_find vips_type_map vips_value_get_array_double
        vips_value_get_array_image vips_value_get_array_int vips_value_get_blob vips_value_get_ref_string
        vips_value_set_array_double vips_value_set_array_image vips_value_set_array_int vips_value_set_blob
        vips_value_set_ref_string vips_vector_isenabled vips_vector_set_enabled vips_version
        vips_version_string
      ].to_h { |n| [n, true] }.freeze
      PERMITS = :__vci_vips_permits

      @ops = {} # operation pointer address => nickname (vips_operation_new)

      class << self
        # :file (reads or writes the file it names: recorded), :stream
        # (buffers, sources, targets), :icc (a profile may be a file),
        # :deny, :memory.
        def classify(name)
          return :deny unless name.is_a?(String)
          return :file if FILE_OPS.match?(name) || name == "thumbnail"
          return :stream if STREAM_OPS.match?(name) || THUMBNAIL_STREAM.include?(name)
          return :icc if ICC_OPS.include?(name)
          return :deny if DENY_OPS.include?(name) || name.match?(/load|save/)
          :memory
        end

        # [nickname, built] per Vips::Operation.call in progress.
        def permits
          Thread.current[PERMITS] ||= []
        end

        # An option given as a string ("x.jpg[shrink=2]", "[Q=90,strip]"):
        # nil, or why it is refused (a file name or an ICC profile file).
        def option_string_problem(str)
          s = str.to_s.strip
          return nil if s.empty?
          s = s[1...-1] if s.start_with?("[") && s.end_with?("]")
          s.split(",").each do |pair|
            k, v = pair.split("=", 2).map(&:strip)
            next unless k
            if PROFILE_OPTION.match?(k)
              next if v && BUILTIN_PROFILES.include?(v.downcase)
              return "native:vips:option string #{str.inspect} names an ICC profile file"
            end
            if FILE_OPTION.match?(k) || k.match?(/file|font/)
              return "native:vips:option string #{str.inspect} names a file"
            end
          end
          nil
        end

        # Options that are files: nil, or why the call is refused.
        def options_problem(name, opts)
          opts.each do |k, v|
            key = k.to_s
            return "native:vips:#{name} option #{key} names a file" if FILE_OPTION.match?(key)
            next unless PROFILE_OPTION.match?(key) && !v.nil?
            unless v.is_a?(String) && BUILTIN_PROFILES.include?(v.downcase)
              return "native:vips:#{name} with the ICC profile #{v.inspect} (a file lcms reads in C)"
            end
          end
          nil
        end

        # The nickname of the operation libvips builds for `name`, which is
        # what is classified. vips_operation_new finds it with
        # vips_type_find("VipsOperation", name), comparing every
        # operation's nickname and class name without regard to case:
        # "PNGLOAD", "PngLoad", "VipsForeignLoadPngFile" and
        # "VIPSFOREIGNLOADPNGFILE" all build pngload (vips_foreign_find_load
        # answers class names). The same lookup is made here. nil when
        # libvips has no such operation, or vci could not ask: refused.
        def nickname(name)
          n = name.to_s
          @nicks ||= {}
          return @nicks[n] if @nicks.key?(n)
          @nicks[n] = VciCollector.quiet do
            t = ::Vips.type_find("VipsOperation", n)
            nick = t.to_i.zero? ? nil : ::Vips.nickname_find(t)
            nick.is_a?(String) && !nick.empty? ? nick : nil
          end
        rescue StandardError
          nil
        end

        def unresolved(name)
          "native:vips:#{name.to_s.inspect} (not an operation name vci could resolve the way libvips does)"
        end

        def addr(x)
          p = x.respond_to?(:to_ptr) ? x.to_ptr : x
          p.respond_to?(:address) ? p.address : nil
        rescue StandardError
          nil
        end

        def strip_options(name)
          s = name.to_s
          i = s.rindex("[")
          s.end_with?("]") && i ? s[0...i] : s
        end

        # nil: allowed; a String: the taint; :refuse: the generic one.
        def check(cname, args)
          case cname
          when "vips_foreign_find_load", "vips_source_new_from_file"
            # The sniffer opens the file and reads its header; a file
            # source is read later, by the loader given it.
            path = VciCollector.pathify(args[0])
            return "native:vips:#{cname} without a file name" unless path
            # libvips strips "[options]" from a name here; a file whose
            # name ends in brackets is read as given: record both.
            VciCollector.rec(:read, path)
            VciCollector.rec(:read, strip_options(path)) if strip_options(path) != path
            nil
          when "vips_target_new_to_file"
            nil
          when "vips_source_new_from_descriptor", "vips_target_new_to_descriptor"
            "native:vips:#{cname} (a file descriptor libvips reads or writes in C)"
          when "vips_object_set_from_string"
            option_string_problem(args[1].to_s)
          when "vips_cache_operation_build"
            build(args[0])
          else
            SAFE.key?(cname) ? nil : :refuse
          end
        end

        def after(cname, args, result)
          case cname
          when "vips_operation_new"
            a = addr(result)
            @ops[a] = nickname(args[0]) || :unresolved if a && a != 0
          when "vips_target_new_to_file"
            wrote(args[0])
          end
        end

        def wrote(path)
          p = VciCollector.pathify(path)
          return unless p
          abs = VciCollector.expand(p)
          return unless abs
          existed = VciCollector.quiet { Real.exist?(abs) }
          VciCollector.opened(abs, "w", nil, existed, true)
        end

        # Building (running) an operation: a file operation only through
        # Operation.call, which recorded its file.
        def build(op)
          name = @ops[addr(op)]
          return "native:vips:build of an operation vci did not see created" unless name
          case classify(name)
          when :memory, :stream then nil
          when :deny then deny(name)
          else
            # Once per call: the operation Operation.call made for the
            # arguments it recorded.
            top = permits.last
            if top && top[0] == name && !top[1]
              top[1] = true
              nil
            else
              "native:vips:#{name} built outside Vips::Operation.call (vci did not see its file arguments)"
            end
          end
        end

        def deny(name)
          "native:vips:#{name} (libvips reads files, fonts or processes there that vci does not see)"
        end

        # Vips::Operation.call(name, supplied, optional, option_string):
        # nil when allowed (its file recorded), else the taint.
        def check_call(name, supplied, optional, option_string)
          kind = classify(name)
          return deny(name) if kind == :deny
          why = option_string_problem(option_string)
          return why if why
          opts = optional.is_a?(Hash) ? optional : {}
          why = options_problem(name, opts)
          return why if why
          case kind
          when :file
            path = VciCollector.pathify(name.include?("save") ? Array(supplied)[1] : Array(supplied)[0])
            return "native:vips:#{name} without a file name" unless path
            VciCollector.rec(:read, path) unless name.include?("save")
          when :icc
            # Profiles given as required arguments (icc_transform's output
            # profile, profile_load's name): a built-in name or a file.
            given = Array(supplied).select { |v| v.is_a?(String) || v.respond_to?(:to_path) }
            bad = given.reject { |v| v.is_a?(String) && BUILTIN_PROFILES.include?(v.downcase) }
            return "native:vips:#{name} with the ICC profile #{bad.first.inspect} (a file lcms reads in C)" unless bad.empty?
          end
          nil
        end

        def after_call(name, supplied)
          wrote(Array(supplied)[1]) if classify(name) == :file && name.include?("save")
        end
      end
    end

    module VipsOperationCall
      def call(name, supplied, optional = {}, option_string = "")
        return super if !VciCollector.collect? || VciCollector.busy?
        v = VciCollector::Native::Vips
        n = v.nickname(name)
        why = n ? v.check_call(n, supplied, optional, option_string) : v.unresolved(name)
        VciCollector.taint(why) if why
        v.permits.push(why ? nil : [n, false])
        begin
          super
        ensure
          v.permits.pop
          v.after_call(n, supplied) unless why
        end
      end
    end
  end

  # OpenSSL entry points that read files in C (see install_openssl).
end
# === VCI_LAZY: openssl_hooks ===
module VciCollector
  module OpenSSLHooks
    # Certificate stores whose contents OpenSSL reads where vci cannot see
    # it => why (weak keys: identity, and a frozen store can be marked).
    @unseen = ObjectSpace::WeakMap.new

    class << self
      # Marked whatever the caller (also inside the collector's own quiet
      # blocks): what the store holds is a fact about it, not a record.
      def mark(store, why)
        @unseen[store] = why
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:openssl-store:#{e.class}: #{e.message}")
      end

      # Verifying with a store reads what it holds.
      def check(store, where)
        return if VciCollector.busy? || store.nil?
        why = @unseen[store]
        VciCollector.taint("native:openssl:#{where} with a certificate store that #{why} (OpenSSL reads those certificates in C)") if why
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:openssl-check:#{e.class}: #{e.message}")
      end

      # A file OpenSSL reads whole, by name, now.
      def read_file(path, what)
        return if VciCollector.busy?
        p = VciCollector.pathify(path)
        return VciCollector.taint("native:openssl:#{what} of #{path.class} (not a file name vci can record)") unless p
        if VciCollector.exists_quietly?(p)
          VciCollector.read_path(p)
        else
          VciCollector.rec(:probe, p)
        end
        p
      end

      # SSLContext#setup (also run by SSLSocket.new in C): ca_file is read,
      # ca_path is a directory read by certificate hash on demand.
      def context(ctx, where)
        return if VciCollector.busy? || ctx.nil?
        f = VciCollector.quiet { ctx.ca_file }
        read_file(f, "#{where} ca_file") if f
        d = VciCollector.quiet { ctx.ca_path }
        VciCollector.taint("native:openssl:#{where} with ca_path #{d.to_s.inspect} (a certificate directory OpenSSL reads by hash in C)") if d
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:openssl-context:#{e.class}: #{e.message}")
      end

      def handshake(sock, where)
        return if VciCollector.busy?
        ctx = VciCollector.quiet { sock.context }
        return if ctx.nil? || VciCollector.quiet { ctx.verify_mode.to_i }.zero?
        check(VciCollector.quiet { ctx.cert_store }, where)
      rescue StandardError => e
        VciCollector.taint("vci:hook-failed:openssl-handshake:#{e.class}: #{e.message}")
      end
    end

    module Store
      def set_default_paths(*args, **kw, &blk)
        OpenSSLHooks.mark(self, "loaded OpenSSL's default paths (the system CA certificates, SSL_CERT_FILE, SSL_CERT_DIR)")
        super
      end

      def add_path(*args, **kw, &blk)
        OpenSSLHooks.mark(self, "has a certificate directory (add_path #{args[0].to_s.inspect}, read by hash on demand)")
        super
      end

      def add_file(path, *rest, **kw, &blk)
        OpenSSLHooks.read_file(path, "X509::Store#add_file")
        super
      end

      def verify(*args, **kw, &blk)
        OpenSSLHooks.check(self, "X509::Store#verify")
        super
      end
    end

    module StoreContext
      def initialize(*args, **kw, &blk)
        OpenSSLHooks.check(args[0], "X509::StoreContext.new")
        super
      end
    end

    module SSLContext
      def setup(*args, **kw, &blk)
        OpenSSLHooks.context(self, "SSLContext#setup")
        super
      end
    end

    module SSLSocket
      def initialize(*args, **kw, &blk)
        super
        OpenSSLHooks.context(VciCollector.quiet { context }, "SSLSocket.new")
      end

      %i[connect accept connect_nonblock accept_nonblock].each do |m|
        define_method(m) do |*args, **kw, &blk|
          OpenSSLHooks.handshake(self, "SSLSocket##{m}")
          super(*args, **kw, &blk)
        end
      end
    end

    module Config
      def initialize(*args, **kw, &blk)
        if args[0] && !VciCollector.busy?
          p = OpenSSLHooks.read_file(args[0], "Config.new")
          text = p && VciCollector.quiet { File.binread(p) rescue "" }
          if text&.match?(/^\s*\.include/)
            VciCollector.taint("native:openssl:Config.new(#{p.inspect}) with .include directives (files OpenSSL reads in C)")
          end
        end
        super
      end
    end

    module Random
      def load_random_file(path, *rest, **kw, &blk)
        OpenSSLHooks.read_file(path, "Random.load_random_file")
        super
      end

      def write_random_file(path, *rest, **kw, &blk)
        p = VciCollector.busy? ? nil : VciCollector.pathify(path)
        existed = p && VciCollector.exists_quietly?(p)
        r = super
        VciCollector.opened(p, "w", nil, existed, true) if p
        r
      end
    end
  end

end
# === VCI_LAZY: db ===
module VciCollector
  module DB
    SQLITE_ATTACH = 24
    SIBLINGS = ["", "-wal", "-shm", "-journal"].freeze
    @yaml = nil
    @opened = [] # [as given, real path or nil]: SQLite files opened

    class << self
      def local_secret
        @local_secret ||= VciCollector.quiet { SecureRandom.hex(64) }
      end

      def env_name
        ENV["RAILS_ENV"] || ENV["RACK_ENV"] || "development"
      end

      # Rails' reading of config/database.yml (before DATABASE_URL is merged
      # in): kept as it is. The first reading (Rails' own, at boot) is the
      # one remembered, with the DATABASE_URL variables at that time.
      def configured(all)
        if all.is_a?(Hash) && @yaml.nil?
          @yaml = all
          @urls = VciCollector.quiet { url_env }
        end
        all
      end

      # DATABASE_URL and <NAME>_DATABASE_URL, which Active Record merges into
      # the configurations.
      def url_env
        ENV.keys.grep(/DATABASE_URL\z/).sort.to_h { |k| [k, ENV[k]] }
      end

      # The test environment's entries in config/database.yml.
      def yaml_configs
        cfg = @yaml && @yaml[env_name]
        return [] unless cfg.is_a?(Hash)
        return [cfg] if cfg.key?("adapter") || cfg.key?("database") || cfg.key?("url")
        cfg.values.select { |c| c.is_a?(Hash) }
      end

      # The test environment's database configurations as Active Record
      # resolves them (url, DATABASE_URL merged in; replicas and
      # database_tasks: false entries included), from the remembered
      # config/database.yml: what a test assigns to
      # ActiveRecord::Base.configurations later changes nothing.
      #
      # In a batch's slot, each also as Rails' parallel worker of that index
      # has it (database `<database>_<i>`: ActiveRecord::TestDatabases), the
      # slot's own database.
      def server_configs
        base = @server_configs ||= begin
          return [] unless @yaml && defined?(::ActiveRecord::DatabaseConfigurations)
          all = ::ActiveRecord::DatabaseConfigurations.new(@yaml)
          list = begin
            all.configs_for(env_name: env_name, include_hidden: true)
          rescue ArgumentError
            all.configs_for(env_name: env_name)
          end
          list.map { |c| c.configuration_hash.to_h.transform_keys(&:to_sym) }
        end
        i = Batch.slot
        return base unless i
        base + base.filter_map { |c| c.merge(database: "#{c[:database]}_#{i}") unless c[:database].to_s.empty? }
      end

      TARGET_KEYS = %i[host hostaddr port socket database service default_file default_group].freeze

      # What decides which server and database a client reaches.
      def target(h)
        h = h.to_h.transform_keys(&:to_sym)
        t = TARGET_KEYS.to_h { |k| [k, h[k].to_s] }
        t[:database] = (h[:database] || h[:dbname] || h[:db]).to_s
        t
      end

      # The target of a client's arguments (PG's in every form it accepts:
      # keywords, a hash, a connection string or URL, positional), or nil.
      def client_target(name, args, kw)
        if name == "postgresql"
          str = ::PG::Connection.parse_connect_args(*args, *(kw.empty? ? [] : [kw]))
          opts = ::PG::Connection.conninfo_parse(str).each_with_object({}) do |o, h|
            h[o[:keyword].to_sym] = o[:val] if o[:val]
          end
          return target(opts)
        end
        h = if args.empty?
              kw
            elsif args.size == 1 && args[0].is_a?(Hash) && kw.empty?
              args[0]
            end
        h && target(h)
      end

      # A configuration's target as its adapter passes it to the client
      # (TrilogyAdapter drops the host when a socket is given).
      def config_target(name, c)
        c = c.compact
        c = c.except(:host) if name == "trilogy" && !c[:socket].to_s.empty?
        target(c)
      end

      # true when a client opened with these arguments reaches one of the
      # test environment's databases; otherwise what it reaches.
      def configured_server?(name, args, kw)
        return "a server named by a DATABASE_URL the process changed" if @urls && url_env != @urls
        t = client_target(name, args, kw)
        return "a server vci cannot tell from the arguments" unless t
        return true if server_configs.any? { |c| config_target(name, c) == t }
        return true if Batch.slot_setup? && server_level?(name, t)
        where = [t[:socket], t[:host], t[:hostaddr]].reject(&:empty?).first || "localhost"
        where = "#{where}:#{t[:port]}" unless t[:port].empty?
        "#{where}/#{t[:database]}"
      end

      # A connection to a configured server without its database, as
      # Active Record's database tasks make one to create or purge a
      # database (MySQL: no database; PostgreSQL: "postgres"). Allowed only
      # while a batch's slot sets up its database (Batch.slot_setup?).
      def server_level?(name, t)
        return false unless ["", "postgres"].include?(t[:database])
        server_configs.any? { |c| config_target(name, c).merge(database: t[:database]) == t }
      end

      # A SQLite database name as SQLite opens it: [path, in_memory]. A
      # `file:` URI is parsed as SQLite parses it (an authority of "" or
      # "localhost", %HH escapes, the last `mode` parameter wins); only
      # ":memory:" (plain or as a URI's path) and mode=memory are in memory.
      # Anything else names a file ("file::memory:x" is a file named
      # ":memory:x"). The empty name is a private temporary database.
      def sqlite_name(f)
        f = f.to_s
        return [nil, true] if f.empty? || f == ":memory:"
        return [f, false] unless f.start_with?("file:")
        rest = f.delete_prefix("file:").split("#", 2).first.to_s
        path, query = rest.split("?", 2)
        path = path.to_s
        if path.start_with?("//")
          auth, slash, tail = path[2..].partition("/")
          path = auth.empty? || auth == "localhost" ? "#{slash}#{tail}" : path
        end
        path = uri_decode(path)
        mode = nil
        query.to_s.split("&").each do |kv|
          k, v = kv.split("=", 2)
          mode = uri_decode(v.to_s) if uri_decode(k.to_s) == "mode"
        end
        return [nil, true] if path == ":memory:" || mode == "memory"
        [path.empty? ? nil : path, path.empty?]
      end

      def uri_decode(s)
        s.b.gsub(/%([0-9A-Fa-f]{2})/) { Regexp.last_match(1).hex.chr }.force_encoding(Encoding::UTF_8)
      end

      # A SQLite database name as a file path, or nil (in memory, empty).
      def sqlite_path(f)
        sqlite_name(f).first
      end

      # Absolute paths of the SQLite files config/database.yml configures
      # for the test environment (relative to the application root, as
      # Active Record resolves them). An in-memory database has none.
      # In a batch's slot, each also with the slot's suffix (`<path>_<i>`,
      # the file Rails' parallel worker of that index uses).
      def sqlite_files
        root = VciCollector.root
        i = Batch.slot
        yaml_configs.flat_map do |c|
          url = c["url"].to_s
          db = if url.empty?
                 c["adapter"].to_s.start_with?("sqlite") ? c["database"] : nil
               elsif (m = url.match(/\Asqlite3?:(?:\/\/)?([^?]*)/))
                 m[1]
               end
          path = sqlite_path(db)
          next [] unless path
          abs = VciCollector.quiet { Real.expand_path(path, root) }
          i ? [abs, "#{abs}_#{i}"] : [abs]
        end.uniq
      end

      SQLITE_HEADER = "SQLite format 3\0".b.freeze

      # What about each configured file is not an input, by path (as given
      # and as real path): :all, or :meta (everything but a read of its
      # content). Only for what is a SQLite database at exit: a file that
      # starts with SQLite's header (:all), or one that is absent or empty
      # (:meta: SQLite has not written it yet). Anything else config/database.yml
      # names (a YAML file under an entry Rails never opens) is recorded like
      # any file. The -wal, -shm and -journal siblings of a database are
      # :meta, unless the sibling is a symlink (to another file).
      def exempt
        @exempt ||= VciCollector.quiet do
          out = {}
          sqlite_files.each do |f|
            real = VciCollector.real_of(f)
            state = db_state(real)
            next unless state
            out[f] = out[real] = state
            SIBLINGS.drop(1).each do |x|
              given = "#{f}#{x}"
              next if Real.symlink?(given)
              out[given] = :meta
              out[File.join(VciCollector.real_of(Real.dirname(given)), Real.basename(given))] = :meta
            end
          end
          out
        end
      end

      def db_state(real)
        return :meta unless Real.exist?(real)
        return nil unless Real.file?(real)
        return :meta if Real.stat(real).size.zero?
        Real.binread(real, SQLITE_HEADER.bytesize) == SQLITE_HEADER ? :all : nil
      rescue StandardError
        nil
      end

      # Whether a record of `kind` for `path` is exempt.
      def exempt?(kind, path)
        state = exempt[path]
        state == :all || (state == :meta && kind != :read)
      end

      # The schema files Active Record loads into the test environment's
      # databases (db/schema.rb or structure.sql, and db/cache_schema.rb and
      # the like of a multi-database app), absolute: inputs whether or not
      # this process read them. On a fresh database Rails reads none of them
      # in the process (`bin/rails db:test:prepare`, the engine's child,
      # loads them, and maintain_test_schema! only checks the first
      # database's file exists), yet a test sees the tables they define.
      def schema_files_cached?
        defined?(@cached_schema_files) && !@cached_schema_files.nil?
      end

      def learn_schema_files(files)
        @cached_schema_files = files if files.is_a?(Array)
      end

      def schema_files_if_loaded
        return @cached_schema_files if schema_files_cached?
        return nil unless defined?(::ActiveRecord::Base) && ::ActiveRecord.autoload?(:Base).nil? && @yaml
        @cached_schema_files = schema_files
      end

      def fast_schema_files_available?
        return false unless defined?(::ActiveRecord::Base) && ::ActiveRecord.autoload?(:Base).nil? && @yaml
        return false if defined?(::ActiveRecord::Tasks) &&
                        ::ActiveRecord::Tasks.autoload?(:DatabaseTasks).nil? &&
                        ::ActiveRecord::Tasks.const_defined?(:DatabaseTasks, false)
        defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application &&
          (db_paths = ::Rails.application.config.paths["db"]) && db_paths.first ? true : false
      rescue StandardError
        false
      end

      def schema_files
        return @cached_schema_files if schema_files_cached?
        return [] unless defined?(::ActiveRecord::Base) && ::ActiveRecord.autoload?(:Base).nil? && @yaml
        all = ::ActiveRecord::DatabaseConfigurations.new(@yaml)
        configs = all.configs_for(env_name: env_name)
        root = VciCollector.root
        if fast_schema_files_available? &&
           configs.all? { |c| c.respond_to?(:schema_dump) && c.respond_to?(:schema_format) }
          db_dir = ::Rails.application.config.paths["db"].first
          env_schema = ENV["SCHEMA"]
          @cached_schema_files = configs.filter_map do |c|
            f = env_schema
            unless f
              fn = c.schema_dump(c.schema_format)
              f = fn && (File.dirname(fn) == db_dir ? fn : File.join(db_dir, fn))
            end
            f && Real.expand_path(f.to_s, root)
          end.uniq
          return @cached_schema_files
        end
        require "active_record/tasks/database_tasks"
        tasks = ::ActiveRecord::Tasks::DatabaseTasks
        @cached_schema_files = configs.filter_map do |c|
          f = tasks.schema_dump_path(c)
          f && Real.expand_path(f.to_s, root)
        end.uniq
      rescue StandardError, LoadError => e
        VciCollector.taint("rails:schema-files:#{e.class}: #{e.message} (vci could not tell which schema files " \
                           "the test databases are loaded from)")
        []
      end

      def sqlite_opened(file, db)
        path = sqlite_path(file)
        if path
          abs = VciCollector.expand(path)
          @opened << [path, abs && VciCollector.real_of(abs)]
        end
        db.authorizer = proc do |action, *|
          VciCollector.taint("rails:sqlite-attach (ATTACH reads another database file in C)") if action == SQLITE_ATTACH
          0
        end
      rescue StandardError => e
        VciCollector.taint("rails:sqlite-hook:#{e.class}")
      end

      # At exit: SQLite files the process opened that are neither the test
      # environment's databases nor in vci's temp dir.
      def taints
        ok = sqlite_files.flat_map { |f| [f, VciCollector.real_of(f)] }
        tmp = TMP_ROOT && !TMP_ROOT.empty? ? Output.both(TMP_ROOT) : []
        @opened.filter_map do |given, real|
          next if real && (ok.include?(real) || tmp.any? { |d| VciCollector.inside?(real, d) })
          "rails:sqlite-file:#{real || given} (a SQLite database that is not one of the test environment's " \
            "databases in config/database.yml; SQLite reads and writes it in C, where vci cannot see it)"
        end.uniq
      end

      # The adapters of the test environment's databases (Active Record's
      # configurations: config/database.yml with DATABASE_URL merged in),
      # sorted and joined with ";": "sqlite3", "mysql2", "postgresql;sqlite3".
      # No server version: what a server holds or runs is not an input.
      # `load`: load Active Record for it (the probe, which boots the
      # application); otherwise only when the process loaded it.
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

  # Minitest: count every result.
end
# === VCI_LAZY: minitest ===
module VciCollector
  module MinitestPlugin
    def self.minitest_plugin_init(_options)
      ::Minitest.reporter << Reporter.new if ::Minitest.reporter
    end

    class Reporter
      attr_reader :count, :assertions, :failures, :errors, :skips, :no_assertions

      def initialize
        @count = 0
        @assertions = 0
        @failures = 0
        @errors = 0
        @skips = 0
        @no_assertions = 0
        @started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        VciCollector.instance_variable_set(:@minitest, self)
      end

      def duration_ms
        ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - @started) * 1000).round
      end

      def start; end
      def prerecord(_klass, _name); end

      def record(result)
        @count += 1
        @assertions += result.assertions.to_i
        if result.skipped?
          @skips += 1
        elsif result.error?
          @errors += 1
        elsif !result.passed?
          @failures += 1
        elsif result.assertions.to_i.zero?
          @no_assertions += 1
        end
      end

      def report; end

      def passed?
        true
      end
    end
  end

  # RSpec (VCI_RAILS_RUNNER=rspec). vci runs one spec file per process:
  #
  #   ruby -e 'require "bundler/setup"; require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke' \
  #     -- --options .rspec <file>
  #
  # `--options .rspec` makes RSpec read the project's .rspec and nothing
  # else: not ~/.rspec, $XDG_CONFIG_HOME/rspec/options (outside the
  # repository) or .rspec-local (usually git-ignored). SPEC_OPTS is still
  # read (an environment variable, hashed whenever present).
  #
  # Installed in every mode (`vci ci` runs files the way they were attested):
  # - the example status file (`config.example_status_persistence_file_path`,
  #   which RSpec reads at start and rewrites at exit) is a fresh file in
  #   vci's temp dir: no earlier run's state is read, nothing is written in
  #   the repository;
  # - the default seed is 0 instead of a random one, so `config.order =
  #   :random` (and `Kernel.srand config.seed`) give the same order where the
  #   file was attested and in CI; defined order stays defined, and a seed
  #   given in .rspec, SPEC_OPTS or `config.seed =` is honoured;
  # - SimpleCov writes (and merges earlier results from) a directory in vci's
  #   temp dir instead of coverage/, and SimpleCov 1.x runs no git for its
  #   history and JSON report: the branch and commit they record are nil.
  # In collect mode the reporter is hooked to count examples, and what makes
  # a run unattestable is refused (see `taints`).
end
# === VCI_LAZY: rspec ===
module VciCollector
  module RSpecSupport
    STATUS_FILE = "vci-rspec-example-statuses.txt"
    COUNTS = %i[passed failed pending errors started finished].freeze
    @counts = COUNTS.to_h { |k| [k, 0] }
    # Examples that recorded a failure (Example#display_exception=), and
    # those of them later reported as passed: the failure was cleared before
    # the example finished (a retry in an around hook, rspec-retry, a
    # prepended Example#finish) or a reporter override turned it into a pass.
    @failed_examples = {}.compare_by_identity
    @cleared = []
    @errors = []
    @declared = 0
    @options = nil

    class << self
      attr_reader :counts, :errors, :options
      attr_accessor :declared

      def rspec?
        RUNNER == "rspec"
      end

      def tmpdir
        d = (Batch.slot_tmp || TMP).to_s
        d.empty? ? "/tmp" : d
      end

      # In a batch's slot (Batch.run_slot): the example status file the boot
      # configured moves to the slot's temp dir, as the boot's own would be
      # shared by the slots' processes.
      def slot_moved!
        return unless rspec? && defined?(::RSpec) && ::RSpec.respond_to?(:configuration)
        c = ::RSpec.configuration
        was = c.example_status_persistence_file_path
        c.example_status_persistence_file_path = was if was
      rescue StandardError
        nil
      end

      def status_file
        File.join(tmpdir, STATUS_FILE)
      end

      def coverage_dir
        VciCollector.quiet do
          d = File.join(tmpdir, "vci-coverage")
          Dir.mkdir(d) unless File.directory?(d)
          d
        end
      end

      def count(k)
        @counts[k] += 1
      end

      def example_failed!(example)
        @failed_examples[example] = true
      end

      def reported_passed(example)
        return unless @failed_examples.key?(example)
        @cleared << (example.respond_to?(:location) ? example.location.to_s : example.inspect)
      rescue StandardError => e
        @cleared << e.class.name
      end

      # What RSpec recorded per example (execution_result.status) against what
      # the reporter was told: a failed or pending status the reporter heard
      # about as something else (an overridden Reporter#example_failed).
      def status_mismatch
        statuses = ::RSpec.world.all_examples.map { |e| e.execution_result.status }
        failed = statuses.count(:failed)
        pending = statuses.count(:pending)
        return nil if failed <= @counts[:failed] && pending <= @counts[:pending]
        "rspec:status-mismatch (#{failed} examples failed and #{pending} are pending per RSpec, but the reporter " \
          "was told of #{@counts[:failed]} failures and #{@counts[:pending]} pending: a reporter override)"
      rescue StandardError => e
        "rspec:status-check-failed:#{e.class}: #{e.message}"
      end

      def install
        ::RSpec::Core::ConfigurationOptions.prepend(OptionsHook)
        ::RSpec::Core::Ordering::ConfigurationManager.prepend(SeedHook)
        ::RSpec::Core::Configuration.prepend(ConfigHook)
        ::RSpec::Core::Reporter.prepend(ReporterHook)
        ::RSpec::Core::World.prepend(WorldHook)
        ::RSpec::Core::Example.prepend(ExampleHook)
        # A configuration created before the hooks were installed gets the
        # same defaults.
        if ::RSpec.instance_variable_defined?(:@configuration) && (c = ::RSpec.instance_variable_get(:@configuration))
          SeedHook.default!(c.ordering_manager)
          path = c.instance_variable_get(:@example_status_persistence_file_path)
          c.example_status_persistence_file_path = path if path
        end
        true
      end

      # SimpleCov in an RSpec process: its results (and the earlier results
      # it merges, and .last_run.json) live in vci's temp dir. Minitest
      # processes are left as they were (coverage/ is a git-ignored scratch
      # directory there).
      def install_simplecov
        return true unless rspec?
        ::SimpleCov.singleton_class.prepend(Module.new do
          def coverage_path
            VciCollector::RSpecSupport.coverage_dir
          end
        end)
        true
      end

      # SimpleCov 1.x asks git for the branch and commit when it reports
      # (`git -C <root> rev-parse ...`, a spawn): its history
      # (coverage/.history.json, SimpleCov::History.git) records both, and
      # the branch picks the baseline maximum_coverage_drop compares
      # against, so it can change the exit status; the JSON report's meta
      # (ResultHashFormatter.git_commit, also behind the HTML report)
      # records the commit. In an RSpec process the project looks like no
      # git checkout to them: no git process, branch and commit nil, the
      # same where the file was attested and in CI. Another SimpleCov that
      # runs git elsewhere, or a spawn of the test's own, still taints.
      def install_simplecov_git(target, name)
        return true unless rspec?
        sc = target.singleton_class
        private = sc.private_method_defined?(name)
        return false unless private || sc.method_defined?(name)
        sc.prepend(Module.new do
          define_method(name) { |*| nil }
          private(name) if private
        end)
        true
      end

      # `vci plan`/`vci run` listing: the files `rspec` with no file
      # arguments would run, from RSpec's own configuration (default_path,
      # pattern, exclude_pattern, as .rspec and SPEC_OPTS set them; files
      # .rspec requires are loaded, as they would be).
      def list!(args)
        unless defined?(::RSpec::Core::Configuration)
          require "bundler/setup"
          require "rspec/core"
        end
        opts = ::RSpec::Core::ConfigurationOptions.new(args)
        config = ::RSpec.configuration
        opts.configure(config)
        world = ::RSpec.world
        if world.wants_to_quit || world.non_example_failure
          $stderr.puts "vci_collector: RSpec could not load its configuration (see above)"
          exit 1
        end
        files = config.files_to_run.map { |f| File.expand_path(f) }
        out = {
          files: files, defaultPath: config.default_path.to_s, pattern: config.pattern.to_s,
          excludePattern: config.exclude_pattern.to_s
        }
        $stdout.puts "VCI-RSPEC-LIST #{Json.dump(out)}"
      end

      def filters
        fm = ::RSpec.configuration.filter_manager
        parts = []
        parts << "inclusion filter #{fm.inclusions.description}" unless fm.inclusions.empty?
        parts << "exclusion filter #{fm.exclusions.description}" unless fm.exclusions.empty?
        parts << "only_failures" if ::RSpec.configuration.only_failures?
        parts << "fail_fast" if ::RSpec.configuration.fail_fast
        parts.empty? ? "" : " (#{parts.join("; ")})"
      rescue StandardError => e
        " (#{e.class})"
      end

      def declared_now
        [@declared.to_i, (::RSpec.world.all_examples.size rescue 0)].max
      end

      # Why this RSpec run cannot be attested (collect mode).
      def taints
        out = []
        o = @options
        if o.nil?
          out << "rspec:no-configuration (RSpec never read its options)" if @counts[:started].positive?
        else
          custom = (o.send(:custom_options_file) rescue nil)
          unless custom
            out << "rspec:option-files (RSpec was not given --options .rspec, so it read ~/.rspec, $XDG_CONFIG_HOME/rspec/options or .rspec-local)"
          end
          h = o.options
          out << "rspec:invocation:#{h[:runner].class.name} (--bisect, --drb, --init, --version or --help: no example of the file ran as such)" if h[:runner]
          out << "rspec:drb (examples run in another process)" if h[:drb]
        end
        if defined?(::RSpec) && ::RSpec.respond_to?(:configuration) && @counts[:started].positive?
          cfg = ::RSpec.configuration
          out << "rspec:dry-run (examples were reported without running)" if cfg.respond_to?(:dry_run?) && cfg.dry_run?
          run = @counts[:passed] + @counts[:failed] + @counts[:pending]
          declared = declared_now
          if @counts[:errors].positive?
            # A load error or a suite hook error stops RSpec early: that is
            # why examples did not run.
            out << "rspec:error-outside-examples:#{@errors.map { |e| e.lines.first.to_s.strip }.uniq.join("; ")}"
          elsif run < declared
            out << "rspec:filtered:#{declared - run} of #{declared} examples did not run#{filters} (a focused or filtered run vouches only for what ran)"
            out << "rspec:quit-early (RSpec stopped before running every example)" if ::RSpec.world.wants_to_quit
          end
        end
        unless @cleared.empty?
          out << "rspec:failure-cleared:#{@cleared.uniq.first(5).join(", ")} (an example failed and was then reported as passed: a retry, or code that clears or swallows the failure)"
        end
        if @counts[:started].positive? && (m = status_mismatch)
          out << m
        end
        if defined?(::RSpec::Retry) || defined?(::RSpec::Rebound)
          out << "rspec:retry (rspec-retry reports an example that failed and then passed as passed)"
        end
        if defined?(::ParallelTests) || defined?(::TurboTests)
          out << "rspec:parallel-tests (parallel_tests/turbo_tests split the suite across processes; vci runs one file per process itself)"
        end
        mt = VciCollector.instance_variable_get(:@minitest)
        out << "rspec:minitest-also-ran (#{mt.count} Minitest tests ran in the RSpec process)" if mt&.count.to_i.positive?
        out
      rescue StandardError => e
        ["rspec:check-failed:#{e.class}: #{e.message}"]
      end

      def result(status)
        c = @counts
        unless c[:started].positive?
          return { kind: "result", state: "failed", tests: 0, failed: 1, skipped: 0, durationMs: 0,
                   exitStatus: status, why: "no RSpec results (not a spec file, it failed to load, or RSpec never ran)" }
        end
        run = c[:passed] + c[:failed] + c[:pending]
        declared = declared_now
        failed = c[:failed] + c[:errors]
        state = if failed.positive? || status != 0 then "failed"
                elsif run.zero? then declared.positive? ? "filtered" : "no-tests"
                elsif run < declared then "filtered"
                elsif c[:pending].positive? then "passed"
                else "passed"
                end
        { kind: "result", state: state, tests: run, failed: failed.positive? || status.zero? ? failed : 1,
          skipped: c[:pending], declared: declared, errorsOutsideExamples: c[:errors],
          durationMs: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - STARTED) * 1000).round,
          exitStatus: status }
      end
    end


    # SimpleCov's configuration files outside the repository: ~/.simplecov
    # (simplecov/load_global_config.rb) and .simplecov in the directories
    # above the project that its upward search (simplecov/defaults.rb) tries
    # after the repository. Like ~/.rspec, never read in a vci RSpec process
    # (every mode): they look absent, on both sides.
    module OptionsHook
      def initialize(*args, **kw, &blk)
        super
        VciCollector::RSpecSupport.instance_variable_set(:@options, self)
      end
    end

    module SeedHook
      def self.default!(manager)
        return unless manager
        manager.instance_variable_set(:@seed, 0) unless manager.instance_variable_get(:@seed_forced)
      end

      def initialize(*args, **kw, &blk)
        super
        SeedHook.default!(self)
      end
    end

    module ConfigHook
      def example_status_persistence_file_path=(value)
        super(value.nil? ? nil : VciCollector::RSpecSupport.status_file)
      end
    end

    module ReporterHook
      def start(*args, **kw, &blk)
        VciCollector::RSpecSupport.count(:started)
        super
      end

      def example_passed(example)
        VciCollector::RSpecSupport.count(:passed)
        VciCollector::RSpecSupport.reported_passed(example)
        super
      end

      def example_failed(example)
        VciCollector::RSpecSupport.count(:failed)
        super
      end

      def example_pending(example)
        VciCollector::RSpecSupport.count(:pending)
        super
      end

      def notify_non_example_exception(exception, context_description)
        VciCollector::RSpecSupport.count(:errors)
        VciCollector::RSpecSupport.errors << context_description.to_s
        super
      end

      def finish(*args, **kw, &blk)
        VciCollector::RSpecSupport.count(:finished)
        super
      end
    end

    # Example#set_exception and set_aggregate_failures_exception both store
    # the failure through display_exception=; for a pending example it goes
    # to execution_result.pending_exception instead (@exception stays nil).
    module ExampleHook
      def display_exception=(ex)
        super
        VciCollector::RSpecSupport.example_failed!(self) if ex && instance_variable_get(:@exception)
      end
    end

    # Every example the loaded files declare, before filtering (RSpec
    # clears its groups when every example was filtered out).
    module WorldHook
      def announce_filters(*args, **kw, &blk)
        begin
          n = all_examples.size
          VciCollector::RSpecSupport.declared = n if n > VciCollector::RSpecSupport.declared.to_i
        rescue StandardError
          nil
        end
        super
      end
    end
  end
end
# === VCI_LAZY: fast_bundle ===
module VciCollector
  module FastBundle
    MAGIC = "VCI-FAST-BUNDLE-V2\n"
    MAGIC_BIN = MAGIC.b.freeze
    FORMAT = 2
    ROOT_TOKEN = "\x00VCI_ROOT\x00".freeze
    REPO_TOKEN = "\x00VCI_REPO\x00".freeze
    RAW_ROOT_TOKEN = "\x00VCI_RAW_ROOT\x00".freeze
    RAW_REPO_TOKEN = "\x00VCI_RAW_REPO\x00".freeze
    TOKEN_PREFIX = "\x00VCI_".freeze
    TOKEN_RE = /\x00VCI_(?:ROOT|REPO|RAW_ROOT|RAW_REPO)\x00/

    ConfiguredPath = Struct.new(:use_system_gems, :base_path, :path) do
      def use_system_gems?
        !!use_system_gems
      end
    end

    class FastSpecList
      include Enumerable

      def initialize(specs_hash)
        @specs = specs_hash
      end

      def each(&blk)
        @specs.each_value(&blk)
      end

      def [](name)
        s = @specs[name.to_s]
        s ? [s] : []
      end

      def to_a
        @specs.values
      end
    end

    class FastLoad
      def initialize(specs_hash)
        @specs = FastSpecList.new(specs_hash)
      end

      attr_reader :specs
    end

    class FastSpec < ::Gem::BasicSpecification
      attr_reader :name, :full_name, :full_gem_path, :base_dir, :gems_dir,
                  :extension_dir, :loaded_from, :require_paths, :full_require_paths

      def initialize(name, ver_str, plat_str, full_name, full_gem_path, base_dir, gems_dir,
                     extension_dir, default_gem, loaded_from, require_paths, full_require_paths)
        @name = name
        @version_str = ver_str
        @platform_str = plat_str
        @full_name = full_name
        @full_gem_path = full_gem_path
        @base_dir = base_dir
        @gems_dir = gems_dir
        @extension_dir = extension_dir
        @default_gem = default_gem
        @loaded_from = loaded_from
        @require_paths = require_paths
        @full_require_paths = full_require_paths
        @activated = true
        @spec = nil
      end

      def version
        @version ||= ::Gem::Version.new(@version_str)
      end

      def platform
        @platform ||= ::Gem::Platform.new(@platform_str)
      end

      def default_gem?
        @default_gem
      end

      def activated?
        @activated
      end

      def activated=(val)
        @activated = !!val
      end

      def stubbed?
        true
      end

      def cache_file
        "#{@base_dir}/cache/#{@full_name}.gem"
      end

      def spec_file
        @loaded_from
      end

      def source
        nil
      end

      def extensions
        @extension_dir && !@extension_dir.empty? ? [@extension_dir] : []
      end

      def to_spec
        @spec ||= VciCollector.quiet do
          ::Gem::Specification.load(@loaded_from) if @loaded_from && !@loaded_from.empty?
        end
      end

      def method_missing(meth, *args, **kw, &blk)
        sp = to_spec
        return super unless sp
        sp.public_send(meth, *args, **kw, &blk)
      end

      def respond_to_missing?(meth, include_private = false)
        sp = to_spec
        sp ? sp.respond_to?(meth, include_private) : super
      end
    end

    module_function

    def active?
      @active == true
    end

    def pending_write?
      !@pending_write.nil?
    end

    def clear_pending_write!
      @pending_write = nil
    end

    # Write a deferred FastBundle snapshot with a full SHA-256 envelope once
    # tests have finished and `digest/sha2` is already loaded by `Output.write!`.
    def flush_pending_write!
      pw = @pending_write
      return unless pw
      @pending_write = nil
      path, snap = pw
      VciCollector.quiet do
        require "digest/sha2" unless defined?(::Digest::SHA256)
        body = Marshal.dump(snap)
        sha = if defined?(::OpenSSL::Digest)
                ::OpenSSL::Digest.hexdigest("SHA256", body)
              else
                ::Digest::SHA256.hexdigest(body)
              end
        payload = "#{MAGIC}#{sha}\n".b << body
        dir = Real.dirname(path)
        mkdir_p_quiet(dir)
        nonce = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        tmp = "#{path}.tmp.#{Process.pid}.#{nonce}"
        File.binwrite(tmp, payload)
        File.rename(tmp, path)
      end
    rescue StandardError
      nil
    end

    def snapshot_before
      VciCollector.quiet do
        {
          records: VciCollector.records.dup,
          reals: VciCollector.reals.keys.each_with_object({}) { |k, h| h[k] = true },
          env_keys: VciCollector.env_keys.transform_values { |v| v.keys.each_with_object({}) { |w, h| h[w] = true } },
          collapsed: VciCollector.collapsed_probes.keys.each_with_object({}) { |k, h| h[k] = true },
          load_path: $LOAD_PATH.dup,
          loaded_features: $LOADED_FEATURES.dup,
          env: ENV.to_h
        }
      end
    rescue StandardError
      nil
    end

    def encode_pairs
      pairs = []
      seen = {}
      add = lambda do |pfx, tok|
        return if pfx.nil? || pfx.empty? || seen[pfx]
        clean = pfx.end_with?("/") && pfx.bytesize > 1 ? pfx.chomp("/") : pfx
        return if clean.empty? || seen[clean]
        seen[clean] = true
        pairs << [clean, tok]
      end
      add.call(VciCollector.root, ROOT_TOKEN)
      add.call(VciCollector.repo, REPO_TOKEN)
      raw_root = ENV["VCI_ROOT"].to_s
      raw_repo = ENV["VCI_REPO"].to_s
      add.call(raw_root, RAW_ROOT_TOKEN) unless raw_root.empty?
      add.call(raw_repo, RAW_REPO_TOKEN) unless raw_repo.empty?
      pairs.sort_by { |pfx, _| -pfx.bytesize }
    end

    def decode_map
      root = VciCollector.root.to_s
      repo = VciCollector.repo.to_s
      raw_root = ENV["VCI_ROOT"].to_s
      raw_repo = ENV["VCI_REPO"].to_s
      {
        ROOT_TOKEN => root,
        REPO_TOKEN => repo,
        RAW_ROOT_TOKEN => raw_root.empty? ? root : raw_root,
        RAW_REPO_TOKEN => raw_repo.empty? ? repo : raw_repo
      }
    end

    def valid_boundary_before?(str, idx)
      return true if idx == 0
      prev = str.getbyte(idx - 1)
      return true if prev == 58 || prev == 32 || prev == 61 || prev == 34 || prev == 39 || prev == 44 || prev == 59 # : = " ' , ; space
      idx >= 2 && str.getbyte(idx - 2) == 45 && (prev == 114 || prev == 73) # -r or -I
    end

    def valid_boundary_after?(str, after_idx)
      return true if after_idx >= str.bytesize
      nxt = str.getbyte(after_idx)
      nxt == 47 || nxt == 58 || nxt == 32 || nxt == 34 || nxt == 39 || nxt == 44 || nxt == 59 # / : space " ' , ;
    end

    def relocate_encode_str(str, pairs)
      raise ArgumentError, "sentinel collision" if str.include?(TOKEN_PREFIX)
      out = str
      pairs.each do |pfx, tok|
        next unless out.include?(pfx)
        res = String.new(encoding: out.encoding)
        pos = 0
        plen = pfx.bytesize
        while (idx = out.index(pfx, pos))
          if valid_boundary_before?(out, idx) && valid_boundary_after?(out, idx + plen)
            res << out.byteslice(pos, idx - pos) << tok
            pos = idx + plen
          else
            res << out.byteslice(pos, idx - pos + 1)
            pos = idx + 1
          end
        end
        res << out.byteslice(pos, out.bytesize - pos)
        out = res
      end
      out
    end

    def relocate_encode(obj, pairs)
      case obj
      when String
        relocate_encode_str(obj, pairs)
      when Array
        obj.map { |e| relocate_encode(e, pairs) }
      when Hash
        h = {}
        obj.each { |k, v| h[relocate_encode(k, pairs)] = relocate_encode(v, pairs) }
        h
      else
        obj
      end
    end

    def relocate_decode!(obj, map)
      case obj
      when String
        return obj unless obj.include?(TOKEN_PREFIX)
        obj.gsub!(TOKEN_RE, map)
        obj
      when Array
        i = 0
        n = obj.size
        while i < n
          v = obj[i]
          if v.is_a?(String)
            v.gsub!(TOKEN_RE, map) if v.include?(TOKEN_PREFIX)
          elsif v.is_a?(Array) || v.is_a?(Hash)
            relocate_decode!(v, map)
          end
          i += 1
        end
        obj
      when Hash
        changed_keys = nil
        obj.each do |k, v|
          if v.is_a?(String)
            v.gsub!(TOKEN_RE, map) if v.include?(TOKEN_PREFIX)
          elsif v.is_a?(Array) || v.is_a?(Hash)
            relocate_decode!(v, map)
          end
          if k.is_a?(String) && k.include?(TOKEN_PREFIX)
            (changed_keys ||= []) << [k, k.gsub(TOKEN_RE, map), v]
          elsif k.is_a?(Array)
            # Hash keys like [:module, path] in records_delta are mutated in place;
            # rehash once after iteration if any element contained a token.
            had = k.any? { |e| e.is_a?(String) && e.include?(TOKEN_PREFIX) }
            if had
              relocate_decode!(k, map)
              changed_keys ||= []
            end
          end
        end
        if changed_keys
          changed_keys.each do |old_k, new_k, v|
            obj.delete(old_k)
            obj[new_k] = v
          end
          obj.rehash
        end
        obj
      else
        obj
      end
    end

    def env_string_delta(before_val, now_val)
      return nil unless before_val.is_a?(String) && !before_val.empty? && now_val.is_a?(String)
      return [:prepend, now_val[0, now_val.length - before_val.length]] if now_val.end_with?(before_val)
      return [:append, now_val[before_val.length..]] if now_val.start_with?(before_val)
      nil
    end

    def capture_and_write!(path, pre)
      return unless pre && path && !path.empty?
      VciCollector.quiet do
        return unless defined?(::Bundler) && ::Bundler.respond_to?(:definition) && ::Bundler.respond_to?(:default_gemfile)
        specs_out = []
        ::Gem.loaded_specs.each do |name, s|
          if s.respond_to?(:source) && (src = s.source)
            cn = src.class.name.to_s
            return if cn.include?("Path") || cn.include?("Git")
          end
          default_gem = !!(s.respond_to?(:default_gem?) && s.default_gem?)
          lf = s.loaded_from.to_s
          fgp = s.full_gem_path.to_s
          return if fgp.empty? || (!default_gem && lf.empty?)
          bd = s.respond_to?(:base_dir) ? s.base_dir.to_s : ""
          gd = s.respond_to?(:gems_dir) ? s.gems_dir.to_s : (bd.empty? ? "" : "#{bd}/gems")
          ed = Gems.extension_dir_of(s)&.to_s
          rp = Array(s.require_paths).map(&:to_s)
          frp = Array(s.full_require_paths).map(&:to_s)
          specs_out << [
            name.to_s, s.version.to_s, s.platform.to_s, s.full_name.to_s,
            fgp, bd, gd, ed, default_gem, lf, rp, frp
          ]
        end

        deps_out = []
        ::Bundler.definition.dependencies.each do |d|
          next if d.respond_to?(:should_include?) && !d.should_include?
          ar = d.autorequire.nil? ? nil : Array(d.autorequire).map(&:to_s)
          deps_out << [d.name.to_s, d.groups.map(&:to_sym), ar]
        end

        env_before = pre[:env]
        env_now = ENV.to_h
        env_set = {}
        env_now.each { |k, v| env_set[k] = v if env_before[k] != v }
        env_del = env_before.keys.reject { |k| env_now.key?(k) }

        # Preserve caller-specific RUBYOPT (e.g. collector path), PATH, and
        # BUNDLER_ORIG_* snapshots across clones by encoding deltas instead of
        # baking Clone A's full RUBYOPT / PATH verbatim.
        env_deltas = {}
        %w[RUBYOPT PATH].each do |k|
          next unless env_set.key?(k)
          if (delta = env_string_delta(env_before[k], env_now[k]))
            env_deltas[k] = delta
            env_set.delete(k)
          end
        end
        orig_env_copies = {}
        env_set.keys.each do |k|
          next unless k.start_with?("BUNDLER_ORIG_")
          src_key = k.delete_prefix("BUNDLER_ORIG_")
          next if src_key.empty?
          if env_before.key?(src_key) && env_set[k] == env_before[src_key]
            orig_env_copies[k] = src_key
            env_set.delete(k)
          end
        end

        rec_before = pre[:records]
        records_delta = []
        VciCollector.records.each do |k, v|
          records_delta << [k, v] if rec_before[k] != v
        end

        lf_before = pre[:loaded_features].each_with_object({}) { |f, h| h[f] = true }
        $LOADED_FEATURES.each do |f|
          next if lf_before[f]
          if f.is_a?(String) && f.start_with?("/") && f.end_with?(".so", ".bundle")
            records_delta << [[:module, f], true]
          end
        end

        reals_before = pre[:reals]
        reals_delta = {}
        VciCollector.reals.each { |k, v| reals_delta[k] = v unless reals_before[k] }

        ek_before = pre[:env_keys]
        env_keys_delta = {}
        VciCollector.env_keys.each do |k, wheres|
          prev = ek_before[k]
          added = prev ? wheres.keys.reject { |w| prev[w] } : wheres.keys
          env_keys_delta[k] = added unless added.empty?
        end

        col_before = pre[:collapsed]
        collapsed_delta = {}
        VciCollector.collapsed_probes.each do |k, pair|
          collapsed_delta[k] = [pair[0], pair[1].keys] unless col_before[k]
        end

        cfg = (::Bundler.configured_bundle_path rescue nil)
        setup_feat = $LOADED_FEATURES.reverse_each.find { |f| f.end_with?("/bundler/setup.rb") }

        pairs = encode_pairs
        snap = relocate_encode({
          format: FORMAT,
          collector_version: VERSION,
          ruby_version: RUBY_VERSION,
          ruby_platform: RUBY_PLATFORM,
          gemfile: ENV["BUNDLE_GEMFILE"].to_s,
          before_load_path: pre[:load_path],
          after_load_path: $LOAD_PATH.dup,
          env_set: env_set,
          env_del: env_del,
          env_deltas: env_deltas,
          orig_env_copies: orig_env_copies,
          specs: specs_out,
          deps: deps_out,
          setup_feature: setup_feat,
          bundler: {
            version: (::Bundler::VERSION.to_s rescue ""),
            root: ::Bundler.root.to_s,
            default_gemfile: ::Bundler.default_gemfile.to_s,
            default_lockfile: ::Bundler.default_lockfile.to_s,
            bundle_path: ::Bundler.bundle_path.to_s,
            user_cache: (::Bundler.user_cache.to_s rescue ""),
            cfg_use_system_gems: cfg ? (cfg.use_system_gems? rescue false) : false,
            cfg_base_path: cfg ? (cfg.base_path.to_s rescue "") : "",
            cfg_path: cfg ? (cfg.path.to_s rescue "") : ""
          },
          records_delta: records_delta,
          reals_delta: reals_delta,
          env_keys_delta: env_keys_delta,
          collapsed_delta: collapsed_delta
        }, pairs)

        @pending_write = [path, snap]
      end
    rescue StandardError
      nil
    end

    def mkdir_p_quiet(dir)
      return if Real.directory?(dir)
      parent = Real.dirname(dir)
      mkdir_p_quiet(parent) if parent && parent != dir
      Dir.mkdir(dir)
    rescue SystemCallError
      nil
    end

    def try_apply!(path)
      snap = VciCollector.quiet do
        raw = Real.binread(path)
        bin = raw.encoding == Encoding::BINARY ? raw : raw.b
        mlen = MAGIC_BIN.bytesize
        hlen = mlen + 65
        next nil if bin.bytesize <= hlen
        next nil unless bin.start_with?(MAGIC_BIN) && bin.getbyte(mlen + 64) == 10
        body = bin.byteslice(hlen, bin.bytesize - hlen)
        s = Marshal.load(body) # rubocop:disable Security/MarshalLoad
        next nil unless s.is_a?(Hash) && s[:format] == FORMAT
        next nil unless s[:collector_version] == VERSION
        next nil unless s[:ruby_version] == RUBY_VERSION && s[:ruby_platform] == RUBY_PLATFORM
        s = relocate_decode!(s, decode_map)
        next nil unless s[:gemfile] == ENV["BUNDLE_GEMFILE"].to_s
        next nil unless $LOAD_PATH == s[:before_load_path]
        s
      end
      return nil unless snap

      VciCollector.quiet do
        require "pathname" unless defined?(::Pathname)
        $LOAD_PATH.replace(snap[:after_load_path])
        pre_env = {}
        (snap[:env_deltas] || {}).each_key { |k| pre_env[k] = ENV[k] }
        (snap[:orig_env_copies] || {}).each_value { |src| pre_env[src] = ENV[src] unless pre_env.key?(src) }
        snap[:env_set].each { |k, v| ENV[k] = v }
        snap[:env_del].each { |k| ENV.delete(k) }
        (snap[:orig_env_copies] || {}).each do |dst, src|
          val = pre_env[src]
          val.nil? ? ENV.delete(dst) : (ENV[dst] = val)
        end
        (snap[:env_deltas] || {}).each do |k, (mode, piece)|
          cur = pre_env[k].to_s
          ENV[k] = mode == :prepend ? "#{piece}#{cur}" : "#{cur}#{piece}"
        end
        if snap[:env_set].key?("GEM_HOME") || snap[:env_set].key?("GEM_PATH")
          ::Gem.paths = { "GEM_HOME" => ENV["GEM_HOME"], "GEM_PATH" => ENV["GEM_PATH"] }
        end

        loaded = ::Gem.loaded_specs
        snap[:specs].each do |row|
          name = row[0]
          cur = loaded[name]
          next if cur && cur.full_name == row[3]
          loaded[name] = FastSpec.new(*row)
        end

        @snap = snap
        @active = true
        ::Gem.discover_gems_on_require = false if ::Gem.respond_to?(:discover_gems_on_require=)
        install_bundler_shim!(snap)
        VciCollector.merge_fast_bundle_state!(
          snap[:records_delta],
          snap[:reals_delta],
          snap[:env_keys_delta],
          snap[:collapsed_delta]
        )
        sf = snap[:setup_feature]
        $LOADED_FEATURES << sf if sf && !sf.empty? && !$LOADED_FEATURES.include?(sf)
        sf || "bundler/setup"
      end
    rescue StandardError
      hydrate_real_bundler! if @active
      nil
    end

    def install_bundler_shim!(snap)
      meta = snap[:bundler]
      deps = snap[:deps]
      shim = Module.new
      shim.const_set(:VERSION, meta[:version].dup.freeze)
      shim.const_set(:VCI_FAST_SHIM, true)
      cfg = ConfiguredPath.new(meta[:cfg_use_system_gems], meta[:cfg_base_path], meta[:cfg_path])
      root_pn = ::Pathname.new(meta[:root])
      gf_pn = ::Pathname.new(meta[:default_gemfile])
      lf_pn = ::Pathname.new(meta[:default_lockfile])
      bp_pn = ::Pathname.new(meta[:bundle_path])
      uc_pn = ::Pathname.new(meta[:user_cache])
      fast_load = FastLoad.new(::Gem.loaded_specs)

      shim.singleton_class.class_eval do
        define_method(:root) { root_pn }
        define_method(:default_gemfile) { gf_pn }
        define_method(:default_lockfile) { lf_pn }
        define_method(:bundle_path) { bp_pn }
        define_method(:user_cache) { uc_pn }
        define_method(:configured_bundle_path) { cfg }
        define_method(:load) { fast_load }

        define_method(:setup) do |*groups|
          return self if groups.empty?
          VciCollector::FastBundle.hydrate_real_bundler!
          ::Bundler.setup(*groups)
        end

        define_method(:require) do |*groups|
          groups = groups.flatten.map(&:to_sym)
          groups = [:default] if groups.empty?
          deps.each do |name, dep_groups, autorequire|
            next unless dep_groups.any? { |g| groups.include?(g) }
            files = autorequire.nil? ? [name] : autorequire
            files.each do |file|
              required_file = file == true ? name : file
              begin
                ::Kernel.require(required_file)
              rescue ::LoadError => e
                if autorequire.nil? && e.path == required_file
                  if required_file.include?("-")
                    required_file = required_file.tr("-", "/")
                    retry
                  end
                else
                  raise
                end
              end
            end
          end
          nil
        end

        define_method(:method_missing) do |meth, *args, **kw, &blk|
          VciCollector::FastBundle.hydrate_real_bundler!
          ::Bundler.public_send(meth, *args, **kw, &blk)
        end

        define_method(:respond_to_missing?) do |meth, include_private = false|
          VciCollector::FastBundle.hydrate_real_bundler!
          ::Bundler.respond_to?(meth, include_private)
        end

        define_method(:const_missing) do |cname|
          VciCollector::FastBundle.hydrate_real_bundler!
          ::Bundler.const_get(cname)
        end
      end

      ::Object.send(:remove_const, :Bundler) if ::Object.const_defined?(:Bundler, false)
      ::Object.const_set(:Bundler, shim)
    end

    def hydrate_real_bundler!
      return unless @active
      @active = false
      snap = @snap
      VciCollector.quiet do
        if ::Object.const_defined?(:Bundler, false) && ::Bundler.const_defined?(:VCI_FAST_SHIM, false)
          ::Object.send(:remove_const, :Bundler)
        end
        sf = snap && snap[:setup_feature]
        $LOADED_FEATURES.delete(sf) if sf
        $LOADED_FEATURES.delete_if { |f| f.end_with?("/bundler.rb") || f.end_with?("/bundler/setup.rb") }
        ::Kernel.require("bundler/setup")
      end
    end
  end

end
# === VCI_LAZY: output_core ===
module VciCollector
  # The bundle: every spec Bundler activated.
  module Gems
    module_function

    # The gems activated in this process. What is made from them (dirs,
    # dir_index, named, evaluated_gemspec?) is made again when more have
    # been activated since: a batch's group or slot makes it once before its
    # files' processes fork (Output.warm!), and a file's process that
    # activated a gem after the fork has it as a process that made it first
    # at its exit had (2.11.0).
    def specs
      n = ::Gem.loaded_specs.size
      unless @specs && @specs_n == n
        @specs = ::Gem.loaded_specs.values.uniq(&:full_name)
        @specs_n = n
        @dirs = @dir_index = @spec_for_dir = @named = @gemspecs = @any_dir_in_repo = @any_dir_in_repo_for =
          @repo_gem_roots = @repo_gem_roots_for = @repo_ext_dirs = @repo_ext_dirs_for =
          @sources = @versions = @path_specs = nil
      end
      @specs
    end

    # The bundle Bundler resolved for this platform (the toolchain's gem set).
    def bundle
      if defined?(::Bundler) && ::Bundler.respond_to?(:load)
        ::Bundler.load.specs.to_a.uniq(&:full_name)
      else
        specs
      end
    rescue StandardError
      specs
    end

    # [[dir, spec]], longest first.
    # `Bundler::StubSpecification#extension_dir` delegates through `method_missing`
    # to `to_spec` (reading and evaluating every .gemspec from disk, ~10 ms).
    # Its underlying `Gem::StubSpecification` (`s.stub`) already implements
    # `extension_dir` in memory with zero disk I/O. Guard with `is_a?` rather
    # than `respond_to?(:stub)` because `minitest/mock` defines `Object#stub`.
    def extension_dir_of(s)
      if defined?(::Bundler::StubSpecification) && s.is_a?(::Bundler::StubSpecification) &&
         (st = s.stub) && st.respond_to?(:extension_dir)
        return st.extension_dir
      end
      s.respond_to?(:extension_dir) ? s.extension_dir : nil
    end

    # `Bundler::StubSpecification#cache_file` delegates through `method_missing`
    # to `to_spec` (reading and evaluating every .gemspec from disk, ~10+ ms).
    # RubyGems defines `Gem::Specification#cache_file` as
    # `File.join(base_dir, "cache", "#{full_name}.gem")`; `s.stub` already holds
    # `base_dir` and `full_name` in memory with zero disk I/O.
    def cache_file_of(s)
      if defined?(::Bundler::StubSpecification) && s.is_a?(::Bundler::StubSpecification) &&
         (st = s.stub) &&
         st.respond_to?(:base_dir) && (bd = st.base_dir) &&
         st.respond_to?(:full_name) && (fn = st.full_name)
        return "#{bd}/cache/#{fn}.gem"
      end
      if defined?(::Gem::StubSpecification) && s.is_a?(::Gem::StubSpecification) &&
         s.respond_to?(:base_dir) && (bd = s.base_dir) &&
         s.respond_to?(:full_name) && (fn = s.full_name)
        return "#{bd}/cache/#{fn}.gem"
      end
      s.respond_to?(:cache_file) ? s.cache_file : nil
    end

    def dirs
      specs
      @dirs ||= specs.flat_map do |s|
        d = []
        d << [File.expand_path(s.full_gem_path), s] if s.full_gem_path
        if (ed = extension_dir_of(s))
          d << [File.expand_path(ed), s]
        end
        d
      end.sort_by { |p, _| -p.length }
    end

    # Directories RubyGems and Bundler install gems into (with the
    # directory of a bundle installed with a path, bundle_base), and their
    # caches. Inside the repository too: a bundle installed there
    # (vendor/bundle) is gems, identified by name and version, never
    # repository files.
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

    # The gem whose directory holds `abs` (the longest of dirs that does),
    # or nil. Each directory above `abs` is looked up in dir_index instead
    # of comparing `abs` with every gem's directory: a path is inside `d`
    # (VciCollector.inside?) exactly when `d` is `abs` or `abs` cut at one
    # of its slashes, so the deepest such cut that names a gem's directory
    # is the longest directory of dirs that holds it (2.11.0: on vex-api,
    # with about 200 gems, comparing each path with every directory was a
    # tenth of a batch file's process).
    def spec_for_dir_cache
      dir_index
      @spec_for_dir ||= {}
    end

    def spec_for(abs)
      return nil unless abs.is_a?(String) && !abs.empty?
      spec_for_fast(abs, dir_index, (@spec_for_dir ||= {}))
    end

    def spec_for_fast(abs, idx, cache)
      s = idx[abs]
      return s if s
      i = abs.rindex("/")
      return nil if i.nil?
      dir = i.zero? ? "/" : abs.byteslice(0, i)
      hit = cache[dir]
      return hit || nil unless hit.nil?
      p = dir
      found = nil
      loop do
        s = idx[p]
        if s
          found = s
          break
        end
        j = p.rindex("/")
        break if j.nil? || j.zero?
        p = p.byteslice(0, j)
      end
      found ||= idx["/"] if dir.start_with?("/")
      cache[dir] = found || false
      found
    end

    # dirs as a Hash (directory => spec), the first of dirs for a directory
    # two gems have.
    def dir_index
      dirs
      @dir_index ||= dirs.each_with_object({}) { |(d, s), h| h[d] ||= s }
    end

    # The loaded gem of that full name, or nil.
    def named(full_name)
      specs
      (@named ||= specs.to_h { |s| [s.full_name, s] })[full_name]
    end

    def under_root?(abs)
      roots.any? { |r| VciCollector.inside?(abs, r) }
    end

    # Whether any activated gem directory overlaps the repository (either
    # inside it, such as a path gem or vendor/bundle, or containing it).
    # When false, no path inside the repository can match `spec_for`.
    def any_dir_in_repo?
      specs
      repo = VciCollector.repo
      return @any_dir_in_repo if @any_dir_in_repo_for == repo
      @any_dir_in_repo_for = repo
      @any_dir_in_repo = dirs.any? { |d, _| VciCollector.inside?(d, repo) || VciCollector.inside?(repo, d) }
    end

    # Whether any gem root overlaps the repository. When false, no path
    # inside the repository can match `under_root?`.
    def any_root_in_repo?
      !repo_gem_roots.empty?
    end

    # Minimal deduplicated list of gem roots overlapping `repo` (for
    # BUNDLE_PATH=vendor/bundle, collapses `[vendor/bundle,
    # vendor/bundle/ruby/3.4.0]` to `[vendor/bundle]`).
    def repo_gem_roots
      repo = VciCollector.repo
      return @repo_gem_roots if @repo_gem_roots_for == repo
      @repo_gem_roots_for = repo
      vc = VciCollector
      hits = roots.select { |r| vc.inside?(r, repo) || vc.inside?(repo, r) }
      @repo_gem_roots = hits.reject { |r| hits.any? { |other| other != r && vc.inside?(r, other) } }
    end

    # Minimal deduplicated list of non-`path ` gem directories overlapping
    # `repo` outside `repo_gem_roots` (normally empty).
    def repo_ext_dirs
      specs
      repo = VciCollector.repo
      return @repo_ext_dirs if @repo_ext_dirs_for == repo
      @repo_ext_dirs_for = repo
      vc = VciCollector
      rroots = repo_gem_roots
      hits = dirs.filter_map do |d, s|
        next if path_spec?(s)
        next unless vc.inside?(d, repo) || vc.inside?(repo, d)
        next if rroots.any? { |r| vc.inside?(d, r) }
        d
      end.uniq
      @repo_ext_dirs = hits.reject { |d| hits.any? { |other| other != d && vc.inside?(d, other) } }
    end

    # Gem installation directories (GEM_HOME's layout: specifications/,
    # gems/, extensions/, ...): the bundle's, and every one RubyGems knows.
    def homes
      @homes ||= begin
        h = ::Gem.path.dup
        h << ::Gem.default_dir
        h << ::Gem.user_dir if ::Gem.respond_to?(:user_dir)
        h << ::Bundler.bundle_path.to_s if defined?(::Bundler) && ::Bundler.respond_to?(:bundle_path)
        h.compact.map { |x| File.expand_path(x) }.uniq
      rescue StandardError
        ::Gem.path
      end
    end

    GEMSPEC = %r{\Aspecifications/(default/)?[^/]+\.gemspec\z}
    BUILD_INFO = %r{\Abuild_info/[^/]+\.info\z}
    LISTED = %w[specifications specifications/default].freeze

    # What RubyGems and Bundler do under a gem root on their own account,
    # whatever is installed there: check whether and what each path is
    # (finding the gem that holds a required file, gem.build_complete
    # markers, the directories of every installation), list each
    # installation's specifications, and read every installed .gemspec
    # (RubyGems reads the stub line at the top of each one to know what is
    # installed) and build_info file. Not the content or the listing of
    # anything in a gem's directory: a file of a gem of the bundle is that
    # gem's (Output.classify), and one of any other gem is not RubyGems'
    # bookkeeping, whichever of their helpers reads it (Gem.read_binary,
    # Bundler.read_file, Gem::Util.glob_files_in_dir, Gem::Specification.load
    # of a file that is not an installed .gemspec).
    def bookkeeping?(kind, abs)
      return true if kind == :stat || kind == :probe
      vc = VciCollector
      homes.any? do |h|
        next false unless vc.inside?(abs, h) && abs != h
        rel = abs[(h.length + 1)..].to_s
        kind == :readdir ? LISTED.include?(rel) : GEMSPEC.match?(rel) || BUILD_INFO.match?(rel)
      end
    end

    # A .gemspec that code other than RubyGems' and Bundler's own may have
    # them evaluate (Gem::Specification.load runs its code): one of a gem of
    # the bundle (pinned by its version), of Ruby's own default gems, or of
    # Bundler itself (both part of the toolchain). Any other installed
    # gemspec holds whatever this machine has installed.
    def evaluated_gemspec?(abs)
      vc = VciCollector
      specs
      @gemspecs ||= specs.flat_map do |s|
        next [] unless s.loaded_from
        f = File.expand_path(s.loaded_from)
        [f, vc.real_of(f)]
      end
      return true if @gemspecs.include?(abs) || @gemspecs.include?(vc.real_of(abs))
      dd = ::Gem.respond_to?(:default_specifications_dir) ? File.expand_path(::Gem.default_specifications_dir) : nil
      return true if dd && vc.inside?(abs, dd)
      File.basename(abs).match?(/\Abundler-\d[^\/]*\.gemspec\z/)
    rescue StandardError
      false
    end

    # The directory Bundler installs a bundle with a path into
    # (BUNDLE_PATH=vendor/bundle, `bundle config set path vendor/bundle`):
    # it installs into <path>/ruby/<abi>, so everything there is installed
    # gems (another Ruby's, a stale install), never repository files. nil
    # for system gems, and for a path that holds the repository or the
    # project (every file would be under it).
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

    def source_of(s)
      cache = (@sources ||= {}.compare_by_identity)
      hit = cache[s]
      return hit unless hit.nil?
      src = s.respond_to?(:source) ? s.source : nil
      n = src.class.name.to_s
      res = if n.end_with?("::Git")
              "git #{src.revision}"
            elsif n.end_with?("::Path") || n.end_with?("::Gemspec")
              "path #{src.respond_to?(:expanded_original_path) ? src.expanded_original_path : src.path}"
            else
              ""
            end
      cache[s] = res
    rescue StandardError => e
      "unknown #{e.class}"
    end

    def path_spec?(s)
      cache = (@path_specs ||= {}.compare_by_identity)
      hit = cache[s]
      return hit unless hit.nil?
      cache[s] = source_of(s).start_with?("path ")
    end

    # The version vci records: the gem's version, and for a git source its
    # locked revision. Not the platform: a native gem's builds for macOS
    # and Linux of one version are accepted as the same external (every
    # platform's build is pinned by Gemfile.lock, a global input).
    def version_of(s)
      cache = (@versions ||= {}.compare_by_identity)
      hit = cache[s]
      return hit unless hit.nil?
      src = source_of(s)
      cache[s] = src.start_with?("git ") ? "#{s.version} #{src}" : s.version.to_s
    end
  end

  # Time zone data: the system zoneinfo directory (or tzinfo-data).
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

    # "tzinfo-data" or "zoneinfo <version>" ("" when TZInfo is not loaded).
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

  module Env
    # Read in C, before the collector loads or on every Time operation.
    ALWAYS_READ = %w[TZ RUBYLIB RUBY_YJIT_ENABLE RUBY_GC_HEAP_INIT_SLOTS RUBY_THREAD_VM_STACK_SIZE
                     RUBY_FREE_AT_EXIT RUBY_CRASH_REPORT RUBYGEMS_GEMDEPS RUBY_BOX RUBY_PAGER].freeze

    # Whole-environment reads by tooling whose result does not reach the
    # tests: Bundler keeps a copy of the environment to restore it for child
    # processes (environment_preserver.rb: to_hash, and replace to add its
    # BUNDLER_ORIG_* copies), and selects its BUNDLE_* settings from it
    # (settings.rb: to_h). BUNDLE_* variables are hashed whenever present.
    ALLOWED = [
      [%r{/bundler/environment_preserver\.rb\z}, %w[to_hash replace]],
      [%r{/bundler/settings\.rb\z}, %w[to_h]]
    ].freeze

    module_function

    def allowed_enumeration?(where, meth)
      return false if VciCollector.inside?(where, VciCollector.repo)
      ALLOWED.any? { |re, meths| re.match?(where) && meths.include?(meth) }
    end
  end

  module Output
    module_function

    # In a batch's group or slot, before its files' processes fork
    # (Batch.share!): make what each of them would otherwise make at its
    # exit from the same unchanging facts (the bundle's gems and their
    # directories, which on vex-api loaded every gem's full gemspec, a
    # quarter of a file's output; the gem roots, Ruby's directories, the
    # zone database's, Gemfile.lock's checksums). Gems' are made again in a
    # process that activates more gems (Gems.specs).
    def warm!(warm_db_tasks: true)
      Lazy.load!(:ignore_rules)
      Gems.dir_index
      Gems.named("")
      Gems.roots
      Gems.repo_gem_roots
      Gems.repo_ext_dirs
      Gems.homes
      Gems.evaluated_gemspec?("/")
      ignored_prefixes
      ruby_dirs
      ruby_load_dirs
      tz_dirs
      GemVerify.lock_checksums if Lazy.loaded?(:gem_verify)
      if warm_db_tasks && !DB.schema_files_cached? && !DB.fast_schema_files_available? &&
         defined?(::ActiveRecord::Base) && ::ActiveRecord.autoload?(:Base).nil?
        begin
          require "active_record/tasks/database_tasks"
        rescue LoadError
          nil
        end
      end
      nil
    rescue StandardError
      nil
    end

    # vci's temp dirs, as given and as real paths.
    def ignored_prefixes
      @ignored_prefixes ||= [TMP_ROOT, OUT].compact.reject(&:empty?).flat_map do |p|
        both(p)
      end.uniq
    end

    # A directory as given (expanded) and as its real path: a path the
    # process used may be spelt either way.
    def both(dir)
      d = File.expand_path(dir)
      [d, (File.realpath(d) rescue d)].uniq
    end

    # Ruby's own library directories, covered by the Ruby version. Not
    # site_ruby or vendor_ruby: anyone can add files there.
    def ruby_dirs
      @ruby_dirs ||= %w[rubylibdir rubyarchdir rubyhdrdir].map do |k|
        RbConfig::CONFIG[k]
      end.compact.reject(&:empty?).flat_map { |d| both(d) }.uniq
    end

    def tz_dirs
      @tz_dirs ||= Tz.dirs.flat_map { |d| both(d) }.uniq
    end

    # Standard $LOAD_PATH entries (site_ruby and vendor_ruby included: they
    # are on every Ruby's load path; a file loaded from them is a read
    # outside the repository).
    def ruby_load_dirs
      @ruby_load_dirs ||= (ruby_dirs + %w[sitedir sitelibdir sitearchdir vendordir vendorlibdir vendorarchdir].map do |k|
        RbConfig::CONFIG[k]
      end.compact.reject(&:empty?).map { |d| File.expand_path(d) }).uniq
    end

    DEVICES = %w[/dev/null /dev/urandom /dev/random /dev/zero /dev/tty /dev/stdin /dev/stdout /dev/stderr].freeze

    # A directory above one of vci's temp dirs, outside the repository
    # (`/`, `/private/var/...`): creating a path in the temp dir component
    # by component (rspec-support's DirectoryMaker.mkdir_p, used for the
    # example status file) checks that each one is a directory. That is
    # not an input (dropped in RSpec processes, which always create that
    # file; Minitest processes are unchanged).
    def temp_ancestor?(abs)
      return false if VciCollector.inside?(abs, VciCollector.repo)
      prefix = abs == "/" ? "/" : "#{abs}/"
      ignored_prefixes.any? { |p| p.start_with?(prefix) }
    end

    # Bundler's settings files (their effect, the resolved bundle, is
    # recorded instead).
    def bundler_app_config
      v = ENV["BUNDLE_APP_CONFIG"]
      return nil unless v
      return @bundle_app_config_exp if @bundle_app_config_raw == v
      @bundle_app_config_raw = v
      @bundle_app_config_exp = File.expand_path(v)
    end

    def bundler_config?(abs)
      return true if abs.include?("/.bundle/") && (abs.end_with?("/.bundle/config") || abs.include?("/.bundle/plugin/"))
      cfg = bundler_app_config
      cfg ? VciCollector.inside?(abs, cfg) : false
    end

    def device?(abs)
      abs.start_with?("/dev/") && (DEVICES.include?(abs) || abs.start_with?("/dev/fd/"))
    end

    def any_ignored_in_repo?
      repo = VciCollector.repo
      return @any_ignored_in_repo if @any_ignored_in_repo_for == repo
      @any_ignored_in_repo_for = repo
      @any_ignored_in_repo = ignored_prefixes.any? { |p| VciCollector.inside?(p, repo) || VciCollector.inside?(repo, p) }
    end

    def any_tz_in_repo?
      repo = VciCollector.repo
      return @any_tz_in_repo if @any_tz_in_repo_for == repo
      @any_tz_in_repo_for = repo
      @any_tz_in_repo = tz_dirs.any? { |d| VciCollector.inside?(d, repo) || VciCollector.inside?(repo, d) }
    end

    # Fast realpath for external paths during a single `lines_of` pass: caches
    # `Real.realpath(parent_dir)` across sibling files in the same gem/stdlib
    # directory and checks only `Real.lstat(abs)` for the leaf, falling back
    # to `real_of(abs)` for symlinks, `.`/`..`, or uncached parents.
    def fast_real_of(abs)
      cache = @dir_reals
      return real_of(abs) unless cache && abs.is_a?(String)
      i = abs.rindex("/")
      return real_of(abs) unless i && i.positive?
      base = abs[(i + 1)..]
      return real_of(abs) if base.empty? || base == "." || base == ".."
      dir = abs[0, i]
      real_dir = cache.fetch(dir) do
        cache[dir] = begin
          Real.realpath(dir)
        rescue SystemCallError
          :miss
        end
      end
      return real_of(abs) if real_dir == :miss
      begin
        st = Real.lstat(abs)
        return real_of(abs) if st.symlink?
      rescue Errno::ENOENT, Errno::ENOTDIR
        nil
      rescue SystemCallError
        return real_of(abs)
      end
      real_dir == "/" ? "/#{base}" : "#{real_dir}/#{base}"
    end

    # nil (not an input), [:external, spec], [:outside_bundle, nil], [:path, abs]
    #
    # Every exemption (vci's temp dirs, the zone database, Ruby's own
    # directories) holds for where the path really leads, not for how it is
    # spelt: through a symlink there, a path naming a repository file is
    # that file (VciCollector.resolve recorded it so when it was used, as
    # the link may be gone now), and one leading anywhere else is classified
    # as what it leads to (a read outside the repository: refused).
    #
    # Each path is classified once per process (classified), and a batch's
    # file process starts with what its boot (or slot) had classified for
    # every path recorded before the file's process forked (Batch.share!).
    def classify(abs, depth = 0)
      return classify_now(abs, depth) unless depth.zero?
      known = classified[abs]
      if known
        c = unpack(known)
        return c unless c == :miss
      end
      c = classify_now(abs, 0)
      classified[abs] = pack(c)
      c
    end

    # abs => a classification as pack makes it (Marshal can carry it from a
    # batch's shared-output process back to its parent: a gem by its full
    # name, looked up again where it is used).
    def classified
      @classified ||= {}
    end

    def learn(classifications)
      classified.merge!(classifications) if classifications.is_a?(Hash)
    end

    def pack(c)
      return :none if c.nil?
      c[0] == :external ? [:external, c[1].full_name] : c
    end

    # A packed classification, or :miss (a gem this process does not have).
    def unpack(m)
      return nil if m == :none
      return m unless m[0] == :external
      s = Gems.named(m[1])
      s ? [:external, s] : :miss
    end

    def classify_now(abs, depth)
      return nil if device?(abs)
      vc = VciCollector
      inside = vc.inside?(abs, vc.repo)
      if inside
        if any_ignored_in_repo? && ignored_prefixes.any? { |p| vc.inside?(abs, p) }
          return [:path, abs]
        end
        return nil if bundler_config?(abs)
        if Gems.any_dir_in_repo? && (s = Gems.spec_for(abs))
          local = Gems.source_of(s).start_with?("path ")
          return [:external, s] unless local
        end
        return [:outside_bundle, nil] if Gems.any_root_in_repo? && Gems.under_root?(abs)
        return nil if any_tz_in_repo? && Tz.source.start_with?("zoneinfo ") && tz_dirs.any? { |d| vc.inside?(abs, d) }
        return [:path, abs]
      end
      real = vc.reals[abs] || fast_real_of(abs)
      return [:path, real] if real != abs && vc.inside?(real, vc.repo)
      leads = -> { real == abs || depth.positive? ? nil : classify(real, depth + 1) }
      return leads.call if ignored_prefixes.any? { |p| vc.inside?(abs, p) }
      return nil if bundler_config?(abs)
      # RubyGems resolves symlinks in its directories (GEM_PATH through
      # /var -> /private/var): compare the real path too.
      s = Gems.spec_for(abs) || (real != abs && Gems.spec_for(real))
      return [:external, s] if s
      return [:outside_bundle, nil] if Gems.under_root?(abs) || (real != abs && Gems.under_root?(real))
      # The system zone database, when TZInfo uses it: its version is part of
      # the toolchain (Tz.source). With tzinfo-data it is not, so a read
      # there is an input outside the repository.
      return leads.call if Tz.source.start_with?("zoneinfo ") && tz_dirs.any? { |d| vc.inside?(abs, d) }
      return leads.call if ruby_dirs.any? { |d| vc.inside?(abs, d) }
      [:path, real]
    end

    # The real path of `abs`, or of its nearest existing ancestor joined
    # with the rest (an absent path).
    def real_of(abs)
      VciCollector.real_of(abs)
    end

    def write_impl!(status)
      unless OUT && VciCollector.test_id
        $stderr.puts "vci_collector: VCI_OUT or VCI_TEST_ID not set; nothing written"
        return
      end
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if Batch.tests_done_pending?
        Batch.disconnect
        begin
          $stdout.flush
          $stderr.flush
        rescue StandardError
          nil
        end
        Batch.signal_tests_done!
      end
      Batch.await_share!
      # The schema files of the test databases (DB.schema_files).
      VciCollector.quiet { DB.schema_files }.each { |f| VciCollector.schema_input(f) }
      # First: what is written below requires libraries (and would hook them).
      unhooked = VciCollector.unhooked
      TP_COMPILED.disable
      TP_RAISE.disable
      # This process ends once its output is written: no garbage collection
      # while it is made (on vex-api two fifths of the time it took marked
      # and swept the boot's heap; 2.11.0).
      regc = !::GC.disable
      begin
        VciCollector.quiet { write_records(status, unhooked, started) }
      ensure
        ::GC.enable if regc
      end
      FastBundle.flush_pending_write! if FastBundle.pending_write?
      Probe.write_boot_probe! if VciCollector::BOOT_PROBE_FILE && !VciCollector::BOOT_PROBE_FILE.empty? && Probe.boot_captured?
    end

    # A record under a gem root (classify: :outside_bundle) that is not an
    # input, wherever the bundle is installed (outside the repository, or in
    # it: BUNDLE_PATH=vendor/bundle, which ruby/setup-ruby's bundler-cache
    # sets). What is installed is recorded instead (the resolved bundle,
    # every loaded gem's version, which Gemfile.lock pins):
    # - RubyGems' and Bundler's own bookkeeping (VciCollector.add marked it
    #   :tooling or :gemspec_load), as Gems.bookkeeping? and
    #   Gems.evaluated_gemspec? narrow it. Not anything else they read, list
    #   or check for a caller: Gem.read_binary, Bundler.read_file,
    #   Gem::Util.glob_files_in_dir or Gem::Specification.load called by a
    #   test on a file of a gem that is not in the bundle (refused, as when
    #   the test reads it itself);
    # - the type checks realpath makes of each directory above a gem of the
    #   bundle (vendor/bundle, vendor/bundle/ruby/3.4.0, .../gems), when the
    #   code asking is not the repository's (Rails::Engine.find_root, in
    #   railties, does it for every engine). The same checks made by a test
    #   (File.directory?("vendor/bundle"), File.realpath of a gem's
    #   directory) are refused: where gems are installed differs between
    #   machines, and Bundler's settings that decide it are not inputs.
    def bundle_bookkeeping?(kind, by, abs)
      return Gems.bookkeeping?(kind, abs) if by == :tooling
      return Gems.bookkeeping?(kind, abs) && Gems.evaluated_gemspec?(abs) if by == :gemspec_load
      return false unless by.is_a?(Array) && by[0] == :realpath && kind == :stat
      vc = VciCollector
      by[1].all? do |target, where|
        next false unless Gems.spec_for(target) && vc.inside?(target, abs)
        next true unless vc.inside?(where, vc.repo)
        s = Gems.spec_for(where)
        !s.nil? && !Gems.source_of(s).start_with?("path ")
      end
    end

    # The output file: every line of `lines_of`, or, in a batch's file
    # process whose boot (or slot) wrote the lines its files share
    # (Batch.share!), the lines that are not among them, the shared part's
    # name and which of its lines are not this file's (Batch.split). vci
    # puts the two together again (rails.rs, read_batch).
    def write_records(status, unhooked = [], started = nil)
      clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      t0 = clock.call
      Batch.await_share!
      lines = nil
      if (base = Batch.base)
        begin
          lines = lines_of(status, unhooked, base: base)
        rescue StandardError => e
          $stderr.puts "vci_collector: batch: #{e.class}: #{e.message}; the file's process makes all of its output"
        end
      end
      own = !lines.nil?
      lines ||= lines_of(status, unhooked)
      t1 = clock.call
      split = own ? nil : Batch.split(lines)
      t2 = clock.call
      hex_id = if defined?(::OpenSSL::Digest)
                 ::OpenSSL::Digest.hexdigest("SHA256", VciCollector.test_id)
               else
                 require "digest/sha2"
                 Digest::SHA256.hexdigest(VciCollector.test_id)
               end
      sh = Batch.shard
      name = "#{hex_id}#{sh ? ".shard-#{sh[0]}" : ""}.jsonl"
      out_lines = split || lines
      buf = String.new(capacity: 32_768, encoding: Encoding::UTF_8)
      File.open(File.join(OUT, name), "wb") do |f|
        out_lines.each do |l|
          Json.append_line(buf, l)
          if buf.bytesize >= 32_768
            f.write(buf)
            buf.clear
          end
        end
        f.write(buf) unless buf.empty?
      end
      t3 = clock.call
      # Each part's milliseconds (2.7.13: a vex file's output took 0.41 s
      # on average, about a tenth of its process).
      if started
        parts = { lines_ms: ((t1 - t0) * 1000).round, split_ms: ((t2 - t1) * 1000).round,
                  write_ms: ((t3 - t2) * 1000).round, before_ms: ((t0 - started) * 1000).round }
        lines_parts.each { |k, v| parts[:"lines_#{k}"] = v }
      end
      Batch.wrote_output(lines.size, own ? lines : split, started, parts) if started
    end

    # Every line of the output of this process if it ended now (with exit
    # status `status`): meta, what it observed, its taints and its result.
    # `shared`: the lines a batch's files share (Batch.share!), as the
    # process their processes fork from has them: no meta, no taints (all
    # of a file's taints stay in its own output, in their order) and no
    # result, each line once; the gems' files are checked against their
    # archives (GemVerify.check remembers it for the files' processes).
    #
    # `base` (2.11.0): in a batch's file process whose boot or slot wrote
    # the lines its files share (Batch.share!, Batch.base), the lines to
    # write instead, made from what this process recorded after the fork
    # only: meta, {kind: "shared", base: <their name>, sha256: <of their
    # content>, drop: [the indexes of those lines this process does not
    # have]}, then its own lines. vci reads the shared lines but those
    # dropped, and these (read_batch); every kind of line is a set there,
    # so a line both have counts once.
    #
    # Sound by construction, as the split of a whole output was: a record
    # made before the fork, unchanged since (Batch.sig), gives the line it
    # gave in the shared lines, unless what this process did since makes
    # this method leave it out (a probe of a path it then created, a log it
    # appended to, a database file exempt here and not there, a listing
    # that stood for absent paths in a directory it wrote in): those lines
    # are dropped, and the probes such a listing stood for are this
    # process's lines again. Every record made or changed after the fork is
    # classified as lines_of classifies any record. The taints the shared
    # records gave, which the shared lines do not hold, are this process's
    # (Batch.share! keeps them). This process's own absent paths are folded
    # as folding them with the shared ones folds them: into a directory the
    # shared lines folded FOLD_MIN or more into, any number of them;
    # elsewhere FOLD_MIN or more of its own. Where its own and the shared
    # ones together reach FOLD_MIN and neither alone does, they stay absent
    # paths, each as exact as the listing would have been. Externals, the
    # environment, autoload names, writes, taints and the result are made
    # whole, as before (the shared lines of those kinds are dropped).
    KIND_STR = {
      read: "read",
      stat: "stat",
      probe: "probe",
      readdir: "readdir",
      module: "module",
      autoload_dir: "autoload_dir"
    }.freeze

    def lines_of(status, unhooked = [], shared: false, base: nil, on_ready: nil, pre_fs: nil)
      @dir_reals = {}
      vc = VciCollector
      clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      tick = clock.call
      lap = lambda do |k|
        now = clock.call
        (@lines_parts ||= Hash.new(0))[k] += ((now - tick) * 1000).round
        tick = now
      end
      @lines_parts = Hash.new(0)
      taints = vc.taints.dup + unhooked
      first_record_taint = taints.size
      lines = shared ? [] : [meta]
      seen_enum = shared ? {} : nil
      vc.enumerations.each do |where, meth|
        next if Env.allowed_enumeration?(where, meth)
        line = { kind: "env", key: "*", where: "ENV.#{meth} at #{where}" }
        if seen_enum
          w = line[:where]
          next if seen_enum[w]
          seen_enum[w] = true
        end
        lines << line
      end
      written = vc.written
      externals = {}
      gem_files = {}
      ext_specs = {}.compare_by_identity
      gem_files_by_spec = {}.compare_by_identity
      seen = Hash.new { |h, k| h[k] = {} }
      records = base ? base_records(base) : vc.records
      # Native extensions are loaded without a script_compiled event.
      dl_records = []
      lf = $LOADED_FEATURES
      dl_info = base && base[:dl]
      if dl_info.is_a?(Hash) && dl_info.key?(:map)
        dl_map = dl_info[:map]
        dl_sz = dl_info[:size]
        if lf.size >= dl_sz && (dl_sz == 0 || (lf[0].equal?(dl_info[:first]) && lf[dl_sz - 1].equal?(dl_info[:last])))
          i = dl_sz
          while i < lf.size
            f = lf[i]
            if f.is_a?(String) && !dl_map.key?(f) && f.start_with?("/") && f.end_with?(".so", ".bundle")
              dl_records << [[:module, f], true]
            end
            i += 1
          end
        else
          lf.each do |f|
            next if dl_map.key?(f)
            dl_records << [[:module, f], true] if f.is_a?(String) && f.start_with?("/") && f.end_with?(".so", ".bundle")
          end
        end
      else
        lf.each do |f|
          next if dl_info && dl_info.key?(f)
          dl_records << [[:module, f], true] if f.is_a?(String) && f.start_with?("/") && f.end_with?(".so", ".bundle")
        end
      end
      # The test environment's SQLite files (and their -wal, -shm and
      # -journal siblings) are the test engine's database: nothing about
      # them is an input (see DB.exempt).
      dbx = DB.exempt
      dbx_any = !dbx.empty?
      listed = {}
      drop = base ? base_drops(base, lines, seen, listed, written, dbx) : nil
      repo = vc.repo
      repo_slash = repo.end_with?("/") ? repo : "#{repo}/"
      log_dir = File.join(vc.root, "log")
      is_rspec = RUNNER == "rspec"
      app_cfg = bundler_app_config
      repo_gem_roots = Gems.repo_gem_roots
      single_gem_root = repo_gem_roots.size == 1 ? repo_gem_roots[0] : nil
      single_gem_slash = single_gem_root ? (single_gem_root.end_with?("/") ? single_gem_root : "#{single_gem_root}/") : nil
      repo_ext_dirs = Gems.repo_ext_dirs
      gems_in_repo = !repo_gem_roots.empty?
      ext_dirs_in_repo = !repo_ext_dirs.empty?
      fast_repo = !any_ignored_in_repo? && !any_tz_in_repo?
      gem_idx = (gems_in_repo || ext_dirs_in_repo) ? Gems.dir_index : nil
      gem_dir_cache = gem_idx ? Gems.spec_for_dir_cache : nil
      path_spec_cache = {}.compare_by_identity
      defer_ext = !on_ready.nil?
      deferred = defer_ext ? [] : nil

      classify_batch = lambda do |items, allow_defer|
        last_gem_dir = nil
        last_gem_slash = -1
        last_gem_spec = nil
        items.each do |(kind, abs), by|
          next if kind == :write
          next if kind == :stat && is_rspec && temp_ancestor?(abs)
          # Not code: a Ruby file loaded from such a path is still an input.
          if dbx_any && kind != :module
            st = dbx[abs]
            next if st == :all || (st == :meta && kind != :read)
          end
          in_repo = abs.start_with?(repo_slash) || abs == repo
          in_repo_gem_root = in_repo && gems_in_repo &&
                             (single_gem_slash ? (abs.start_with?(single_gem_slash) || abs == single_gem_root) : repo_gem_roots.any? { |r| vc.inside?(abs, r) })
          if allow_defer && (kind == :module || kind == :read || kind == :stat || kind == :probe || kind == :readdir) &&
             (!in_repo || in_repo_gem_root)
            deferred << [[kind, abs], by]
            next
          end
          p = nil
          if fast_repo && in_repo && !abs.start_with?("/dev/") &&
             !(abs.include?("/.bundle/") && (abs.end_with?("/.bundle/config") || abs.include?("/.bundle/plugin/"))) &&
             !(app_cfg && vc.inside?(abs, app_cfg))
            if in_repo_gem_root || (ext_dirs_in_repo && repo_ext_dirs.any? { |d| vc.inside?(abs, d) })
              s = gem_idx[abs]
              if s.nil?
                slash = abs.rindex("/")
                if slash && slash == last_gem_slash && abs.start_with?(last_gem_dir)
                  s = last_gem_spec
                elsif slash
                  dir = slash.zero? ? "/" : abs.byteslice(0, slash)
                  hit = gem_dir_cache[dir]
                  s = hit.nil? ? Gems.spec_for_fast(abs, gem_idx, gem_dir_cache) : (hit || nil)
                  last_gem_dir = dir
                  last_gem_slash = slash
                  last_gem_spec = s
                end
              end
              if s
                is_path = path_spec_cache[s]
                if is_path.nil?
                  is_path = path_spec_cache[s] = Gems.path_spec?(s)
                end
                unless is_path
                  if kind == :module || kind == :read || kind == :readdir
                    ext_specs[s] = true
                    (gem_files_by_spec[s] ||= []) << abs if kind != :readdir
                  end
                  next
                end
              elsif in_repo_gem_root
                if kind == :module
                  taints << "ruby:gem-outside-bundle:#{abs}"
                elsif !bundle_bookkeeping?(kind, by, abs)
                  taints << "ruby:read-outside-bundle:#{kind} #{abs} (under a gem directory, not a gem of the bundle: what is installed there differs between machines)"
                end
                next
              end
            else
              p = abs
            end
          end
          if p.nil?
            c = classify(abs)
            next unless c
            if dbx_any && kind != :module && c[0] == :path && c[1] != abs
              st = dbx[c[1]]
              next if st == :all || (st == :meta && kind != :read)
            end
            # RubyGems' and Bundler's existence and type checks and listings
            # outside the repository (anywhere but under a gem root) are not
            # inputs (see TOOLING_FILES).
            next if by == :tooling && kind != :read && c[0] != :outside_bundle && !in_repo
            case c[0]
            when :external
              s = c[1]
              if kind == :module || kind == :read || kind == :readdir
                ext_specs[s] = true
                (gem_files_by_spec[s] ||= []) << abs if kind != :readdir
              end
              next
            when :outside_bundle
              # Code loaded from an installed gem that is not in the bundle. Other
              # reads and checks there are RubyGems' and Bundler's bookkeeping
              # (specifications, caches) when they make them; anything else
              # depends on what happens to be installed on this machine.
              if kind == :module
                taints << "ruby:gem-outside-bundle:#{abs}"
              elsif !bundle_bookkeeping?(kind, by, abs)
                taints << "ruby:read-outside-bundle:#{kind} #{abs} (under a gem directory, not a gem of the bundle: what is installed there differs between machines)"
              end
              next
            end
            p = c[1]
          end
          # Reads and checks of a file after this process created or replaced
          # it were never recorded (VciCollector.add); earlier ones are inputs.
          # The type or size of a log it appends to is not an input.
          next if kind == :stat && written[p] && vc.inside?(p, log_dir)
          next if kind == :probe && written.key?(p)
          if kind == :module && p.end_with?(".so", ".bundle") && vc.inside?(p, repo)
            taints << "native-extension-in-repository:#{p}"
          end
          sk = seen[kind]
          next if sk[p]
          sk[p] = true
          listed[p] = true if kind == :readdir
          lines << if kind == :autoload_dir
                     { kind: "autoload_dir", path: p, ns: vc.autoload_ns[abs] || vc.autoload_ns[p] || "" }
                   else
                     { kind: KIND_STR[kind] || kind.to_s, path: p }
                   end
        end
      end

      classify_batch.call(records, defer_ext)
      classify_batch.call(dl_records, defer_ext) unless dl_records.empty?
      lap.call(:records_ms)
      vc.autoload_names.each_key { |n| lines << { kind: "autoload_miss", name: n } }
      vc.autoload_listed.each_key { |n| lines << { kind: "autoload_listed", ns: n } }
      # Many absent paths under one directory (load path probes): its
      # listing instead (fold_probes). Prepare the repo-fs grouping before
      # `on_ready` (while the working tree is untouched by tests), then run
      # `git check-ignore` and apply folds after `on_ready` so File #1 can
      # start concurrently.
      folded = shared ? {} : nil
      fold_prep = prepare_fold_probes(lines, seen, written, into: base && base[:folded], pre_fs: pre_fs)
      lap.call(:fold_ms)
      written.each_key { |p| lines << { kind: "write", path: p } if vc.inside?(p, vc.repo) && !dbx.key?(p) }
      taints.concat(DB.taints) unless shared
      lap.call(:db_ms)
      on_ready.call if on_ready
      Batch.signal_tests_done! if !shared && Batch.tests_done_pending?
      # Overlap `git check-ignore` with `GemVerify.check` when folding probes
      # (they touch disjoint state: `lines`/`listed` vs `taints`).
      allow_build_ignore_rules = shared || base.nil?
      ignore_handle = if fold_prep
                        start_fold_ignores(fold_prep, written: written, allow_build: allow_build_ignore_rules)
                      end
      begin
        if deferred && !deferred.empty?
          classify_batch.call(deferred, false)
          lap.call(:records_ms)
        end
        ext_specs.each_key do |s|
          externals[[s.name, Gems.version_of(s)]] = s
          if (gfs = gem_files_by_spec[s])
            (gem_files[s.full_name] ||= []).concat(gfs)
          end
        end
        taints.concat(GemVerify.check(externals.values.uniq, gem_files))
        lap.call(:gems_ms)
        if fold_prep
          lines = apply_fold_probes(
            lines, fold_prep, seen, listed, folded,
            ignore_handle: ignore_handle, written: written, allow_build: allow_build_ignore_rules
          )
          ignore_handle = nil
          lap.call(:fold_ms)
        end
      ensure
        close_fold_ignores(ignore_handle) if ignore_handle
      end
      # A listing of the directory holding one leaves it out (it is not in
      # a fresh checkout, and comes and goes with the database's journal).
      se = seen[:exclude]
      dbx.each_key do |x|
        next unless vc.inside?(x, vc.repo) && listed[File.dirname(x)] && !se[x]
        se[x] = true
        lines << { kind: "exclude", path: x }
      end
      if shared
        # What a file's process forked after this adds to these lines
        # (lines_of with a base): the taints its records gave (gems outside the
        # bundle, native extensions in the repository, gem files that differ
        # from their archives: shared lines hold no taint), the listings that
        # stand for absent paths (fold_probes) and the database files exempt
        # here.
        @shared_extra = { record_taints: taints[first_record_taint..].to_a, folded: folded,
                          dbx: dbx.to_a.sort_by { |k, _| k } }
      end
      have = base ? base[:externals] : {}
      externals.each do |(name, version), s|
        rec = { kind: "external", name: name, version: version, platform: s.platform.to_s }
        src = Gems.source_of(s)
        rec[:source] = src unless src.empty?
        lines << rec unless have.key?(rec)
      end
      # Native libraries FFI opened (see install_ffi): compared with what the
      # probe's process opens where the attestation is checked.
      Native.versions.each do |name, version|
        rec = { kind: "external", name: name, version: version }
        lines << rec unless have.key?(rec)
      end
      keys = vc.env_keys.dup
      Env::ALWAYS_READ.each { |k| keys[k] ||= { "ruby" => true } }
      keys.each { |k, w| lines << { kind: "env", key: k, where: w.keys.first(3).join(" | ") } }
      return lines if shared
      lap.call(:externals_env_ms)
      taints.concat(base[:record_taints]) if base
      taints.concat(Checks.run)
      lap.call(:checks_ms)
      taints.concat(RSpecSupport.taints) if RUNNER == "rspec"
      res = result(status)
      if status != 0 && framework_clean?
        taints << "vci:process-exit:#{status} (the process exited #{status} after the test framework reported a pass: " \
                  "an at_exit handler such as SimpleCov's minimum_coverage failed the run)"
      end
      taints.uniq.each { |t| lines << { kind: "taint", reason: t } }
      lap.call(:result_ms)
      lines << res
      return lines unless base
      [lines[0], { kind: "shared", base: base[:name], sha256: base[:sha256], drop: drop }, *lines[1..]]
    ensure
      @dir_reals = nil
    end

    # The kinds of line a record gives (lines_of).
    RECORD_KINDS = %w[read stat probe readdir module autoload_dir].freeze
    RECORD_KIND_SYM = RECORD_KINDS.each_with_object({}) { |k, h| h[k] = k.to_sym }.freeze
    # The kinds of line lines_of with a base makes whole (not only of what
    # was recorded after the fork): the shared ones are dropped.
    WHOLE_KINDS = %w[env autoload_miss autoload_listed write].freeze
    WHOLE_KIND_SET = WHOLE_KINDS.each_with_object({}) { |k, h| h[k] = true }.freeze

    # Single-pass streaming JSONL writer + incremental SHA-256 + optional
    # compact base index for `Batch.shared_output`, avoiding intermediate
    # `lines.map.join` String allocations and redundant passes over `lines`.
    def write_shared_jsonl(path, lines, build_index: true)
      sha = if defined?(::OpenSSL::Digest)
              ::OpenSSL::Digest.new("SHA256")
            else
              require "digest/sha2"
              Digest::SHA256.new
            end
      buf = String.new(capacity: 65_536, encoding: Encoding::UTF_8)
      if build_index
        always_drop = []
        externals = {}
        idx_by_kind = Hash.new { |h, k| h[k] = [[], []] }
      end
      tmp = "#{path}.tmp"
      File.open(tmp, "wb") do |io|
        lines.each_with_index do |l, i|
          Json.append_line(buf, l)
          if buf.bytesize >= 65_536
            io.write(buf)
            sha.update(buf)
            buf.clear
          end
          if build_index
            kind = l[:kind]
            if WHOLE_KIND_SET.key?(kind)
              always_drop << i
            elsif kind == "external"
              externals[l] = true
            elsif (ksym = RECORD_KIND_SYM[kind])
              pair = idx_by_kind[ksym]
              pair[0] << i
              pair[1] << l[:path]
            elsif kind == "exclude"
              pair = idx_by_kind[:exclude]
              pair[0] << i
              pair[1] << l[:path]
            end
          end
        end
        unless buf.empty?
          io.write(buf)
          sha.update(buf)
          buf.clear
        end
      end
      File.rename(tmp, path)
      base_index = if build_index
                     by_kind = {}
                     idx_by_kind.each { |k, (indices, paths)| by_kind[k] = [indices, paths.join("\0")] }
                     { always_drop: always_drop, externals: externals, by_kind: by_kind, line_count: lines.size }
                   end
      [sha.hexdigest, base_index]
    end

    # Compact IPC index of the shared lines for `OWN_OUTPUT` file processes:
    # packs line paths per kind as NUL-joined strings so Marshal transfers ~100 KB
    # instead of thousands of Hashes.
    def build_base_index(lines)
      always_drop = []
      externals = {}
      idx_by_kind = Hash.new { |h, k| h[k] = [[], []] }
      lines.each_with_index do |l, i|
        kind = l[:kind]
        if WHOLE_KIND_SET.key?(kind)
          always_drop << i
        elsif kind == "external"
          externals[l] = true
        elsif (ksym = RECORD_KIND_SYM[kind])
          pair = idx_by_kind[ksym]
          pair[0] << i
          pair[1] << l[:path]
        elsif kind == "exclude"
          pair = idx_by_kind[:exclude]
          pair[0] << i
          pair[1] << l[:path]
        end
      end
      by_kind = {}
      idx_by_kind.each { |k, (indices, paths)| by_kind[k] = [indices, paths.join("\0")] }
      { always_drop: always_drop, externals: externals, by_kind: by_kind, line_count: lines.size }
    end

    # Reconstruct O(1) lookup tables for `base_drops` once per group/file from
    # the compact index produced by `build_base_index`.
    def hydrate_base(name, sha256, bidx, extra, dl)
      vc = VciCollector
      log = File.join(vc.root, "log")
      seen = {}
      listed = {}
      probe_idx = {}
      stat_log_idx = {}
      readdir_idx = {}
      bidx[:by_kind].each do |ksym, (indices, packed_paths)|
        next if packed_paths.empty?
        paths = packed_paths.split("\0")
        sk = (seen[ksym] ||= {})
        case ksym
        when :probe
          paths.each_with_index do |p, j|
            sk[p] = true
            probe_idx[p] = indices[j]
          end
        when :readdir
          paths.each_with_index do |p, j|
            sk[p] = true
            listed[p] = true
            readdir_idx[p] = indices[j]
          end
        when :stat
          paths.each_with_index do |p, j|
            sk[p] = true
            stat_log_idx[p] = indices[j] if vc.inside?(p, log)
          end
        else
          paths.each { |p| sk[p] = true }
        end
      end
      {
        name: name, sha256: sha256, dl: dl,
        record_taints: extra[:record_taints], folded: extra[:folded], dbx: extra[:dbx],
        externals: bidx[:externals], always_drop: bidx[:always_drop], by_kind: bidx[:by_kind],
        seen: seen, listed: listed, probe_idx: probe_idx,
        stat_log_idx: stat_log_idx, readdir_idx: readdir_idx
      }
    end

    # lines_of with a base: the records made or changed since the base's
    # lines were made (tracked via `VciCollector.delta`), in insertion order.
    def base_records(base)
      if (delta = VciCollector.delta)
        recs = VciCollector.records
        out = []
        delta.each_key do |k|
          next unless recs.key?(k)
          out << [k, recs[k]]
        end
        return out
      end
      snap = base[:snapshot]
      out = []
      VciCollector.records.each do |k, v|
        was = snap[k]
        out << [k, v] if was.nil? || was != Batch.sig(v)
      end
      out
    end

    # lines_of with a base: the indexes of the base's lines this process
    # does not have (see lines_of). Every other line of the base marks what
    # it records as seen (and a listing as listed), as lines_of marks its
    # own; the probes of a listing that stood for them alone in a directory
    # this process wrote in are added to `lines` again.
    def base_drops(base, lines, seen, listed, written, dbx)
      vc = VciCollector
      dbx_changed = dbx.to_a.sort_by { |k, _| k } != base[:dbx]
      # A directory this process wrote in is not folded (foldable_dir?).
      unfolded = written.empty? ? {} : base[:folded].select { |d, _| written.each_key.any? { |w| vc.inside?(w, d) } }
      seen.clear
      if WORKER_FILES == 1
        # Single-file forked child exits after writing its output: reuse base
        # hashes directly instead of duplicating thousands of entries.
        base[:seen].each { |k, h| seen[k] = h }
        listed.replace(base[:listed])
      else
        base[:seen].each { |k, h| seen[k] = h.dup }
        listed.replace(base[:listed])
      end
      always = base[:always_drop]
      drop = always.dup
      unless written.empty?
        probe_idx = base[:probe_idx]
        stat_log_idx = base[:stat_log_idx]
        seen_probe = seen[:probe]
        seen_stat = seen[:stat]
        written.each do |w, flag|
          if (idx = probe_idx[w])
            drop << idx
            seen_probe.delete(w)
          end
          if flag && (idx = stat_log_idx[w])
            drop << idx
            seen_stat.delete(w)
          end
        end
        unless unfolded.empty?
          readdir_idx = base[:readdir_idx]
          seen_readdir = seen[:readdir]
          unfolded.each do |d, (_, exclusive)|
            next unless exclusive && (idx = readdir_idx[d])
            drop << idx
            seen_readdir.delete(d)
            listed.delete(d)
          end
        end
      end
      if dbx_changed
        base[:by_kind].each do |ksym, (indices, packed_paths)|
          next if ksym == :module || ksym == :exclude || packed_paths.empty?
          sk = seen[ksym]
          packed_paths.split("\0").each_with_index do |p, j|
            next unless DB.exempt?(ksym, p)
            drop << indices[j]
            sk.delete(p)
            listed.delete(p) if ksym == :readdir
          end
        end
      end
      if drop.size > always.size
        drop.uniq!
        drop.sort!
      end
      seen_probe = seen[:probe]
      unfolded.each_value do |probes_packed, _|
        next if probes_packed.empty?
        probes_packed.split("\0").each do |p|
          next if written.key?(p) || seen_probe[p]
          seen_probe[p] = true
          lines << { kind: "probe", path: p }
        end
      end
      drop
    end

    # What the last lines_of with `shared: true` found for a file's process
    # to add to them (see Batch.share!), or nil.
    def shared_extra
      @shared_extra
    end

    # The milliseconds of each part of the last lines_of (2.7.14).
    def lines_parts
      @lines_parts || {}
    end

    # --- absent paths folded into a listing ----------------------------------
    #
    # `require "x/y"` makes Ruby stat <entry>/x/y.rb, .so and .bundle in
    # every $LOAD_PATH entry ahead of the one that has it, and
    # VciCollector.lookup / missing_feature record each one inside the
    # repository as a probe (a file created there later would be loaded
    # instead). An application with lib/ and vendor/ on its load path gets
    # thousands: vex-api about 10,000 a file (5,000 under lib, 5,000 under
    # vendor), 70 % of its manifest's entries.
    #
    # Probes whose fold_target is the same directory D, FOLD_MIN or more of
    # them, are recorded as D's listing instead. D is the deepest real
    # directory above the probe, and the path's component just below D (its
    # `child`: the probe itself, or the first missing directory on the way
    # to it, lib/abstract_controller for lib/abstract_controller/
    # asset_paths.rb) is absent. Any change that makes such a path exist
    # creates that child, a new name in D's listing, so the listing changes
    # whenever one of the probes would: it can only re-run more (a file
    # added to D that no probe named), never less. It is listed at exit, as
    # every listing is (vci hashes what D holds when it builds the manifest).
    #
    # Every absent path in the repository counts, a test's own
    # File.exist?("lib/x") as much as a load path probe: the records do not
    # say who made them, and folding one into a listing D already gets is
    # as sound for one as for the other. Not folded (left as probes):
    # - fewer than FOLD_MIN under D (a few probes are cheaper, and re-run
    #   less, than a listing);
    # - a probe whose path exists now, or whose path below D runs through a
    #   file or a symlink (a symlink's target can change without D's listing
    #   changing), or any directory from the repository to D that is a
    #   symlink;
    # - D under vci's temp dirs, a directory this process wrote in (its
    #   listing changes during the run), or one whose listing is exempt
    #   (DB.exempt?);
    # - D holding a test file of this process (a batch's: any of its files),
    #   unless the process lists D anyway: RSpec puts spec/ first on the load
    #   path (thousands of probes there), and a listing of spec/ (or test/,
    #   or the repository's root) would run every test whenever a test file
    #   is added, the most common change there is. lib/ and vendor/ (Rails
    #   puts both on the load path) hold none; lib/ is usually listed
    #   already (Zeitwerk's autoload_lib), so folding there costs nothing;
    # - a probe whose child git ignores (as a file or as a directory): vci
    #   leaves git-ignored children out of a listing (2.0.3), so creating it
    #   would not change D's listing. One `git check-ignore` a process for
    #   the children it has not asked about; when git does not answer
    #   nothing is folded.
    FOLD_MIN = 50

    #
    # `into` (lines_of with a base): the directories the shared lines folded
    # FOLD_MIN probes or more into, each of which takes any number of this
    # process's own probes, as folding the boot's and its own together does
    # (a batch's file process folds its own probes only).
    def fold_probes(lines, seen, listed, written, folded = nil, into: nil)
      prep = prepare_fold_probes(lines, seen, written, into: into)
      return lines unless prep
      apply_fold_probes(lines, prep, seen, listed, folded, written: written, allow_build: true)
    end

    def prepare_fold_probes(lines, seen, written, into: nil, pre_fs: nil)
      vc = VciCollector
      repo = vc.repo
      return nil unless repo && !repo.empty?
      lstats = pre_fs ? pre_fs[0] : {}
      dir_children = pre_fs ? pre_fs[1] : {}
      dir_fold = {}
      groups = {}
      collapsed = vc.collapsed_probes
      lines.each_with_index do |l, i|
        next unless l[:kind] == "probe"
        p = l[:path]
        d, child = fold_target_fast(p, repo, lstats, dir_children, dir_fold)
        next unless d
        entry = collapsed[p]
        w = entry ? entry[1].size : 1
        (groups[d] ||= []) << [i, child, w]
      end
      min = ->(d) { into&.key?(d) ? 1 : FOLD_MIN }
      groups.select! { |d, ps| ps.sum { |_, _, w| w } >= min.call(d) && foldable_dir?(d, repo, written, lstats, seen) }
      return nil if groups.empty?
      [groups, min, repo]
    end

    def start_fold_ignores(prep, written: nil, allow_build: true)
      groups, _, repo = prep
      children = groups.values.flat_map { |ps| ps.map { |_, c, _| c } }.uniq
      ask = children.reject { |c| ignore_memo.key?(c) }
      return [:resolved, nil] if ask.empty?
      resolved = resolve_non_ignored_with_rules(ask, repo, groups.keys, written, allow_build: allow_build)
      if resolved && !resolved.empty?
        ask = ask.reject { |c| resolved.key?(c) }
        return [:resolved, resolved] if ask.empty?
      end
      payload = ask.flat_map { |c| ["#{c}\0", "#{c}/\0"] }.join
      return nil if payload.bytesize >= 32_768
      io = Real.popen(["git", "-C", repo, "check-ignore", "--stdin", "-z"], "r+", err: File::NULL)
      io.write(payload)
      io.close_write
      [io, ask, resolved]
    rescue StandardError, NotImplementedError
      begin
        io&.close
      rescue StandardError
        nil
      end
      nil
    end

    def close_fold_ignores(handle)
      return unless handle
      return if handle[0] == :resolved
      io = handle[0]
      io.close if io && !io.closed?
    rescue StandardError
      nil
    end

    def apply_fold_probes(lines, prep, seen, listed, folded = nil, ignore_handle: nil, written: nil, allow_build: true)
      groups, min, repo = prep
      ignored = if ignore_handle
                  if ignore_handle[0] == :resolved
                    ignore_memo
                  else
                    io, ask, _resolved = ignore_handle
                    begin
                      out = io.read
                      io.close
                      if [0, 1].include?($?&.exitstatus)
                        got = out.to_s.split("\0").to_h { |p| [p, true] }
                        ask.each { |c| ignore_memo[c] = got.key?(c) || got.key?("#{c}/") }
                        ignore_memo
                      end
                    rescue StandardError, NotImplementedError
                      begin
                        io.close unless io.closed?
                      rescue StandardError
                        nil
                      end
                      nil
                    end
                  end
                else
                  all_children = groups.values.flat_map { |ps| ps.map { |_, c, _| c } }.uniq
                  ask = all_children.reject { |c| ignore_memo.key?(c) }
                  unless ask.empty?
                    resolved = resolve_non_ignored_with_rules(ask, repo, groups.keys, written, allow_build: allow_build)
                    ask = ask.reject { |c| resolved.key?(c) } if resolved && !resolved.empty?
                  end
                  ask.empty? ? ignore_memo : ignored_children(ask, repo)
                end
      return lines unless ignored
      drop = {}
      insert = {}
      groups.each do |d, ps|
        ps = ps.reject { |_, c, _| ignored[c] }
        next if ps.sum { |_, _, w| w } < min.call(d)
        ps.each { |i, _, _| drop[i] = true }
        # d => [packed probe paths joined by NUL, whether its listing is here for them alone].
        folded[d] = [ps.map { |i, _, _| lines[i][:path] }.join("\0"), false] if folded
        listed[d] = true
        next if seen[:readdir][d]
        seen[:readdir][d] = true
        folded[d][1] = true if folded
        insert[ps[0][0]] = { kind: "readdir", path: d }
      end
      return lines if drop.empty?
      out = []
      lines.each_with_index do |l, i|
        out << insert[i] if insert[i]
        out << l unless drop[i]
      end
      out
    end

    # Cached directory entries for `dir`: `[exact_hash, downcased_hash]`,
    # `:not_dir` (not a real directory or a symlink), or `:fallback` (could
    # not list, fall back to `lstat`).
    def dir_children_of(dir, cache, lstats)
      cache.fetch(dir) do
        st = lstat_of(dir, lstats)
        cache[dir] = if !st&.directory?
                       :not_dir
                     else
                       begin
                         exact = {}
                         folded = {}
                         Real.dir_children(dir).each do |name|
                           exact[name] = true
                           folded[name.downcase] = true
                         end
                         [exact, folded]
                       rescue SystemCallError
                         :fallback
                       end
                     end
      end
    end

    # Resolve directory `dir` (inside `repo`, canonical ASCII) into `dir_fold`:
    # - `[:dir, exact, folded]`: `dir` is an existing real directory under `repo`
    # - `[:missing, d, child]`: `dir` does not exist; `d` is the deepest real
    #   directory above it and `child` is its first missing segment
    # - `:none`: an ancestor is not a real directory (file or symlink)
    # - `:fallback`: could not list a directory, fall back to `fold_target`
    def dir_fold_state(dir, repo, lstats, dir_children, dir_fold)
      state = dir_fold[dir]
      return state if state
      if dir == repo
        entries = dir_children_of(repo, dir_children, lstats)
        return dir_fold[repo] = if entries == :fallback
                                  :fallback
                                elsif entries == :not_dir
                                  :none
                                else
                                  [:dir, entries[0], entries[1]]
                                end
      end
      slash = dir.rindex("/")
      parent = slash.zero? ? "/" : dir[0, slash]
      name = dir[(slash + 1)..]
      pstate = dir_fold_state(parent, repo, lstats, dir_children, dir_fold)
      return dir_fold[dir] = pstate unless pstate.is_a?(Array) && pstate[0] == :dir
      exact = pstate[1]
      folded = pstate[2]
      exists = if exact.key?(name)
                 true
               elsif !folded.key?(name.downcase)
                 false
               else
                 !lstat_of(dir, lstats).nil?
               end
      return dir_fold[dir] = [:missing, parent, dir] unless exists
      entries = dir_children_of(dir, dir_children, lstats)
      dir_fold[dir] = if entries == :fallback
                        :fallback
                      elsif entries == :not_dir
                        :none
                      else
                        [:dir, entries[0], entries[1]]
                      end
    end

    # Top-down equivalent of `fold_target` with cached parent-directory states:
    # probes sharing a missing ancestor directory hit `dir_fold` in O(1), and
    # probes directly inside an existing directory check its cached child set
    # without syscalls while preserving exact behavior on symlinks,
    # case-insensitive filesystems, and non-ASCII or non-canonical paths.
    def fold_target_fast(p, repo, lstats, dir_children, dir_fold)
      vc = VciCollector
      return nil unless p != repo && vc.inside?(p, repo)
      if !p.ascii_only? || p.end_with?("/") || p.include?("//") ||
         (p.include?("/.") && (p.include?("/./") || p.include?("/../") || p.end_with?("/.", "/..")))
        return fold_target(p, repo, lstats)
      end
      slash = p.rindex("/")
      dir = slash.zero? ? "/" : p[0, slash]
      state = dir_fold_state(dir, repo, lstats, dir_children, dir_fold)
      return fold_target(p, repo, lstats) if state == :fallback
      return nil if state == :none
      return [state[1], state[2]] if state[0] == :missing
      base = p[(slash + 1)..]
      exact = state[1]
      folded = state[2]
      return nil if exact.key?(base)
      return [dir, p] unless folded.key?(base.downcase)
      lstat_of(p, lstats) ? nil : [dir, p]
    end

    # [D, child] for an absent path `p` in the repository (see fold_probes),
    # or nil.
    def fold_target(p, repo, lstats)
      vc = VciCollector
      return nil unless p != repo && vc.inside?(p, repo)
      return nil if lstat_of(p, lstats)
      child = p
      loop do
        parent = Real.dirname(child)
        return nil if parent == child || !vc.inside?(parent, repo)
        st = lstat_of(parent, lstats)
        return st.directory? ? [parent, child] : nil if st
        child = parent
      end
    end

    def foldable_dir?(d, repo, written, lstats, seen)
      vc = VciCollector
      return false unless classify(d) == [:path, d]
      return false if !seen[:readdir][d] && test_files.any? { |t| vc.inside?(t, d) }
      return false if DB.exempt?(:readdir, d) || ignored_prefixes.any? { |x| vc.inside?(d, x) }
      return false if written.each_key.any? { |w| vc.inside?(w, d) }
      cur = d
      while vc.inside?(cur, repo)
        st = lstat_of(cur, lstats)
        return false unless st&.directory?
        break if cur == repo
        cur = Real.dirname(cur)
      end
      true
    end

    # The test files of this process (a batch's: all of them), absolute.
    def test_files
      @test_files ||= ((BATCH_IDS || []) + [VciCollector.test_id]).compact.uniq.map do |id|
        Real.expand_path(id, VciCollector.root)
      end
    end

    def lstat_of(p, lstats)
      lstats.fetch(p) do
        lstats[p] = begin
          Real.lstat(p)
        rescue SystemCallError
          nil
        end
      end
    end

    # child => whether git ignores it (as a file or as a directory), for
    # every child asked about so far in this process (and, in a batch's
    # file process, by the process it forked from: Batch.share!); nil when
    # git did not answer.
    def ignored_children(children, repo)
      ask = children.reject { |c| ignore_memo.key?(c) }
      unless ask.empty?
        got = git_check_ignore(repo, ask.flat_map { |c| [c, "#{c}/"] })
        return nil unless got
        ask.each { |c| ignore_memo[c] = got.key?(c) || got.key?("#{c}/") }
      end
      ignore_memo
    end

    def ignore_memo
      memo = (@ignore_memo ||= {})
      if @ignore_memo_packed && !@ignore_memo_packed.empty?
        @ignore_memo_packed.each do |t_str, f_str|
          t_str.split("\0").each { |p| memo[p] = true } unless t_str.empty?
          f_str.split("\0").each { |p| memo[p] = false } unless f_str.empty?
        end
        @ignore_memo_packed.clear
      end
      memo
    end

    def ignore_memo_for_children
      memo = ignore_memo
      return nil if memo.empty?
      t_paths = []
      f_paths = []
      memo.each { |p, v| (v ? t_paths : f_paths) << p }
      [t_paths.join("\0"), f_paths.join("\0")]
    end

    def learn_ignored(memo)
      if memo.is_a?(Array) && memo.size == 2 && memo[0].is_a?(String) && memo[1].is_a?(String)
        (@ignore_memo_packed ||= []) << memo
      elsif memo.is_a?(Hash) && !memo.empty?
        ignore_memo.merge!(memo)
      end
    end

    def ignore_rules_for_children
      @ignore_rules
    end

    def learn_ignore_rules(rules)
      @ignore_rules = rules.is_a?(Hash) ? rules : nil
      @ignore_rules_compiled = nil
    end

    # The `paths` (absolute, in the repository) git ignores, as a Hash of
    # path => true; nil unless git answered (exit 0: some, 1: none).
    def git_check_ignore(repo, paths)
      out = nil
      payload = paths.map { |p| "#{p}\0" }.join
      Real.popen(["git", "-C", repo, "check-ignore", "--stdin", "-z"], "r+", err: File::NULL) do |io|
        if payload.bytesize < 32_768
          io.write(payload)
          io.close_write
          out = io.read
        else
          writer = Thread.new do
            VciCollector.quiet do
              io.write(payload)
              io.close_write
            end
          end
          out = io.read
          writer.join
        end
      end
      return nil unless [0, 1].include?($?&.exitstatus)
      out.to_s.split("\0").to_h { |p| [p, true] }
    rescue StandardError, NotImplementedError
      nil
    end

    def meta
      {
        v: 1, kind: "meta", testId: VciCollector.test_id, adapter: "rails",
        ruby: Probe.ruby_version, engine: Probe.engine,
        rails: Probe.rails_version, bundler: Probe.bundler_version, runner: Probe.runner_version,
        root: VciCollector.root, platform: RUBY_PLATFORM, collector: "vci_collector@#{VERSION}",
        db: DB.adapters, tz: Tz.source
      }.tap { |m| m[:shard] = Batch.shard if Batch.shard }
    end

    # The test framework reported results and no failure or error among
    # them (what a non-zero exit then came from is something else).
    def framework_clean?
      if RUNNER == "rspec"
        c = RSpecSupport.counts
        c[:started].positive? && (c[:failed] + c[:errors]).zero?
      else
        mt = VciCollector.instance_variable_get(:@minitest)
        !mt.nil? && (mt.failures + mt.errors).zero?
      end
    end

    def result(status)
      return RSpecSupport.result(status) if RUNNER == "rspec"
      mt = VciCollector.instance_variable_get(:@minitest)
      unless mt
        return { kind: "result", state: "failed", tests: 0, failed: 1, skipped: 0, durationMs: 0,
                 exitStatus: status, why: "no Minitest results (not a Minitest file, or it never ran)" }
      end
      failed = mt.failures + mt.errors
      state = if failed.positive? || status != 0 then "failed"
              elsif mt.count.zero? then "no-tests"
              elsif mt.skips.positive? then "passed"
              elsif mt.no_assertions.positive? || mt.assertions.zero? then "no-assertions"
              else "passed"
              end
      { kind: "result", state: state, tests: mt.count, failed: failed.positive? || status.zero? ? failed : 1,
        skipped: mt.skips, assertions: mt.assertions, noAssertions: mt.no_assertions,
        durationMs: mt.duration_ms, exitStatus: status }
    end
  end

  # Gems are identified by name and version; this checks that what was
  # loaded is what that version is. For every gem a test used: the gem's
  # archive in the RubyGems cache must have the sha256 Gemfile.lock records
  # (CHECKSUMS), and every file of the gem the test loaded or read must be
  # the archive's copy (a hot-patched installed gem taints). Files a gem
  # compiles at install time (extensions built from source) are not in the
  # archive and are covered by the version only.
  module Checks
    module_function

    def run
      out = []
      if RubyVM::InstructionSequence.respond_to?(:load_iseq) && !IseqCache.own?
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

    # Finish evaluating boot-time checks from the lightweight snapshot taken by
    # eager `Probe.capture_boot!` without having loaded `:output_core` during
    # `Rails.application.initialize!`.
    def run_from_boot(snap)
      out = []
      if snap[:iseq_load] && !IseqCache.own?
        out << "ruby:iseq-cache (RubyVM::InstructionSequence.load_iseq is defined, e.g. by Bootsnap's compile cache: code may not be compiled from the hashed source; set DISABLE_BOOTSNAP=1)"
      end
      if snap[:bootsnap_lpc]
        out << "ruby:bootsnap-load-path-cache (requires are answered from a cache; set DISABLE_BOOTSNAP=1)"
      end
      bs = bootsnap_patched
      unless bs.empty?
        out << "ruby:bootsnap-compile-cache (#{bs.join(", ")}: YAML, JSON or compiled code is served from Bootsnap's cache, read in C, not from the file vci hashes; do not call Bootsnap.setup with a compile cache in the test environment)"
      end
      out << "rails:spring (Spring preloads the application in another process)" if snap[:spring]
      VciCollector.expanded_load_path(snap[:load_path] || $LOAD_PATH).each do |e|
        next if VciCollector.inside?(e, VciCollector.repo)
        next if Output.ruby_load_dirs.any? { |d| VciCollector.inside?(e, d) }
        next if Gems.spec_for(e) || Gems.under_root?(e)
        next if Output.ignored_prefixes.any? { |p| VciCollector.inside?(e, p) }
        out << "ruby:load-path-outside-repository:#{e}"
      end
      if snap[:has_bundler]
        gf = snap[:gemfile].to_s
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

    # Bootsnap's compile caches prepend modules to YAML/Psych, JSON and
    # RubyVM::InstructionSequence (Bootsnap.setup installs them whatever
    # DISABLE_BOOTSNAP says).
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

  module Probe
    module_function

    def ruby_version
      "#{RUBY_VERSION}p#{RUBY_PATCHLEVEL}"
    end

    def engine
      "#{RUBY_ENGINE} #{RUBY_ENGINE_VERSION}"
    end

    # The Rails version: Rails::VERSION once Rails is loaded, else the
    # bundle's railties (whose version Rails::VERSION is). A file that never
    # loads Rails (a spec loading only spec_helper, a Minitest file under
    # test/lib requiring only minitest and plain Ruby) reports the same
    # version as the probe, which boots the application; with neither
    # (a project without Rails) it is "", on both sides.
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

    # The test frameworks of the bundle: "minitest 6.0.6", and when the
    # bundle has RSpec, "; rspec-core 3.13.6, rspec-expectations ..., ...".
    # The same in every process of a project (probe, Minitest and RSpec
    # files): taken from the bundle's specs, not from what a file loaded.
    def runner_version
      parts = []
      mt = defined?(::Minitest::VERSION) ? ::Minitest::VERSION : spec_version("minitest")
      parts << "minitest #{mt}" if mt
      rs = RSPEC_GEMS.filter_map { |n| (v = spec_version(n)) && "#{n} #{v}" }
      rs << "rspec-core #{::RSpec::Core::Version::STRING}" if rs.empty? && defined?(::RSpec::Core::Version::STRING)
      parts << rs.join(", ") unless rs.empty?
      parts.join("; ")
    end

    # Libraries whose version the gem versions do not fix. Not OpenSSL: Ruby
    # links the platform's (Homebrew's 3.6 on a Mac, Ubuntu's 3.0 or a 3.5 on a
    # runner), so comparing it would rule out every cross-platform skip; its
    # algorithms compute the same results (see README, "Rails limitations").
  end
end
# === VCI_LAZY: ignore_rules ===
module VciCollector
  module Output
    module_function

    GIT_OVERRIDE_ENVS = %w[
      GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_CONFIG_PARAMETERS GIT_CONFIG
    ].freeze

    GIT_IGNORE_UNSAFE_CONFIG_KEYS = {
      "core.excludesfile" => true,
      "core.ignorecase" => true,
      "core.bare" => true,
      "core.worktree" => true,
      "include.path" => true
    }.freeze

    def git_on_path?
      path = ENV["PATH"].to_s
      return @git_on_path if @git_on_path_for == path
      @git_on_path_for = path
      @git_on_path = path.split(File::PATH_SEPARATOR).any? do |dir|
        next false if dir.empty?
        cand = File.join(dir, "git")
        st = begin
          Real.stat(cand)
        rescue SystemCallError
          nil
        end
        st&.file? && File.executable?(cand)
      end
    end

    def safe_git_env_for_ignore?
      return false if GIT_OVERRIDE_ENVS.any? { |k| !(v = ENV[k]).nil? && !v.empty? }
      cnt = ENV["GIT_CONFIG_COUNT"]
      if cnt && !cnt.empty?
        return false unless /\A\d+\z/.match?(cnt)
        n = cnt.to_i
        n.times do |i|
          k = ENV["GIT_CONFIG_KEY_#{i}"].to_s.downcase
          return false if GIT_IGNORE_UNSAFE_CONFIG_KEYS.key?(k) || k.start_with?("includeif.")
        end
      end
      true
    end

    # Stat fingerprint for a config/ignore file (or `:absent` when ENOENT,
    # `:unsupported` when symlink/non-regular/unstatable).
    def ignore_file_stat_token(path)
      st = Real.lstat(path)
      return :unsupported if st.symlink? || !st.file?
      [st.dev, st.ino, st.mtime.tv_sec, st.mtime.tv_nsec, st.size]
    rescue Errno::ENOENT, Errno::ENOTDIR
      :absent
    rescue SystemCallError
      :unsupported
    end

    def ignore_path_stat_token(path)
      st = Real.lstat(path)
      return :unsupported if st.symlink?
      [st.ftype, st.dev, st.ino, st.mtime.tv_sec, st.mtime.tv_nsec, st.size]
    rescue Errno::ENOENT, Errno::ENOTDIR
      :absent
    rescue SystemCallError
      :unsupported
    end

    def resolve_git_dirs(repo)
      dot_git = File.join(repo, ".git")
      st = begin
        Real.lstat(dot_git)
      rescue SystemCallError
        nil
      end
      return nil if st.nil? || st.symlink?
      git_dir = if st.directory?
                  dot_git
                elsif st.file?
                  raw = begin
                    Real.binread(dot_git)
                  rescue SystemCallError
                    return nil
                  end
                  m = /\Agitdir:[ \t]*([^\r\n]+)\r?\n?\z/.match(raw)
                  return nil unless m
                  gd = m[1].strip
                  gd = Real.expand_path(gd, repo) unless gd.start_with?("/")
                  gst = begin
                    Real.lstat(gd)
                  rescue SystemCallError
                    nil
                  end
                  return nil unless gst && !gst.symlink? && gst.directory?
                  gd
                else
                  return nil
                end
      head_st = begin
        Real.lstat(File.join(git_dir, "HEAD"))
      rescue SystemCallError
        nil
      end
      return nil unless head_st && !head_st.symlink?
      common_dir = git_dir
      cd_file = File.join(git_dir, "commondir")
      cd_st = begin
        Real.lstat(cd_file)
      rescue Errno::ENOENT, Errno::ENOTDIR
        nil
      rescue SystemCallError
        return nil
      end
      if cd_st
        return nil if cd_st.symlink? || !cd_st.file?
        raw = begin
          Real.binread(cd_file).strip
        rescue SystemCallError
          return nil
        end
        return nil if raw.empty?
        cd = raw.start_with?("/") ? raw : Real.expand_path(raw, git_dir)
        cst = begin
          Real.lstat(cd)
        rescue SystemCallError
          nil
        end
        return nil unless cst && !cst.symlink? && cst.directory?
        common_dir = cd
      end
      [dot_git, git_dir, common_dir]
    end

    def git_config_false?(val)
      v = val.to_s.sub(/[;#].*\z/, "").strip.downcase
      v == "false" || v == "no" || v == "off" || v == "0"
    end

    # Fail-closed check that a git config file does not alter ignore semantics
    # via `[include]`/`[includeIf]`, `core.excludesfile`, `core.ignorecase`,
    # `core.bare = true`, or `core.worktree`.
    def safe_git_config_for_ignore?(content)
      return false if content.include?("\0")
      text = content.dup.force_encoding(Encoding::UTF_8)
      return false unless text.valid_encoding?
      section = nil
      text.each_line do |raw_line|
        line = raw_line.strip
        next if line.empty? || line.start_with?("#", ";")
        if line.start_with?("[")
          m = /\A\[([A-Za-z0-9-]+)(?:[ \t]+"[^"]*")?\][ \t]*(?:[;#].*)?\z/.match(line)
          return false unless m
          section = m[1].downcase
          return false if section == "include" || section == "includeif"
          next
        end
        next unless section == "core"
        return false if line.end_with?("\\")
        k, v = line.split("=", 2)
        key = k.to_s.strip.downcase
        case key
        when "excludesfile", "worktree"
          return false
        when "ignorecase", "bare"
          return false if v.nil? || !git_config_false?(v)
        end
      end
      true
    end

    # Parse positive patterns from a gitignore/exclude file into conservative
    # regexps: negation (`!`) rules can only un-ignore and are skipped; any
    # unsupported syntax (`\`, `[`, `]`, `**`, non-ASCII) fails closed (`nil`).
    def parse_gitignore_positive_rules(content, base)
      return nil if content.include?("\0")
      rules = []
      content.each_line do |raw_line|
        line = raw_line.chomp
        line = line.byteslice(0, line.bytesize - 1) if line.end_with?("\r")
        next if line.empty? || line.start_with?("#")
        return nil unless line.ascii_only?
        return nil if line.include?("\\")
        line = line.sub(/ +\z/, "")
        next if line.empty? || line.start_with?("!")
        return nil if line.include?("[") || line.include?("]") || line.include?("**")
        line = line.byteslice(0, line.bytesize - 1) while line.end_with?("/")
        next if line.empty?
        anchored = line.start_with?("/") || line.include?("/")
        pat = line.start_with?("/") ? line.byteslice(1, line.bytesize - 1) : line
        next if pat.empty?
        return nil if pat.include?("//")
        re_src = +'\A'
        pat.each_char do |ch|
          re_src << case ch
                    when "*" then "[^/]*"
                    when "?" then "[^/]"
                    else Regexp.escape(ch)
                    end
        end
        re_src << '\z'
        rules << [base, anchored, re_src]
      end
      rules
    end

    def build_ignore_rules(repo, dirs)
      return nil unless repo && !repo.empty? && repo.ascii_only? && !dirs.empty?
      return nil unless git_on_path? && safe_git_env_for_ignore?
      gdirs = resolve_git_dirs(repo)
      return nil unless gdirs
      dot_git, git_dir, common_dir = gdirs

      stats = []
      seen_stat = {}
      record_path_stat = lambda do |path, is_file|
        return seen_stat[path] if seen_stat.key?(path)
        tok = is_file ? ignore_file_stat_token(path) : ignore_path_stat_token(path)
        return nil if tok == :unsupported
        seen_stat[path] = tok
        stats << [path, is_file, tok]
        tok
      end

      return nil unless record_path_stat.call(dot_git, false)
      return nil unless record_path_stat.call(File.join(git_dir, "HEAD"), true)
      if git_dir != dot_git
        return nil unless record_path_stat.call(File.join(git_dir, "commondir"), true)
      end

      # Validate git config files that git check-ignore reads.
      nosys = ENV["GIT_CONFIG_NOSYSTEM"].to_s.strip.downcase
      skip_sys = nosys == "1" || nosys == "true" || nosys == "yes" || nosys == "on"
      config_files = []
      config_files << "/etc/gitconfig" unless skip_sys
      if ENV.key?("GIT_CONFIG_GLOBAL")
        gc = ENV["GIT_CONFIG_GLOBAL"].to_s
        config_files << gc unless gc.empty? || gc == "/dev/null"
      else
        xdg = ENV["XDG_CONFIG_HOME"].to_s
        home = ENV["HOME"].to_s
        if !xdg.empty?
          config_files << File.join(xdg, "git", "config")
        elsif !home.empty?
          config_files << File.join(home, ".config", "git", "config")
        end
        config_files << File.join(home, ".gitconfig") unless home.empty?
      end
      config_files << File.join(common_dir, "config")
      config_files << File.join(git_dir, "config.worktree")

      config_files.uniq.each do |cf|
        tok = record_path_stat.call(cf, true)
        return nil unless tok
        next if tok == :absent
        raw = begin
          Real.binread(cf)
        rescue SystemCallError
          return nil
        end
        return nil unless safe_git_config_for_ignore?(raw)
      end

      # Collect default global ignore, repo info/exclude, and ancestor .gitignore files.
      ignore_sources = []
      xdg = ENV["XDG_CONFIG_HOME"].to_s
      home = ENV["HOME"].to_s
      if !xdg.empty?
        ignore_sources << [File.join(xdg, "git", "ignore"), ""]
      elsif !home.empty?
        ignore_sources << [File.join(home, ".config", "git", "ignore"), ""]
      end
      ignore_sources << [File.join(common_dir, "info", "exclude"), ""]

      known_dirs = {}
      seen_ignore = {}
      vc = VciCollector
      repo_len = repo.bytesize
      dirs.each do |d|
        return nil unless d.is_a?(String) && d.ascii_only? && vc.inside?(d, repo)
        known_dirs[d] = true
        cur = d
        chain = []
        loop do
          chain << cur
          break if cur == repo
          # Fail closed if a nested git repository / submodule exists along the chain.
          sub_git = File.join(cur, ".git")
          tok = record_path_stat.call(sub_git, false)
          return nil unless tok == :absent
          slash = cur.rindex("/")
          return nil unless slash
          cur = slash.zero? ? "/" : cur[0, slash]
          return nil unless vc.inside?(cur, repo)
        end
        chain.reverse_each do |dir|
          gi = File.join(dir, ".gitignore")
          next if seen_ignore.key?(gi)
          seen_ignore[gi] = true
          base = dir == repo ? "" : dir.byteslice(repo_len + 1, dir.bytesize - repo_len - 1)
          ignore_sources << [gi, base]
        end
      end

      rules = []
      ignore_sources.each do |path, base|
        tok = record_path_stat.call(path, true)
        return nil unless tok
        next if tok == :absent
        raw = begin
          Real.binread(path)
        rescue SystemCallError
          return nil
        end
        parsed = parse_gitignore_positive_rules(raw, base)
        return nil unless parsed
        rules.concat(parsed)
      end

      { repo: repo, known_dirs: known_dirs, stats: stats, rules: rules }
    rescue StandardError
      nil
    end

    def ignore_rules_written_clean?(snap, written)
      return true unless written && !written.empty?
      written.each_key do |w|
        return false if w.end_with?("/.gitignore", "/.git", "/info/exclude", "/.gitconfig", "/git/config", "/git/ignore")
      end
      snap[:stats].each do |path, _, _|
        return false if written.key?(path)
      end
      true
    end

    def ignore_rules_valid?(snap, repo, dirs, written)
      return false unless snap.is_a?(Hash) && snap[:repo] == repo
      return false unless safe_git_env_for_ignore?
      kdirs = snap[:known_dirs]
      return false unless kdirs.is_a?(Hash) && dirs.all? { |d| kdirs.key?(d) }
      return false unless ignore_rules_written_clean?(snap, written)
      snap[:stats].each do |path, is_file, want_tok|
        got = is_file ? ignore_file_stat_token(path) : ignore_path_stat_token(path)
        return false unless got == want_tok
      end
      true
    rescue StandardError
      false
    end

    def compiled_ignore_rules(snap)
      if @ignore_rules_compiled && @ignore_rules_compiled[0].equal?(snap)
        return @ignore_rules_compiled[1]
      end
      root_unanchored = []
      root_anchored = []
      scoped = {}
      snap[:rules].each do |base, anchored, re_src|
        re = Regexp.new(re_src)
        if base.empty?
          (anchored ? root_anchored : root_unanchored) << re
        else
          pair = (scoped[base] ||= [[], []])
          (anchored ? pair[0] : pair[1]) << re
        end
      end
      root_u_re = root_unanchored.empty? ? nil : (root_unanchored.size == 1 ? root_unanchored[0] : Regexp.union(root_unanchored))
      root_a_re = root_anchored.empty? ? nil : (root_anchored.size == 1 ? root_anchored[0] : Regexp.union(root_anchored))
      scoped_list = scoped.map do |base, (anc, unanc)|
        [
          "#{base}/",
          anc.empty? ? nil : (anc.size == 1 ? anc[0] : Regexp.union(anc)),
          unanc.empty? ? nil : (unanc.size == 1 ? unanc[0] : Regexp.union(unanc))
        ]
      end
      compiled = [root_u_re, root_a_re, scoped_list, {}]
      @ignore_rules_compiled = [snap, compiled]
      compiled
    end

    def ignore_rules_definitely_not_ignored?(snap, child, repo_prefix, compiled = nil)
      return false unless child.is_a?(String) && child.ascii_only? && child.start_with?(repo_prefix)
      return false if child.end_with?("/") || child.include?("//") ||
                      (child.include?("/.") && (child.include?("/./") || child.include?("/../") || child.end_with?("/.", "/..")))
      rel = child.byteslice(repo_prefix.bytesize, child.bytesize - repo_prefix.bytesize)
      return false if rel.empty?
      compiled ||= compiled_ignore_rules(snap)
      root_u_re, root_a_re, scoped_list, dir_cache = compiled
      return true if root_u_re.nil? && root_a_re.nil? && scoped_list.empty?

      slash = rel.rindex("/")
      if slash
        dir_rel = rel.byteslice(0, slash)
        base_name = rel.byteslice(slash + 1, rel.bytesize - slash - 1)
        dir_ok = dir_cache[dir_rel]
        if dir_ok.nil?
          dir_segs = dir_rel.split("/")
          dir_ok = true
          if root_u_re && dir_segs.any? { |seg| root_u_re.match?(seg) }
            dir_ok = false
          elsif root_a_re
            acc = +""
            dir_segs.each do |seg|
              acc = acc.empty? ? seg.dup : "#{acc}/#{seg}"
              if root_a_re.match?(acc)
                dir_ok = false
                break
              end
            end
          end
          if dir_ok && !scoped_list.empty?
            scoped_list.each do |base_prefix, anc_re, unanc_re|
              next unless dir_rel.start_with?(base_prefix)
              sub_rel = dir_rel.byteslice(base_prefix.bytesize, dir_rel.bytesize - base_prefix.bytesize)
              next if sub_rel.empty?
              sub_segs = sub_rel.split("/")
              if unanc_re && sub_segs.any? { |seg| unanc_re.match?(seg) }
                dir_ok = false
                break
              end
              if anc_re
                acc = +""
                sub_segs.each do |seg|
                  acc = acc.empty? ? seg.dup : "#{acc}/#{seg}"
                  if anc_re.match?(acc)
                    dir_ok = false
                    break
                  end
                end
                break unless dir_ok
              end
            end
          end
          dir_cache[dir_rel] = dir_ok
        end
        return false unless dir_ok
        return false if root_u_re && root_u_re.match?(base_name)
        return false if root_a_re && root_a_re.match?(rel)
        unless scoped_list.empty?
          scoped_list.each do |base_prefix, anc_re, unanc_re|
            next unless rel.start_with?(base_prefix)
            sub_rel = rel.byteslice(base_prefix.bytesize, rel.bytesize - base_prefix.bytesize)
            next if sub_rel.empty?
            return false if unanc_re && unanc_re.match?(base_name)
            return false if anc_re && anc_re.match?(sub_rel)
          end
        end
      else
        return false if root_u_re && root_u_re.match?(rel)
        return false if root_a_re && root_a_re.match?(rel)
      end
      true
    end

    # Prove non-ignored children without spawning `git check-ignore --stdin -z`.
    # In forked children (`allow_build: false`), strictly fails closed if any
    # new directory appears or any snapshotted ignore/config file changed.
    def resolve_non_ignored_with_rules(children, repo, dirs, written, allow_build: true)
      snap = @ignore_rules
      valid = snap && ignore_rules_valid?(snap, repo, dirs, written)
      if !valid
        return nil unless allow_build
        snap = build_ignore_rules(repo, dirs)
        return nil unless snap && ignore_rules_written_clean?(snap, written)
        @ignore_rules = snap
        @ignore_rules_compiled = nil
      end
      compiled = compiled_ignore_rules(snap)
      repo_prefix = repo.end_with?("/") ? repo : "#{repo}/"
      resolved = {}
      children.each do |c|
        resolved[c] = false if ignore_rules_definitely_not_ignored?(snap, c, repo_prefix, compiled)
      end
      resolved
    rescue StandardError
      nil
    end
  end
end
# === VCI_LAZY: gem_verify ===
module VciCollector
  module GemVerify
    module_function

    def lock_info
      @lock_info ||= begin
        lock = (::Bundler.default_lockfile.to_s rescue nil)
        out = {}
        sha = "none"
        if lock && VciCollector.quiet { Real.file?(lock) }
          raw = VciCollector.quiet { Real.binread(lock) }
          sha = sha256_bytes_hex(raw, fast_sha256)
          in_section = false
          raw.each_line do |line|
            if line.start_with?("CHECKSUMS")
              in_section = true
              next
            end
            in_section = false if in_section && !line.start_with?(" ")
            next unless in_section
            m = line.match(/\A\s+(\S+) \(([^)]+)\)(?: sha256=([0-9a-f]{64}))?/)
            out["#{m[1]}-#{m[2]}"] = m[3] if m && m[3]
          end
        end
        { checksums: out, sha256: sha }
      end
    end

    def lock_checksums
      lock_info[:checksums]
    end

    def lockfile_sha256
      lock_info[:sha256]
    end

    # What earlier checks in this process found (a batch's file process
    # starts with its boot's or slot's, Batch.share!): a gem's own problems
    # (full name => taints: no archive, a checksum Gemfile.lock does not
    # have) and its files' ([full name, path] => [taint or nil, the file's
    # place in the archive or nil]). A file is compared once.
    def done
      materialize_clean!
      @done ||= { gems: {}, files: {} }
    end

    CLEAN_RESULT = [nil, nil].freeze

    def done_for_children
      d = done
      roots = @gem_roots || {}
      clean_roots = {}
      other_files = {}
      if @clean_rels && !@clean_rels.empty?
        @clean_rels.each do |fn, (root, rel_hash)|
          clean_roots[fn] = [root, rel_hash.keys] unless rel_hash.empty?
        end
      end
      d[:files].each do |(fn, path), res|
        if res && res[0].nil?
          root = roots[fn]
          if root && path.start_with?(prefix = "#{root}/")
            rel = path.byteslice(prefix.bytesize, path.bytesize - prefix.bytesize)
            entry = (clean_roots[fn] ||= [root, []])
            entry[1] << rel
            next
          end
        end
        other_files[[fn, path]] = res
      end
      packed_clean = {}
      clean_roots.each do |fn, (root, rels)|
        packed_clean[fn] = [root, rels.join("\0")] unless rels.empty?
      end
      { compact: true, gems: d[:gems], clean_by_gem: packed_clean, files: other_files }
    end

    def archive_sha256s
      @archive_sha256 || {}
    end

    def learn(found)
      return unless found.is_a?(Hash)
      d = done
      d[:gems].merge!(found[:gems] || {})
      d[:files].merge!(found[:files] || {})
      if found[:compact] && (cbg = found[:clean_by_gem]).is_a?(Hash) && !cbg.empty?
        roots = (@gem_roots ||= {})
        crels = (@clean_rels ||= {})
        cbg.each do |fn, (root, rels)|
          roots[fn] ||= root
          entry = crels[fn]
          if entry.nil?
            h = {}
            each_clean_rel(rels) { |r| h[r] = true }
            crels[fn] = [root, h] unless h.empty?
          elsif entry[0] == root
            h = entry[1]
            each_clean_rel(rels) { |r| h[r] = true }
          else
            prefix = "#{root}/"
            each_clean_rel(rels) { |r| d[:files][[fn, "#{prefix}#{r}"]] = CLEAN_RESULT }
          end
        end
      end
    end

    def learn_archives(shas)
      return unless shas.is_a?(Hash) && !shas.empty?
      (@archive_sha256 ||= {}).merge!(shas)
    end

    # Thresholds for spawning forked worker processes (`Batch.fork_own`).
    # Ruby's `Digest::SHA256` holds the GVL and runs pure-C SHA-256; switching
    # to `OpenSSL::Digest` (hardware SHA-NI/AVX2 in libcrypto) with a reused
    # 64 KiB read buffer via `Real.open` cuts single-process hashing ~4-5x.
    # Ruby `Thread`s serialize on the GVL for small files and run slower;
    # `fork` bypasses the GVL and scales cleanly once work exceeds fork+IPC
    # overhead (large installed file sets, large archive totals, or cold
    # `read_archive` tarball unpacking).
    READ_BUF_BYTES = 65_536
    PARALLEL_FILES_MIN = 1_500
    PARALLEL_ARCHIVE_BYTES_MIN = 32 * 1024 * 1024
    PARALLEL_COLD_ARCHIVES_MIN = 2

    BUNDLE_VERIFY_MAGIC = "VCI-GEM-BUNDLE-VERIFY-V2\n"
    BUNDLE_VERIFY_MAGIC_BIN = BUNDLE_VERIFY_MAGIC.b.freeze
    STAT_PACK = "q>q>Q>q>L>q>L>L>"
    STAT_BYTES = 52
    STAT_SHA_BYTES = STAT_BYTES + 32
    ZERO_STAT = ("\0" * STAT_BYTES).b.freeze
    ZERO_SHA = ("\0" * 32).b.freeze

    def preverified_for_children(exclude_known: false)
      raw = @preverified_raw
      return @preverified if raw.nil? || raw.empty?
      out = @preverified ? @preverified.dup : {}
      known = exclude_known ? done[:files] : nil
      known_any = known && !known.empty?
      crels = exclude_known ? @clean_rels : nil
      raw.each do |fn, (root, cfiles)|
        cset = (crels && (ce = crels[fn]) && ce[0] == root) ? ce[1] : nil
        prefix = known_any ? "#{root}/" : nil
        smap = {}
        cfiles.each do |rel, val|
          next if cset && cset.key?(rel)
          if known_any
            r = known[[fn, "#{prefix}#{rel}"]]
            next if r && r[0].nil?
          end
          if val.is_a?(String) && val.bytesize == STAT_SHA_BYTES
            next if val.start_with?(ZERO_STAT)
            next if val.getbyte(STAT_BYTES) == 0 && val.end_with?(ZERO_SHA) &&
                    !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
            st_bin = val.byteslice(0, STAT_BYTES)
          else
            st_bin = val.is_a?(Array) ? val[0] : val
            next unless st_bin && st_bin != ZERO_STAT
            next if val.is_a?(Array) && val[1] == ZERO_SHA && !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
          end
          smap[rel] = st_bin
        end
        out[fn] = [root, smap] unless smap.empty?
      end
      out
    end

    def learn_preverified(pv)
      return unless pv.is_a?(Hash) && !pv.empty?
      (@preverified ||= {}).merge!(pv)
    end

    def relocatable_path(abs)
      return "A:#{abs}" unless abs.is_a?(String) && !abs.empty?
      root = VciCollector.root
      if root && !root.empty?
        if @reloc_root != root
          @reloc_root = root
          @reloc_root_slash = root.end_with?("/") ? root : "#{root}/"
        end
        if abs.start_with?(@reloc_root_slash)
          return "P:#{abs.byteslice(@reloc_root_slash.bytesize, abs.bytesize - @reloc_root_slash.bytesize)}"
        elsif abs == root
          return "P:"
        end
      end
      repo = VciCollector.repo
      if repo && !repo.empty?
        if @reloc_repo != repo
          @reloc_repo = repo
          @reloc_repo_slash = repo.end_with?("/") ? repo : "#{repo}/"
        end
        if abs.start_with?(@reloc_repo_slash)
          return "R:#{abs.byteslice(@reloc_repo_slash.bytesize, abs.bytesize - @reloc_repo_slash.bytesize)}"
        elsif abs == repo
          return "R:"
        end
      end
      "A:#{abs}"
    end

    # Fast SHA-256 without loading `openssl` (~30-50 ms when not already loaded):
    # uses `OpenSSL::Digest` if already in-process, otherwise built-in `Digest::SHA256`.
    def fast_sha256
      if defined?(::OpenSSL::Digest)
        ::OpenSSL::Digest.new("SHA256")
      else
        require "digest/sha2" unless defined?(::Digest::SHA256)
        ::Digest::SHA256.new
      end
    end

    def sha256_bytes_hex(bytes, sha = fast_sha256)
      sha.reset
      sha.hexdigest(bytes)
    end

    def now_wall_ns
      t = Time.now
      t.tv_sec * 1_000_000_000 + t.tv_nsec
    end

    # Combined racy-clean check + stat packing with a single `mtime`/`ctime`
    # allocation pair instead of calling both twice.
    def racy_clean_stat_bytes(st, now_ns)
      mt = st.mtime
      ct = st.ctime
      mt_sec = mt.tv_sec
      mt_nsec = mt.tv_nsec
      ct_sec = ct.tv_sec
      ct_nsec = ct.tv_nsec
      margin = (ct_nsec == 0 && mt_nsec == 0) ? 2_000_000_000 : 50_000_000
      return nil if (now_ns - (ct_sec * 1_000_000_000 + ct_nsec)) < margin
      return nil if (now_ns - (mt_sec * 1_000_000_000 + mt_nsec)) < margin
      [st.dev, st.ino, st.size, mt_sec, mt_nsec, ct_sec, ct_nsec, st.mode].pack(STAT_PACK)
    end

    def racy_clean_stat_bytes_into(st, now_ns, arr, buf)
      mt = st.mtime
      ct = st.ctime
      mt_sec = mt.tv_sec
      mt_nsec = mt.tv_nsec
      ct_sec = ct.tv_sec
      ct_nsec = ct.tv_nsec
      margin = (ct_nsec == 0 && mt_nsec == 0) ? 2_000_000_000 : 50_000_000
      return false if (now_ns - (ct_sec * 1_000_000_000 + ct_nsec)) < margin
      return false if (now_ns - (mt_sec * 1_000_000_000 + mt_nsec)) < margin
      arr[0] = st.dev
      arr[1] = st.ino
      arr[2] = st.size
      arr[3] = mt_sec
      arr[4] = mt_nsec
      arr[5] = ct_sec
      arr[6] = ct_nsec
      arr[7] = st.mode
      buf.clear
      arr.pack(STAT_PACK, buffer: buf)
      true
    end

    def canonical_path(path)
      VciCollector.quiet do
        abs = Real.expand_path(path)
        tail = []
        cur = abs
        until Real.exist?(cur)
          parent = Real.dirname(cur)
          break if parent == cur
          tail.unshift(Real.basename(cur))
          cur = parent
        end
        base = Real.exist?(cur) ? (Real.realpath(cur) rescue cur) : cur
        tail.empty? ? base : Real.join(base, *tail)
      end
    rescue StandardError
      VciCollector.quiet { Real.expand_path(path) }
    end

    def bundle_verify_key(lock_sha, digest = fast_sha256)
      spec_cache = ::Gem.respond_to?(:spec_cache_dir) ? File.expand_path(::Gem.spec_cache_dir.to_s) : nil
      roots = Gems.roots.reject { |r| spec_cache && r == spec_cache }.map { |r| relocatable_path(r) }.sort.join("\0")
      sha256_bytes_hex("vci-gem-bundle-verify-v2\0#{lock_sha}\0#{roots}", digest)
    end

    def verify_cache_disabled?
      VciCollector.quiet do
        ENV["VCI_RAILS_GEM_VERIFY_CACHE"] == "0" || ENV["VCI_RAILS_GEM_INDEX_CACHE"] == "0"
      end
    end

    def verify_cache_dirs
      return [] if verify_cache_disabled?
      [persistent_verify_cache_dir, batch_verify_cache_dir].compact.uniq
    end

    def persistent_verify_cache_dir
      return @persistent_verify_cache_dir if defined?(@persistent_verify_cache_dir) && @persistent_verify_cache_dir != :unset
      @persistent_verify_cache_dir = resolve_persistent_verify_cache_dir
    end

    def resolve_persistent_verify_cache_dir
      return nil if verify_cache_disabled?
      raw = VciCollector.quiet do
        explicit = ENV["VCI_RAILS_GEM_VERIFY_CACHE_DIR"].to_s
        if !explicit.empty? && explicit.start_with?("/")
          explicit
        else
          xdg = ENV["XDG_CACHE_HOME"].to_s
          if !xdg.empty? && xdg.start_with?("/")
            Real.join(xdg, "vci", "gem-verify")
          else
            home = ENV["HOME"].to_s
            !home.empty? && home.start_with?("/") ? Real.join(home, ".cache", "vci", "gem-verify") : nil
          end
        end
      end
      return nil unless raw
      dir = canonical_path(raw)
      return nil if VciCollector.inside?(dir, VciCollector.repo)
      return nil if TMP_ROOT && !TMP_ROOT.empty? && VciCollector.inside?(dir, canonical_path(TMP_ROOT))
      return nil if OUT && !OUT.empty? && VciCollector.inside?(dir, canonical_path(OUT))
      dir
    rescue StandardError
      nil
    end

    def batch_verify_cache_dir
      return nil unless Batch.on? && OUT && !OUT.empty?
      Real.join(OUT, "batch", "gem-verify")
    end

    def decode_bundle_verify(raw, expected_key, digest: fast_sha256, only_gems: nil)
      return nil unless raw.is_a?(String)
      bin = raw.encoding == Encoding::BINARY ? raw : raw.b
      magic_len = BUNDLE_VERIFY_MAGIC.bytesize
      header_len = magic_len + 65 + 65
      return nil if bin.bytesize < header_len + 4
      return nil unless bin.start_with?(BUNDLE_VERIFY_MAGIC_BIN)
      return nil unless bin.byteslice(magic_len, 64) == expected_key && bin.getbyte(magic_len + 64) == 10
      body_sha_off = magic_len + 65
      return nil unless bin.getbyte(body_sha_off + 64) == 10
      body = bin.byteslice(header_len, bin.bytesize - header_len)
      return nil unless sha256_bytes_hex(body, digest) == bin.byteslice(body_sha_off, 64)

      gem_count = body.unpack1("N", offset: 0)
      pos = 4
      len = body.bytesize
      out = {}
      gem_count.times do
        return nil if pos + 4 > len
        fn_len = body.unpack1("N", offset: pos)
        pos += 4
        return nil if pos + fn_len + 4 > len
        fn = body.byteslice(pos, fn_len).force_encoding(Encoding::UTF_8)
        pos += fn_len
        if only_gems && !only_gems.key?(fn)
          rroot_len = body.unpack1("N", offset: pos)
          pos += 4
          return nil if pos + rroot_len + 4 > len
          pos += rroot_len
          rarch_len = body.unpack1("N", offset: pos)
          pos += 4
          return nil if pos + rarch_len + 4 > len
          pos += rarch_len
          oroot_len = body.unpack1("N", offset: pos)
          pos += 4
          return nil if pos + oroot_len + 32 + STAT_BYTES + 4 > len
          pos += oroot_len + 32 + STAT_BYTES
          fcount = body.unpack1("N", offset: pos)
          pos += 4
          fcount.times do
            return nil if pos + 4 > len
            rel_len = body.unpack1("N", offset: pos)
            pos += 4
            return nil if pos + rel_len + STAT_SHA_BYTES > len
            pos += rel_len + STAT_SHA_BYTES
          end
          next
        end
        rroot_len = body.unpack1("N", offset: pos)
        pos += 4
        return nil if pos + rroot_len + 4 > len
        rel_root = body.byteslice(pos, rroot_len).force_encoding(Encoding::UTF_8)
        pos += rroot_len
        rarch_len = body.unpack1("N", offset: pos)
        pos += 4
        return nil if pos + rarch_len + 4 > len
        rel_archive = body.byteslice(pos, rarch_len).force_encoding(Encoding::UTF_8)
        pos += rarch_len
        oroot_len = body.unpack1("N", offset: pos)
        pos += 4
        return nil if pos + oroot_len + 32 + STAT_BYTES + 4 > len
        origin_root = body.byteslice(pos, oroot_len).force_encoding(Encoding::UTF_8)
        pos += oroot_len
        sha_hex = body.byteslice(pos, 32).unpack1("H*")
        pos += 32
        ast = body.byteslice(pos, STAT_BYTES)
        pos += STAT_BYTES
        fcount = body.unpack1("N", offset: pos)
        pos += 4
        files = {}
        fcount.times do
          return nil if pos + 4 > len
          rel_len = body.unpack1("N", offset: pos)
          pos += 4
          return nil if pos + rel_len + STAT_SHA_BYTES > len
          rel = body.byteslice(pos, rel_len).force_encoding(Encoding::UTF_8)
          rel.force_encoding(Encoding::BINARY) unless rel.valid_encoding?
          pos += rel_len
          files[rel] = body.byteslice(pos, STAT_SHA_BYTES)
          pos += STAT_SHA_BYTES
        end
        out[fn] = {
          rel_root: rel_root,
          rel_archive: rel_archive,
          origin_root: origin_root,
          archive_sha_hex: sha_hex,
          archive_stat: ast,
          files: files
        }
      end
      return nil unless pos == len
      out
    rescue StandardError
      nil
    end

    def load_bundle_verify(key_hex, digest: fast_sha256, only_gems: nil)
      verify_cache_dirs.each do |dir|
        path = "#{dir}/bundle-#{key_hex}.bvfy"
        raw = begin
          VciCollector.quiet { Real.binread(path) }
        rescue SystemCallError
          next
        end
        entries = decode_bundle_verify(raw, key_hex, digest: digest, only_gems: only_gems)
        return entries unless entries.nil?
      end
      nil
    rescue StandardError
      nil
    end

    def check(specs, files_by_gem)
      return [] if specs.empty?
      require "digest/sha2" unless defined?(::Digest::SHA256)
      out = []
      eligible = []
      gem_count = 0
      has_git = false
      specs.each do |s|
        next if s.respond_to?(:default_gem?) && s.default_gem?
        src = Gems.source_of(s)
        next if src.start_with?("path ")
        if src.start_with?("git ")
          eligible << [:git, s, nil]
          has_git = true
          next # a git checkout is compared to its locked revision by vci (see README)
        end
        files = files_by_gem[s.full_name]
        next if files.nil? || files.empty?
        eligible << [:gem, s, files]
        gem_count += 1
      end

      # Consult the fail-closed bundle-level and per-gem on-disk verification
      # caches before reading `.gem` archives or hashing installed files. Any
      # missing, stale, symlinked, racy-clean, or stat-changed file/archive
      # falls through to full SHA-256 verification.
      known = done[:files]
      clean_rels = (@clean_rels ||= {})
      gem_roots = (@gem_roots ||= {})
      all_clean_gems = {}
      use_verify_cache = !verify_cache_dirs.empty?
      for_children = Batch.on? && Batch.target.nil?
      use_bundle_verify = use_verify_cache && (gem_count >= 2 || Batch.on?)
      verify_meta = {}
      cached_verify = {}
      portable_candidates = []
      bundle_key = nil
      bundle_entries = nil
      now_ns = use_verify_cache ? now_wall_ns : 0
      stat_arr = use_verify_cache ? Array.new(8) : nil
      stat_buf = use_verify_cache ? String.new(capacity: STAT_BYTES, encoding: Encoding::BINARY) : nil
      if use_verify_cache
        digest = fast_sha256
        lock_sha = lockfile_sha256
        lcks = lock_checksums
        if use_bundle_verify
          bundle_key = bundle_verify_key(lock_sha, digest)
          only_gems = if for_children
                        nil
                      else
                        h = {}
                        eligible.each { |k, s, _| h[s.full_name] = true if k == :gem }
                        h
                      end
          bundle_entries = load_bundle_verify(bundle_key, digest: digest, only_gems: only_gems) || {}
        end
        VciCollector.quiet do
          eligible.each do |kind, s, files|
            next unless kind == :gem
            fn = s.full_name
            if done[:gems].key?(fn)
              cr = clean_rels[fn]
              if cr
                cr_prefix = "#{cr[0]}/"
                cr_plen = cr_prefix.bytesize
                cr_set = cr[1]
                next if files.all? do |f|
                  (f.start_with?(cr_prefix) && cr_set.key?(f.byteslice(cr_plen, f.bytesize - cr_plen))) ||
                    known.key?([fn, f])
                end
              elsif files.all? { |f| known.key?([fn, f]) }
                next
              end
            end
            archive = Gems.cache_file_of(s)
            next unless archive
            archive_st = begin
              Real.lstat(archive)
            rescue SystemCallError
              nil
            end
            next unless archive_st && !archive_st.symlink? && archive_st.file?
            root = VciCollector.expand(s.full_gem_path) || Real.expand_path(s.full_gem_path)
            gem_roots[fn] = root
            rel_root = relocatable_path(root)
            rel_archive = relocatable_path(archive)
            ast = racy_clean_stat_bytes(archive_st, now_ns)
            verify_meta[fn] = [nil, root, archive, archive_st, ast, rel_root, rel_archive]
            want_sha = lcks[fn]
            entry = nil
            b_entry = bundle_entries && bundle_entries[fn]
            if b_entry && b_entry[:rel_root] == rel_root && b_entry[:rel_archive] == rel_archive &&
               (!want_sha || b_entry[:archive_sha_hex] == want_sha)
              if ast && b_entry[:origin_root] == root && b_entry[:archive_stat] == ast
                entry = b_entry
              else
                portable_candidates << [s, files, root, archive, ast, b_entry]
                next
              end
            elsif ast
              vkey = verify_key(lock_sha, fn, root, archive, digest)
              verify_meta[fn][0] = vkey
              per_gem = load_cached_verify(vkey, digest: digest)
              if per_gem && per_gem[:archive_stat] == ast && (!want_sha || per_gem[:archive_sha_hex] == want_sha)
                entry = per_gem
              end
            end
            next unless entry

            (@archive_sha256 ||= {})[archive] = entry[:archive_sha_hex]
            done[:gems][fn] ||= []
            cached_verify[fn] = entry
            prefix = "#{root}/"
            prefix_len = prefix.bytesize
            cfiles = entry[:files]
            clean_all = done[:gems][fn].empty?
            cr_entry = clean_rels[fn]
            cset = (cr_entry && cr_entry[0] == root) ? cr_entry[1] : nil
            known_any = !known.empty?
            files.each do |f|
              unless f.start_with?(prefix)
                if !VciCollector.inside?(f, root)
                  known[[fn, f]] = CLEAN_RESULT
                else
                  clean_all = false
                end
                next
              end
              rel = f.byteslice(prefix_len, f.bytesize - prefix_len)
              next if cset && cset.key?(rel)
              if known_any && known.key?(k = [fn, f])
                r = known[k]
                clean_all = false if r && r[0]
                next
              end
              val = cfiles[rel]
              unless val
                clean_all = false
                next
              end
              if val.is_a?(String) && val.bytesize == STAT_SHA_BYTES
                if val.getbyte(STAT_BYTES) == 0 && val.end_with?(ZERO_SHA) &&
                   !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
                  clean_all = false
                  next
                end
                fst = begin
                  Real.lstat(f)
                rescue SystemCallError
                  nil
                end
                unless fst && !fst.symlink? && fst.file?
                  clean_all = false
                  next
                end
                if racy_clean_stat_bytes_into(fst, now_ns, stat_arr, stat_buf) && val.start_with?(stat_buf)
                  unless cset
                    cset = {}
                    clean_rels[fn] = [root, cset]
                  end
                  cset[rel] = true
                else
                  clean_all = false
                end
              else
                want_st = val.is_a?(Array) ? val[0] : val
                unless want_st && want_st != ZERO_STAT
                  clean_all = false
                  next
                end
                if val.is_a?(Array) && val[1] == ZERO_SHA && !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
                  clean_all = false
                  next
                end
                fst = begin
                  Real.lstat(f)
                rescue SystemCallError
                  nil
                end
                unless fst && !fst.symlink? && fst.file?
                  clean_all = false
                  next
                end
                if racy_clean_stat_bytes_into(fst, now_ns, stat_arr, stat_buf) && stat_buf == want_st
                  unless cset
                    cset = {}
                    clean_rels[fn] = [root, cset]
                  end
                  cset[rel] = true
                else
                  clean_all = false
                end
              end
            end
            all_clean_gems[fn] = true if clean_all
          end

          # Also pre-verify any additional bundle gems already recorded in
          # `bundle_entries` (e.g. gems lazily loaded by a test file after
          # boot) so forked children can verify their files via the eager stub
          # without lazy-loading `:gem_verify`. Only needed in pre-fork shared
          # processes (`for_children`).
          if for_children && bundle_entries && !bundle_entries.empty?
            Gems.bundle.each do |s|
              fn = s.full_name
              next if done[:gems].key?(fn)
              b_entry = bundle_entries[fn]
              next unless b_entry
              next if s.respond_to?(:default_gem?) && s.default_gem?
              src = Gems.source_of(s)
              next if src.start_with?("path ", "git ")
              archive = Gems.cache_file_of(s)
              next unless archive
              archive_st = begin
                Real.lstat(archive)
              rescue SystemCallError
                nil
              end
              next unless archive_st && !archive_st.symlink? && archive_st.file?
              ast = racy_clean_stat_bytes(archive_st, now_ns)
              root = VciCollector.expand(s.full_gem_path) || Real.expand_path(s.full_gem_path)
              next unless b_entry[:rel_root] == relocatable_path(root) &&
                          b_entry[:rel_archive] == relocatable_path(archive)
              want_sha = lcks[fn]
              next if want_sha && b_entry[:archive_sha_hex] != want_sha
              if ast && b_entry[:origin_root] == root && b_entry[:archive_stat] == ast
                (@archive_sha256 ||= {})[archive] = b_entry[:archive_sha_hex]
                done[:gems][fn] = []
                (@preverified_raw ||= {})[fn] = [root, b_entry[:files]] unless b_entry[:files].empty?
              elsif !b_entry[:files].empty?
                portable_candidates << [s, [], root, archive, ast, b_entry]
              end
            end
          end
        end

        if !has_git && portable_candidates.empty? && all_clean_gems.size == gem_count
          if for_children
            eligible.each do |kind, s, _|
              next unless kind == :gem
              fn = s.full_name
              if (meta = verify_meta[fn]) && (ce = cached_verify[fn])
                root = meta[1]
                if !ce.key?(:origin_root) || ce[:origin_root] == root
                  (@preverified_raw ||= {})[fn] = [root, ce[:files]] unless ce[:files].empty?
                end
              end
            end
          end
          return out
        end
      end

      eligible.each do |entry|
        entry[2] = entry[2].uniq if entry[0] == :gem && entry[2].size > 1
      end
      check_cold(
        eligible, out, known, clean_rels, all_clean_gems, use_verify_cache, use_bundle_verify,
        verify_meta, cached_verify, portable_candidates, bundle_key, bundle_entries, now_ns
      )
    rescue StandardError, LoadError => e
      ["ruby:gem-verify:#{e.class}: #{e.message}"]
    end
  end
end
# === VCI_LAZY: gem_verify_cold ===
module VciCollector
  module GemVerify
    module_function

    def check_cold(eligible, out, known, clean_rels, all_clean_gems, use_verify_cache, use_bundle_verify,
                   verify_meta, cached_verify, portable_candidates, bundle_key, bundle_entries, now_ns)
      bundle_dirty = false
      if use_verify_cache
        # Cross-clone portable `.bvfy` V2 path: when `rel_root` and `rel_archive`
        # match an entry from another clone (different `origin_root` or stat),
        # batch-verify archive and file SHA-256 directly without unpacking or
        # reading `.idx` files. In batch mode, also re-verify previously
        # recorded non-boot files in the same batched hash pass so children
        # never miss `@preverified`. Any tampered/missing/racy file is omitted
        # and falls through to full `compare`.
        unless portable_candidates.empty?
          p_archives = portable_candidates.map { |c| c[3] }.uniq
          warm_archive_sha256s(p_archives)
          matched_candidates = []
          p_files = []
          seen_pf = {}
          batch_mode = Batch.on?
          VciCollector.quiet do
            portable_candidates.each do |s, files, root, archive, ast, b_entry|
              next unless (@archive_sha256 && @archive_sha256[archive]) == b_entry[:archive_sha_hex]
              fn = s.full_name
              done[:gems][fn] ||= []
              prefix = "#{root}/"
              prefix_len = prefix.bytesize
              cfiles = b_entry[:files]
              checked = []
              checked_rels = batch_mode ? {} : nil
              files.each do |f|
                unless f.start_with?(prefix)
                  known[[fn, f]] = CLEAN_RESULT unless VciCollector.inside?(f, root)
                  next
                end
                rel = f.byteslice(prefix_len, f.bytesize - prefix_len)
                cr = clean_rels[fn]
                next if cr && cr[0] == root && cr[1].key?(rel)
                next if known.key?([fn, f])
                val = cfiles[rel]
                fsha = bvfy_sha_bin(val)
                next unless fsha
                is_zero_sha = fsha == ZERO_SHA
                next if is_zero_sha && !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
                fst = begin
                  Real.lstat(f)
                rescue SystemCallError
                  nil
                end
                next unless fst && !fst.symlink? && fst.file?
                checked_rels[rel] = true if checked_rels
                checked << [f, rel, fsha, racy_clean_stat_bytes(fst, now_ns), true]
                unless is_zero_sha || seen_pf[f]
                  seen_pf[f] = true
                  p_files << f
                end
              end
              migrated = b_entry[:origin_root] != root
              if batch_mode && !cfiles.empty?
                cfiles.each do |rel, val|
                  next if checked_rels[rel]
                  fsha = bvfy_sha_bin(val)
                  next unless fsha
                  is_zero_sha = fsha == ZERO_SHA
                  next if is_zero_sha && !(rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete"))
                  next unless migrated || bvfy_zero_stat?(val)
                  f = "#{prefix}#{rel}"
                  fst = begin
                    Real.lstat(f)
                  rescue SystemCallError
                    nil
                  end
                  next unless fst && !fst.symlink? && fst.file?
                  fst_bin = racy_clean_stat_bytes(fst, now_ns)
                  next unless fst_bin
                  checked << [f, rel, fsha, fst_bin, false]
                  unless is_zero_sha || seen_pf[f]
                    seen_pf[f] = true
                    p_files << f
                  end
                end
              end
              matched_candidates << [s, files, root, ast, b_entry, checked, migrated]
            end
          end
          p_digests = p_files.empty? ? {} : hash_installed_files(p_files)
          matched_candidates.each do |s, files, root, ast, b_entry, checked, migrated|
            fn = s.full_name
            new_files = migrated ? b_entry[:files].transform_values { |v| [ZERO_STAT, bvfy_sha_bin(v)] } : b_entry[:files].dup
            refreshed = false
            cr_entry = clean_rels[fn]
            cset = (cr_entry && cr_entry[0] == root) ? cr_entry[1] : nil
            checked.each do |f, rel, want_sha_bin, fst_bin, in_boot|
              unless want_sha_bin == ZERO_SHA
                got = p_digests[f]
                next unless got && got == want_sha_bin
              end
              if in_boot
                unless cset
                  cset = {}
                  clean_rels[fn] = [root, cset]
                end
                cset[rel] = true
              end
              if fst_bin
                new_files[rel] = [fst_bin, want_sha_bin]
                refreshed = true
              end
            end
            if ast && (refreshed || migrated)
              updated_entry = {
                rel_root: b_entry[:rel_root],
                rel_archive: b_entry[:rel_archive],
                origin_root: root,
                archive_sha_hex: b_entry[:archive_sha_hex],
                archive_stat: ast,
                files: new_files
              }
              bundle_entries[fn] = updated_entry
              cached_verify[fn] = updated_entry
              bundle_dirty = true
            else
              cached_verify[fn] = b_entry
            end
            if files.empty? && (ce = cached_verify[fn]) && (!ce.key?(:origin_root) || ce[:origin_root] == root)
              (@preverified_raw ||= {})[fn] = [root, ce[:files]] unless ce[:files].empty?
            end
          end
        end
      end

      # Batch-hash unmemoized `.gem` archives once using hardware-accelerated
      # SHA-256 (parallelized via fork on large archive sets).
      archives_to_hash = []
      seen_archives = {}
      eligible.each do |kind, s, _|
        next unless kind == :gem
        next if done[:gems].key?(s.full_name)
        archive = Gems.cache_file_of(s)
        next unless archive && !seen_archives[archive] && !(@archive_sha256 && @archive_sha256.key?(archive))
        next unless VciCollector.quiet { Real.file?(archive) }
        seen_archives[archive] = true
        archives_to_hash << archive
      end
      warm_archive_sha256s(archives_to_hash) unless archives_to_hash.empty?

      # Evaluate per-gem archive problems and gather specs that need file
      # comparison.
      pending = []
      eligible.each do |kind, s, files|
        if kind == :git
          pending << [:git, s, nil, nil]
          next
        end
        fn = s.full_name
        if all_clean_gems[fn]
          pending << [:clean, s, files, nil]
          next
        end
        own = (done[:gems][fn] ||= gem_problems(s))
        unless own.empty?
          pending << [:own, s, files, own]
          next
        end
        cr = clean_rels[fn]
        todo = if cr
                 cr_prefix = "#{cr[0]}/"
                 cr_plen = cr_prefix.bytesize
                 cr_set = cr[1]
                 files.reject do |f|
                   (f.start_with?(cr_prefix) && cr_set.key?(f.byteslice(cr_plen, f.bytesize - cr_plen))) ||
                     known.key?([fn, f])
                 end
               else
                 files.reject { |f| known.key?([fn, f]) }
               end
        pending << [:cmp, s, files, todo]
      end

      # Resolve archive indices (loading warm cache entries in-process and
      # unpacking cold `.gem` tarballs in parallel across forked workers).
      needed_archives = []
      seen_idx = {}
      pending.each do |kind, s, _, todo|
        next unless kind == :cmp && !todo.empty?
        archive = Gems.cache_file_of(s)
        next if seen_idx[archive] || (@indexes && @indexes.key?(archive))
        seen_idx[archive] = true
        needed_archives << archive
      end
      warm_archive_indexes(needed_archives) unless needed_archives.empty?

      # Collect all unique installed gem files that actually need hashing
      # against archive entries and hash them in one batched pass.
      files_to_hash = []
      seen_files = {}
      wants_by_spec = {}
      VciCollector.quiet do
        pending.each do |kind, s, _, todo|
          next unless kind == :cmp && !todo.empty?
          root = (meta = verify_meta[s.full_name]) ? meta[1] : Real.expand_path(s.full_gem_path)
          prefix = "#{root}/"
          index = archive_index(Gems.cache_file_of(s))
          want = {}
          todo.each do |f|
            next unless VciCollector.inside?(f, root) && Real.file?(f)
            rel = f.delete_prefix(prefix)
            want[rel] = f
            entries = index[rel]
            next unless entries && entries.any? { |_, file, _| file }
            next if seen_files[f]
            seen_files[f] = true
            files_to_hash << f
          end
          wants_by_spec[s.full_name] = want
        end
      end
      digests = files_to_hash.empty? ? {} : hash_installed_files(files_to_hash)

      # Assemble verdicts and taints in exact `specs` and archive order.
      pending.each do |kind, s, files, payload|
        if kind == :git
          src = Gems.source_of(s)
          out << "ruby:git-gem-without-revision:#{s.name}" if src.strip == "git"
          next
        end
        if kind == :own
          out.concat(payload)
          next
        end
        todo = payload
        if kind == :clean
          fn = s.full_name
          if (meta = verify_meta[fn]) && (ce = cached_verify[fn])
            root = meta[1]
            if !ce.key?(:origin_root) || ce[:origin_root] == root
              (@preverified_raw ||= {})[fn] = [root, ce[:files]] unless ce[:files].empty?
            end
          end
          next
        end
        unless todo.empty?
          compare(s, Gems.cache_file_of(s), todo, digests: digests, want: wants_by_spec[s.full_name]).each do |f, r|
            known[[s.full_name, f]] = r
          end
          if use_verify_cache && (meta = verify_meta[s.full_name]) &&
             todo.all? { |f| (r = known[[s.full_name, f]]) && r[0].nil? }
            updated = persist_verified_files(s, meta, cached_verify[s.full_name], todo, now_ns,
                                             digests: digests, write_per_gem: !use_bundle_verify)
            if updated
              cached_verify[s.full_name] = updated
              if bundle_entries
                bundle_entries[s.full_name] = updated
                bundle_dirty = true
              end
            end
          end
        end
        # In the order of a comparison of all of them at once: the files
        # that differ, in the archive's order, then those it lacks.
        fn = s.full_name
        found = files.filter_map { |f| known[[fn, f]] }.select { |t, _| t }
        out.concat(found.select { |_, at| at }.sort_by { |_, at| at }.map(&:first))
        out.concat(found.reject { |_, at| at }.map(&:first))
        if found.empty? && (meta = verify_meta[fn]) && (ce = cached_verify[fn])
          root = meta[1]
          if !ce.key?(:origin_root) || ce[:origin_root] == root
            (@preverified_raw ||= {})[fn] = [root, ce[:files]] unless ce[:files].empty?
          end
        end
      end
      if use_verify_cache && bundle_dirty && bundle_key && !bundle_entries.empty?
        merged_bundle = load_bundle_verify(bundle_key, digest: fast_sha256) || {}
        bundle_entries.each do |fn, ent|
          prev = merged_bundle[fn]
          if prev && prev[:origin_root] == ent[:origin_root] &&
             prev[:archive_sha_hex] == ent[:archive_sha_hex] &&
             prev[:archive_stat] == ent[:archive_stat]
            merged_files = prev[:files].dup
            ent[:files].each do |rel, pair|
              merged_files[rel] = pair if !merged_files.key?(rel) || !bvfy_zero_stat?(pair)
            end
            merged_bundle[fn] = ent.merge(files: merged_files)
          else
            merged_bundle[fn] = ent
          end
        end
        save_bundle_verify(bundle_key, merged_bundle)
      end
      out
    rescue StandardError, LoadError => e
      ["ruby:gem-verify:#{e.class}: #{e.message}"]
    end

    def openssl_digest?
      return @openssl_digest unless @openssl_digest.nil?
      @openssl_digest = VciCollector.quiet do
        require "openssl"
        defined?(::OpenSSL::Digest) ? true : false
      rescue LoadError
        false
      end
    end

    def new_sha256
      openssl_digest? ? ::OpenSSL::Digest.new("SHA256") : ::Digest::SHA256.new
    end

    def hash_file_into(path, sha, buf)
      sha.reset
      Real.open(path, "rb") { |io| sha.update(buf) while io.read(READ_BUF_BYTES, buf) }
      sha
    end

    def sha256_bytes_digest(bytes, sha = new_sha256)
      sha.reset
      sha.digest(bytes)
    end

    def gem_verify_jobs
      n = VciCollector.quiet do
        env = ENV["VCI_JOBS"].to_s.strip
        if !env.empty? && env.match?(/\A[1-9]\d*\z/)
          env.to_i
        else
          require "etc"
          Etc.nprocessors
        end
      rescue StandardError
        1
      end
      [[n, 1].max, 4].min
    end

    # Execute `blk.call(chunk)` across up to `jobs` processes using
    # `Batch.fork_own` (so the collector does not emit a `process:fork` taint),
    # returning one result per item in the original input order. Falls back to
    # single-process execution when `jobs <= 1`, `items.size <= 1`, or `fork`
    # is unavailable.
    def fork_map(items, jobs: gem_verify_jobs, &blk)
      return blk.call(items) if items.empty? || jobs <= 1 || items.size <= 1 || !Process.respond_to?(:fork)

      workers = [jobs, items.size].min
      chunks = Array.new(workers) { [] }
      items.each_with_index { |it, i| chunks[i % workers] << [i, it] }

      pipes = []
      unforked = []
      chunks[1..].each do |ch|
        r, w = VciCollector.quiet { IO.pipe }
        pid = begin
          VciCollector::Batch.fork_own
        rescue NotImplementedError, SystemCallError
          r.close
          w.close
          nil
        end
        if pid.nil? && Process.respond_to?(:fork)
          # Distinguish child (returned nil from fork) vs rescue fallback:
          # rescue already closed `w`.
          if !w.closed?
            code = 1
            begin
              r.close
              w.binmode
              res = VciCollector.quiet { blk.call(ch.map(&:last)) }
              w.write(Marshal.dump([:ok, ch.each_index.map { |k| [ch[k][0], res[k]] }]))
              w.close
              code = 0
            rescue Exception => e # rubocop:disable Lint/RescueException
              begin
                w.write(Marshal.dump([:err, e.class.name, e.message.to_s])) unless w.closed?
                w.close unless w.closed?
              rescue StandardError
                nil
              end
              code = 0
            ensure
              Process.exit!(code)
            end
          else
            unforked << ch
          end
        elsif pid
          w.close
          pipes << [r, pid]
        else
          unforked << ch
        end
      end

      out = Array.new(items.size)
      ([chunks[0]] + unforked).each do |ch|
        res = blk.call(ch.map(&:last))
        ch.each_index { |k| out[ch[k][0]] = res[k] }
      end

      first_err = nil
      pipes.each do |r, pid|
        r.binmode
        blob = r.read
        r.close
        _, st = Process.wait2(pid)
        if !st.success? || blob.nil? || blob.empty?
          first_err ||= RuntimeError.new("gem verify worker failed (status #{st.exitstatus || st.termsig})")
          next
        end
        tag, a, b = Marshal.load(blob) # rubocop:disable Security/MarshalLoad
        if tag == :ok
          a.each { |i, val| out[i] = val }
        else
          first_err ||= RuntimeError.new("#{a}: #{b}")
        end
      end
      raise first_err if first_err
      out
    end

    def warm_archive_sha256s(archives, jobs: gem_verify_jobs, parallel_bytes_min: PARALLEL_ARCHIVE_BYTES_MIN)
      @archive_sha256 ||= {}
      todo = archives.reject { |a| @archive_sha256.key?(a) }
      return if todo.empty?
      total_bytes = VciCollector.quiet { todo.sum { |a| Real.stat(a).size rescue 0 } }
      use_jobs = total_bytes >= parallel_bytes_min ? jobs : 1
      digests = fork_map(todo, jobs: use_jobs) do |chunk|
        VciCollector.quiet do
          sha = new_sha256
          buf = String.new(capacity: READ_BUF_BYTES, encoding: Encoding::BINARY)
          chunk.map { |a| hash_file_into(a, sha, buf).hexdigest }
        end
      end
      todo.each_with_index { |a, i| @archive_sha256[a] = digests[i] }
    end

    def warm_archive_indexes(archives, jobs: gem_verify_jobs, parallel_cold_min: PARALLEL_COLD_ARCHIVES_MIN)
      @indexes ||= {}
      cold = []
      digest = fast_sha256
      archives.each do |archive|
        next if @indexes.key?(archive)
        sha = archive_sha256(archive)
        idx = load_cached_index(sha, digest: digest)
        if idx.nil?
          cold << [archive, sha]
        else
          @indexes[archive] = idx
        end
      end
      return if cold.empty?
      use_jobs = cold.size >= parallel_cold_min ? jobs : 1
      built = fork_map(cold, jobs: use_jobs) do |chunk|
        chunk.map do |archive, sha|
          idx = read_archive(archive)
          save_index(sha, idx)
          idx
        end
      end
      cold.each_with_index { |(archive, _), i| @indexes[archive] = built[i] }
    end

    def hash_installed_files(paths, jobs: gem_verify_jobs, parallel_min: PARALLEL_FILES_MIN)
      return {} if paths.empty?
      use_jobs = paths.size >= parallel_min ? jobs : 1
      use_openssl = paths.size >= 50
      digests = fork_map(paths, jobs: use_jobs) do |chunk|
        VciCollector.quiet do
          sha = use_openssl ? new_sha256 : fast_sha256
          buf = String.new(capacity: READ_BUF_BYTES, encoding: Encoding::BINARY)
          chunk.map { |p| hash_file_into(p, sha, buf).digest }
        end
      end
      out = {}
      paths.each_with_index { |p, i| out[p] = digests[i] }
      out
    end

    # What is wrong with a gem's archive itself, before any of its files is
    # compared with it: [] or [taint].
    def gem_problems(s)
      archive = Gems.cache_file_of(s)
      unless archive && VciCollector.quiet { Real.file?(archive) }
        return ["ruby:gem-unverifiable:#{s.full_name} (no #{s.full_name}.gem in the RubyGems cache to check its installed files against; reinstall it with `gem install --local` or `bundle install --redownload`)"]
      end
      want = lock_checksums[s.full_name]
      if want && archive_sha256(archive) != want
        return ["ruby:gem-checksum:#{s.full_name} (#{archive} does not have the sha256 Gemfile.lock records)"]
      end
      []
    end

    # SHA-256 hex digest of a `.gem` archive, computed once per archive per
    # process and reused both to verify `Gemfile.lock`'s `CHECKSUMS` entry and
    # as the content-addressed cache key for `archive_index`.
    def archive_sha256(archive)
      (@archive_sha256 ||= {})[archive] ||= VciCollector.quiet do
        buf = String.new(capacity: READ_BUF_BYTES, encoding: Encoding::BINARY)
        hash_file_into(archive, new_sha256, buf).hexdigest
      end
    end

    # Each of `files` => [taint or nil, its place in the archive or nil].
    # Each file's content is compared, by its SHA-256, with every entry of
    # that name in the archive's data (archive_index), in the archive's
    # order, as reading the archive and comparing the bytes did.
    def compare(spec, archive, files, digests: nil, want: nil)
      res = files.to_h { |f| [f, [nil, nil]] }
      if want.nil?
        root = VciCollector.quiet { Real.expand_path(spec.full_gem_path) }
        prefix = "#{root}/"
        want = {}
        files.each do |f|
          next unless VciCollector.inside?(f, root) && VciCollector.quiet { Real.file?(f) }
          want[f.delete_prefix(prefix)] = f
        end
      end
      return res if want.empty?
      index = archive_index(archive)
      found = {}
      sha = nil
      buf = nil
      want.each do |rel, path|
        entries = (index[rel] || []).select { |_, file, _| file }
        next if entries.empty?
        found[rel] = true
        have = digests && digests[path]
        unless have
          sha ||= new_sha256
          buf ||= String.new(capacity: READ_BUF_BYTES, encoding: Encoding::BINARY)
          have = VciCollector.quiet { hash_file_into(path, sha, buf).digest }
        end
        entries.each do |at, _, digest|
          next if digest == have
          res[path] = ["ruby:gem-modified:#{spec.full_name}:#{rel} (differs from #{File.basename(archive)})", at]
        end
      end
      want.each do |rel, path|
        next if found[rel]
        # Built at install time (an extension compiled from source), or added.
        next if rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete")
        res[path] = ["ruby:gem-modified:#{spec.full_name}:#{rel} (not in #{File.basename(archive)})", nil]
      end
      res
    end

    INDEX_MAGIC = "VCI-GEM-INDEX-V1\n"

    # What a gem's archive holds, read once per archive content across runs:
    # each entry of its data (data.tar.gz) by name => [[its place (1 for the
    # first entry), whether it is a file, its content's SHA-256 (a file's)],
    # ...], in the archive's order.
    #
    # Cache entries are strictly content-addressed by the `.gem` archive's
    # SHA-256 (no reliance on mutable filesystem mtimes) and self-checksummed,
    # persisted outside the repository working tree under
    # `$XDG_CACHE_HOME/vci/gem-index` (or `$HOME/.cache/vci/gem-index`),
    # falling back to `$VCI_OUT/batch/gem-index` when the persistent cache
    # path is unavailable or unwritable. Installed gem files on disk are still
    # hashed and checked against the cached digest map on every run.
    def archive_index(archive)
      (@indexes ||= {})[archive] ||= begin
        sha = archive_sha256(archive)
        idx = load_cached_index(sha)
        if idx.nil?
          idx = read_archive(archive)
          save_index(sha, idx)
        end
        idx
      end
    end

    def load_cached_index(sha, digest: fast_sha256)
      cache_dirs.each do |dir|
        path = Real.join(dir, "#{sha}.idx")
        next unless VciCollector.quiet { Real.exist?(path) }
        idx = load_index(path, sha, digest: digest)
        return idx unless idx.nil?
      end
      nil
    end

    def read_archive(archive)
      require "rubygems/package"
      require "zlib"
      sha = new_sha256
      idx = {}
      at = 0
      Real.open(archive, "rb") do |io|
        ::Gem::Package::TarReader.new(io) do |tar|
          tar.each do |entry|
            next unless entry.full_name == "data.tar.gz"
            ::Zlib::GzipReader.wrap(entry) do |gz|
              ::Gem::Package::TarReader.new(gz) do |data|
                data.each do |f|
                  at += 1
                  file = f.file?
                  (idx[f.full_name] ||= []) << [at, file, file ? sha256_bytes_digest(f.read.to_s, sha) : nil]
                end
              end
            end
          end
        end
      end
      idx
    end

    # Ordered list of index cache directories to probe and write:
    # persistent cache outside the repo working tree first, then the per-run
    # batch fallback (`$VCI_OUT/batch/gem-index`).
    def cache_dirs
      [persistent_cache_dir, batch_cache_dir].compact.uniq
    end

    def persistent_cache_dir
      return @persistent_cache_dir if defined?(@persistent_cache_dir) && @persistent_cache_dir != :unset
      @persistent_cache_dir = resolve_persistent_cache_dir
    end

    def resolve_persistent_cache_dir
      return nil if VciCollector.quiet { ENV["VCI_RAILS_GEM_INDEX_CACHE"] } == "0"
      base = VciCollector.quiet do
        xdg = ENV["XDG_CACHE_HOME"].to_s
        if !xdg.empty? && xdg.start_with?("/")
          xdg
        else
          home = ENV["HOME"].to_s
          !home.empty? && home.start_with?("/") ? Real.join(home, ".cache") : nil
        end
      end
      return nil unless base
      dir = canonical_path(Real.join(base, "vci", "gem-index"))
      return nil if VciCollector.inside?(dir, VciCollector.repo)
      return nil if TMP_ROOT && !TMP_ROOT.empty? && VciCollector.inside?(dir, canonical_path(TMP_ROOT))
      return nil if OUT && !OUT.empty? && VciCollector.inside?(dir, canonical_path(OUT))
      dir
    rescue StandardError
      nil
    end

    def batch_cache_dir
      return nil unless Batch.on? && OUT && !OUT.empty?
      Real.join(OUT, "batch", "gem-index")
    end

    def mkdir_p(dir)
      return if Real.directory?(dir)
      parent = Real.dirname(dir)
      mkdir_p(parent) unless parent == dir
      Dir.mkdir(dir)
    rescue Errno::EEXIST
      raise unless Real.directory?(dir)
    end

    def encode_index(archive_sha, idx)
      body = String.new(encoding: Encoding::BINARY)
      idx.each do |name, entries|
        name_bin = name.b
        return nil if name_bin.bytesize > 0xffffffff
        entries.each do |at, file, digest|
          return nil if at < 1 || at > 0xffffffff
          if file
            return nil unless digest.is_a?(String) && digest.bytesize == 32
            body << [name_bin.bytesize, at, 1].pack("NNC") << name_bin << digest.b
          else
            body << [name_bin.bytesize, at, 0].pack("NNC") << name_bin
          end
        end
      end
      body_sha = sha256_bytes_hex(body, fast_sha256)
      "#{INDEX_MAGIC}#{archive_sha}\n#{body_sha}\n".b << body
    end

    def decode_index(raw, expected_sha, digest: fast_sha256)
      return nil unless raw.is_a?(String)
      bin = raw.b
      header_len = INDEX_MAGIC.bytesize + 65 + 65
      return nil if bin.bytesize < header_len
      return nil unless bin.start_with?(INDEX_MAGIC.b)
      return nil unless bin.byteslice(INDEX_MAGIC.bytesize, 65) == "#{expected_sha}\n".b
      body_sha_line = bin.byteslice(INDEX_MAGIC.bytesize + 65, 65)
      return nil unless body_sha_line.end_with?("\n".b)
      body = bin.byteslice(header_len, bin.bytesize - header_len)
      return nil unless sha256_bytes_hex(body, digest).b == body_sha_line.byteslice(0, 64)

      idx = {}
      pos = 0
      len = body.bytesize
      while pos < len
        return nil if pos + 9 > len
        name_len = body.unpack1("N", offset: pos)
        at = body.unpack1("N", offset: pos + 4)
        flag = body.getbyte(pos + 8)
        pos += 9
        return nil if at < 1 || (flag != 0 && flag != 1)
        return nil if pos + name_len > len
        name = body.byteslice(pos, name_len).force_encoding(Encoding::UTF_8)
        name.force_encoding(Encoding::BINARY) unless name.valid_encoding?
        pos += name_len
        if flag == 1
          return nil if pos + 32 > len
          entry_digest = body.byteslice(pos, 32)
          pos += 32
          (idx[name] ||= []) << [at, true, entry_digest]
        else
          (idx[name] ||= []) << [at, false, nil]
        end
      end
      idx
    rescue StandardError
      nil
    end

    def load_index(path, expected_sha, digest: fast_sha256)
      raw = VciCollector.quiet { Real.binread(path) }
      decode_index(raw, expected_sha, digest: digest)
    rescue StandardError
      nil
    end

    def save_index(archive_sha, idx)
      payload = encode_index(archive_sha, idx)
      return false unless payload
      cache_dirs.each do |dir|
        return true if write_index(Real.join(dir, "#{archive_sha}.idx"), payload)
      end
      false
    rescue StandardError
      false
    end

    def write_index(path, payload)
      tmp = nil
      VciCollector.quiet do
        mkdir_p(Real.dirname(path))
        nonce = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        tmp = "#{path}.tmp.#{Process.pid}.#{Thread.current.object_id}.#{nonce}"
        File.binwrite(tmp, payload)
        File.rename(tmp, path)
        tmp = nil
        true
      end
    rescue StandardError
      VciCollector.quiet { File.unlink(tmp) if tmp && Real.exist?(tmp) } rescue nil
      false
    end

    VERIFY_MAGIC = "VCI-GEM-VERIFY-V1\n"
    VERIFY_MAGIC_BIN = VERIFY_MAGIC.b.freeze

    def bvfy_stat_bin(val)
      if val.is_a?(String) && val.bytesize == STAT_SHA_BYTES
        val.byteslice(0, STAT_BYTES)
      elsif val.is_a?(Array)
        val[0]
      else
        val
      end
    end

    def bvfy_sha_bin(val)
      if val.is_a?(String) && val.bytesize == STAT_SHA_BYTES
        val.byteslice(STAT_BYTES, 32)
      elsif val.is_a?(Array) && val[1].is_a?(String) && val[1].bytesize == 32
        val[1]
      end
    end

    def bvfy_zero_stat?(val)
      if val.is_a?(String) && val.bytesize == STAT_SHA_BYTES
        val.start_with?(ZERO_STAT)
      elsif val.is_a?(Array)
        val[0] == ZERO_STAT
      else
        val == ZERO_STAT
      end
    end

    def stat_bytes(st)
      mt = st.mtime
      ct = st.ctime
      [st.dev, st.ino, st.size, mt.tv_sec, mt.tv_nsec, ct.tv_sec, ct.tv_nsec, st.mode].pack(STAT_PACK)
    end

    # Racy-clean guard (same principle as racy-git): refuse to cache or trust
    # a stat tuple whose mtime or ctime is too close to `now_ns` (or in the
    # future), so same-tick same-size overwrites always miss and re-hash.
    def racy_clean?(st, now_ns)
      ct = st.ctime
      mt = st.mtime
      ct_ns = ct.tv_sec * 1_000_000_000 + ct.tv_nsec
      mt_ns = mt.tv_sec * 1_000_000_000 + mt.tv_nsec
      margin = (ct.tv_nsec == 0 && mt.tv_nsec == 0) ? 2_000_000_000 : 50_000_000
      (now_ns - ct_ns) >= margin && (now_ns - mt_ns) >= margin
    end

    def verify_key(lock_sha, full_name, root, archive, digest = fast_sha256)
      sha256_bytes_hex("vci-gem-verify-v1\0#{lock_sha}\0#{full_name}\0#{root}\0#{archive}", digest)
    end

    def encode_verify(key_hex, archive_sha_hex, archive_stat_bytes, files_map)
      return nil unless key_hex.is_a?(String) && key_hex.bytesize == 64
      return nil unless archive_sha_hex.is_a?(String) && archive_sha_hex.bytesize == 64
      return nil unless archive_stat_bytes.is_a?(String) && archive_stat_bytes.bytesize == STAT_BYTES
      archive_sha_bin = [archive_sha_hex].pack("H*")
      return nil unless archive_sha_bin.bytesize == 32
      sorted = files_map.sort_by { |rel, _| rel }
      body = String.new(encoding: Encoding::BINARY)
      body << archive_sha_bin
      body << archive_stat_bytes.b
      body << [sorted.size].pack("N")
      sorted.each do |rel, st_bin|
        rel_bin = rel.b
        return nil if rel_bin.bytesize > 0xffffffff
        return nil unless st_bin.is_a?(String) && st_bin.bytesize == STAT_BYTES
        body << [rel_bin.bytesize].pack("N") << rel_bin << st_bin.b
      end
      body_sha = sha256_bytes_hex(body, fast_sha256)
      "#{VERIFY_MAGIC}#{key_hex}\n#{body_sha}\n".b << body
    rescue StandardError
      nil
    end

    def decode_verify(raw, expected_key, digest: fast_sha256)
      return nil unless raw.is_a?(String)
      bin = raw.encoding == Encoding::BINARY ? raw : raw.b
      magic_len = VERIFY_MAGIC.bytesize
      header_len = magic_len + 65 + 65
      return nil if bin.bytesize < header_len + 32 + STAT_BYTES + 4
      return nil unless bin.start_with?(VERIFY_MAGIC_BIN)
      return nil unless bin.byteslice(magic_len, 64) == expected_key && bin.getbyte(magic_len + 64) == 10
      body_sha_off = magic_len + 65
      return nil unless bin.getbyte(body_sha_off + 64) == 10
      body = bin.byteslice(header_len, bin.bytesize - header_len)
      return nil unless sha256_bytes_hex(body, digest) == bin.byteslice(body_sha_off, 64)

      archive_sha_hex = body.byteslice(0, 32).unpack1("H*")
      archive_stat = body.byteslice(32, STAT_BYTES)
      count = body.unpack1("N", offset: 32 + STAT_BYTES)
      pos = 32 + STAT_BYTES + 4
      len = body.bytesize
      files = {}
      count.times do
        return nil if pos + 4 > len
        rel_len = body.unpack1("N", offset: pos)
        pos += 4
        return nil if pos + rel_len + STAT_BYTES > len
        rel = body.byteslice(pos, rel_len).force_encoding(Encoding::UTF_8)
        rel.force_encoding(Encoding::BINARY) unless rel.valid_encoding?
        pos += rel_len
        files[rel] = body.byteslice(pos, STAT_BYTES)
        pos += STAT_BYTES
      end
      return nil unless pos == len
      { archive_sha_hex: archive_sha_hex, archive_stat: archive_stat, files: files }
    rescue StandardError
      nil
    end

    def load_cached_verify(key_hex, digest: fast_sha256)
      verify_cache_dirs.each do |dir|
        path = "#{dir}/#{key_hex}.vfy"
        raw = begin
          VciCollector.quiet { Real.binread(path) }
        rescue SystemCallError
          next
        end
        entry = decode_verify(raw, key_hex, digest: digest)
        return entry unless entry.nil?
      end
      nil
    rescue StandardError
      nil
    end

    def save_verify(key_hex, archive_sha_hex, archive_stat_bytes, files_map)
      payload = encode_verify(key_hex, archive_sha_hex, archive_stat_bytes, files_map)
      return false unless payload
      verify_cache_dirs.each do |dir|
        return true if write_index(Real.join(dir, "#{key_hex}.vfy"), payload)
      end
      false
    rescue StandardError
      false
    end

    def encode_bundle_verify(key_hex, entries)
      return nil unless key_hex.is_a?(String) && key_hex.bytesize == 64 && entries.is_a?(Hash)
      sorted_gems = entries.sort_by { |name, _| name }
      body = String.new(encoding: Encoding::BINARY)
      body << [sorted_gems.size].pack("N")
      sorted_gems.each do |full_name, e|
        fn_bin = full_name.b
        rroot_bin = e[:rel_root].to_s.b
        rarch_bin = e[:rel_archive].to_s.b
        oroot_bin = e[:origin_root].to_s.b
        sha_hex = e[:archive_sha_hex]
        ast = e[:archive_stat]
        files_map = e[:files]
        return nil unless sha_hex.is_a?(String) && sha_hex.bytesize == 64
        return nil unless ast.is_a?(String) && ast.bytesize == STAT_BYTES
        return nil unless files_map.is_a?(Hash)
        sha_bin = [sha_hex].pack("H*")
        return nil unless sha_bin.bytesize == 32
        sorted_files = files_map.sort_by { |rel, _| rel }
        body << [fn_bin.bytesize].pack("N") << fn_bin
        body << [rroot_bin.bytesize].pack("N") << rroot_bin
        body << [rarch_bin.bytesize].pack("N") << rarch_bin
        body << [oroot_bin.bytesize].pack("N") << oroot_bin
        body << sha_bin << ast.b << [sorted_files.size].pack("N")
        sorted_files.each do |rel, pair|
          rel_bin = rel.b
          if pair.is_a?(String) && pair.bytesize == STAT_SHA_BYTES
            body << [rel_bin.bytesize].pack("N") << rel_bin << pair.b
          else
            return nil unless pair.is_a?(Array) && pair.size == 2
            st_bin, fsha_bin = pair
            return nil unless st_bin.is_a?(String) && st_bin.bytesize == STAT_BYTES
            return nil unless fsha_bin.is_a?(String) && fsha_bin.bytesize == 32
            body << [rel_bin.bytesize].pack("N") << rel_bin << st_bin.b << fsha_bin.b
          end
        end
      end
      body_sha = sha256_bytes_hex(body, fast_sha256)
      "#{BUNDLE_VERIFY_MAGIC}#{key_hex}\n#{body_sha}\n".b << body
    rescue StandardError
      nil
    end

    def save_bundle_verify(key_hex, entries)
      payload = encode_bundle_verify(key_hex, entries)
      return false unless payload
      verify_cache_dirs.each do |dir|
        return true if write_index(Real.join(dir, "bundle-#{key_hex}.bvfy"), payload)
      end
      false
    rescue StandardError
      false
    end

    def persist_verified_files(spec, meta, existing_entry, todo, now_ns, digests: {}, write_per_gem: true)
      vkey, root, archive, archive_st, ast, rel_root, rel_archive = meta
      ast ||= racy_clean_stat_bytes(archive_st, now_ns)
      return nil unless ast
      archive_sha_hex = (@archive_sha256 && @archive_sha256[archive]) || archive_sha256(archive)
      merged = if existing_entry &&
                  existing_entry[:archive_sha_hex] == archive_sha_hex &&
                  existing_entry[:archive_stat] == ast &&
                  (!existing_entry.key?(:origin_root) || existing_entry[:origin_root] == root)
                 existing_entry[:files].dup
               else
                 {}
               end
      prefix = "#{root}/"
      added = false
      idx = nil
      VciCollector.quiet do
        todo.each do |f|
          next unless VciCollector.inside?(f, root)
          fst = begin
            Real.lstat(f)
          rescue SystemCallError
            nil
          end
          next unless fst && !fst.symlink? && fst.file?
          bin = racy_clean_stat_bytes(fst, now_ns)
          next unless bin
          rel = f.delete_prefix(prefix)
          fsha_bin = digests[f]
          unless fsha_bin.is_a?(String) && fsha_bin.bytesize == 32
            idx ||= archive_index(archive)
            entries = idx && idx[rel]
            ent = entries && entries.find { |_, is_file, d| is_file && d.is_a?(String) && d.bytesize == 32 }
            if ent
              fsha_bin = ent[2]
            elsif rel.end_with?(*DLEXTS) || rel.end_with?("gem.build_complete")
              fsha_bin = ZERO_SHA
            else
              fsha_bin = nil
            end
          end
          next unless fsha_bin.is_a?(String) && fsha_bin.bytesize == 32
          pair = "#{bin.b}#{fsha_bin.b}".b
          prev = merged[rel]
          same = if prev.is_a?(String)
                   prev == pair
                 elsif prev.is_a?(Array) && prev.size == 2
                   prev[0] == bin && prev[1] == fsha_bin
                 else
                   false
                 end
          unless same
            merged[rel] = pair
            added = true
          end
        end
      end
      if write_per_gem && added
        vkey ||= verify_key(lockfile_sha256, spec.full_name, root, archive)
        per_gem_map = {}
        merged.each { |rel, v| per_gem_map[rel] = bvfy_stat_bin(v) }
        save_verify(vkey, archive_sha_hex, ast, per_gem_map)
      end
      return nil unless added
      {
        rel_root: rel_root || relocatable_path(root),
        rel_archive: rel_archive || relocatable_path(archive),
        origin_root: root,
        archive_sha_hex: archive_sha_hex,
        archive_stat: ast,
        files: merged
      }
    rescue StandardError
      nil
    end
  end

end
# === VCI_LAZY: probe ===
module VciCollector
  module Probe
    module_function
    def libs
      l = []
      l << "sqlite=#{::SQLite3::SQLITE_LOADED_VERSION}" if defined?(::SQLite3::SQLITE_LOADED_VERSION)
      l << "yaml=#{::Psych::LIBYAML_VERSION}" if defined?(::Psych::LIBYAML_VERSION)
      l << "tz=#{Tz.source}"
      l << "encoding=#{Encoding.default_external}/#{Encoding.default_internal || "none"}"
      l << "collector=#{VERSION}"
      l.join(";")
    end

    # The probe without booting the application (`vci plan`, and the
    # toolchain `vci run` records): called after `require "bundler/setup"`,
    # which sets up the bundle as in every test process (and fails as they
    # would when it is not installed). For a Rails application (`rails_app`)
    # what booting it loads that the toolchain reports is loaded or read the
    # way booting does: YAML (every Rails application loads it), the TZInfo
    # data source without loading tzinfo, SQLite3 when
    # Bundler.require(*Rails.groups) requires it, both default encodings set
    # to UTF-8 (Rails' config.encoding), and the adapters of the test
    # environment's databases from config/database.yml as Rails reads it
    # (ERB, `shared`, DATABASE_URL), never the application's code.
    # When config/database.yml cannot be read that way (its ERB uses the
    # application), "db" is null and dbError says why (vci then boots the
    # application for it). `vci run` also boots the application and refuses
    # to attest when the booted application reports anything else.
    def light!(rails_app)
      return unless rails_app
      @light = true
      VciCollector.quiet do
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
    end

    # The groups Rails' generated config/application.rb requires
    # (Bundler.require(*Rails.groups)): default, the environment, and
    # RAILS_GROUPS.
    def rails_groups
      g = [:default, DB.env_name.to_sym]
      g.concat(ENV["RAILS_GROUPS"].to_s.split(",").map(&:to_sym))
      g.uniq
    end

    # Whether Bundler.require(*Rails.groups) requires `file`: a dependency of
    # those groups (on this platform) autorequires it, or is named so and
    # does not say what to require (Bundler::Runtime#require).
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

    def boot_deps
      bundle = Gems.bundle
      has_path_gem = bundle.any? { |s| Gems.path_spec?(s) }
      gem_paths = []
      spec_files = []
      bundle.each do |s|
        next if Gems.path_spec?(s)
        if s.full_gem_path
          p = VciCollector.expand(s.full_gem_path) || Real.expand_path(s.full_gem_path)
          gem_paths << p if Real.directory?(p)
        end
        if s.respond_to?(:extensions) && !s.extensions.empty? && (ed = Gems.extension_dir_of(s))
          p = VciCollector.expand(ed) || Real.expand_path(ed)
          gem_paths << p if Real.directory?(p)
        end
        if s.respond_to?(:loaded_from) && s.loaded_from && Real.file?(s.loaded_from.to_s)
          spec_files << (VciCollector.expand(s.loaded_from.to_s) || Real.expand_path(s.loaded_from.to_s))
        end
      end
      ruby_prefixes = Output.ruby_dirs.map { |d| d.end_with?("/") ? d : "#{d}/" }
      loaded_files = []
      ext_files = []
      $LOADED_FEATURES.each do |f|
        next unless f.is_a?(String) && f.start_with?("/")
        ext_files << f if f.end_with?(".so", ".bundle", ".dll")
        next if ruby_prefixes.any? { |pre| f.start_with?(pre) }
        s = Gems.spec_for(f)
        next if s && !Gems.path_spec?(s)
        loaded_files << f
      end
      zoneinfo_files = []
      if defined?(::TZInfo::DataSource)
        ds = (::TZInfo::DataSource.get rescue nil)
        if ds && ds.respond_to?(:zoneinfo_dir) && ds.zoneinfo_dir
          dir = ds.zoneinfo_dir.to_s
          zoneinfo_files << File.join(dir, "+VERSION")
          zoneinfo_files << File.join(dir, "tzdata.zi")
        end
      end
      {
        hasPathGem: has_path_gem,
        loadedFiles: loaded_files.uniq.sort,
        gemPaths: gem_paths.uniq.sort,
        specFiles: spec_files.uniq.sort,
        extFiles: ext_files.uniq.sort,
        zoneinfoFiles: zoneinfo_files.uniq.sort
      }
    end

    def print!
      VciCollector.quiet do
        unless defined?(::Minitest::VERSION) || spec_version("minitest")
          begin
            require "minitest"
          rescue LoadError
            nil
          end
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
        $stdout.puts "VCI-PROBE-BOOT-DEPS #{Json.dump(boot_deps)}" unless @light
      end
    end

    # Fast Phase 1 boot-probe parity check for `Batch.share_async!`: compares
    # against `VCI_LIGHT_PROBE_FILE` without computing `boot_deps` or hashing
    # native `.so` binaries so File #1 can fork immediately when parity holds.
    # On mismatch, writes the full `BOOT_PROBE_FILE` immediately and returns
    # `false` so the batch fails fast before running any test file.
    def check_boot_probe_fast!
      path = VciCollector::BOOT_PROBE_FILE
      snap = @boot_probe
      return true unless path && !path.empty? && snap
      return true if VciCollector.quiet { Real.file?(path) }
      VciCollector.quiet do
        unless defined?(::Minitest::VERSION) || spec_version("minitest")
          begin
            require "minitest"
          rescue LoadError
            nil
          end
        end
        gems = Gems.bundle.map do |s|
          { name: s.name, version: Gems.version_of(s), platform: s.platform.to_s, source: Gems.source_of(s) }
        end
        rails_v = snap[:rails] == :resolve ? rails_version : snap[:rails]
        taints = (snap[:taints] ||= Checks.run_from_boot(snap))
        l = []
        l << "sqlite=#{snap[:sqlite]}" if snap[:sqlite]
        l << "yaml=#{snap[:yaml]}" if snap[:yaml]
        l << "tz=#{snap[:tz_loaded] ? Tz.source : ""}"
        l << "encoding=#{snap[:encoding]}"
        l << "collector=#{VERSION}"
        out = {
          ruby: ruby_version, engine: engine, rails: rails_v, bundler: bundler_version,
          runner: runner_version, platform: RUBY_PLATFORM, libs: l.join(";"),
          db: DB.adapters(load: true),
          gems: gems, gemfile: (::Bundler.default_gemfile.to_s rescue ""), taints: taints
        }
        @boot_probe_base = out
        return true if matches_light_probe?(out)
        write_boot_probe!
        false
      end
    rescue StandardError
      true
    end

    # Write the booted application's VCI-PROBE line to VCI_BOOT_PROBE_FILE
    # from a side-effect-free point (Batch.shared_output child or post-write
    # Output.write!). Returns true when the probe matches VCI_LIGHT_PROBE_FILE
    # (or no light-probe file was given), false when it disagrees or is tainted
    # so a batch can abort before running any test file.
    def write_boot_probe!
      path = VciCollector::BOOT_PROBE_FILE
      snap = @boot_probe
      return true unless path && !path.empty? && snap
      return true if VciCollector.quiet { Real.file?(path) }
      VciCollector.quiet do
        require "digest/sha2"
        out = if @boot_probe_base
                @boot_probe_base.dup
              else
                unless defined?(::Minitest::VERSION) || spec_version("minitest")
                  begin
                    require "minitest"
                  rescue LoadError
                    nil
                  end
                end
                gems = Gems.bundle.map do |s|
                  { name: s.name, version: Gems.version_of(s), platform: s.platform.to_s, source: Gems.source_of(s) }
                end
                rails_v = snap[:rails] == :resolve ? rails_version : snap[:rails]
                taints = (snap[:taints] ||= Checks.run_from_boot(snap))
                l = []
                l << "sqlite=#{snap[:sqlite]}" if snap[:sqlite]
                l << "yaml=#{snap[:yaml]}" if snap[:yaml]
                l << "tz=#{snap[:tz_loaded] ? Tz.source : ""}"
                l << "encoding=#{snap[:encoding]}"
                l << "collector=#{VERSION}"
                {
                  ruby: ruby_version, engine: engine, rails: rails_v, bundler: bundler_version,
                  runner: runner_version, platform: RUBY_PLATFORM, libs: l.join(";"),
                  db: DB.adapters(load: true),
                  gems: gems, gemfile: (::Bundler.default_gemfile.to_s rescue ""), taints: taints
                }
              end
        out[:natives] = snap[:natives].map do |name, real|
          v = real && Real.file?(real) ? "sha256:#{Digest::SHA256.file(real).hexdigest}" : "unresolved"
          { name: name, version: v }
        end
        tmp = "#{path}.#{Process.pid}.tmp"
        File.binwrite(tmp, "VCI-PROBE #{Json.dump(out)}\nVCI-PROBE-BOOT-DEPS #{Json.dump(boot_deps)}\n")
        File.rename(tmp, path)
        matches_light_probe?(out)
      end
    rescue StandardError
      true
    end

    def matches_light_probe?(out)
      return false unless out[:taints].empty?
      lp = VciCollector::LIGHT_PROBE_FILE
      return true if lp.nil? || lp.empty? || !Real.file?(lp)
      expected = {}
      expected_gems = []
      File.binread(lp).each_line do |line|
        k, v = line.chomp.split("\t", 2)
        next unless k && v
        if k == "gem"
          expected_gems << v
        else
          expected[k] = v
        end
      end
      %w[ruby engine rails bundler runner libs db gemfile].each do |k|
        return false if expected.key?(k) && expected[k] != out[k.to_sym].to_s
      end
      actual_gems = out[:gems].map { |g| "#{g[:name]}==#{g[:version]}" }.uniq.sort
      actual_gems == expected_gems
    end
  end
end

