# frozen_string_literal: true

# Tests of vci_collector.rb's mechanisms, each in a fresh Ruby process with
# the collector loaded through RUBYOPT (as `vci run` does), in a throwaway
# "repository". No Rails and no Bundler: what Rails adds is covered by the
# end-to-end tests (crates/vci-cli/tests/e2e_rails.rs).
#
#   ruby ruby/vci-collector/test/collector_test.rb

require "minitest/autorun"
require "json"
require "tmpdir"
require "fileutils"
require "digest"
require "open3"
require "rbconfig"

# VCI_COLLECTOR: run these tests against another copy (e.g. an older one,
# to see a regression test fail).
COLLECTOR = ENV["VCI_COLLECTOR"] || File.expand_path("../vci_collector.rb", __dir__)

class CollectorTest < Minitest::Test
  def setup
    @tmp = Dir.mktmpdir("vci-collector-test-")
    @repo = File.realpath(File.join(@tmp, "repo").tap { |d| FileUtils.mkdir_p(d) })
    @out = File.join(@tmp, "out").tap { |d| FileUtils.mkdir_p(d) }
    @tmpdir = File.realpath(File.join(@tmp, "t").tap { |d| FileUtils.mkdir_p(d) })
  end

  def teardown
    FileUtils.rm_rf(@tmp)
  end

  def put(rel, body = "")
    p = File.join(@repo, rel)
    FileUtils.mkdir_p(File.dirname(p))
    File.write(p, body)
    p
  end

  # Run `script` (Ruby source) in the repository with the collector on;
  # returns the parsed records.
  def collect(script, env: {}, args: [], id: "script.rb")
    put("script.rb", script)
    e = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_TEST_ID" => id, "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "TMPDIR" => @tmpdir,
      "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }.merge(env)
    out = IO.popen(e, [RbConfig.ruby, "script.rb", *args], chdir: @repo, err: %i[child out], &:read)
    file = File.join(@out, "#{Digest::SHA256.hexdigest(id)}.jsonl")
    assert File.file?(file), "no collector output; process said:\n#{out}"
    File.readlines(file).map { |l| JSON.parse(l) }
  ensure
    FileUtils.rm_f(Dir[File.join(@out, "*")])
  end

  def installed?(name)
    Gem::Specification.find_by_name(name)
    true
  rescue Gem::MissingSpecError
    false
  end

  def paths(recs, kind)
    recs.select { |r| r["kind"] == kind }.map { |r| r["path"].delete_prefix("#{@repo}/") }
  end

  # Taints other than "not under Bundler" (these scripts never are).
  def taints(recs)
    recs.select { |r| r["kind"] == "taint" }.map { |r| r["reason"] }.reject { |t| t.start_with?("ruby:no-bundler") }
  end

  def test_require_records_shadowing_candidates_and_misses
    put("a/.keep")
    put("b/mod.rb", "MOD = 1\n")
    recs = collect(<<~RUBY)
      $LOAD_PATH.unshift(File.expand_path("b"))
      $LOAD_PATH.unshift(File.expand_path("a"))
      require "mod"
      begin
        require "optional_thing"
      rescue LoadError
      end
      begin
        require_relative "lib/missing"
      rescue LoadError
      end
    RUBY
    probes = paths(recs, "probe")
    assert_includes paths(recs, "module"), "b/mod.rb"
    %w[a/mod.rb a/mod.so a/mod.bundle].each { |p| assert_includes probes, p }
    refute_includes probes, "b/mod.so", "nothing after the hit"
    %w[a/optional_thing.rb b/optional_thing.rb b/optional_thing.bundle].each { |p| assert_includes probes, p }
    %w[lib/missing.rb lib/missing.so].each { |p| assert_includes probes, p }
  end

  def test_file_reads_stats_and_probes
    put("data/x.txt", "x\n")
    put("data/y.txt", "y\n")
    put("data/z.txt", "z\n")
    put("data/p.txt", "p\n")
    put("data/k.txt", "k\n")
    recs = collect(<<~RUBY)
      require "pathname"
      File.read("data/x.txt")
      Pathname.new("data/y.txt").read
      IO.readlines("data/z.txt")
      File.foreach("data/p.txt") { }
      open("data/k.txt") { |f| f.read }
      File.exist?("data/nope.txt")
      File.file?("data/x.txt")
      Pathname.new("data/also_nope").exist?
      test(?e, "data/test_nope")
      begin
        File.read("data/gone.txt")
      rescue Errno::ENOENT
      end
    RUBY
    reads = paths(recs, "read")
    %w[data/x.txt data/y.txt data/z.txt data/p.txt data/k.txt].each { |p| assert_includes reads, p }
    probes = paths(recs, "probe")
    %w[data/nope.txt data/also_nope data/test_nope data/gone.txt].each { |p| assert_includes probes, p }
    assert_includes paths(recs, "stat"), "data/x.txt"
    assert_empty taints(recs)
  end

  # Load path probes: many absent paths under one directory are recorded as
  # its listing (Output.fold_probes); a few stay probes, as do those whose
  # child git ignores, a path under a symlink, and a directory the process
  # wrote in.
  FOLD_SCRIPT = <<~RUBY
    $LOAD_PATH.unshift(File.expand_path("lib"))
    $LOAD_PATH.unshift(File.expand_path("vendor"))
    $LOAD_PATH.unshift(File.expand_path("linked"))
    require "real"
    20.times do |i|
      begin
        require "nope_\#{i}/deep/x"
      rescue LoadError
      end
    end
    %w[ign/x ign2].each do |f|
      begin
        require f
      rescue LoadError
      end
    end
    File.exist?("data/nope.txt")
    File.exist?("gone/deep/x.txt")
    File.exist?("lib/own_check.txt")
  RUBY

  def fold_setup
    put("lib/real.rb", "REAL = 1\n")
    put("vendor/.keep")
    put("data/.keep")
    put("elsewhere/.keep")
    File.symlink(File.join(@repo, "elsewhere"), File.join(@repo, "linked"))
    put(".gitignore", "/lib/ign/\n/lib/ign2.rb\n")
  end

  def test_many_probes_under_a_directory_become_its_listing
    fold_setup
    assert system("git", "init", "-q", @repo)
    recs = collect(FOLD_SCRIPT)
    probes = paths(recs, "probe")
    listed = paths(recs, "readdir")
    assert_empty taints(recs)
    assert_includes paths(recs, "module"), "lib/real.rb"
    # vendor: 60 probes (20 features x 3 candidates) -> one listing.
    assert_includes listed, "vendor"
    assert_empty probes.grep(%r{\Avendor/})
    # lib: 60 + the test's own File.exist? -> its listing, except those
    # under a child git ignores (as a directory, and as a file).
    assert_includes listed, "lib"
    refute_includes probes, "lib/nope_0/deep/x.rb"
    refute_includes probes, "lib/own_check.txt"
    %w[lib/ign/x.rb lib/ign/x.bundle lib/ign2.rb].each { |p| assert_includes probes, p }
    # Through a symlink (linked -> elsewhere): left as probes.
    assert_includes probes, "linked/nope_0/deep/x.rb"
    refute_includes listed, "linked"
    refute_includes listed, "elsewhere"
    # Few under a directory: probes. A probe whose directory is itself
    # absent folds into the deepest existing one only when enough do.
    assert_includes probes, "data/nope.txt"
    assert_includes probes, "gone/deep/x.txt"
    refute_includes listed, "data"
    refute_includes listed, "."
    assert_equal 1, listed.count("lib")
  end

  def test_probes_stay_without_git_or_when_the_directory_is_written
    fold_setup
    # Not a git repository: git does not answer, nothing is folded.
    recs = collect(FOLD_SCRIPT)
    assert_includes paths(recs, "probe"), "vendor/nope_0/deep/x.rb"
    refute_includes paths(recs, "readdir"), "vendor"
    assert_empty taints(recs)
    # A directory the process wrote in: its probes stay.
    assert system("git", "init", "-q", @repo)
    recs = collect("#{FOLD_SCRIPT}File.write('vendor/made.txt', 'x')\n")
    assert_includes paths(recs, "probe"), "vendor/nope_0/deep/x.rb"
    refute_includes paths(recs, "readdir"), "vendor"
    assert_includes paths(recs, "readdir"), "lib"
    # A directory holding the test file (spec/ under RSpec): its probes stay
    # (a new test file there would otherwise run every test).
    recs = collect(FOLD_SCRIPT, id: "vendor/models/x_test.rb")
    assert_includes paths(recs, "probe"), "vendor/nope_0/deep/x.rb"
    refute_includes paths(recs, "readdir"), "vendor"
    assert_includes paths(recs, "readdir"), "lib"
  end

  # Entry points that open files in C.
  def test_c_level_openers
    put("src/compiled.rb", "1\n")
    put("data/reopened.txt", "r\n")
    put("data/sys.txt", "s\n")
    put("data/a.txt", "a\n")
    recs = collect(<<~RUBY, args: ["data/a.txt"])
      RubyVM::InstructionSequence.compile_file("src/compiled.rb")
      io = File.open(__FILE__)
      io.reopen("data/reopened.txt")
      IO.new(IO.sysopen("data/sys.txt")).close
      ARGF.read
    RUBY
    reads = paths(recs, "read")
    %w[src/compiled.rb data/reopened.txt data/sys.txt].each { |p| assert_includes reads, p }
    assert(taints(recs).any? { |t| t.start_with?("ruby:ARGF.read") }, taints(recs).inspect)
  end

  def test_globs_and_listings
    put("cfg/locales/en.yml")
    put("cfg/locales/deep/fr.yml")
    put("cfg/other.txt")
    put("views/a.erb")
    recs = collect(<<~RUBY)
      Dir.glob("cfg/locales/**/*.{yml,rb}")
      Dir["views/*.erb"]
      Dir.children("cfg")
      Dir.glob("absent/*.rb")
    RUBY
    dirs = paths(recs, "readdir")
    %w[cfg/locales cfg/locales/deep views cfg].each { |d| assert_includes dirs, d }
    assert_includes paths(recs, "probe"), "absent"
  end

  def test_writes_and_self_produced_reads
    put("tmp/.keep")
    put("tmp/old.txt", "old")
    recs = collect(<<~RUBY)
      File.write("tmp/new.txt", "mine")
      File.read("tmp/new.txt")
      File.exist?("tmp/fresh.txt")
      File.open("tmp/fresh.txt", "w") { |f| f.write("x") }
      File.read("tmp/fresh.txt")
      File.read("tmp/old.txt")
      File.open("tmp/old.txt", "a") { |f| f.write("+") }
      FileUtils.mkdir_p("tmp/made/here") if defined?(FileUtils)
    RUBY
    writes = paths(recs, "write")
    %w[tmp/new.txt tmp/fresh.txt tmp/old.txt].each { |p| assert_includes writes, p }
    reads = paths(recs, "read")
    refute_includes reads, "tmp/new.txt", "the process's own output is not an input"
    refute_includes reads, "tmp/fresh.txt"
    refute_includes paths(recs, "probe"), "tmp/fresh.txt", "probed, then created by the process"
    assert_includes reads, "tmp/old.txt", "content that existed before the process"
  end

  def test_env_reads_and_enumeration
    recs = collect(<<~RUBY, env: { "APP_X" => "1" })
      ENV["APP_X"]
      ENV.fetch("APP_Y", nil)
      ENV.key?("APP_Z")
      ENV.to_h
    RUBY
    keys = recs.select { |r| r["kind"] == "env" }.map { |r| r["key"] }
    %w[APP_X APP_Y APP_Z * TZ].each { |k| assert_includes keys, k }
  end

  def test_processes_sockets_and_forks_taint
    recs = collect(<<~RUBY)
      `true`
      system("true")
      pid = spawn("true"); Process.wait(pid)
      IO.popen(["true"]) { |io| io.read }
      Kernel.system("true")
      if Process.respond_to?(:fork)
        pid = fork { exit!(0) }
        Process.wait(pid)
      end
      require "socket"
      begin
        TCPSocket.new("127.0.0.1", 1)
      rescue SystemCallError
      end
    RUBY
    t = taints(recs).join("\n")
    %w[process:backtick process:system process:spawn process:IO.popen process:Kernel.system process:fork
       network:TCPSocket.new].each { |want| assert_includes t, want }
  end

  def test_file_descriptors_opened_unseen_taint
    put("data/x.txt", "x")
    put("data/hidden.txt", "h")
    recs = collect(<<~RUBY)
      f = File.open("data/x.txt")
      File.new(f.fileno, autoclose: false).read # the same file: fine
      fd = VciCollector.quiet { File.open("data/hidden.txt").fileno }
      IO.for_fd(fd, autoclose: false).read # opened where vci could not see it
    RUBY
    assert_equal 1, taints(recs).count { |t| t.start_with?("ruby:fd-open:") }, taints(recs).inspect
  end

  def test_a_symlink_in_tmp_reads_the_repository_file
    put("data/secret.txt", "s")
    recs = collect(<<~RUBY)
      link = File.join(ENV["TMPDIR"], "l")
      File.symlink(File.expand_path("data/secret.txt"), link)
      File.read(link)
    RUBY
    assert_includes paths(recs, "read"), "data/secret.txt"
  end

  def test_reads_outside_the_repository_are_reported
    outside = File.join(@tmp, "outside.txt")
    File.write(outside, "o")
    recs = collect("File.read(#{outside.inspect})\n")
    # Reported as the file it is (its real path: /var -> /private/var).
    assert_includes recs.select { |r| r["kind"] == "read" }.map { |r| r["path"] }, File.realpath(outside)
  end

  def test_minitest_results
    passing = collect(<<~RUBY)
      require "minitest/autorun"
      class T < Minitest::Test
        def test_a = assert_equal(2, 1 + 1)
        def test_b = assert(true)
      end
    RUBY
    r = passing.find { |x| x["kind"] == "result" }
    assert_equal "passed", r["state"]
    assert_equal 2, r["tests"]
    skipped = collect(<<~RUBY)
      require "minitest/autorun"
      class T < Minitest::Test
        def test_a = skip("not here")
        def test_b = assert(true)
      end
    RUBY
    r = skipped.find { |x| x["kind"] == "result" }
    assert_equal "passed", r["state"]
    assert_equal 1, r["skipped"]
    empty = collect(<<~RUBY)
      require "minitest/autorun"
      class T < Minitest::Test
        def test_a = 1 + 1
      end
    RUBY
    assert_equal "no-assertions", empty.find { |x| x["kind"] == "result" }["state"]
    none = collect("1 + 1\n")
    assert_equal "failed", none.find { |x| x["kind"] == "result" }["state"]
  end

  # A test file that never loads Rails (a Minitest file under test/lib
  # requiring only minitest and plain Ruby) reports the bundle's railties
  # version, as the probe (which boots Rails) does, for both runners.
  # Regression: Minitest files reported "" and were refused ("toolchain seen
  # by the collector (... rails , ...) differs from the project's").
  def test_rails_version_without_loading_rails
    skip "railties is not installed for #{RUBY_VERSION}" unless installed?("railties")
    want = Gem::Specification.find_by_name("railties").version.to_s
    script = <<~RUBY
      gem "railties", "#{want}"
      raise "Rails was loaded" if defined?(::Rails::VERSION)
      require "minitest/autorun"
      class T < Minitest::Test
        def test_a = assert_equal(2, 1 + 1)
      end
    RUBY
    meta = collect(script).find { |r| r["kind"] == "meta" }
    assert_equal want, meta["rails"]
    meta = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec" }).find { |r| r["kind"] == "meta" }
    assert_equal want, meta["rails"]
    # No railties at all: "" (a project without Rails), as the probe says.
    meta = collect("require 'minitest/autorun'\nclass T < Minitest::Test; def test_a = assert(true); end\n")
           .find { |r| r["kind"] == "meta" }
    assert_equal "", meta["rails"]
  end

  # Run `script` in probe mode (no output file): its stdout.
  def probe_run(script, env: {})
    put("script.rb", script)
    e = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "probe", "VCI_ROOT" => @repo, "VCI_REPO" => @repo,
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil, "RAILS_ENV" => "test",
      "DATABASE_URL" => nil, "RAILS_GROUPS" => nil
    }.merge(env)
    IO.popen(e, [RbConfig.ruby, "script.rb"], chdir: @repo, err: %i[child out], &:read)
  end

  # `vci plan` reads the test environment's database adapters without
  # booting the application: config/database.yml as Rails reads it (ERB,
  # YAML aliases, `shared`), DATABASE_URL merged in by Active Record, hidden
  # configurations (replicas, database_tasks: false) included, as the probe
  # of the booted application (DB.adapters) reports them.
  def test_probe_without_booting_reads_the_database_adapters
    skip "activerecord is not installed" unless installed?("activerecord")
    script = "db = VciCollector::Probe.light_db\n" \
             "puts \"DB=\#{db.inspect} \#{VciCollector::Probe.instance_variable_get(:@light_db_error)}\"\n"
    db = lambda do |yml, env = {}|
      FileUtils.rm_f(File.join(@repo, "config/database.yml"))
      put("config/database.yml", yml) if yml
      out = probe_run(script, env: env)
      line = out.lines.find { |l| l.start_with?("DB=") }
      assert line, out
      line.delete_prefix("DB=").strip
    end
    default = "default: &default\n  adapter: sqlite3\n  pool: <%= ENV.fetch(\"RAILS_MAX_THREADS\") { 5 } %>\n"
    assert_equal '"sqlite3"', db.call("#{default}test:\n  <<: *default\n  database: db/test.sqlite3\n")
    assert_equal '""', db.call("#{default}development:\n  <<: *default\n"), "no test environment"
    assert_equal '"mysql2"', db.call("test:\n  adapter: <%= ENV.fetch(\"DB\", \"sqlite3\") %>\n", "DB" => "mysql2")
    assert_equal '"postgresql"', db.call("#{default}test:\n  <<: *default\n", "DATABASE_URL" => "postgres://h/d")
    multi = "test:\n  primary:\n    adapter: sqlite3\n    database: db/a.sqlite3\n" \
            "  replica:\n    adapter: sqlite3\n    database: db/a.sqlite3\n    replica: true\n" \
            "  cache:\n    adapter: mysql2\n    database: c\n    database_tasks: false\n"
    assert_equal '"mysql2;sqlite3"', db.call(multi)
    assert_equal '"sqlite3"', db.call("shared:\n  adapter: sqlite3\ntest:\n  database: db/t.sqlite3\n")
    # Without the file: DATABASE_URL alone, or no database at all.
    assert_equal '"mysql2"', db.call(nil, "DATABASE_URL" => "mysql2://h/d")
    assert_equal '""', db.call(nil)
    # ERB that needs the application: not read (vci boots it for this).
    got = db.call("test:\n  adapter: sqlite3\n  database: <%= Rails.root.join(\"db/t.sqlite3\") %>\n")
    assert got.start_with?("nil NameError"), got
    # The plan waits for this process: reading the adapters must not load
    # Active Record (the booted probe still does).
    put("config/database.yml", "#{default}test:\n  <<: *default\n  database: db/test.sqlite3\n")
    out = probe_run("VciCollector::Probe.light_db\nputs \"AR=\#{defined?(::ActiveRecord).inspect}\"\n")
    assert_includes out, "AR=nil", out
  end

  # The plan waits for the light probe: it reports the TZInfo data source
  # without loading tzinfo (the booted probe still does).
  def test_probe_without_booting_reads_tz_without_loading_tzinfo
    skip "tzinfo is not installed" unless installed?("tzinfo")
    out = probe_run("VciCollector::Probe.light!(true)\n" \
                    "puts \"TZ=\#{defined?(::TZInfo).inspect} SRC=\#{VciCollector::Tz.source}\"\n")
    assert_includes out, "TZ=nil", out
    src = out.lines.find { |l| l.start_with?("TZ=") }
    assert src, out
    refute_equal "SRC=", src.split(" ", 2).last.to_s.strip, out
    loaded = probe_run("require \"tzinfo\"\nputs \"SRC=\#{VciCollector::Tz.source}\"\n")
    loaded_src = loaded.lines.find { |l| l.start_with?("SRC=") }
    assert loaded_src, loaded
    assert_includes out, loaded_src.strip, out
  end

  # SQLite3 is loaded without booting exactly when Bundler.require(*Rails.groups)
  # (default, the environment, RAILS_GROUPS) would require it.
  def test_probe_without_booting_requires_what_bundler_require_would
    script = "require \"bundler\"\nputs \"AUTO=\#{VciCollector::Probe.autorequired?(\"sqlite3\")}\"\n"
    auto = lambda do |gemfile, env = {}|
      put("Gemfile", "source \"https://rubygems.org\"\n#{gemfile}")
      out = probe_run(script, env: { "BUNDLE_GEMFILE" => File.join(@repo, "Gemfile") }.merge(env))
      line = out.lines.find { |l| l.start_with?("AUTO=") }
      assert line, out
      line.delete_prefix("AUTO=").strip
    end
    assert_equal "true", auto.call("gem \"sqlite3\"\n")
    assert_equal "false", auto.call("gem \"sqlite3\", require: false\n")
    assert_equal "false", auto.call("group :development do\n  gem \"sqlite3\"\nend\n")
    assert_equal "true", auto.call("group :development do\n  gem \"sqlite3\"\nend\n", "RAILS_GROUPS" => "development")
    assert_equal "true", auto.call("group :test do\n  gem \"sqlite3\"\nend\n")
    assert_equal "true", auto.call("gem \"litedb\", require: [\"x\", \"sqlite3\"]\n")
    assert_equal "false", auto.call("gem \"rack\"\n")
  end

  def test_sqlite_files_outside_the_test_database_taint
    begin
      require "sqlite3"
    rescue LoadError
      skip "the sqlite3 gem is not installed for #{RUBY_VERSION}"
    end
    recs = collect(<<~RUBY)
      require "sqlite3"
      db = SQLite3::Database.new(File.join(ENV["TMPDIR"], "ok.sqlite3"))
      db.execute("select 1")
      SQLite3::Database.new("data.sqlite3").execute("select 1")
      begin
        db.execute("ATTACH DATABASE 'other.sqlite3' AS o")
      rescue SQLite3::Exception
      end
    RUBY
    t = taints(recs).join("\n")
    assert_includes t, "rails:sqlite-file:#{@repo}/data.sqlite3"
    refute_includes t, "ok.sqlite3"
    assert_includes t, "rails:sqlite-attach"
  end

  # config/database.yml as Rails reads it (Rails::Application::Configuration
  # #database_configuration, which the collector hooks): the test
  # environment's SQLite files are db/test.sqlite3 and, as in a Rails 8
  # multi-database app, storage/test_cache.sqlite3.
  RAILS_DB_CONFIG = <<~RUBY
    module Rails
      class Application
        class Configuration
          def database_configuration
            { "test" => { "primary" => { "adapter" => "sqlite3", "database" => "db/test.sqlite3" },
                          "cache" => { "adapter" => "sqlite3", "database" => "storage/test_cache.sqlite3" } },
              "development" => { "adapter" => "sqlite3", "database" => "db/development.sqlite3" } }
          end
        end
      end
    end
    Rails::Application::Configuration.new.database_configuration
  RUBY

  # The test environment's SQLite files and their -wal, -shm and -journal
  # siblings are the test engine's database: no read, stat, probe or write
  # of them is recorded and opening them is accepted; a listing of their
  # directory leaves them out (exclude records). Any other SQLite file
  # (another environment's, one elsewhere in the repository) is refused.
  def test_test_database_files_are_not_inputs
    begin
      require "sqlite3"
    rescue LoadError
      skip "the sqlite3 gem is not installed for #{RUBY_VERSION}"
    end
    put("db/schema.rb", "# schema\n")
    put("db/test.sqlite3-journal", "")
    put("storage/.keep", "")
    recs = collect(RAILS_DB_CONFIG + <<~RUBY, env: { "RAILS_ENV" => "test" })
      require "sqlite3"
      File.exist?("db/test.sqlite3")
      File.exist?("storage/test_cache.sqlite3-wal")
      db = SQLite3::Database.new("db/test.sqlite3")
      db.execute("create table t (x)")
      db.close
      SQLite3::Database.new(File.expand_path("storage/test_cache.sqlite3")).close
      File.size("db/test.sqlite3")
      File.read("db/test.sqlite3")
      File.exist?("db/test.sqlite3-journal")
      File.write("db/test.sqlite3-wal", "")
      File.delete("db/test.sqlite3-wal")
      File.write("storage/test_cache.sqlite3-shm", "")
      Dir.children("db")
      Dir.children("storage")
      File.read("db/schema.rb")
      File.exist?("db/development.sqlite3")
    RUBY
    dbish = ->(p) { p.start_with?("db/test.sqlite3", "storage/test_cache.sqlite3") }
    recs.each do |r|
      next unless r["path"]
      rel = r["path"].delete_prefix("#{@repo}/")
      refute dbish.call(rel) && r["kind"] != "exclude", "recorded: #{r.inspect}"
    end
    excluded = paths(recs, "exclude").sort
    want = %w[db/test.sqlite3 storage/test_cache.sqlite3].flat_map do |f|
      ["", "-wal", "-shm", "-journal"].map { |x| "#{f}#{x}" }
    end.sort
    assert_equal want, excluded
    assert_includes paths(recs, "readdir"), "db"
    assert_includes paths(recs, "readdir"), "storage"
    assert_includes paths(recs, "read"), "db/schema.rb"
    assert_includes paths(recs, "probe"), "db/development.sqlite3", "not the test environment's"
    assert_empty taints(recs).grep(/sqlite/)

    # Any other SQLite file is still refused: another environment's, one
    # elsewhere in the repository, and ATTACH.
    recs = collect(RAILS_DB_CONFIG + <<~RUBY, env: { "RAILS_ENV" => "test" })
      require "sqlite3"
      SQLite3::Database.new("db/development.sqlite3").close
      SQLite3::Database.new("db/other.sqlite3").close
      db = SQLite3::Database.new("db/test.sqlite3")
      begin
        db.execute("ATTACH DATABASE 'db/other.sqlite3' AS o")
      rescue SQLite3::Exception
      end
    RUBY
    t = taints(recs).join("\n")
    assert_includes t, "rails:sqlite-file:#{@repo}/db/development.sqlite3"
    assert_includes t, "rails:sqlite-file:#{@repo}/db/other.sqlite3"
    refute_includes t, "rails:sqlite-file:#{@repo}/db/test.sqlite3 "
    assert_includes t, "rails:sqlite-attach"
    # Without a test environment there is no configured database.
    recs = collect(RAILS_DB_CONFIG + "require \"sqlite3\"\nSQLite3::Database.new(\"db/test.sqlite3\").close\n",
                   env: { "RAILS_ENV" => "production" })
    assert_includes taints(recs).join("\n"), "rails:sqlite-file:#{@repo}/db/test.sqlite3"
  end

  # Only ":memory:" (plain, or as a file: URI's path) and a file: URI whose
  # last `mode` parameter is "memory" are in-memory databases (SQLite
  # decodes %HH escapes first). Any other name opens a file, however much of
  # it reads "mode=memory" or ":memory:": a file outside the test
  # environment's databases is refused.
  def test_sqlite_names_that_open_files_are_not_in_memory
    begin
      require "sqlite3"
    rescue LoadError
      skip "the sqlite3 gem is not installed for #{RUBY_VERSION}"
    end
    files = ["mode=memory.sqlite3", "data.sqlite3", "x.sqlite3", "y.sqlite3"]
    recs = collect(<<~RUBY)
      require "sqlite3"
      #{files.inspect}.each { |f| SQLite3::Database.new(f).execute("create table t (x)") }
      [
        "mode=memory.sqlite3", "file:data.sqlite3?x=mode=memory", "file:x.sqlite3?mode=memory&mode=rw",
        "file::memory:z", "file:da%74a.sqlite3", "file://localhost\#{Dir.pwd}/y.sqlite3",
        ":memory:", "file::memory:", "file:w.sqlite3?mode=rw&mode=memory", "file:v.sqlite3?mode=%6Demory", ""
      ].each { |n| SQLite3::Database.new(n).execute("select 1") }
    RUBY
    t = taints(recs)
    [*files, ":memory:z"].each do |f|
      assert t.any? { |x| x.start_with?("rails:sqlite-file:#{@repo}/#{f} ") }, "#{f} is a file: #{t.inspect}"
    end
    %w[w.sqlite3 v.sqlite3].each { |f| refute File.exist?(File.join(@repo, f)), "#{f} is in memory" }
    assert_equal files.size + 1, t.grep(/rails:sqlite-file:/).size, t.inspect
  end

  # An entry of the test environment that is not a SQLite database (a YAML
  # file under an entry Rails never opens, database_tasks: false): its reads
  # and checks are recorded like any file's. A configured database that is
  # absent or empty is SQLite's (nothing about it recorded but a read of its
  # content).
  def test_configured_files_that_are_not_sqlite_databases_are_inputs
    put("data/ref.yml", "flag: on\n")
    put("data/empty.sqlite3", "")
    config = RAILS_DB_CONFIG.sub('"cache" => {', <<~RUBY.chomp)
      "reference" => { "adapter" => "sqlite3", "database" => "data/ref.yml", "database_tasks" => false },
                          "empty" => { "adapter" => "sqlite3", "database" => "data/empty.sqlite3" },
                          "cache" => {
    RUBY
    recs = collect(config + <<~RUBY, env: { "RAILS_ENV" => "test" })
      File.read("data/ref.yml")
      File.exist?("data/ref.yml")
      File.exist?("data/ref.yml-wal")
      File.exist?("data/empty.sqlite3")
      File.read("data/empty.sqlite3")
      File.exist?("db/test.sqlite3")
      File.read("db/test.sqlite3") rescue nil
    RUBY
    assert_includes paths(recs, "read"), "data/ref.yml"
    assert_includes paths(recs, "stat"), "data/ref.yml"
    assert_includes paths(recs, "probe"), "data/ref.yml-wal"
    refute_includes paths(recs, "stat"), "data/empty.sqlite3"
    assert_includes paths(recs, "read"), "data/empty.sqlite3", "a read of its content"
    refute_includes paths(recs, "probe"), "db/test.sqlite3"
  end

  # Active Record connecting to a database server: accepted only for one of
  # the test environment's databases (config/database.yml as Rails read it
  # at boot). Another host, port or database through establish_connection,
  # a raw client made through the adapter's new_client, and a client the
  # test opens itself are refused. The servers here are closed ports: the
  # check is made before connecting.
  def test_active_record_server_connections_must_be_configured
    skip "activerecord and mysql2 are not installed" unless installed?("activerecord") && installed?("mysql2")
    db = <<~RUBY
      module Rails
        class Application
          class Configuration
            def database_configuration
              { "test" => { "primary" => { "adapter" => "mysql2", "host" => "127.0.0.1", "port" => 1, "database" => "vci_test" },
                            "replica" => { "adapter" => "mysql2", "host" => "127.0.0.1", "port" => 1, "database" => "vci_test", "replica" => true } },
                "development" => { "adapter" => "mysql2", "host" => "127.0.0.1", "port" => 1, "database" => "vci_dev" } }
            end
          end
        end
      end
      Rails::Application::Configuration.new.database_configuration
      require "active_record"
      require "mysql2"
      class Other < ActiveRecord::Base
        self.abstract_class = true
      end
      def try(config)
        Other.establish_connection(config)
        Other.connection.execute("select 1")
      rescue ActiveRecord::ActiveRecordError, Mysql2::Error
        nil
      end
    RUBY
    run = lambda do |script|
      taints(collect(db + script, env: { "RAILS_ENV" => "test" })).grep(/network:/)
    end
    assert_empty run.call("try(adapter: \"mysql2\", host: \"127.0.0.1\", port: 1, database: \"vci_test\")\n")
    assert_empty run.call("try(ActiveRecord::DatabaseConfigurations.new(Rails::Application::Configuration.new.database_configuration)" \
                          ".configs_for(env_name: \"test\").first)\n")
    {
      "try(adapter: \"mysql2\", host: \"127.0.0.1\", port: 1, database: \"other\")\n" => "127.0.0.1:1/other",
      "try(adapter: \"mysql2\", host: \"127.0.0.1\", port: 2, database: \"vci_test\")\n" => "127.0.0.1:2/vci_test",
      "try(adapter: \"mysql2\", host: \"127.0.0.1\", port: 1, database: \"vci_dev\")\n" => "127.0.0.1:1/vci_dev",
      "ENV[\"DATABASE_URL\"] = \"mysql2://127.0.0.1:2/x\"\ntry(adapter: \"mysql2\", host: \"127.0.0.1\", port: 1, database: \"vci_test\")\n" =>
        "DATABASE_URL",
      "require \"active_record/connection_adapters/mysql2_adapter\"\n" \
      "ActiveRecord::ConnectionAdapters::Mysql2Adapter.new_client(host: \"127.0.0.1\", port: 2) rescue nil\n" =>
        "127.0.0.1:2/"
    }.each do |script, where|
      t = run.call(script)
      assert t.any? { |x| x.start_with?("network:mysql2 (an Active Record connection to ") && x.include?(where) },
             "#{script}: #{t.inspect}"
    end
    t = run.call("Mysql2::Client.new(host: \"127.0.0.1\", port: 1, database: \"vci_test\") rescue nil\n")
    assert t.any? { |x| x.start_with?("network:mysql2 client") }, t.inspect
    # A file of the repository under a path that reads like Active Record's.
    put("lib/active_record/connection_adapters/sneaky.rb", "def sneaky = Mysql2::Client.new(host: \"127.0.0.1\", port: 2)\n")
    t = run.call("require_relative \"lib/active_record/connection_adapters/sneaky\"\nsneaky rescue nil\n")
    assert t.any? { |x| x.start_with?("network:mysql2 client") }, t.inspect
  end

  # PG: the target is what libpq would reach, from keywords, a connection
  # string or URL alike; PG::Connection.new's own connect_start (with the
  # addresses it resolved) is not checked again.
  def test_active_record_postgresql_connections_must_be_configured
    skip "activerecord and pg are not installed" unless installed?("activerecord") && installed?("pg")
    db = <<~RUBY
      module Rails
        class Application
          class Configuration
            def database_configuration
              { "test" => { "adapter" => "postgresql", "url" => "postgres://127.0.0.1:1/vci_test" } }
            end
          end
        end
      end
      Rails::Application::Configuration.new.database_configuration
      require "active_record"
      require "pg"
      def try(config)
        ActiveRecord::Base.establish_connection(config)
        ActiveRecord::Base.connection.execute("select 1")
      rescue ActiveRecord::ActiveRecordError, PG::Error
        nil
      end
    RUBY
    run = ->(script) { taints(collect(db + script, env: { "RAILS_ENV" => "test" })).grep(/network:/) }
    assert_empty run.call("try(:test)\n")
    assert_empty run.call("try(adapter: \"postgresql\", host: \"127.0.0.1\", port: 1, database: \"vci_test\")\n")
    t = run.call("try(adapter: \"postgresql\", url: \"postgres://127.0.0.1:1/other\")\n")
    assert t.any? { |x| x.start_with?("network:postgresql (an Active Record connection to 127.0.0.1:1/other") }, t.inspect
    t = run.call("PG.connect(\"postgres://127.0.0.1:1/vci_test\") rescue nil\n")
    assert t.any? { |x| x.start_with?("network:postgresql client") }, t.inspect
  end

  # The schema files of every database of the test environment are inputs
  # once Active Record is loaded, whether or not the process read them (on
  # a fresh database `bin/rails db:test:prepare`, the engine's child, loads
  # them): read when present, probed when absent. A database whose schema
  # is not dumped (schema_dump: false) has none.
  def test_schema_files_of_the_test_databases_are_inputs
    skip "activerecord is not installed" unless installed?("activerecord")
    put("db/schema.rb", "# schema\n")
    config = RAILS_DB_CONFIG.sub('"cache" => {', <<~RUBY.chomp)
      "queue" => { "adapter" => "sqlite3", "database" => "storage/test_queue.sqlite3", "schema_dump" => false },
                          "cache" => {
    RUBY
    recs = collect(config + <<~RUBY, env: { "RAILS_ENV" => "test" })
      require "active_record"
      ActiveRecord::Base
      ActiveRecord::Tasks::DatabaseTasks.db_dir = "db"
    RUBY
    assert_includes paths(recs, "read"), "db/schema.rb"
    assert_includes paths(recs, "probe"), "db/cache_schema.rb"
    refute recs.any? { |r| r["path"].to_s.include?("queue_schema") }, "schema_dump: false"
    assert_empty taints(recs).grep(/schema-files/)
    put("db/cache_schema.rb", "# cache\n")
    recs = collect(config + "require \"active_record\"\nActiveRecord::Base\nActiveRecord::Tasks::DatabaseTasks.db_dir = \"db\"\n",
                   env: { "RAILS_ENV" => "test" })
    assert_includes paths(recs, "read"), "db/cache_schema.rb"
    # Without Active Record: nothing.
    recs = collect(config, env: { "RAILS_ENV" => "test" })
    refute_includes paths(recs, "read"), "db/schema.rb"
  end

  # Active Record's schema maintenance (ActiveRecord::Migration.load_schema!,
  # which maintain_test_schema! calls when the test database's schema is not
  # current) runs `system("bin/rails db:test:prepare")` in Rails.root: that
  # child is the engine's (not refused), and runs with VCI_RAILS_MODE=engine,
  # where the collector does nothing. The same call from anywhere else (the
  # test, a copy of migration.rb in the repository), another command, or the
  # same command in another directory is refused.
  def test_active_record_schema_maintenance_child_is_the_engines
    gem_dir = File.join(@tmp, "gems", "activerecord-9.9.9")
    migration = <<~RUBY
      module ActiveRecord
        class Migration
          def self.load_schema!(root, cmd = "bin/rails db:test:prepare")
            Dir.chdir(root) do
              system(cmd)
            end
          end
        end
      end
    RUBY
    FileUtils.mkdir_p(File.join(gem_dir, "lib/active_record"))
    File.write(File.join(gem_dir, "lib/active_record/migration.rb"), migration)
    put("lib/active_record/migration.rb", migration.sub("module ActiveRecord", "module Fake"))
    child = File.join(@tmpdir, "child.txt")
    rails = "#!#{RbConfig.ruby}\nFile.write(ENV.fetch(\"VCI_TEST_CHILD_OUT\"), [ENV[\"VCI_RAILS_MODE\"], defined?(VciCollector).inspect].join(\" \"))\n"
    elsewhere = File.join(@tmp, "elsewhere")
    [@repo, elsewhere].each do |d|
      FileUtils.mkdir_p(File.join(d, "bin"))
      File.write(File.join(d, "bin/rails"), rails)
      File.chmod(0o755, File.join(d, "bin/rails"))
    end
    setup = <<~RUBY
      spec = Gem::Specification.new { |s| s.name = "activerecord"; s.version = "9.9.9" }
      spec.instance_variable_set(:@full_gem_path, #{gem_dir.inspect})
      Gem.loaded_specs["activerecord"] = spec
      load #{File.join(gem_dir, "lib/active_record/migration.rb").inspect}
    RUBY
    env = { "VCI_TEST_CHILD_OUT" => child }
    recs = collect(setup + "ActiveRecord::Migration.load_schema!(Dir.pwd)\n", env: env)
    assert_equal "engine nil", File.read(child), "the child's collector did nothing"
    refute_includes taints(recs).join("\n"), "process:"
    assert recs.any? { |r| r["kind"] == "meta" }, "the parent's output is its own"

    refused = lambda do |script, why|
      File.delete(child) if File.exist?(child)
      recs = collect(setup + script, env: env)
      assert_includes taints(recs).join("\n"), "process:system", why
      assert File.read(child).start_with?("collect "), "#{why}: the child runs with the collector as it is" if File.exist?(child)
    end
    refused.call("require_relative \"lib/active_record/migration\"\nFake::Migration.load_schema!(Dir.pwd)\n",
                 "a copy of migration.rb that is not the activerecord gem's")
    refused.call("ActiveRecord::Migration.load_schema!(#{elsewhere.inspect})\n", "another directory")
    refused.call("ActiveRecord::Migration.load_schema!(Dir.pwd, \"bin/rails db:test:prepare; true\")\n",
                 "another command")
    refused.call("system(\"bin/rails db:test:prepare\")\n", "the test's own call")
  end

  # Under Bundler on Ruby 3.4, bundled_gems.rb redefines Kernel#require to
  # call Kernel.no_warning_require (an alias of Kernel.require): a plain
  # require must still be seen (its shadowing candidates recorded, and the
  # libraries it loads hooked).
  def test_requires_under_bundler_reach_the_hook
    put("Gemfile", "source \"https://rubygems.org\"\n")
    put("ext1/.keep")
    put("ext2/feat.rb", "FEAT = \"ext2\"\n")
    recs = collect(<<~RUBY)
      require "bundler/setup"
      raise "bundled_gems is not active" unless Kernel.respond_to?(:no_warning_require, true) || Kernel.singleton_class.respond_to?(:no_warning_require, true)
      $LOAD_PATH.unshift(File.expand_path("ext2"))
      $LOAD_PATH.unshift(File.expand_path("ext1"))
      require "feat"
      require "pty"
      PTY.spawn("true") { |r, w, pid| Process.wait(pid) }
      require "fiddle"
      Fiddle.dlopen(nil)
    RUBY
    assert_includes paths(recs, "probe"), "ext1/feat.rb", "the candidate that would shadow ext2/feat.rb"
    t = taints(recs).join("\n")
    assert_includes t, "process:PTY.spawn"
    assert_includes t, "native:Fiddle"
  end

  # A database client required lazily under Bundler (gem "pg", require: false).
  def test_database_client_required_lazily_under_bundler
    skip "the pg gem is not installed for #{RUBY_VERSION}" unless installed?("pg")
    v = Gem::Specification.find_by_name("pg").version
    put("Gemfile", "source \"https://rubygems.org\"\ngem \"pg\", \"#{v}\", require: false\n")
    recs = collect(<<~RUBY, env: { "BUNDLE_GEMFILE" => File.join(@repo, "Gemfile") })
      require "bundler/setup"
      require "pg"
      begin
        PG.connect(host: "/nonexistent-vci-socket-dir")
      rescue PG::Error
      end
    RUBY
    assert_includes taints(recs).join("\n"), "network:postgresql client"
  end

  # A library loaded where no require hook sees it is still hooked (when its
  # constants are defined).
  def test_libraries_loaded_unseen_are_hooked
    recs = collect(<<~RUBY)
      VciCollector.quiet { require "pty" }
      PTY.spawn("true") { |r, w, pid| Process.wait(pid) }
    RUBY
    assert_includes taints(recs).join("\n"), "process:PTY.spawn"
  end

  def test_fiddle_and_ffi_calls_taint
    recs = collect(<<~RUBY)
      require "fiddle"
      libc = Fiddle::Handle::DEFAULT
      Fiddle::Function.new(libc["getpid"], [], Fiddle::TYPE_INT).call
    RUBY
    assert_includes taints(recs).join("\n"), "native:Fiddle::Function"
    skip "the ffi gem is not installed for #{RUBY_VERSION}" unless installed?("ffi")
    recs = collect(<<~RUBY)
      require "ffi"
      module L
        extend FFI::Library
        ffi_lib FFI::Library::LIBC
        attach_function :getpid, [], :int
      end
      L.getpid
    RUBY
    assert_includes taints(recs).join("\n"), "native:FFI call L.getpid"
    # attach_function without ffi_lib (the process's own symbols), a
    # Function called directly, a function attached by hand.
    recs = collect(<<~RUBY)
      require "ffi"
      module M
        extend FFI::Library
        ffi_lib FFI::CURRENT_PROCESS
        attach_function :getpid, [], :int
      end
      M.getpid
      fn = FFI::Function.new(:int, [], FFI::DynamicLibrary.open(nil, 0).find_function("getpid"))
      fn.call
      module N; end
      FFI::Function.new(:int, [], FFI::DynamicLibrary.open(nil, 0).find_function("getppid")).attach(N, "pp")
      N.pp
    RUBY
    t = taints(recs).join("\n")
    assert_includes t, "native:FFI call M.getpid"
    assert_includes t, "native:FFI FFI::Function#call"
    assert_includes t, "native:FFI call N.pp"
    # A variadic function: its call is the attached method's, not a direct one.
    recs = collect(<<~RUBY)
      require "ffi"
      module V
        extend FFI::Library
        ffi_lib FFI::Library::LIBC
        attach_function :snprintf, [:pointer, :size_t, :string, :varargs], :int
      end
      buf = FFI::MemoryPointer.new(:char, 8)
      V.snprintf(buf, 8, "%d", :int, 42)
    RUBY
    t = taints(recs)
    assert_includes t.join("\n"), "native:FFI call V.snprintf"
    assert_empty t.grep(/VariadicInvoker/), t.join("\n")
  end

  # Loading a library is not a read of test inputs: it is recorded (an
  # external "native:<file name>" hashed by content), and only calling into
  # it refuses the file. A failed ffi_lib records and refuses nothing.
  # Regression: ffi_lib tainted before calling super, so a LoadError (an
  # optional library that is not installed) still refused the file.
  def test_ffi_library_loads_are_recorded_and_failed_loads_are_nothing
    skip "the ffi gem is not installed for #{RUBY_VERSION}" unless installed?("ffi")
    recs = collect(<<~RUBY)
      require "ffi"
      module Optional
        extend FFI::Library
        begin
          ffi_lib "vci_no_such_library_#{Process.pid}"
          attach_function :nothing, [], :int
        rescue LoadError
        end
      end
      module L
        extend FFI::Library
        ffi_lib FFI::Library::LIBC
        attach_function :getpid, [], :int
      end
    RUBY
    assert_empty taints(recs).grep(/FFI|native/), taints(recs).join("\n")
    natives = recs.select { |r| r["kind"] == "external" && r["name"].start_with?("native:") }
    refute_empty natives
    refute natives.any? { |r| r["name"].include?("vci_no_such_library") }, natives.inspect
  end

  def vips_available?
    installed?("ruby-vips") && installed?("ffi") &&
      system(RbConfig.ruby, "-e", "require 'vips'", out: File::NULL, err: File::NULL)
  end

  PNG_3x2 = "iVBORw0KGgoAAAANSUhEUgAAAAMAAAACCAAAAAC4HznGAAAAtGVYSWZJSSoACAAAAAYAEgEDAAEAAAABAAAAGgEFAAEAAABWAAAAGwEFAAEAAABeAAAAKAEDAAEAAAACAAAAEwIDAAEAAAABAAAAaYcEAAEAAABmAAAAAAAAADhjAADoAwAAOGMAAOgDAAAGAACQBwAEAAAAMDIxMAGRBwAEAAAAAQIDAACgBwAEAAAAMDEwMAGgAwABAAAA//8AAAKgBAABAAAAAwAAAAOgBAABAAAAAgAAAAAAAABtADtDAAAACXBIWXMAAAPoAAAD6AG1e1JrAAAAC0lEQVQImWNggAAAAAgAAa9T6iIAAAAASUVORK5CYII="

  def put_png(rel)
    require "base64"
    put(rel, Base64.strict_decode64(PNG_3x2))
  end

  # ruby-vips over libvips: loading it and working on images in memory is
  # attestable; the files libvips reads and writes through ruby-vips' entry
  # points are recorded; everything else that could touch a file refuses.
  def test_vips_loads_and_records_its_file_entry_points
    skip "ruby-vips with libvips is not available" unless vips_available?
    put_png("img/a.png")
    put("out/.keep")
    recs = collect(<<~RUBY)
      require "vips"
      Vips.block_untrusted(true)
      raise "version" unless Vips.at_least_libvips?(8, 0)
    RUBY
    assert_empty taints(recs), taints(recs).join("\n")
    lib = recs.find { |r| r["kind"] == "external" && r["name"].match?(/\Anative:(lib)?vips/) }
    assert lib, recs.select { |r| r["kind"] == "external" }.inspect
    assert_match(/\Asha256:[0-9a-f]{64}\z/, lib["version"])

    recs = collect(<<~RUBY)
      require "vips"
      im = Vips::Image.new_from_file("img/a.png", access: :sequential)
      raise "size" unless [im.width, im.height] == [3, 2]
      raise "avg" unless im.avg.zero?
      t = Vips::Image.thumbnail("img/a.png", 2)
      (im + 1).write_to_file("out/b.png")
      buf = File.binread("img/a.png")
      Vips::Image.new_from_buffer(buf, "").write_to_buffer(".png")
      Vips::Image.new_from_source(Vips::Source.new_from_file("img/a.png"), "").avg
      Vips::Image.black(2, 2).embed(1, 1, 4, 4).write_to_buffer(".jpg[Q=90,profile=srgb]")
      Vips::Image.thumbnail("img/a.png", 2, export_profile: "srgb")
    RUBY
    assert_empty taints(recs), taints(recs).join("\n")
    assert_includes paths(recs, "read"), "img/a.png"
    assert_includes paths(recs, "write"), "out/b.png"
  end

  def test_vips_file_access_vci_cannot_see_refuses
    skip "ruby-vips with libvips is not available" unless vips_available?
    put_png("img/a.png")
    {
      # libvips functions called directly: an operation built outside
      # Operation.call, a descriptor source, a function vci does not know.
      <<~RUBY => "native:vips:pngload built outside Vips::Operation.call",
        require "vips"
        op = Vips::Operation.new("pngload")
        op.set("filename", "img/a.png", nil, 0, GObject::GSTR_TYPE, false)
        op.build
      RUBY
      <<~RUBY => "native:vips:vips_source_new_from_descriptor",
        require "vips"
        Vips::Source.new_from_descriptor(File.open("img/a.png").fileno)
      RUBY
      <<~RUBY => "native:vips:text",
        require "vips"
        Vips::Image.text("hello")
      RUBY
      <<~RUBY => "native:vips:svgload",
        require "vips"
        File.write("img/x.svg", "<svg xmlns='http://www.w3.org/2000/svg' width='2' height='2'/>")
        Vips::Image.svgload("img/x.svg") rescue nil
      RUBY
      <<~RUBY => "native:vips:icc_transform with the ICC profile",
        require "vips"
        Vips::Image.black(2, 2).icc_transform("/tmp/vci-no-such.icc") rescue nil
      RUBY
      <<~RUBY => "native:vips:option string \"[filename=/etc/hosts]\" names a file",
        require "vips"
        Vips::Image.new_from_file("img/a.png[filename=/etc/hosts]") rescue nil
      RUBY
      <<~RUBY => "native:vips:thumbnail with the ICC profile \"/tmp/vci-no-such.icc\"",
        require "vips"
        Vips::Image.thumbnail("img/a.png", 2, import_profile: "/tmp/vci-no-such.icc") rescue nil
      RUBY
      <<~RUBY => "names an ICC profile file",
        require "vips"
        Vips::Image.black(2, 2).write_to_buffer(".jpg[profile=/tmp/vci-no-such.icc]") rescue nil
      RUBY
      # A function of libvips attached by the test itself is not ruby-vips'.
      <<~RUBY => "native:FFI call Mine.vips_version",
        require "vips"
        module Mine
          extend FFI::Library
          ffi_lib Vips.ffi_libraries.first.name
          attach_function :vips_version, [:int], :int
        end
        Mine.vips_version(0)
      RUBY
    }.each do |script, want|
      t = taints(collect(script)).join("\n")
      assert_includes t, want, script
    end
  end

  def test_dir_open_and_opendir
    put("d/listed/a")
    put("d/listed/b")
    put("d/each/a")
    put("d/popen/a")
    recs = collect(<<~RUBY)
      require "pathname"
      Dir.open("d/listed") { |d| d.children.sort }
      Dir.open("d/each").each_child.to_a
      begin
        Dir.open("d/nodir")
      rescue Errno::ENOENT
      end
      Pathname.new("d/popen").opendir { |d| d.children }
      begin
        Dir.open("d/listed") { |_| File.read("d/missing.txt") }
      rescue Errno::ENOENT
      end
    RUBY
    dirs = paths(recs, "readdir")
    %w[d/listed d/each d/popen].each { |d| assert_includes dirs, d }
    probes = paths(recs, "probe")
    assert_includes probes, "d/nodir"
    refute_includes probes, "d/listed", "an error raised in the block is not a failed open"
    fd = collect(<<~RUBY)
      d = VciCollector.quiet { Dir.new("d/listed") }
      Dir.for_fd(d.fileno).children
    RUBY
    assert(taints(fd).any? { |t| t.start_with?("ruby:Dir.for_fd") }, taints(fd).inspect)
  end

  # What a scratch file held before the process replaced it is an input: a
  # read (or check) made before a truncating write, an atomic rewrite or a
  # delete is recorded; reads after it are the process's own output.
  def test_reads_before_a_scratch_file_is_replaced_are_inputs
    put("tmp/marker", "seen")
    put("tmp/atomic", "a1")
    put("tmp/gone", "g1")
    put("tmp/checked", "c1")
    put("tmp/unread", "u1")
    put("tmp/left/.keep")
    recs = collect(<<~RUBY)
      prev = File.exist?("tmp/marker") ? File.read("tmp/marker") : "none"
      File.write("tmp/marker", "seen")
      File.read("tmp/marker")
      File.read("tmp/atomic")
      tmp = "tmp/atomic.tmp"
      File.write(tmp, "a2")
      File.rename(tmp, "tmp/atomic")
      File.read("tmp/atomic")
      File.read("tmp/gone")
      File.delete("tmp/gone")
      File.write("tmp/gone", "g2")
      File.exist?("tmp/checked")
      File.write("tmp/checked", "c2")
      File.delete("tmp/unread")
      File.write("tmp/left/new.txt", "n")
    RUBY
    reads = paths(recs, "read")
    %w[tmp/marker tmp/atomic tmp/gone].each { |p| assert_includes reads, p, "read before it was replaced" }
    stats = paths(recs, "stat")
    assert_includes stats, "tmp/checked", "checked before it was replaced"
    assert_includes stats, "tmp/unread", "deleting it needs it to exist"
    assert_includes stats, "tmp/left", "writing tmp/left/new.txt needs the directory"
    refute_includes paths(recs, "probe"), "tmp/atomic.tmp"
    # The existing behaviour: reading back a file the process created.
    own = collect(<<~RUBY)
      File.write("tmp/own.txt", "mine")
      File.read("tmp/own.txt")
      File.exist?("tmp/own.txt")
    RUBY
    refute_includes paths(own, "read"), "tmp/own.txt"
    refute_includes paths(own, "stat"), "tmp/own.txt"
  end

  def test_bootsnap_compile_cache_taints
    skip "the bootsnap gem is not installed for #{RUBY_VERSION}" unless installed?("bootsnap")
    put("data/a.yml", "--- y1\n")
    recs = collect(<<~RUBY)
      require "yaml"
      require "bootsnap"
      Bootsnap.setup(cache_dir: File.expand_path("tmp/cache"), load_path_cache: false, compile_cache_iseq: false,
                     compile_cache_yaml: true)
      YAML.load_file("data/a.yml")
    RUBY
    assert(taints(recs).any? { |t| t.start_with?("ruby:bootsnap-compile-cache") }, taints(recs).inspect)
  end

  # A gem directory outside the bundle (here: none) holds whatever this
  # machine has installed.
  def test_reads_under_gem_roots_outside_the_bundle_taint
    root = File.join(@tmp, "gemroot")
    FileUtils.mkdir_p(File.join(root, "gems/fakegem-1.0"))
    File.write(File.join(root, "gems/fakegem-1.0/data.txt"), "r1\n")
    gem_path = ([root] + Gem.path).join(File::PATH_SEPARATOR)
    recs = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      File.read(#{File.join(root, "gems/fakegem-1.0/data.txt").inspect})
      File.directory?(#{File.join(root, "gems/fakegem-2.0").inspect})
    RUBY
    t = taints(recs).join("\n")
    assert_includes t, "ruby:read-outside-bundle:read #{root}/gems/fakegem-1.0/data.txt"
    assert_includes t, "ruby:read-outside-bundle:probe #{root}/gems/fakegem-2.0"
    # RubyGems' own lookups there are not the test's.
    quiet = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      Gem::Specification.find_all_by_name("fakegem")
      Gem.path
    RUBY
    refute(taints(quiet).any? { |x| x.start_with?("ruby:read-outside-bundle") }, taints(quiet).inspect)
  end

  # RubyGems' helpers reading, listing or evaluating a file of a gem that
  # is not in the bundle for a test do it for the test (they were exempt as
  # RubyGems' own reads), and a test's check of a directory above a loaded
  # gem's (where gems are installed) is the test's (it was dropped as
  # leading to a gem of the bundle).
  def test_gem_helpers_and_checks_under_gem_roots_are_the_tests
    root = File.join(@tmp, "gemroot")
    install = lambda do |name, code|
      FileUtils.mkdir_p(File.join(root, "gems/#{name}-1.0/lib"))
      File.write(File.join(root, "gems/#{name}-1.0/lib/#{name}.rb"), "$#{name}_lib = 1\n")
      File.write(File.join(root, "gems/#{name}-1.0/data.txt"), "#{name}\n")
      FileUtils.mkdir_p(File.join(root, "specifications"))
      File.write(File.join(root, "specifications/#{name}-1.0.gemspec"), <<~SPEC)
        # -*- encoding: utf-8 -*-
        # stub: #{name} 1.0 ruby lib

        #{code}
        Gem::Specification.new do |s|
          s.name = #{name.inspect}
          s.version = "1.0"
          s.summary = "x"
          s.authors = ["x"]
          s.require_paths = ["lib"]
        end
      SPEC
    end
    install.call("loadedfake", "")
    install.call("otherfake", "$otherfake_spec = 1")
    gem_path = ([root] + Gem.path).join(File::PATH_SEPARATOR)
    other = File.join(root, "gems/otherfake-1.0")
    recs = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      require "loadedfake"
      raise "lib" unless $loadedfake_lib == 1
      raise "read" unless Gem.read_binary(#{File.join(other, "data.txt").inspect}) == "otherfake\\n"
      raise "glob" unless Gem::Util.glob_files_in_dir("*", #{other.inspect}).any? { |f| f.end_with?("/data.txt") }
      Gem::Specification.load(#{File.join(other, "lib/otherfake.rb").inspect})
      raise "eval" unless $otherfake_lib == 1
      Gem::Specification.load(#{File.join(root, "specifications/otherfake-1.0.gemspec").inspect})
      raise "spec" unless $otherfake_spec == 1
      raise "dir" unless File.directory?(#{File.join(root, "gems").inspect})
    RUBY
    res = recs.find { |r| r["kind"] == "result" }
    assert_equal 0, res["exitStatus"], res.inspect
    t = taints(recs).join("\n")
    assert_includes t, "ruby:read-outside-bundle:read #{other}/data.txt "
    assert_includes t, "ruby:read-outside-bundle:readdir #{other} "
    assert_includes t, "ruby:read-outside-bundle:read #{other}/lib/otherfake.rb "
    assert_includes t, "ruby:read-outside-bundle:read #{root}/specifications/otherfake-1.0.gemspec "
    assert_includes t, "ruby:read-outside-bundle:stat #{root}/gems "
    # The loaded gem's files are its own (an external), and RubyGems' reads
    # of every installed gemspec are its bookkeeping.
    outside = t.lines.grep(/\Aruby:(read|gem)-outside-bundle:/).join
    refute_includes outside, "loadedfake"
    assert_equal 5, outside.lines.size, outside
    assert(recs.any? { |r| r["kind"] == "external" && r["name"] == "loadedfake" }, recs.inspect)
  end

  def test_libxml2_external_resources_taint
    skip "the nokogiri gem is not installed for #{RUBY_VERSION}" unless installed?("nokogiri")
    put("data/ent.txt", "e1")
    put("data/doc.xml", "<r/>")
    recs = collect(<<~RUBY)
      require "nokogiri"
      xml = %(<!DOCTYPE r [<!ENTITY e SYSTEM "#{@repo}/data/ent.txt">]><r>&e;</r>)
      Nokogiri::XML(xml) { |c| c.noent.nonet }
    RUBY
    assert(taints(recs).any? { |t| t.start_with?("native:libxml2:Document.read_memory") }, taints(recs).inspect)
    plain = collect(<<~RUBY)
      require "nokogiri"
      Nokogiri::XML("<r><a/></r>").at("a")
      Nokogiri::XML(File.open("data/doc.xml"))
      Nokogiri::HTML("<p>x</p>")
    RUBY
    refute(taints(plain).any? { |t| t.start_with?("native:") }, taints(plain).inspect)
    assert_includes paths(plain, "read"), "data/doc.xml"
    schema = collect(<<~RUBY)
      require "nokogiri"
      Nokogiri::XML::Schema(%(<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:include schemaLocation="other.xsd"/></xs:schema>)) rescue nil
      Nokogiri::XML("<r/>").do_xinclude
      Nokogiri::XML::SAX::Parser.new(Nokogiri::XML::SAX::Document.new).parse_file("data/doc.xml")
    RUBY
    t = taints(schema).join("\n")
    assert_includes t, "native:libxml2:Schema"
    assert_includes t, "native:libxml2:XInclude"
    assert_includes paths(schema, "read"), "data/doc.xml"
  end

  # Times, permission bits and owners are not kept by git.
  def test_file_metadata_reads_taint
    put("data/old", "o")
    put("data/new", "n")
    recs = collect(<<~RUBY)
      File.mtime("data/new") >= File.mtime("data/old")
    RUBY
    assert(taints(recs).any? { |t| t.start_with?("ruby:file-metadata:File.mtime of data/new") }, taints(recs).inspect)
    {
      "File.stat(\"data/old\").mtime" => "File::Stat#mtime",
      "File.open(\"data/old\") { |f| f.mtime }" => "File#mtime",
      "File.open(\"data/old\") { |f| f.stat.mode }" => "File::Stat#mode",
      "File.world_readable?(\"data/old\")" => "File.world_readable?",
      "File.stat(\"data/new\") <=> File.stat(\"data/old\")" => "File::Stat#<=>",
      "require \"pathname\"; Pathname.new(\"data/old\").ctime" => "File.ctime"
    }.each do |code, what|
      r = collect("#{code}\n")
      assert(taints(r).any? { |t| t.start_with?("ruby:file-metadata:#{what}") }, "#{code}: #{taints(r).inspect}")
    end
    fine = collect(<<~RUBY)
      require "fileutils"
      File.size("data/old")
      File.executable?("data/old")
      FileUtils.cp("data/old", File.join(ENV["TMPDIR"], "copy"))
      File.write("tmp_own.txt", "x")
      File.mtime("tmp_own.txt")
      File.mtime(ENV["TMPDIR"])
      # ActiveSupport's File.atomic_write probing a directory's permissions.
      File.open("probe", "w") {}
      st = File.stat("probe")
      File.unlink("probe")
      [st.uid, st.gid, st.mode]
    RUBY
    refute(taints(fine).any? { |t| t.start_with?("ruby:file-metadata") }, taints(fine).inspect)
    net = collect(<<~RUBY)
      require "socket"
      Socket.ip_address_list
    RUBY
    assert_includes taints(net).join("\n"), "network:Socket.ip_address_list"
  end

  # A test that replaces File.directory?, File.exist?, Dir.children or
  # File.expand_path (rspec-mocks' allow(File).to receive, Minitest's
  # File.stub) changes what the test sees, never what the collector records:
  # it uses the methods captured when it loaded.
  def test_stubbed_file_methods_do_not_hide_real_reads
    put("data/g/1.txt", "1")
    put("data/g/2.txt", "2")
    put("data/real.txt", "real")
    recs = collect(<<~RUBY)
      # Stubs as rspec-mocks makes them over methods a prepended module
      # defines (a module prepended in front, its methods removed when the
      # "example" ends).
      stubs = {
        File => { directory?: ->(*) { false }, exist?: ->(*) { false },
                  expand_path: ->(p, *) { "/nonexistent/" + p.to_s } },
        Dir => { children: ->(*) { [] } }
      }
      mods = stubs.map do |k, ms|
        m = Module.new { ms.each { |name, body| define_method(name, &body) } }
        k.singleton_class.prepend(m)
        [m, ms.keys]
      end
      begin
        raise "glob" unless Dir.glob("data/g/*.txt").size == 2
        raise "read" unless File.read("data/real.txt") == "real"
        raise "stub" if File.exist?("data/real.txt")
      ensure
        mods.each { |m, names| names.each { |n| m.send(:remove_method, n) } }
      end
    RUBY
    assert_includes paths(recs, "readdir"), "data/g"
    assert_includes paths(recs, "read"), "data/real.txt"
    refute(recs.any? { |r| r["path"].to_s.start_with?("/nonexistent/") }, "a stubbed expand_path is not used")
    assert_empty taints(recs)
  end

  # RSpec (VCI_RAILS_RUNNER=rspec): examples are counted by the reporter
  # hook, the default seed is 0, the example status file lives in vci's
  # temp dir, and a focused run that skipped examples is refused.
  def test_rspec_results_seed_and_status_file
    skip "the rspec-core gem is not installed for #{RUBY_VERSION}" unless installed?("rspec-core") && installed?("rspec-expectations")
    put(".rspec", "--require spec_helper\n")
    put("spec/spec_helper.rb", <<~RUBY)
      RSpec.configure do |c|
        c.example_status_persistence_file_path = "spec/examples.txt"
        c.filter_run_when_matching :focus
        c.order = :random
        File.write(File.join(ENV["TMPDIR"], "seed"), c.seed.to_s)
      end
    RUBY
    put("spec/a_spec.rb", <<~RUBY)
      RSpec.describe "a" do
        it("one") { expect(1).to eq(1) }
        it("two") { expect(2).to eq(2) }
      end
    RUBY
    put("spec/pending_spec.rb", <<~RUBY)
      RSpec.describe "p" do
        it("passes") { expect(1).to eq(1) }
        xit("skipped") { expect(1).to eq(1) }
      end
    RUBY
    put("spec/focus_spec.rb", <<~RUBY)
      RSpec.describe "f" do
        fit("focused") { expect(1).to eq(1) }
        it("not run") { expect(1).to eq(1) }
      end
    RUBY
    script = %(require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke\n)
    run = lambda do |file|
      collect(script, env: { "VCI_RAILS_RUNNER" => "rspec" }, args: ["--options", ".rspec", file])
    end
    recs = run.call("spec/a_spec.rb")
    result = recs.find { |r| r["kind"] == "result" }
    assert_equal "passed", result["state"], result.inspect
    assert_equal 2, result["tests"]
    assert_equal "0", File.read(File.join(@tmpdir, "seed"))
    refute File.exist?(File.join(@repo, "spec/examples.txt")), "the status file is not written in the repository"
    assert File.file?(File.join(@tmpdir, "vci-rspec-example-statuses.txt"))
    assert_includes paths(recs, "read"), ".rspec"
    assert_includes paths(recs, "module"), "spec/spec_helper.rb"
    assert_empty taints(recs)
    meta = recs.find { |r| r["kind"] == "meta" }
    assert_match(/rspec-core \d/, meta["runner"])

    recs = run.call("spec/pending_spec.rb")
    result = recs.find { |r| r["kind"] == "result" }
    assert_equal ["passed", 1, 1], [result["state"], result["skipped"], result["tests"] - 1], result.inspect

    recs = run.call("spec/focus_spec.rb")
    assert(taints(recs).any? { |t| t.start_with?("rspec:filtered:1 of 2 examples did not run") }, taints(recs).inspect)
    assert_equal "filtered", recs.find { |r| r["kind"] == "result" }["state"]

    # Without --options, RSpec reads ~/.rspec and friends: refused.
    recs = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec", "HOME" => @tmpdir }, args: ["spec/a_spec.rb"])
    assert(taints(recs).any? { |t| t.start_with?("rspec:option-files") }, taints(recs).inspect)
  end

  # SimpleCov in an RSpec process: its output (and the earlier results it
  # would merge) lives in vci's temp dir, and its configuration files outside
  # the repository (~/.simplecov, .simplecov above the project) look absent.
  def test_rspec_simplecov_is_kept_out_of_the_repository
    skip "simplecov and rspec-core are not installed for #{RUBY_VERSION}" unless installed?("simplecov") && installed?("rspec-core")
    put("spec/a_spec.rb", "RSpec.describe('a') { it('one') { expect(1).to eq(1) } }\n")
    home = File.join(@tmp, "home").tap { |d| FileUtils.mkdir_p(d) }
    File.write(File.join(home, ".simplecov"), "raise 'the global SimpleCov config was loaded'\n")
    File.write(File.join(@tmp, ".simplecov"), "raise 'a .simplecov above the repository was loaded'\n")
    git = { "GIT_CONFIG_GLOBAL" => File::NULL, "GIT_CONFIG_NOSYSTEM" => "1" }
    assert system(git, "git", "-C", @repo, "init", "-q") &&
           system(git, "git", "-C", @repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                  "--allow-empty", "-m", "c"), "git init"
    script = %(require "simplecov"; SimpleCov.start; require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke\n)
    recs = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec", "HOME" => home },
                           args: ["--options", ".rspec", "spec/a_spec.rb"])
    assert_equal "passed", recs.find { |r| r["kind"] == "result" }["state"]
    refute File.exist?(File.join(@repo, "coverage")), "nothing written in the repository"
    assert File.file?(File.join(@tmpdir, "vci-coverage", ".resultset.json"))
    assert_includes paths(recs, "probe"), ".simplecov"
    outside = recs.select { |r| r["path"].to_s.end_with?("/.simplecov") && !r["path"].start_with?(@repo) }
    assert_empty outside
    # SimpleCov 1.x asks git for the branch (its history's, which picks the
    # maximum_coverage_drop baseline) and the commit (the history's and the
    # JSON report's): in a git checkout, no git runs and both are nil.
    if Gem::Specification.find_by_name("simplecov").version >= Gem::Version.new("1")
      history = File.join(@tmpdir, "vci-coverage", ".history.json")
      entries = JSON.parse(File.read(history)).dig("simplecov_history", "entries")
      assert_equal [[nil, nil]], entries.map { |e| [e["branch"], e["commit"]] }
      json = File.join(@tmpdir, "vci-coverage", "coverage.json")
      assert_nil JSON.parse(File.read(json)).dig("meta", "commit") if File.exist?(json)
    end
    assert_empty taints(recs)

    # A spawn of the test's own still taints the file.
    put("spec/git_spec.rb", "RSpec.describe('g') { it('one') { expect(system('git', '--version', out: File::NULL)).to be(true) } }\n")
    recs = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec", "HOME" => home },
                           args: ["--options", ".rspec", "spec/git_spec.rb"])
    assert_includes taints(recs), "process:system"
  end

  # An at_exit handler that changes the exit code after RSpec reported its
  # results (SimpleCov's minimum_coverage exits 2, minitest/autorun's handler,
  # a test's own `at_exit { exit 1 }`): the recorded exit status is the
  # process's, so the file is not reported as passed.
  def test_rspec_exit_status_changed_after_the_run_is_recorded
    skip "the rspec-core gem is not installed for #{RUBY_VERSION}" unless installed?("rspec-core") && installed?("rspec-expectations")
    put("spec/exit_spec.rb", <<~RUBY)
      at_exit { exit 2 }
      RSpec.describe("a") { it("one") { expect(1).to eq(1) } }
    RUBY
    script = %(require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke\n)
    recs = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec" }, args: ["--options", ".rspec", "spec/exit_spec.rb"])
    result = recs.find { |r| r["kind"] == "result" }
    assert_equal ["failed", 2], [result["state"], result["exitStatus"]], result.inspect
    assert(taints(recs).any? { |t| t.start_with?("vci:process-exit:2 ") }, taints(recs).inspect)
  end

  # A test that sets ENV["TMPDIR"] does not move the collector's notion of
  # its own temp dir: reads under the new value are still recorded.
  def test_tmpdir_set_by_the_test_does_not_hide_reads
    tmp = File.realpath(@tmp)
    outside = File.join(tmp, "outside.txt")
    File.write(outside, "o")
    ["/", tmp].each do |dir|
      recs = collect(<<~RUBY)
        ENV["TMPDIR"] = #{dir.inspect}
        File.read(#{outside.inspect})
      RUBY
      assert_includes recs.select { |r| r["kind"] == "read" }.map { |r| r["path"] }, outside, "TMPDIR=#{dir}"
    end
  end

  # Prism's *_file APIs read the source in C.
  def test_prism_file_apis_are_reads
    skip "prism is not installed for #{RUBY_VERSION}" unless installed?("prism")
    %w[p1 p2 p3 p4 p5 p6 p7].each { |n| put("data/#{n}.rb", "X = 1\n") }
    recs = collect(<<~RUBY)
      require "prism"
      Prism.parse_file("data/p1.rb")
      Prism.parse_file_success?("data/p2.rb")
      Prism.parse_file_failure?("data/p3.rb")
      Prism.lex_file("data/p4.rb")
      Prism.parse_lex_file("data/p5.rb")
      Prism.parse_file_comments("data/p6.rb")
      Prism.dump_file("data/p7.rb") if Prism.respond_to?(:dump_file)
    RUBY
    reads = paths(recs, "read")
    %w[p1 p2 p3 p4 p5 p6].each { |n| assert_includes reads, "data/#{n}.rb" }
  end

  # Ruby's resolv.rb reads /etc/resolv.conf while it loads (DefaultResolver =
  # Resolv.new), which `require "net/http"` (Capybara, rspec-rails' Capybara
  # integration) does at boot. That read is not an input: the DNS settings
  # only matter for lookups, which open sockets (refused). A read the test
  # itself makes through Resolv afterwards is recorded.
  def test_resolv_conf_read_while_resolv_loads_is_not_an_input
    skip "no /etc/resolv.conf here" unless File.file?("/etc/resolv.conf")
    recs = collect(%(require "resolv"\n))
    conf = recs.select { |r| r["path"].to_s.end_with?("/resolv.conf") }
    assert_empty conf
    recs = collect(%(require "resolv"; Resolv::DNS::Config.default_config_hash\n))
    assert(recs.any? { |r| r["kind"] == "read" && r["path"].to_s.end_with?("/resolv.conf") }, recs.inspect)
  end

  # An example whose failure was cleared before it finished (a retry in an
  # around hook, a prepended Example#finish) or reported as passed by an
  # overridden reporter is refused.
  def test_rspec_cleared_or_swallowed_failures_are_refused
    skip "the rspec-core gem is not installed for #{RUBY_VERSION}" unless installed?("rspec-core") && installed?("rspec-expectations")
    put("spec/retry_spec.rb", <<~RUBY)
      $attempt = 0
      RSpec.configure do |c|
        c.around(:each) do |ex|
          3.times do
            ex.example.instance_variable_set(:@exception, nil)
            ex.run
            break unless ex.example.exception
          end
        end
      end
      RSpec.describe("r") { it("flaky") { $attempt += 1; expect($attempt).to eq(2) } }
    RUBY
    put("spec/reporter_spec.rb", <<~RUBY)
      RSpec::Core::Reporter.prepend(Module.new { def example_failed(ex) = example_passed(ex) })
      RSpec.describe("s") { it("fails") { expect(1).to eq(2) } }
    RUBY
    put("spec/finish_spec.rb", <<~RUBY)
      RSpec::Core::Example.prepend(Module.new { def finish(reporter); @exception = nil; super; end })
      RSpec.describe("f") { it("fails") { expect(1).to eq(2) } }
    RUBY
    script = %(require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke\n)
    {
      "spec/retry_spec.rb" => ["rspec:failure-cleared:"],
      "spec/reporter_spec.rb" => ["rspec:failure-cleared:", "rspec:status-mismatch"],
      "spec/finish_spec.rb" => ["rspec:failure-cleared:"]
    }.each do |f, want|
      recs = collect(script, env: { "VCI_RAILS_RUNNER" => "rspec" }, args: ["--options", ".rspec", f])
      result = recs.find { |r| r["kind"] == "result" }
      want.each do |w|
        assert taints(recs).any? { |t| t.start_with?(w) }, "#{f}: #{w} in #{result.inspect} #{taints(recs).inspect}"
      end
    end
  end

  # Regression: a name starting with "~" or "|" was never recorded (expand
  # returned nil: File.expand_path("~note.txt") raises, and "|" was taken
  # for a command), while File, Dir and File::Stat open such names
  # literally, relative to the working directory.
  def test_names_starting_with_tilde_or_pipe_are_files
    put("~note.txt", "hello")
    put("|pipe.txt", "p")
    put("~dir/a.txt", "a")
    recs = collect(<<~'RUBY')
      raise "read" unless File.read("~note.txt") == "hello"
      raise "open" unless File.open("|pipe.txt", &:read) == "p"
      raise "File.read" unless File.read("|pipe.txt") == "p"
      raise "exist" unless File.exist?("~dir/a.txt")
      raise "absent" if File.exist?("~gone.txt")
      Dir.children("~dir")
      File.realpath("~note.txt")
      File.symlink("~note.txt", "tmp_link") rescue nil
    RUBY
    reads = paths(recs, "read")
    %w[~note.txt |pipe.txt].each { |p| assert_includes reads, p }
    assert_includes paths(recs, "stat"), "~dir/a.txt"
    assert_includes paths(recs, "probe"), "~gone.txt"
    assert_includes paths(recs, "readdir"), "~dir"
    assert_empty taints(recs)
    # IO.read("|cmd") runs a command: refused, as before.
    recs = collect(<<~'RUBY')
      IO.read("|echo hi")
      IO.write("|cat > /dev/null", "x")
    RUBY
    t = taints(recs).join("\n")
    assert_includes t, "process:IO.read(|cmd)"
    assert_includes t, "process:IO.write(|cmd)"
  end

  # Regression: an exemption (vci's temp dir, Ruby's own directories) was
  # decided by how a path was spelt. A directory symlink there into the
  # repository (made and removed by the test) hid the repository files read
  # through it; one to a file elsewhere hid that read too.
  def test_symlinks_in_exempt_directories_are_resolved
    put("fx/x.png", "x")
    outside = File.join(@tmp, "elsewhere").tap { |d| FileUtils.mkdir_p(d) }
    File.write(File.join(outside, "o.txt"), "o")
    fake_lib = File.join(@tmp, "fakerubylib").tap { |d| FileUtils.mkdir_p(d) }
    recs = collect(<<~RUBY)
      # Ruby's own directory, as the collector knows it (a stand-in for a
      # writable rubylibdir).
      RbConfig::CONFIG["rubyhdrdir"] = #{fake_lib.inspect}
      [ENV["TMPDIR"], #{fake_lib.inspect}].each_with_index do |dir, i|
        link = File.join(dir, "fx\#{i}")
        File.symlink(File.expand_path("fx"), link)
        File.read(File.join(link, "x.png"))
        File.unlink(link)
        out = File.join(dir, "out\#{i}")
        File.symlink(#{outside.inspect}, out)
        File.read(File.join(out, "o.txt"))
        File.unlink(out)
      end
    RUBY
    assert_includes paths(recs, "read"), "fx/x.png"
    reads = recs.select { |r| r["kind"] == "read" }.map { |r| r["path"] }
    assert_includes reads, File.realpath(File.join(outside, "o.txt"))
  end

  def test_vips_operation_names_resolve_as_libvips_resolves_them
    skip "ruby-vips with libvips is not available" unless vips_available?
    put_png("img/a.png")
    put_png("~pic.png")
    put("img/b.txt", "hello")
    # Regression: names were classified case-sensitively, but libvips finds
    # an operation by nickname or class name without regard to case.
    recs = collect(<<~RUBY)
      require "vips"
      raise "PNGLOAD" unless Vips::Operation.call("PNGLOAD", ["img/a.png"]).width == 3
      raise "PngLoad" unless Vips::Operation.call("PngLoad", ["img/a.png"]).width == 3
      raise "class" unless Vips::Operation.call("VIPSFOREIGNLOADPNGFILE", ["img/a.png"]).width == 3
      Vips::Operation.call("THUMBNAIL", ["img/a.png", 2], { size: :down })
      raise "tilde" unless Vips::Image.new_from_file("~pic.png").width == 3
    RUBY
    assert_empty taints(recs), taints(recs).join("\n")
    assert_includes paths(recs, "read"), "img/a.png"
    assert_includes paths(recs, "read"), "~pic.png", "libvips opens \"~pic.png\" literally"
    {
      <<~RUBY => "native:vips:system",
        require "vips"
        Vips::Operation.call("SYSTEM", ["cat img/b.txt"], { log: true }) rescue nil
      RUBY
      <<~RUBY => "native:vips:pngload built outside Vips::Operation.call",
        require "vips"
        op = Vips::Operation.new("PNGLOAD")
        op.set("filename", "img/a.png", nil, 0, GObject::GSTR_TYPE, false)
        op.build
      RUBY
      <<~RUBY => 'native:vips:"no_such_op"',
        require "vips"
        Vips::Operation.call("no_such_op", []) rescue nil
      RUBY
    }.each do |script, want|
      t = taints(collect(script)).join("\n")
      assert_includes t, want, script
    end
  end

  # Regression: OpenSSL reads certificate files and its default paths in C.
  def test_openssl_certificate_files
    recs = collect(<<~'RUBY')
      require "openssl"
      key = OpenSSL::PKey::EC.generate("prime256v1")
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = 1
      cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=vci test CA")
      cert.public_key = key
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 3600
      ef = OpenSSL::X509::ExtensionFactory.new
      ef.subject_certificate = ef.issuer_certificate = cert
      cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
      cert.add_extension(ef.create_extension("keyUsage", "keyCertSign, cRLSign", true))
      cert.sign(key, OpenSSL::Digest.new("SHA256"))
      VciCollector.quiet { File.write("ca.pem", cert.to_pem) }
      st = OpenSSL::X509::Store.new
      st.add_file("ca.pem")
      raise "verify" unless st.verify(cert)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.ca_file = "ca.pem"
      ctx.setup
      OpenSSL::Config.new("ssl.cnf") rescue nil
    RUBY
    assert_empty taints(recs), taints(recs).join("\n")
    assert_includes paths(recs, "read"), "ca.pem"
    assert_includes paths(recs, "probe"), "ssl.cnf"
    {
      <<~'RUBY' => "native:openssl:X509::Store#verify with a certificate store that loaded OpenSSL's default paths",
        require "openssl"
        st = OpenSSL::X509::Store.new
        st.set_default_paths
        st.verify(OpenSSL::X509::Certificate.new)
      RUBY
      <<~'RUBY' => "native:openssl:X509::StoreContext.new with a certificate store that loaded",
        require "openssl"
        OpenSSL::X509::StoreContext.new(OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE, OpenSSL::X509::Certificate.new)
      RUBY
      <<~'RUBY' => "native:openssl:X509::Store#verify with a certificate store that has a certificate directory",
        require "openssl"
        st = OpenSSL::X509::Store.new
        st.add_path("certs")
        st.verify(OpenSSL::X509::Certificate.new)
      RUBY
      <<~'RUBY' => "native:openssl:SSLContext#setup with ca_path",
        require "openssl"
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.ca_path = "certs"
        ctx.setup rescue nil
      RUBY
    }.each do |script, want|
      t = taints(collect(script)).join("\n")
      assert_includes t, want, script
    end
  end

  # Regression: who the process runs as was never observed (a laptop's
  # user is not a root CI container's).
  def test_process_identity_reads_taint
    recs = collect(<<~'RUBY')
      require "etc"
      require "fileutils"
      d = File.join(ENV["TMPDIR"], "x")
      FileUtils.mkdir_p(d)
      FileUtils.remove_entry_secure(d)
    RUBY
    assert_empty taints(recs).grep(/process-identity/), taints(recs).join("\n")
    %w[Process.uid Process.euid Process::UID.rid Process::Sys.getuid Etc.getlogin Etc.getpwuid].each do |call|
      args = call == "Etc.getpwuid" ? "(Process::Sys.getuid)" : ""
      t = taints(collect("require 'etc'\n#{call}#{args}\n")).join("\n")
      assert_includes t, "ruby:process-identity:#{call} at", call
    end
  end

  # Regression: the check on an attached FFI function was a prepended
  # module, so `method(:f).super_method.call` called C past it.
  def test_ffi_wrapper_cannot_be_skipped
    skip "the ffi gem is not installed for #{RUBY_VERSION}" unless installed?("ffi")
    recs = collect(<<~RUBY)
      require "ffi"
      module L
        extend FFI::Library
        ffi_lib FFI::Library::LIBC
        attach_function :getpid, [], :int
      end
      raise "super_method" unless L.method(:getpid).super_method.nil?
    RUBY
    assert_empty taints(recs).grep(/FFI call/), "not called: #{taints(recs).inspect}"
    recs = collect(<<~RUBY)
      require "ffi"
      module L
        extend FFI::Library
        ffi_lib FFI::Library::LIBC
        attach_function :getpid, [], :int
      end
      m = L.method(:getpid)
      (m.super_method || m).call
    RUBY
    assert_includes taints(recs).join("\n"), "native:FFI call L.getpid"
  end

  def test_plain_mode_records_nothing
    put("script.rb", "File.read(__FILE__)\n")
    e = { "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "plain", "VCI_OUT" => @out, "VCI_TEST_ID" => "script.rb" }
    system(e, RbConfig.ruby, "script.rb", chdir: @repo, exception: true)
    assert_empty Dir[File.join(@out, "*")]
  end

  # A stub that saves and restores a hooked method by alias (Minitest's
  # `stub`, vex-api's `Object#stub`) used to leave a copy of the hook whose
  # `super` called itself: every later `ENV[]` or `File.read` overflowed the
  # stack. The stub works, the method is restored, and reads after it are
  # still recorded.
  def test_alias_stub_of_a_hooked_method_restores_it
    put("data.txt", "data")
    recs = collect(<<~RUBY)
      def stub_by_alias(obj, name, val)
        meta = obj.singleton_class
        meta.alias_method :"__saved_\#{name}", name
        meta.define_method(name) { |*| val }
        yield
      ensure
        meta.alias_method name, :"__saved_\#{name}"
        meta.undef_method :"__saved_\#{name}"
      end
      stub_by_alias(ENV, :[], "stubbed") { raise "not stubbed" unless ENV["VCI_STUBBED"] == "stubbed" }
      stub_by_alias(File, :read, "stubbed") { raise "not stubbed" unless File.read("nope") == "stubbed" }
      raise "not restored" unless ENV["VCI_STUBBED"].nil? && File.read("data.txt") == "data"
    RUBY
    assert_includes paths(recs, "read"), "data.txt"
    assert_includes recs.select { |r| r["kind"] == "env" }.map { |r| r["key"] }, "VCI_STUBBED"
    assert_equal 0, recs.last["exitStatus"]
    assert_empty taints(recs)
  end

  # A stub that captures the hooked method as a Method object first and
  # calls it for what it does not fake (vex-api's
  # manual_image_deploy_service_test.rb: `original_env = ENV.method(:[])`,
  # then `ENV.stub(:[], ->(key) { ... original_env.call(key) })`). The
  # captured method is the collector's hook, whose `super` is now the stub:
  # the stub and the hook called each other until SystemStackError. The
  # captured method reaches the method it was captured from, however it was
  # captured (Method, UnboundMethod, a redefinition that stays), and what it
  # reads is recorded.
  def test_stub_calling_a_captured_hooked_method
    put("data.txt", "data")
    recs = collect(<<~'RUBY', env: { "VCI_SET" => "set" })
      require "minitest/mock"
      original_env = ENV.method(:[])
      ENV.stub(:[], ->(key) { key == "VCI_FAKED" ? "faked" : original_env.call(key) }) do
        raise "not stubbed" unless ENV["VCI_FAKED"] == "faked"
        raise "not the original" unless ENV["VCI_SEEN"].nil? && ENV["VCI_SET"] == "set"
      end
      original_fetch = ENV.singleton_class.instance_method(:fetch)
      ENV.stub(:fetch, ->(key, *d) { original_fetch.bind_call(ENV, key, *d) }) do
        raise "not the original" unless ENV.fetch("VCI_FETCHED", "default") == "default"
      end
      original_exist = File.method(:exist?)
      File.stub(:exist?, ->(p) { p == "fake.txt" || original_exist.call(p) }) do
        raise "not stubbed" unless File.exist?("fake.txt") && File.exist?("data.txt") && !File.exist?("nope.txt")
      end
      original_key = ENV.method(:key?)
      ENV.define_singleton_method(:key?) { |k| k == "VCI_ALWAYS" || original_key.call(k) }
      raise "not redefined" unless ENV.key?("VCI_ALWAYS") && !ENV.key?("VCI_KEYED")
      raise "not restored" unless ENV["VCI_FAKED"].nil? && File.exist?("data.txt")
      t = Thread.new { ENV.stub(:[], ->(k) { original_env.call(k) }) { ENV["VCI_THREAD"] } }
      raise "thread" unless t.value.nil?
      # A direct call from inside the stub is the stub's, as without the collector.
      calls = 0
      File.stub(:open, ->(name, &b) { calls += 1; name == "outer" ? b.call(File.open("inner")) : :inner }) do
        raise "direct call" unless File.open("outer") { |x| x } == :inner && calls == 2
      end
      # Called through a proc: ends at the original.
      original_proc = ENV.method(:fetch).to_proc
      ENV.stub(:fetch, ->(k, *d) { original_proc.call(k, *d) }) do
        raise "proc" unless ENV.fetch("VCI_PROC", "p") == "p"
      end
    RUBY
    assert_equal 0, recs.last["exitStatus"], recs.last.inspect
    envs = recs.select { |r| r["kind"] == "env" }.map { |r| r["key"] }
    %w[VCI_SEEN VCI_SET VCI_FETCHED VCI_KEYED VCI_THREAD VCI_PROC].each { |k| assert_includes envs, k }
    assert_includes paths(recs, "stat"), "data.txt"
    assert_includes paths(recs, "probe"), "nope.txt"
    assert_empty taints(recs)
  end

  # Batch mode (VCI_RAILS_BATCH): the loader (a stand-in for Rails'
  # Runner.load_tests) asks for the first file, and the process boots once
  # per helper the files require first, then forks one process per file.
  # Each file's output is what its own run writes: its own reads, the boot's,
  # never another file's; nothing one file's process defines or leaves in
  # vci's temp dir reaches the next; each result and exit status is its own;
  # the batch's own forks are not a test's ("process:fork").
  def test_batch_mode_runs_each_file_in_a_process_of_its_own
    put("test/test_helper.rb", "require \"minitest\"\nBOOT = File.read(File.expand_path(\"boot.txt\", __dir__))\n")
    put("test/boot.txt", "boot")
    put("test/data/a.txt", "a")
    put("test/data/b.txt", "b")
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"

      QMARK = true
      String.class_eval { def vci_patched = true }

      class ATest < Minitest::Test
        def test_a
          assert_equal "a", File.read("test/data/a.txt")
          File.write(File.join(Dir.tmpdir, "cache.txt"), "a")
        end
      end
    RUBY
    put("test/b_test.rb", <<~RUBY)
      require_relative "test_helper"

      raise "a is loaded" if defined?(QMARK)

      class BTest < Minitest::Test
        def test_b
          assert_equal "b", File.read("test/data/b.txt")
          refute "".respond_to?(:vci_patched)
          refute File.exist?(File.join(Dir.tmpdir, "cache.txt"))
          assert false, "b fails"
        end
      end
    RUBY
    put("test/c_test.rb", <<~RUBY)
      # frozen_string_literal: true

      require "test_helper"

      class CTest < Minitest::Test
        def test_c = assert(BOOT == "boot")
      end
    RUBY
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    out = batch(ids)
    # A and C require "test_helper" first (one boot), B require_relative's
    # it (a boot of its own).
    # Groups run at once (2.2.12): their lines come in either order.
    lines = out[:status].select { |l| l["id"] }.sort_by { |l| l["id"] }
    assert_equal [{ "id" => "test/a_test.rb", "exit" => 0 }, { "id" => "test/b_test.rb", "exit" => 1 },
                  { "id" => "test/c_test.rb", "exit" => 0 }], lines, out[:said]
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    a, b, c = out.values_at(*ids)
    assert_equal %w[test/boot.txt test/data/a.txt], paths(a, "read").sort
    assert_equal %w[test/boot.txt test/data/b.txt], paths(b, "read").sort
    assert_equal %w[test/boot.txt], paths(c, "read")
    assert_includes paths(a, "module"), "test/a_test.rb"
    refute_includes paths(b, "module"), "test/a_test.rb"
    assert_includes paths(b, "module"), "test/test_helper.rb"
    assert_equal({ "state" => "passed", "tests" => 1, "failed" => 0 }, a.last.slice("state", "tests", "failed"))
    assert_equal({ "state" => "failed", "tests" => 1, "failed" => 1 }, b.last.slice("state", "tests", "failed"))
    assert_equal "passed", c.last["state"]
    [a, b, c].each { |r| assert_empty taints(r) }
    # Each group's own temp directory is left for vci to remove (2.2.12).
    assert_empty Dir.children(@tmpdir).reject { |c| c.start_with?("vci-group-") }

    # A's output is what a run of A on its own writes.
    alone = collect(<<~'RUBY', env: { "VCI_TEST_ID" => "script.rb" }, args: ["test/a_test.rb", "--seed", "0"])
      require "minitest/autorun"
      $LOAD_PATH << "test"
      require_relative "loader/rails/test_unit/runner"
      FakeRunner.load_tests(ARGV.grep(/_test\.rb\z/))
    RUBY
    norm = ->(recs) { recs.reject { |r| %w[meta result].include?(r["kind"]) }.sort_by(&:to_s) }
    assert_equal norm.call(alone), norm.call(a)
  end

  # Batch mode whose files the loader never asks for (they are required
  # some other way): every file goes back to run on its own. A boot that
  # fails sends its group's files back.
  def test_batch_mode_sends_back_what_it_cannot_run_per_file
    put("test/test_helper.rb", "require \"minitest\"\n")
    put("test/a_test.rb", "require \"test_helper\"\nclass ATest < Minitest::Test\n  def test_a = assert(true)\nend\n")
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, script: "require \"minitest/autorun\"\n$LOAD_PATH << \"test\"\nrequire_relative \"test/a_test\"\nrequire_relative \"test/b_test\"\n")
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["why"]&.include?("own loader") }, out[:said]
    assert_equal({ "done" => true }, out[:status].last)
    ids.each { |id| assert_nil out[id] }

    put("test/test_helper.rb", "require \"minitest\"\nraise \"no database\"\n")
    out = batch(ids)
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["why"]&.include?("RuntimeError: no database") }, out[:said]
    ids.each { |id| assert_nil out[id] }

    # The boot's process dies: its files go back.
    put("test/test_helper.rb", "require \"minitest\"\nProcess.kill(:KILL, Process.pid)\n")
    out = batch(ids)
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["why"]&.include?("ended (signal 9)") }, out[:said]

    # A's process changes a file the boot left in vci's temp dir, which B's
    # process would see: B goes back (A's own run stands).
    put("test/test_helper.rb", "require \"minitest\"\nrequire \"tmpdir\"\nFile.write(File.join(Dir.tmpdir, \"boot.txt\"), \"boot\")\n")
    put("test/a_test.rb", "require \"test_helper\"\nclass ATest < Minitest::Test\n  def test_a = File.write(File.join(Dir.tmpdir, \"boot.txt\"), \"a was here\")\nend\n")
    out = batch(ids)
    assert_equal({ "id" => "test/a_test.rb", "exit" => 0 }, out[:status][0], out[:said])
    assert_match(/process of test\/a_test.rb changed .*boot.txt in vci's temp directory/, out[:status][1]["why"])
    assert_equal "test/b_test.rb", out[:status][1]["id"]
    assert_equal "no-assertions", out["test/a_test.rb"].last["state"]
  end

  # A stand-in for Rails' parallel testing in a test_helper: the hooks
  # (ActiveSupport::Testing::Parallelization) and `parallelize`'s executor
  # (ParallelizeExecutor, which says whether its own `start` would fork
  # workers: never under PARALLEL_WORKERS=1).
  RAILS_PARALLEL = <<~RUBY
    require "minitest"
    module ActiveSupport
      module Testing
        class Parallelization
          @before = []
          @after = []
          @cleanup = []
          class << self
            def before_fork_hooks = @before
            def after_fork_hooks = @after
            def run_cleanup_hooks = @cleanup
          end
        end

        class ParallelizeExecutor
          attr_reader :size, :parallelize_with, :started_with

          def initialize(size:, with:)
            @size = size
            @parallelize_with = with
          end

          def start = (@started_with = should_parallelize?)
          def <<(_work) = nil
          def shutdown = nil

          private

          def should_parallelize? = false
        end
      end
    end
  RUBY

  # Slots (VCI_RAILS_SLOTS): a project that runs its tests in Rails' worker
  # processes gets its group's files run in that many slots at once. Each
  # slot is set up as a Rails worker is (Rails' after-fork hooks with its
  # index, once: what they read is in each of its files' inputs), then forks
  # one process per file: the first files are dealt one per slot, the rest
  # come from a shared queue. A file's process does not seed again (the
  # executor says the run is parallel; its own `start` still gets its own
  # answer), has its slot's temp dir, and its own output, result and exit
  # status; the slot's cleanup hooks run at its end.
  def test_batch_slots_run_files_as_rails_workers
    put("test/seed.txt", "seed")
    put("test/test_helper.rb", RAILS_PARALLEL + <<~RUBY)
      require "tmpdir"
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
      $hooks = []
      ActiveSupport::Testing::Parallelization.before_fork_hooks << -> { $hooks << :before_fork }
      ActiveSupport::Testing::Parallelization.after_fork_hooks << lambda do |i|
        $slot = i
        $seeded_by = Process.pid
        $seed = File.read(File.expand_path("seed.txt", __dir__))
      end
      ActiveSupport::Testing::Parallelization.run_cleanup_hooks << lambda do |i|
        File.write(File.join(Dir.tmpdir, "cleanup-\#{i}"), $hooks.inspect)
        File.write(File.expand_path("../cleanup-\#{i}", __dir__), [$hooks, Dir.children(Dir.tmpdir)].inspect)
      end
    RUBY
    body = lambda do |name, ok|
      <<~RUBY
        require "test_helper"

        class #{name}Test < Minitest::Test
          def test_#{name.downcase}
            assert_equal "seed", $seed
            refute_equal Process.pid, $seeded_by
            assert Minitest.parallel_executor.send(:should_parallelize?)
            assert_equal false, Minitest.parallel_executor.started_with
            assert_equal File.join(#{@tmpdir.inspect}, "vci-slots", $slot.to_s), Dir.tmpdir
            refute File.exist?(File.join(Dir.tmpdir, "cache.txt"))
            File.write(File.join(Dir.tmpdir, "cache.txt"), "x")
            assert #{ok}, "#{name} fails"
          end
        end
      RUBY
    end
    put("test/a_test.rb", body.call("A", true))
    put("test/b_test.rb", body.call("B", false))
    put("test/c_test.rb", body.call("C", true))
    put("test/d_test.rb", body.call("D", true))
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2" })
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    # Each slot says when it is set up, each file how long its process took.
    assert_equal [0, 1], out[:status].filter_map { |l| l["slot"] if l.key?("setup_ms") }.sort, out[:said]
    assert(lines.all? { |l| l["ms"].is_a?(Integer) }, out[:said])
    assert_equal ids, lines.map { |l| l["id"] }.sort, out[:said]
    assert_equal [0, 1], lines.map { |l| l["slot"] }.uniq.sort, out[:said]
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 1 },
                 lines.to_h { |l| [l["id"], l["slot"]] }.slice("test/a_test.rb", "test/b_test.rb"))
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 1, "test/c_test.rb" => 0, "test/d_test.rb" => 0 },
                 lines.to_h { |l| [l["id"], l["exit"]] })
    ids.each do |id|
      recs = out[id]
      refute_nil recs, "#{id}: no output\n#{out[:said]}"
      assert_equal %w[test/seed.txt], paths(recs, "read"), id
      assert_empty taints(recs), id
      want = id == "test/b_test.rb" ? { "state" => "failed", "failed" => 1 } : { "state" => "passed", "failed" => 0 }
      assert_equal want, recs.last.slice("state", "failed"), id
    end
    # At their cleanup, the slots' temp dirs held only what their cleanup
    # hooks wrote (the before-fork hooks ran once, in the group's process,
    # before the slots); after the group, the slots' dirs are gone (the next
    # group's slots start with fresh ones).
    %w[0 1].each do |i|
      assert_equal "[[:before_fork], [\"cleanup-#{i}\"]]", File.read(File.join(@repo, "cleanup-#{i}"))
    end
    # The last group's own slot dirs are left for vci, which removes the
    # whole temp directory (2.2.10).
    assert_empty Dir.children(@tmpdir) - ["vci-slots"]
  end

  # Slots fall back: without Rails' parallel workers and without
  # VCI_RAILS_JOBS, one file at a time; asked for, slots run any project; a
  # slot whose setup fails takes no file (the others take them, and when
  # none can, the files run on their own); a change in vci's temp dir outside
  # the slots' own (where the boot's own paths point) sends every file of the
  # group back.
  def test_batch_slots_send_back_what_they_cannot_run
    put("test/test_helper.rb", "require \"minitest\"\nrequire \"tmpdir\"\nBOOT_TMP = Dir.tmpdir\n")
    put("test/a_test.rb", "require \"test_helper\"\nclass ATest < Minitest::Test\n  def test_a = assert(true)\nend\n")
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2" })
    assert_equal [{ "id" => "test/a_test.rb", "exit" => 0 }, { "id" => "test/b_test.rb", "exit" => 0 },
                  { "done" => true }], out[:status], out[:said]

    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" })
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 1 },
                 out[:status].filter_map { |l| [l["id"], l["slot"]] if l["id"] }.to_h, out[:said])
    ids.each { |id| assert_equal "passed", out[id].last["state"] }

    # Slot 1's setup fails: slot 0 runs both files.
    put("test/test_helper.rb", RAILS_PARALLEL + <<~RUBY)
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
      ActiveSupport::Testing::Parallelization.after_fork_hooks << ->(i) { raise "no database \#{i}" if i == 1 }
    RUBY
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2" })
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 0 },
                 out[:status].filter_map { |l| [l["id"], l["slot"]] if l["id"] }.to_h, out[:said])
    assert(out[:status].any? { |l| l["slot"] == 1 && l["why"]&.include?("RuntimeError: no database 1") }, out[:said])
    # Every slot's setup fails: the files run on their own.
    put("test/test_helper.rb", RAILS_PARALLEL + <<~RUBY)
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
      ActiveSupport::Testing::Parallelization.after_fork_hooks << ->(i) { raise "no database \#{i}" }
    RUBY
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2" })
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["why"]&.match?(/no slot .*no database/) }, out[:said]
    ids.each { |id| assert_nil out[id] }

    # A file's process writes where the boot's temp dir is (outside its
    # slot's): every file goes back, whatever it said before.
    put("test/test_helper.rb", "require \"minitest\"\nrequire \"tmpdir\"\nBOOT_TMP = Dir.tmpdir\n")
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = File.write(File.join(BOOT_TMP, \"leak.txt\"), \"b\")\nend\n")
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" })
    whys = out[:status].filter_map { |l| l["id"] if l["why"]&.include?("leak.txt") }
    assert_equal ids, whys.sort, out[:said]
  end

  # A file's process that writes where the boot's temp dir is (outside its
  # slot's) and removes it again before any snapshot of the temp dir sees
  # it: a file of another slot read it meanwhile (B passes only with A's
  # flag there, and fails on its own), so every file of the group goes back.
  def test_batch_slots_send_back_a_transient_write_outside_their_temp_dirs
    put("test/test_helper.rb", "require \"minitest\"\nrequire \"tmpdir\"\nBOOT_TMP = Dir.tmpdir\n")
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          f = File.join(BOOT_TMP, "flag")
          File.write(f, "a")
          sleep 1.5
          File.delete(f)
        end
      end
    RUBY
    put("test/b_test.rb", <<~RUBY)
      require "test_helper"
      class BTest < Minitest::Test
        def test_b
          sleep 0.5
          assert File.exist?(File.join(BOOT_TMP, "flag")), "no flag"
          sleep 2
        end
      end
    RUBY
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" })
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 1 },
                 out[:status].filter_map { |l| [l["id"], l["slot"]] if l["id"] && l.key?("exit") }.to_h, out[:said])
    assert_equal "passed", out["test/b_test.rb"].last["state"], out[:said]
    whys = out[:status].filter_map { |l| l["id"] if l["why"]&.match?(%r{changed \S*/flag in vci's temp directory}) }
    assert_equal ids, whys.sort, out[:said]
  end

  # What one helper group's processes leave in vci's temp dir (its boot's
  # files, what its slots' cleanup hooks wrote in their dirs) is gone when
  # the next group boots, one file at a time and in slots: as for a
  # one-file run, which gets a fresh temp dir.
  def test_batch_groups_do_not_see_what_earlier_groups_left_in_the_temp_dir
    put("test/fake_rails.rb", RAILS_PARALLEL)
    put("test/helper_one.rb", <<~RUBY)
      require "fake_rails"
      require "tmpdir"
      File.write(File.join(Dir.tmpdir, "boot-left"), "x")
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
      ActiveSupport::Testing::Parallelization.run_cleanup_hooks << ->(_) { File.write(File.join(Dir.tmpdir, "cleanup-left"), "x") }
    RUBY
    put("test/helper_two.rb", <<~RUBY)
      require "fake_rails"
      require "tmpdir"
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
    RUBY
    one = "class %sTest < Minitest::Test\n  def test_x = assert(true)\nend\n"
    put("test/a_test.rb", "require \"helper_one\"\n#{format(one, "A")}")
    put("test/b_test.rb", "require \"helper_one\"\n#{format(one, "B")}")
    two = <<~RUBY
      class %sTest < Minitest::Test
        def test_x
          refute File.exist?(File.join(Dir.tmpdir, "boot-left")), "boot-left"
          refute File.exist?(File.join(Dir.tmpdir, "cleanup-left")), "cleanup-left"
          refute File.exist?(File.join(Dir.tmpdir, "..", "boot-left")), "boot-left above"
        end
      end
    RUBY
    put("test/c_test.rb", "require \"helper_two\"\n#{format(two, "C")}")
    put("test/d_test.rb", "require \"helper_two\"\n#{format(two, "D")}")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb]
    [{ "VCI_RAILS_SLOTS" => "1" }, { "VCI_RAILS_SLOTS" => "2" }].each do |env|
      out = batch(ids, env: env)
      assert_equal ids.map { |id| [id, 0] }, out[:status].filter_map { |l| [l["id"], l["exit"]] if l["id"] }.sort,
                   out[:said]
      ids.each { |id| assert_equal "passed", out[id].last["state"], "#{env}: #{id}\n#{out[:said]}" }
      # Each group ran in a temp directory of its own (2.2.12), left for
      # vci to remove with the rest.
      assert_empty Dir.children(@tmpdir).reject { |c| c == "vci-slots" || c.start_with?("vci-group-") }
    end
  end

  # A project that turned Rails' parallel workers off (`parallelize(workers:
  # 1)`: its tests must not run at once) runs one file at a time; one that
  # asks for fewer workers than vci's slots gets that many; vci's
  # PARALLEL_WORKERS (VCI_RAILS_SLOTS_ASKED=workers) overrides `workers:`,
  # as in Rails.
  # Zygotes (2.12.0, VCI_RAILS_ZYGOTE): a slot forks a zygote that preloads
  # what its files loaded on their own (Ruby's library files and gems; the
  # application's files only with "common", through Rails' loaders) and runs
  # the slot's remaining files, each forked from it. Here from a hints file
  # (VCI_RAILS_ZYGOTE_HINTS), at once: every file finds English.rb loaded.
  # A zygote whose preload raises (a file that is not there) takes no file:
  # its slot runs them as before, and none finds it loaded. With "off" there
  # is no zygote.
  ZYGOTE_TEST = <<~RUBY
    require "test_helper"
    class %<name>sTest < Minitest::Test
      def test_preloaded = assert_equal(%<want>s, $LOADED_FEATURES.any? { |f| f.end_with?("/English.rb") })
    end
  RUBY

  def test_batch_slot_zygote_preloads_before_its_files_fork
    english = File.join(RbConfig::CONFIG["rubylibdir"], "English.rb")
    skip "no English.rb" unless File.file?(english)
    put("test/test_helper.rb", "require \"minitest\"\n")
    ids = %w[a b c d].map { |n| "test/#{n}_test.rb" }
    slots = { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }
    hints = File.join(@tmp, "hints.txt")
    [[english, "common", true], [english, "off", false], [File.join(File.dirname(english), "no_such_vci_file.rb"), "gems", false]]
      .each do |path, mode, want|
        File.write(hints, "#{path}\n")
        ids.each { |id| put(id, format(ZYGOTE_TEST, name: File.basename(id, "_test.rb").upcase, want: want)) }
        out = batch(ids, env: slots.merge("VCI_RAILS_ZYGOTE" => mode, "VCI_RAILS_ZYGOTE_HINTS" => hints))
        z = out[:status].filter_map { |l| l["zygote"] }
        case mode
        when "common"
          assert_equal 2, z.size, out[:said]
          assert(z.all? { |x| x["gems"] == 1 && x["app"].zero? && x["samples"] == 1 }, z.inspect)
        when "off" then assert_empty z, out[:said]
        else assert_equal(2, z.count { |x| x["failed"].to_s.start_with?("LoadError") }, z.inspect)
        end
        assert_equal ids, out[:status].filter_map { |l| l["id"] if l["exit"] == 0 }.sort, "#{mode}: #{out[:said]}"
      end
  end

  # With no hints, a zygote is planned from the batch's first files
  # (VCI_RAILS_ZYGOTE_SAMPLES of them, spread over the batch), which run from
  # their bare slot and each note what it loaded; the zygote preloads what
  # they loaded (here every file requires English), then runs the rest.
  # A zygote forms only in a batch that leaves each slot at least 20 files
  # after the samples (twice the slots, 16 at least): on vex-api, 100 files
  # over 12 slots (about 6 a slot) used more CPU with zygotes than without.
  def test_batch_zygote_forms_only_when_each_slot_keeps_enough_files
    script = "puts \"MIN=\#{[100, 200, 263, 264, 908].map { |n| VciCollector::Batch::Zygote.min_samples(n).inspect }.join(\",\")}\"\n"
    min = lambda do |slots|
      out = probe_run(script, env: { "VCI_RAILS_SLOTS" => slots.to_s })
      line = out.lines.find { |l| l.start_with?("MIN=") }
      assert line, out
      line.delete_prefix("MIN=").strip
    end
    assert_equal "nil,nil,nil,24,24", min.call(12)
    assert_equal "nil,16,16,16,16", min.call(8)
    assert_equal "16,16,16,16,16", min.call(2)
  end

  def test_batch_slot_zygote_learns_from_the_first_files
    skip "no English.rb" unless File.file?(File.join(RbConfig::CONFIG["rubylibdir"], "English.rb"))
    put("test/test_helper.rb", "require \"minitest\"\n")
    ids = (1..8).map { |n| "test/f#{n}_test.rb" }
    ids.each_with_index do |id, i|
      put(id, "require \"test_helper\"\nrequire \"English\"\nclass F#{i}Test < Minitest::Test\n  def test_f = assert(true)\nend\n")
    end
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1", "VCI_RAILS_ZYGOTE" => "gems",
                            "VCI_RAILS_ZYGOTE_SAMPLES" => "2" })
    z = out[:status].filter_map { |l| l["zygote"] }
    refute_empty z, out[:said]
    assert(z.all? { |x| x["samples"] >= 2 && x["gems"] >= 1 }, z.inspect)
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["exit"] == 0 }.sort, out[:said]
  end

  def test_batch_slots_follow_the_projects_parallelize_workers
    put("test/fake_rails.rb", RAILS_PARALLEL + <<~RUBY)
      module ActiveSupport
        class TestCase < Minitest::Test
          def self.parallelize(workers: :number_of_processors, with: :processes)
            workers = ENV["PARALLEL_WORKERS"].to_i if ENV["PARALLEL_WORKERS"]
            Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: workers, with: with)
          end
        end
      end
    RUBY
    body = "require \"test_helper\"\nclass %sTest < ActiveSupport::TestCase\n  def test_x = assert(true)\nend\n"
    ids = %w[a b c].map { |n| put("test/#{n}_test.rb", format(body, n.upcase)) && "test/#{n}_test.rb" }
    slots = lambda do |workers, env = {}|
      put("test/test_helper.rb", "require \"fake_rails\"\nActiveSupport::TestCase.parallelize(workers: #{workers})\n")
      out = batch(ids, env: { "VCI_RAILS_SLOTS" => "4", "PARALLEL_WORKERS" => "1" }.merge(env))
      lines = out[:status].select { |l| l["id"] }
      assert_equal ids.map { |id| [id, 0] }, lines.map { |l| [l["id"], l["exit"]] }.sort, out[:said]
      lines.map { |l| l["slot"] }.uniq.compact.sort
    end
    assert_equal [], slots.call(1)
    assert_equal [], slots.call("1")
    assert_equal [0, 1], slots.call(2)
    assert_equal [0, 1, 2], slots.call(":number_of_processors")
    assert_equal [0, 1, 2], slots.call(1, "VCI_RAILS_SLOTS_ASKED" => "workers")
    assert_equal [0, 1, 2], slots.call(1, "VCI_RAILS_SLOTS_ASKED" => "1")
  end

  # Files whose first statement is not a require have no boot: nothing is
  # loaded when slots would fork, so no after-fork hook would give a slot
  # its database. They run one at a time, even when slots are asked for.
  def test_batch_files_without_a_boot_run_one_at_a_time
    put("test/fake_rails.rb", RAILS_PARALLEL)
    put("test/test_helper.rb", <<~RUBY)
      require "fake_rails"
      ActiveSupport::Testing::Parallelization.after_fork_hooks << ->(i) { $db = i }
    RUBY
    body = "X%s = 1\nrequire \"test_helper\"\nclass %sTest < Minitest::Test\n  def test_x = assert_nil($db)\nend\n"
    put("test/a_test.rb", format(body, "A", "A"))
    put("test/b_test.rb", format(body, "B", "B"))
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" })
    assert_equal [{ "id" => "test/a_test.rb", "exit" => 0 }, { "id" => "test/b_test.rb", "exit" => 0 },
                  { "done" => true }], out[:status], out[:said]
  end

  # A runner that execs Ruby again (a binstub or wrapper: the same process)
  # is still the batch: its files run in their own processes, as without
  # the exec.
  def test_batch_runner_that_execs_ruby_again
    put("test/test_helper.rb", "require \"minitest\"\n")
    put("test/a_test.rb", "require \"test_helper\"\nclass ATest < Minitest::Test\n  def test_a = assert(true)\nend\n")
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    put("runner.rb", "require \"minitest/autorun\"\n$LOAD_PATH << \"test\"\nrequire_relative \"loader/rails/test_unit/runner\"\n" \
                     "FakeRunner.load_tests(ARGV.grep(/_test\\.rb\\z/))\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, script: "require \"rbconfig\"\nexec(RbConfig.ruby, \"runner.rb\", *ARGV)\n")
    assert_equal [{ "id" => "test/a_test.rb", "exit" => 0 }, { "id" => "test/b_test.rb", "exit" => 0 },
                  { "done" => true }], out[:status], out[:said]
    ids.each { |id| assert_equal "passed", out[id].last["state"], id }
  end

  # A child Ruby process a file's test starts (vex-api's `bin/rails runner`)
  # loads the collector too (RUBYOPT) but is not the batch: it says nothing
  # of the batch's files and drives nothing (it used to send every file back
  # at its exit, and a child running the loader drove the batch again).
  def test_batch_child_processes_are_not_the_batch
    put("test/test_helper.rb", "require \"minitest\"\n")
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      require "rbconfig"
      class ATest < Minitest::Test
        def test_a
          assert system(RbConfig.ruby, "-e", "exit 0")
          assert system(RbConfig.ruby, "script.rb", "test/b_test.rb", "--seed", "0", out: File::NULL, err: File::NULL)
        end
      end
    RUBY
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    [{}, { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }].each do |env|
      out = batch(ids, env: env)
      lines = out[:status].select { |l| l["id"] || l["done"] }
      assert_equal [["test/a_test.rb", 0], ["test/b_test.rb", 0], [nil, nil]],
                   lines.map { |l| [l["id"], l["exit"]] }.sort_by(&:to_s), out[:said]
      assert_includes out["test/a_test.rb"].map { |r| r["reason"] }, "process:system"
    end
  end

  # A Ruby process a batch file's test starts (vex-api's
  # batch_interaction_test.rb: `Open3.capture3(RbConfig.ruby, "-e", ...)`,
  # then `assert_empty stderr`) inherits RUBYOPT, so it loads the collector,
  # but it has no test id of its own (the batch gives the file's process its
  # id, not its environment). It printed "VCI_OUT or VCI_TEST_ID not set;
  # nothing written" at exit, which failed that test. It says nothing and
  # hooks nothing: the parent's hooks already recorded it ("process:...").
  def test_batch_child_process_says_nothing
    put("test/test_helper.rb", "require \"minitest\"\n")
    put("test/a_test.rb", <<~'RUBY')
      require "test_helper"
      require "open3"
      require "rbconfig"
      class ATest < Minitest::Test
        def test_a
          out, err, st = Open3.capture3(RbConfig.ruby, "-e", "print defined?(VciCollector).inspect; File.read(__FILE__) rescue nil")
          assert st.success?
          assert_equal "", err
          assert_equal "nil", out
        end
      end
    RUBY
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    [{}, { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }].each do |env|
      out = batch(ids, env: env)
      lines = out[:status].select { |l| l["id"] || l["done"] }
      assert_equal [["test/a_test.rb", 0], ["test/b_test.rb", 0], [nil, nil]],
                   lines.map { |l| [l["id"], l["exit"]] }.sort_by(&:to_s), out[:said]
      assert_includes out["test/a_test.rb"].map { |r| r["reason"] }, "process:spawn"
      refute_match(/vci_collector/, out[:said])
    end
  end

  # A file whose first statement requires another test file of the batch
  # (vex-api's ci/batch_queue_result_reuse_test.rb) has that file for its
  # boot: loaded once in its group's process, as its own run loads it (its
  # tests run too), and not taken for the runner's request for a file of the
  # batch (which drove the whole batch again from the group's process).
  def test_batch_boot_that_is_a_test_file
    put("test/test_helper.rb", "require \"minitest\"\n")
    put("test/a_test.rb", "require \"test_helper\"\nclass ATest < Minitest::Test\n  def test_a = assert(true)\nend\n")
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    put("test/c_test.rb", "require_relative \"a_test\"\nclass CTest < ATest\n  def test_c = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    [{}, { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }].each do |env|
      out = batch(ids, env: env)
      lines = out[:status].select { |l| l["id"] || l["done"] }
      assert_equal [["test/a_test.rb", 0], ["test/b_test.rb", 0], ["test/c_test.rb", 0], [nil, nil]],
                   lines.map { |l| [l["id"], l["exit"]] }.sort_by(&:to_s), out[:said]
      # C's run: A's test, C's own and the one it inherits.
      assert_equal({ "state" => "passed", "tests" => 3 }, out["test/c_test.rb"].last.slice("state", "tests"))
      assert_includes paths(out["test/c_test.rb"], "module"), "test/a_test.rb"
      refute_includes paths(out["test/b_test.rb"], "module"), "test/a_test.rb"
    end
  end

  # The lines every file of a boot (or slot) shares are written once
  # (batch/shared-<pid>.jsonl), and each file's process writes only the rest
  # of its lines, with the shared lines that are not its own: put together
  # (as vci does), a file's output is, line for line, what its process
  # writes when nothing is shared (VCI_RAILS_SHARED_OUTPUT=0), one file at a
  # time and in slots. A's process writes a path the boot found absent (that
  # probe is not A's input: dropped), B reads an environment variable the
  # boot read from somewhere else (its line differs: B's own), each file
  # keeps the runner's check of its own file only. Each file's process makes
  # its lines from what it recorded after the fork (2.11.0), or makes all of
  # them and splits off the shared ones (VCI_RAILS_OWN_OUTPUT=0): the same
  # lines either way.
  def test_batch_shared_output_is_each_files_own_output
    put("test/test_helper.rb", <<~RUBY)
      require "minitest"
      BOOT = File.read(File.expand_path("boot.txt", __dir__))
      MADE = File.exist?(File.expand_path("made_by_a.txt", __dir__))
      ENV["VCI_BOOT_KEY"]
    RUBY
    put("test/boot.txt", "boot")
    put("test/data/b.txt", "b")
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          path = File.expand_path("made_by_a.txt", __dir__)
          File.write(path, "a")
          File.delete(path)
          assert true
        end
      end
    RUBY
    put("test/b_test.rb", <<~RUBY)
      require "test_helper"
      class BTest < Minitest::Test
        def test_b
          assert_equal "b", File.read("test/data/b.txt")
          assert_nil ENV["VCI_BOOT_KEY"]
        end
      end
    RUBY
    put("test/c_test.rb", "require \"test_helper\"\nclass CTest < Minitest::Test\n  def test_c = assert(BOOT == \"boot\")\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    norm = lambda do |lines|
      lines.map { |l| l.sub(/"durationMs":\d+/, "\"durationMs\":0") }.sort
    end
    slots = { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }
    split = { "VCI_RAILS_OWN_OUTPUT" => "0" }
    [{}, slots, split, slots.merge(split)].each do |env|
      full = batch(ids, env: env.merge("VCI_RAILS_SHARED_OUTPUT" => "0"))
      out = batch(ids, env: env)
      # (Which slot takes the third file is a race.)
      assert_equal full[:status].filter_map { |l| l.slice("id", "exit") if l["id"] }.sort_by(&:to_s),
                   out[:status].filter_map { |l| l.slice("id", "exit") if l["id"] }.sort_by(&:to_s), out[:said]
      shared = out[:output].filter_map { |l| l["shared"] }
      assert_equal(env.key?("VCI_RAILS_SLOTS") ? 2 : 1, shared.size, out[:said])
      ids.each do |id|
        refute(full[:own][id].any? { |l| l.include?("\"kind\":\"shared\"") }, id)
        refs = out[:own][id].select { |l| l.include?("\"kind\":\"shared\"") }
        assert_equal 1, refs.size, "#{id}: #{out[:said]}"
        assert_equal norm.call(full[:lines][id]), norm.call(out[:lines][id]), id
        # Most of what a file's process recorded is its boot's (its own
        # lines hold the environment, its writes and its taints whole).
        recorded = out[:own][id].count { |l| l.match?(/"kind":"(read|stat|probe|readdir|module|autoload_dir)"/) }
        assert_operator recorded * 2, :<, out[:lines][id].size, id
        assert_includes paths(out[id], "module"), id
        (ids - [id]).each { |other| refute_includes paths(out[id], "module"), other, id }
      end
      a_ref = JSON.parse(out[:own]["test/a_test.rb"].find { |l| l.include?("\"kind\":\"shared\"") })
      refute_empty a_ref["drop"]
      refute_includes paths(out["test/a_test.rb"], "probe"), "test/made_by_a.txt"
      assert_includes paths(out["test/c_test.rb"], "probe"), "test/made_by_a.txt"
      assert_includes paths(out["test/a_test.rb"], "write"), "test/made_by_a.txt"
      b_env = out["test/b_test.rb"].select { |r| r["kind"] == "env" && r["key"] == "VCI_BOOT_KEY" }
      assert_equal 1, b_env.size
      assert_includes b_env[0]["where"], "b_test.rb"
      # Each file's process says how long writing its output took.
      assert_equal ids.sort, out[:output].filter_map { |l| l["file"] }.sort
      assert(out[:output].select { |l| l["file"] }.all? { |l| l["ms"].is_a?(Integer) && l["own"] < l["lines"] })
    end
  end

  # 2.11.0: a batch's file process makes its lines from what it recorded
  # after the fork, on top of the lines its boot (or slot) shares. Put
  # together, they are what it makes of everything it recorded, line for
  # line, when what it did after the fork changes the meaning of what the
  # boot recorded: the boot's 60 absent paths under vendor/ are one listing
  # (folded), A writes in vendor/ (a listing that changes during the run is
  # not folded into: its probes come back), B looks up more absent paths
  # there (folded into the boot's listing), C uses a constant its boot
  # loaded from lib/dep.rb (an input of every file: what was loaded before
  # the fork is recorded once, for each of them). Compared with the whole
  # output (VCI_RAILS_SHARED_OUTPUT=0) and with the split one
  # (VCI_RAILS_OWN_OUTPUT=0), one file at a time and in slots; then a
  # change to lib/dep.rb is a change to an input of C's.
  def test_batch_own_lines_are_the_whole_output
    put("lib/dep.rb", "DEP = 41\n")
    put("vendor/.keep")
    put("test/test_helper.rb", <<~RUBY)
      require "minitest"
      $LOAD_PATH.unshift(File.expand_path("../vendor", __dir__))
      20.times do |i|
        begin
          require "nope_\#{i}/deep/x"
        rescue LoadError
        end
      end
      require_relative "../lib/dep"
    RUBY
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          path = File.expand_path("../vendor/made_by_a.txt", __dir__)
          File.write(path, "a")
          File.delete(path)
          assert true
        end
      end
    RUBY
    put("test/b_test.rb", <<~RUBY)
      require "test_helper"
      class BTest < Minitest::Test
        def test_b
          3.times do |i|
            begin
              require "more_\#{i}/x"
            rescue LoadError
            end
          end
          assert true
        end
      end
    RUBY
    put("test/c_test.rb", "require \"test_helper\"\nclass CTest < Minitest::Test\n  def test_c = assert_equal(42, DEP + 1)\nend\n")
    assert system("git", "init", "-q", @repo)
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    norm = ->(lines) { lines.map { |l| l.sub(/"durationMs":\d+/, "\"durationMs\":0") }.sort }
    slots = { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }
    [{}, slots].each do |env|
      full = batch(ids, env: env.merge("VCI_RAILS_SHARED_OUTPUT" => "0"))
      split = batch(ids, env: env.merge("VCI_RAILS_OWN_OUTPUT" => "0"))
      own = batch(ids, env: env)
      ids.each do |id|
        assert_equal norm.call(full[:lines][id]), norm.call(own[:lines][id]), "#{id} #{env}"
        assert_equal norm.call(split[:lines][id]), norm.call(own[:lines][id]), "#{id} #{env}"
        assert_equal 1, own[:own][id].count { |l| l.include?("\"kind\":\"shared\"") }, id
        assert_includes paths(own[id], "module"), "lib/dep.rb", id
      end
      a = own["test/a_test.rb"]
      assert_includes paths(a, "probe"), "vendor/nope_0/deep/x.rb"
      refute_includes paths(a, "readdir"), "vendor"
      b = own["test/b_test.rb"]
      assert_includes paths(b, "readdir"), "vendor"
      assert_empty paths(b, "probe").grep(%r{\Avendor/})
      # B's own lines hold no probe: they are under the boot's listing.
      refute(own[:own]["test/b_test.rb"].any? { |l| l.include?("\"kind\":\"probe\"") && l.include?("/vendor/") })
    end
  end

  # 2.11.0: with VCI_RAILS_PRELOAD=routes (vci sets it when rails_inputs is
  # "loose"), a group's process draws the application's routes after its
  # boot, before any file's process forks: what the draw read and loaded
  # (config/routes.rb, the constraint class it loads) is in every file's
  # lines, including B's, which never draws them. Without it, only A, which
  # draws them, has them. A draw that raises sends every file of the group
  # to run on its own.
  def test_batch_draws_the_routes_before_the_fork
    put("test/test_helper.rb", <<~RUBY)
      require "minitest"
      module Rails
        class Reloader
          def route_sets = []
          def execute_unless_loaded
            return false if @loaded
            @loaded = true
            load File.expand_path("../config/routes.rb", __dir__)
            true
          end
        end
        class App
          def routes_reloader = (@routes_reloader ||= Reloader.new)
        end
        def self.application = (@application ||= App.new)
      end
    RUBY
    put("config/routes.rb", <<~RUBY)
      raise "no routes today" if File.exist?(File.expand_path("../boom", __dir__))
      require_relative "../app/constraints/admin_constraint"
    RUBY
    put("app/constraints/admin_constraint.rb", "class AdminConstraint\n  def matches?(_) = true\nend\n")
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          Rails.application.routes_reloader.execute_unless_loaded
          assert AdminConstraint.new.matches?(nil)
        end
      end
    RUBY
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    preload = { "VCI_RAILS_PRELOAD" => "routes" }
    slots = { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }
    [preload, preload.merge(slots)].each do |env|
      out = batch(ids, env: env)
      assert_equal [0, 0], ids.map { |id| out[:status].find { |l| l["id"] == id }&.fetch("exit", nil) }, out[:said]
      drawn = out[:status].filter_map { |l| l["preload"] }
      assert_equal ["routes"], drawn.map { |d| d["what"] }, out[:said]
      assert_operator drawn[0]["repo"], :>=, 2
      ids.each do |id|
        assert_includes paths(out[id], "module"), "app/constraints/admin_constraint.rb", id
        assert_includes paths(out[id], "module"), "config/routes.rb", id
      end
    end
    out = batch(ids)
    assert_empty out[:status].filter_map { |l| l["preload"] }
    assert_includes paths(out["test/a_test.rb"], "module"), "app/constraints/admin_constraint.rb"
    refute_includes paths(out["test/b_test.rb"], "module"), "app/constraints/admin_constraint.rb"
    put("boom")
    out = batch(ids, env: preload)
    ids.each do |id|
      why = out[:status].find { |l| l["id"] == id }&.fetch("why", nil).to_s
      assert_includes why, "drawing the application's routes in the batch's boot failed (RuntimeError: no routes today)", id
    end
  end

  def build_fake_gem(root, name: "verifyfake", version: "1.0", files: nil)
    files ||= { "lib/#{name}.rb" => "$#{name} = 1\n", "lib/#{name}/extra.rb" => "$#{name}_extra = 1\n" }
    src = Dir.mktmpdir("gemsrc-", @tmp)
    files.each do |rel, body|
      FileUtils.mkdir_p(File.dirname(File.join(src, rel)))
      File.write(File.join(src, rel), body)
      FileUtils.mkdir_p(File.dirname(File.join(root, "gems/#{name}-#{version}", rel)))
      File.write(File.join(root, "gems/#{name}-#{version}", rel), body)
    end
    spec = Gem::Specification.new do |s|
      s.name = name
      s.version = version
      s.summary = "x"
      s.authors = ["x"]
      s.files = files.keys
      s.require_paths = ["lib"]
    end
    require "rubygems/package"
    built = Dir.chdir(src) { Gem::Package.build(spec) }
    FileUtils.mkdir_p(File.join(root, "cache"))
    archive = File.join(root, "cache", built)
    FileUtils.mv(File.join(src, built), archive)
    FileUtils.mkdir_p(File.join(root, "specifications"))
    File.write(File.join(root, "specifications/#{name}-#{version}.gemspec"), spec.to_ruby)
    archive
  end

  # A gem file loaded after the fork is compared with the gem's archive as
  # before (a file that differs is a taint), and the archive index is cached
  # across runs under `$XDG_CACHE_HOME/vci/gem-index` keyed strictly by the
  # `.gem` file's SHA-256.
  def test_gem_files_are_compared_with_the_archive_once_per_batch
    root = File.join(@tmp, "gemroot")
    archive = build_fake_gem(root)
    sha = Digest::SHA256.file(archive).hexdigest
    cache = File.join(@tmp, "xdg-cache")
    # Installed, then changed.
    File.write(File.join(root, "gems/verifyfake-1.0/lib/verifyfake/extra.rb"), "$verifyfake_extra = 2\n")
    env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => cache
    }
    changed = "ruby:gem-modified:verifyfake-1.0:lib/verifyfake/extra.rb (differs from verifyfake-1.0.gem)"
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
    assert_includes taints(recs), changed
    refute(taints(recs).any? { |t| t.include?("lib/verifyfake.rb") }, taints(recs).inspect)
    idx_path = File.join(cache, "vci", "gem-index", "#{sha}.idx")
    assert File.file?(idx_path), "expected persistent index at #{idx_path}"
    first_stat = File.stat(idx_path)

    put("test/test_helper.rb", "require \"minitest\"\nrequire \"verifyfake\"\n")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    ids.each do |id|
      put(id, "require \"test_helper\"\nrequire \"verifyfake/extra\"\nclass #{File.basename(id, ".rb").capitalize.delete("_")} < Minitest::Test\n  def test_x = assert(true)\nend\n")
    end
    [{}, { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_SLOTS_ASKED" => "1" }].each do |slots|
      out = batch(ids, env: env.merge(slots))
      ids.each do |id|
        assert_includes taints(out[id]), changed, "#{id}: #{out[:said]}"
        refute(taints(out[id]).any? { |t| t.include?("lib/verifyfake.rb") }, id)
      end
      # The persistent cache entry was reused (never rewritten) across runs and slots.
      assert_equal [first_stat.ino, first_stat.mtime], [File.stat(idx_path).ino, File.stat(idx_path).mtime]
      assert_empty Dir[File.join(@out, "batch", "gem-index", "*")]
    end
    File.write(File.join(root, "gems/verifyfake-1.0/lib/verifyfake/extra.rb"), "$verifyfake_extra = 1\n")
    out = batch(ids, env: env)
    ids.each { |id| refute(taints(out[id]).any? { |t| t.include?("verifyfake") }, "#{id}: #{taints(out[id])}") }
    assert_equal [first_stat.ino, first_stat.mtime], [File.stat(idx_path).ino, File.stat(idx_path).mtime]
  end

  # Persistent GemVerify cache soundness:
  # - warm cache hit still detects tampered and added installed gem files,
  # - truncated/corrupted/mismatched cache files recover and rewrite cleanly,
  # - replacing a .gem archive with different content (even same size+mtime)
  #   never reuses the stale index,
  # - unwritable or in-repo cache paths fall back to `$VCI_OUT/batch/gem-index`.
  def test_gem_index_cache_soundness_corruption_and_fallback
    root = File.join(@tmp, "gemroot")
    archive = build_fake_gem(root)
    sha = Digest::SHA256.file(archive).hexdigest
    cache = File.join(@tmp, "xdg-cache")
    env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => cache
    }
    idx_path = File.join(cache, "vci", "gem-index", "#{sha}.idx")
    changed = "ruby:gem-modified:verifyfake-1.0:lib/verifyfake/extra.rb (differs from verifyfake-1.0.gem)"
    added = "ruby:gem-modified:verifyfake-1.0:lib/verifyfake/added.rb (not in verifyfake-1.0.gem)"

    # 1. Cold run populates cache cleanly.
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
    refute(taints(recs).any? { |t| t.include?("verifyfake") }, taints(recs).inspect)
    assert File.file?(idx_path)
    valid_bytes = File.binread(idx_path)
    good_stat = File.stat(idx_path)

    # 2. Tampering with an installed gem file on disk is STILL caught on a warm cache hit.
    extra_installed = File.join(root, "gems/verifyfake-1.0/lib/verifyfake/extra.rb")
    File.write(extra_installed, "$verifyfake_extra = 999\n")
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
    assert_includes taints(recs), changed
    assert_equal [good_stat.ino, good_stat.mtime], [File.stat(idx_path).ino, File.stat(idx_path).mtime]

    # Added file inside installed gem dir is also caught on a warm cache hit.
    added_installed = File.join(root, "gems/verifyfake-1.0/lib/verifyfake/added.rb")
    File.write(added_installed, "$verifyfake_added = 1\n")
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/added\"\n", env: env)
    assert_includes taints(recs), added
    File.unlink(added_installed)

    # 3. Corrupted / truncated / bit-flipped / wrong-archive cache files recover cleanly.
    corrupted_variants = [
      valid_bytes.byteslice(0, 10),                                            # truncated
      "not a valid gem index\n",                                               # garbage
      valid_bytes.dup.tap { |b| b.setbyte(-1, b.getbyte(-1) ^ 0xff) },         # bit flip in digest payload
      valid_bytes.sub(sha, "0" * 64)                                           # mismatched archive sha in header
    ]
    corrupted_variants.each do |bad|
      File.binwrite(idx_path, bad)
      recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
      assert_includes taints(recs), changed
      assert_equal valid_bytes, File.binread(idx_path), "expected corrupted index to be repaired"
    end

    # Restore clean installed file -> passes cleanly on repaired cache.
    File.write(extra_installed, "$verifyfake_extra = 1\n")
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
    refute(taints(recs).any? { |t| t.include?("verifyfake") }, taints(recs).inspect)

    # 4. Unwritable persistent cache falls back to `$VCI_OUT/batch/gem-index`.
    blocker = File.join(@tmp, "not-a-dir")
    File.write(blocker, "x")
    put("test/test_helper.rb", "require \"minitest\"\nrequire \"verifyfake\"\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    ids.each do |id|
      put(id, "require \"test_helper\"\nrequire \"verifyfake/extra\"\nclass #{File.basename(id, ".rb").capitalize.delete("_")} < Minitest::Test\n  def test_x = assert(true)\nend\n")
    end
    File.write(extra_installed, "$verifyfake_extra = 2\n")
    fallback_env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => File.join(blocker, "cache"),
      "HOME" => File.join(blocker, "home")
    }
    out = batch(ids, env: fallback_env)
    ids.each { |id| assert_includes taints(out[id]), changed, "#{id}: #{out[:said]}" }
    assert File.file?(File.join(@out, "batch", "gem-index", "#{sha}.idx")),
           Dir[File.join(@out, "batch", "gem-index", "*")].inspect

    # 5. Cache path pointing inside `@repo` is refused and falls back without dirtying `@repo`.
    repo_cache = File.join(@repo, ".xdg-cache")
    in_repo_env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => repo_cache,
      "HOME" => @repo
    }
    out = batch(ids, env: in_repo_env)
    ids.each { |id| assert_includes taints(out[id]), changed, "#{id}: #{out[:said]}" }
    refute File.exist?(repo_cache), "must not create cache inside repository working tree"
    assert File.file?(File.join(@out, "batch", "gem-index", "#{sha}.idx"))

    # 6. Replacing `.gem` archive content (even preserving size and mtime) computes a new key.
    old_st = File.stat(archive)
    other_root = File.join(@tmp, "gemroot2")
    other_archive = build_fake_gem(
      other_root,
      files: { "lib/verifyfake.rb" => "$verifyfake = 1\n", "lib/verifyfake/extra.rb" => "$verifyfake_extra = 2\n" }
    )
    FileUtils.cp(other_archive, archive)
    File.utime(old_st.atime, old_st.mtime, archive)
    new_sha = Digest::SHA256.file(archive).hexdigest
    refute_equal sha, new_sha
    # Now installed extra.rb ($verifyfake_extra = 2) matches the replaced archive -> no taint!
    recs = collect("require \"verifyfake\"\nrequire \"verifyfake/extra\"\n", env: env)
    refute(taints(recs).any? { |t| t.include?("verifyfake") }, taints(recs).inspect)
    assert File.file?(File.join(cache, "vci", "gem-index", "#{new_sha}.idx"))
  end

  # Fail-closed per-gem on-disk verification cache (VCI-GEM-VERIFY-V1):
  # - warm hit bypasses `.gem` archive hashing and `.idx` unpacking,
  # - in-place same-size edit with backdated mtime still invalidates via ctime,
  # - replacing a gem file with a symlink or adding an unlisted file fails closed,
  # - corrupted `.vfy` cache files are rejected and repaired on clean runs,
  # - in-repo cache directories are refused and `VCI_RAILS_GEM_VERIFY_CACHE=0` disables it,
  # - replacing the `.gem` archive (even preserving size and mtime) invalidates via ctime.
  def test_gem_verify_disk_cache_hit_invalidation_and_tamper_fail_closed
    root = File.join(@tmp, "vfyroot")
    archive = build_fake_gem(
      root,
      name: "vfycache",
      files: {
        "lib/vfycache.rb" => "$vfycache = 1\n",
        "lib/vfycache/extra.rb" => "$vfycache_extra = 1\n"
      }
    )
    sha = Digest::SHA256.file(archive).hexdigest
    extra = File.join(root, "gems/vfycache-1.0/lib/vfycache/extra.rb")
    # Sleep past the 50 ms nanosecond racy-clean guard so clean files are cacheable.
    sleep 0.08

    xdg = File.join(@tmp, "vfy-xdg")
    vfy_dir = File.join(@tmp, "vfy-explicit")
    idx_path = File.join(xdg, "vci", "gem-index", "#{sha}.idx")
    env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => xdg,
      "VCI_RAILS_GEM_VERIFY_CACHE_DIR" => vfy_dir
    }
    script = "require \"vfycache\"\nrequire \"vfycache/extra\"\n"

    # 1. Cold run populates both gem-index and gem-verify caches.
    recs = collect(script, env: env)
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)
    assert File.file?(idx_path), "expected cold gem-index entry"
    vfy_files = Dir.glob(File.join(vfy_dir, "*.vfy"))
    assert_equal 1, vfy_files.size, "expected one .vfy cache file, got #{vfy_files.inspect}"
    vfy_path = vfy_files.first

    # 2. Warm run hits `.vfy` cache without needing or recreating `.idx`.
    File.unlink(idx_path)
    recs = collect(script, env: env)
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)
    refute File.exist?(idx_path), "warm .vfy cache hit should not unpack/recreate .idx"

    # 3. Same-size in-place tamper with backdated mtime still invalidates (via ctime + racy-clean).
    orig_st = File.stat(extra)
    File.write(extra, "$vfycache_extra = 9\n")
    assert_equal orig_st.size, File.size(extra)
    File.utime(orig_st.atime, orig_st.mtime, extra)
    changed = "ruby:gem-modified:vfycache-1.0:lib/vfycache/extra.rb (differs from vfycache-1.0.gem)"
    recs = collect(script, env: env)
    assert_includes taints(recs), changed

    # 4. Symlink replacing a gem file never hits `.vfy` cache and fails closed when tampered.
    outside = File.join(@tmp, "outside_extra.rb")
    File.write(outside, "$vfycache_extra = 7\n")
    File.unlink(extra)
    File.symlink(outside, extra)
    recs = collect("require \"vfycache\"\nFile.read(#{extra.inspect})\n", env: env)
    assert_includes taints(recs), changed

    # Restore clean file and wait past racy-clean window.
    File.unlink(extra)
    File.write(extra, "$vfycache_extra = 1\n")
    sleep 0.08
    recs = collect(script, env: env)
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)

    # 5. Added unlisted file under gem root misses `.vfy` and fails closed.
    added = File.join(root, "gems/vfycache-1.0/lib/vfycache/added.rb")
    File.write(added, "$vfycache_added = 1\n")
    recs = collect("#{script}require \"vfycache/added\"\n", env: env)
    assert_includes taints(recs), "ruby:gem-modified:vfycache-1.0:lib/vfycache/added.rb (not in vfycache-1.0.gem)"
    File.unlink(added)

    # 6. Corrupted `.vfy` cache file is rejected and repaired on a clean run.
    File.binwrite(vfy_path, "VCI-GEM-VERIFY-V1\ncorrupted-payload\n")
    recs = collect(script, env: env)
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)
    assert File.binread(vfy_path).start_with?("VCI-GEM-VERIFY-V1\n"), "expected .vfy to be repaired"
    refute_equal "VCI-GEM-VERIFY-V1\ncorrupted-payload\n", File.binread(vfy_path)

    # 7. In-repo verify cache directory is refused; disable flag skips creating `.vfy`.
    in_repo_vfy = File.join(@repo, ".vci-bad-vfy")
    recs = collect(script, env: env.merge("VCI_RAILS_GEM_VERIFY_CACHE_DIR" => in_repo_vfy))
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)
    refute File.exist?(in_repo_vfy), "must not create verify cache inside repository working tree"

    disabled_vfy = File.join(@tmp, "vfy-disabled")
    recs = collect(script, env: env.merge("VCI_RAILS_GEM_VERIFY_CACHE_DIR" => disabled_vfy,
                                          "VCI_RAILS_GEM_VERIFY_CACHE" => "0"))
    refute(taints(recs).any? { |t| t.include?("vfycache") }, taints(recs).inspect)
    refute File.exist?(disabled_vfy), "must not write .vfy when VCI_RAILS_GEM_VERIFY_CACHE=0"

    # 8. Replacing `.gem` archive content (even preserving size and mtime) invalidates `.vfy` via ctime.
    old_st = File.stat(archive)
    other_root = File.join(@tmp, "vfyroot2")
    other_archive = build_fake_gem(
      other_root,
      name: "vfycache",
      files: {
        "lib/vfycache.rb" => "$vfycache = 1\n",
        "lib/vfycache/extra.rb" => "$vfycache_extra = 2\n"
      }
    )
    FileUtils.cp(other_archive, archive)
    File.utime(old_st.atime, old_st.mtime, archive)
    recs = collect(script, env: env)
    assert_includes taints(recs), changed
  end

  # Parallel GemVerify hashing and cold archive unpacking:
  # - multiple cold gems unpack in parallel via `Batch.fork_own` with zero
  #   `process:fork` taints and identical cache entries,
  # - tampered files across multiple gems report deterministic taints in exact
  #   archive order,
  # - parallel installed-file and archive hashing match serial `Digest::SHA256`
  #   byte-for-byte, and worker errors surface cleanly without hanging.
  def test_gem_verify_parallel_hashing_and_cold_indexing_parity
    root = File.join(@tmp, "pargemroot")
    specs = %w[pargema pargemb pargemc].map do |name|
      archive = build_fake_gem(
        root,
        name: name,
        files: {
          "lib/#{name}.rb" => "$#{name} = 1\n",
          "lib/#{name}/a.rb" => "$#{name}_a = 1\n",
          "lib/#{name}/b.rb" => "$#{name}_b = 1\n"
        }
      )
      [name, archive, Digest::SHA256.file(archive).hexdigest]
    end
    cache = File.join(@tmp, "par-xdg-cache")
    env = {
      "GEM_PATH" => ([root] + Gem.path).join(File::PATH_SEPARATOR),
      "XDG_CACHE_HOME" => cache,
      "VCI_JOBS" => "3"
    }
    require_all = specs.map { |name, _, _| "require \"#{name}\"\nrequire \"#{name}/a\"\nrequire \"#{name}/b\"\n" }.join

    # 1. Cold run with 3 gems exercises parallel `warm_archive_indexes` via fork.
    recs = collect(require_all, env: env)
    refute(taints(recs).any? { |t| t.include?("pargem") || t == "process:fork" }, taints(recs).inspect)
    specs.each do |_, _, sha|
      assert File.file?(File.join(cache, "vci", "gem-index", "#{sha}.idx"))
    end

    # 2. Tamper multiple files in archive order and verify deterministic taints.
    File.write(File.join(root, "gems/pargema-1.0/lib/pargema/b.rb"), "$pargema_b = 9\n")
    File.write(File.join(root, "gems/pargema-1.0/lib/pargema/a.rb"), "$pargema_a = 9\n")
    File.write(File.join(root, "gems/pargemc-1.0/lib/pargemc/b.rb"), "$pargemc_b = 9\n")
    recs = collect(require_all, env: env)
    got = taints(recs).select { |t| t.include?("pargem") }
    assert_equal [
      "ruby:gem-modified:pargema-1.0:lib/pargema/a.rb (differs from pargema-1.0.gem)",
      "ruby:gem-modified:pargema-1.0:lib/pargema/b.rb (differs from pargema-1.0.gem)",
      "ruby:gem-modified:pargemc-1.0:lib/pargemc/b.rb (differs from pargemc-1.0.gem)"
    ], got
    refute_includes taints(recs), "process:fork"

    # 3. Direct parallel `hash_installed_files`, `warm_archive_sha256s`, and
    #    worker error propagation inside the collector process.
    paths = specs.flat_map { |name, _, _| ["lib/#{name}.rb", "lib/#{name}/a.rb", "lib/#{name}/b.rb"].map { |rel| File.join(root, "gems/#{name}-1.0", rel) } }
    archives = specs.map { |_, archive, _| archive }
    verify_script = <<~RUBY
      require "digest/sha2"
      paths = #{paths.inspect}
      archives = #{archives.inspect}
      ser = VciCollector::GemVerify.hash_installed_files(paths, jobs: 1, parallel_min: 1)
      par = VciCollector::GemVerify.hash_installed_files(paths, jobs: 3, parallel_min: 1)
      ref = paths.to_h { |p| [p, Digest::SHA256.digest(File.binread(p))] }
      raise "serial mismatch" unless ser == ref
      raise "parallel mismatch" unless par == ref

      VciCollector::GemVerify.instance_variable_set(:@archive_sha256, nil)
      VciCollector::GemVerify.warm_archive_sha256s(archives, jobs: 3, parallel_bytes_min: 1)
      ref_a = archives.to_h { |a| [a, Digest::SHA256.file(a).hexdigest] }
      got_a = archives.to_h { |a| [a, VciCollector::GemVerify.archive_sha256(a)] }
      raise "archive mismatch" unless got_a == ref_a

      err_ok = false
      begin
        VciCollector::GemVerify.hash_installed_files(paths + ["/nonexistent-vci-gem-file"], jobs: 3, parallel_min: 1)
      rescue StandardError => e
        err_ok = e.message.include?("Errno::ENOENT") || e.is_a?(Errno::ENOENT)
      end
      raise "expected worker error propagation" unless err_ok
    RUBY
    recs = collect(verify_script, env: env)
    refute_includes taints(recs), "process:fork"
    assert_equal 0, recs.find { |r| r["kind"] == "result" }["exitStatus"]
  end

  # Run the files `ids` with the collector in batch mode, the loader asking
  # for each (or `script`): each id's records, the lines of files.jsonl
  # (:status) and what the process said (:said).
  def batch(ids, script: nil, env: {})
    put("loader/rails/test_unit/runner.rb",
        "module FakeRunner\n  def self.load_tests(files) = files.each { |f| require File.expand_path(f) }\nend\n")
    script ||= "require \"minitest/autorun\"\n$LOAD_PATH << \"test\"\nrequire_relative \"loader/rails/test_unit/runner\"\n" \
               "FakeRunner.load_tests(ARGV.grep(/_test\\.rb\\z/))\n"
    put("script.rb", script)
    list = File.join(@tmp, "batch-files.txt")
    File.write(list, ids.join("\n"))
    FileUtils.rm_rf(Dir[File.join(@out, "*")])
    e = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out, "VCI_RAILS_BATCH" => list,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }.merge(env)
    FileUtils.rm_rf(Dir[File.join(@tmpdir, "*")])
    said = IO.popen(e, [RbConfig.ruby, "script.rb", *ids, "--seed", "0"], chdir: @repo, err: %i[child out], &:read)
    status_file = File.join(@out, "batch", "files.jsonl")
    assert File.file?(status_file), "no batch status; process said:\n#{said}"
    # Timing-only lines (what a group, the boot or the slots' end took) are
    # left out: tests compare what was said of the files.
    timing = %w[group group_cleanup_ms boot_ms spawn_to_slots_ms after_slots gc_ms]
    status = File.readlines(status_file).map { |l| JSON.parse(l) }.reject { |l| (l.keys & timing).any? }
    out = { said: said, status: status, lines: {}, own: {} }
    timing = File.join(@out, "batch", "output.jsonl")
    out[:output] = File.file?(timing) ? File.readlines(timing).map { |l| JSON.parse(l) } : []
    ids.each do |id|
      f = File.join(@out, "#{Digest::SHA256.hexdigest(id)}.jsonl")
      next unless File.file?(f)
      out[:own][id] = File.readlines(f)
      out[:lines][id] = merged(out[:own][id])
      out[id] = out[:lines][id].map { |l| JSON.parse(l) }
    end
    out
  end

  # A batch script whose loader runs inside Minitest.run, as Rails' does
  # (its Minitest plugin collects the file arguments and loads them when
  # the options are parsed): a worker runs each of its files with
  # Minitest.run of that file.
  RAILS_LIKE_SCRIPT = <<~RUBY
    require "minitest/autorun"
    $LOAD_PATH << "test"
    require_relative "loader/rails/test_unit/runner"
    module FakeRailsPlugin
      def self.minitest_plugin_options(opts, options)
        opts.on(/^[^-]/) { |f| (options[:test_files] ||= []) << f }
        opts.on { FakeRunner.load_tests(options.fetch(:test_files, [])) }
      end
    end
    Minitest.register_plugin(FakeRailsPlugin)
  RUBY

  # A helper for worker tests: Rails' parallel hooks, an executor, slots.
  def worker_helper(extra = "")
    put("test/test_helper.rb", RAILS_PARALLEL + <<~RUBY + extra)
      Minitest.parallel_executor = ActiveSupport::Testing::ParallelizeExecutor.new(size: 1, with: :processes)
    RUBY
  end

  def worker_test(name, body = "assert true", top: "")
    put("test/#{name}_test.rb", <<~RUBY)
      require "test_helper"
      #{top}
      class #{name.capitalize}Test < Minitest::Test
        def test_#{name}
          #{body}
        end
      end
    RUBY
  end

  def workers(ids, k, env: {})
    batch(ids, script: RAILS_LIKE_SCRIPT,
               env: { "VCI_RAILS_SLOTS" => "2", "VCI_RAILS_WORKER_FILES" => k.to_s }.merge(env))
  end

  # Workers (VCI_RAILS_WORKER_FILES = K): a slot runs up to K files, sorted,
  # in one process. A later file sees what an earlier one left (its
  # constant), and records everything the worker observed up to its end:
  # the earlier files' sources and reads, then its own. Each file's tests
  # are its own (one test each), its result and exit its own. A file of the
  # next worker records none of it.
  def test_batch_worker_files_record_what_earlier_files_observed
    worker_helper
    put("test/data/a.txt", "a")
    put("test/data/b.txt", "b")
    put("test/data/d.txt", "d")
    worker_test("a", "assert_equal \"a\", File.read(\"test/data/a.txt\")", top: "QMARK = File.read(\"test/data/a.txt\")")
    worker_test("b", "assert_equal \"a\", QMARK\n    assert_equal \"b\", File.read(\"test/data/b.txt\")")
    worker_test("c", "assert defined?(QMARK)")
    worker_test("d", "refute defined?(QMARK)\n    File.read(\"test/data/d.txt\")")
    ids = %w[test/c_test.rb test/a_test.rb test/d_test.rb test/b_test.rb]
    out = workers(ids, 3)
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 0, "test/c_test.rb" => 0, "test/d_test.rb" => 0 },
                 lines.to_h { |l| [l["id"], l["exit"]] }, out[:said])
    assert_equal({ "test/a_test.rb" => ["test/a_test.rb", 0], "test/b_test.rb" => ["test/a_test.rb", 1],
                   "test/c_test.rb" => ["test/a_test.rb", 2] },
                 lines.select { |l| l["worker"] }.to_h { |l| [l["id"], l["worker"]] }, out[:said])
    a, b, c, d = out.values_at(*%w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb])
    assert_equal %w[test/data/a.txt], paths(a, "read").sort
    assert_equal %w[test/data/a.txt test/data/b.txt], paths(b, "read").sort
    assert_equal %w[test/data/a.txt test/data/b.txt], paths(c, "read").sort
    assert_equal %w[test/data/d.txt], paths(d, "read").sort
    assert_includes paths(b, "module"), "test/a_test.rb"
    assert_includes paths(c, "module"), "test/a_test.rb"
    assert_includes paths(c, "module"), "test/b_test.rb"
    refute_includes paths(a, "module"), "test/b_test.rb"
    refute_includes paths(d, "module"), "test/a_test.rb"
    [a, b, c, d].each do |r|
      assert_equal({ "state" => "passed", "tests" => 1, "failed" => 0 }, r.last.slice("state", "tests", "failed"))
      assert_empty taints(r)
    end
  end

  # A worker's first file writes what its own process writes with K = 1
  # (line for line, but the meta and result lines' timings), and K = 1 is
  # the engine without workers: the same lines for every file, and no
  # `worker` in files.jsonl.
  def test_batch_worker_first_file_and_k1_are_the_one_process_per_file_output
    worker_helper
    put("test/data/a.txt", "a")
    worker_test("a", "File.read(\"test/data/a.txt\")")
    worker_test("b", "assert true")
    worker_test("c", "assert true")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    norm = ->(recs) { recs.reject { |r| %w[meta result].include?(r["kind"]) }.map(&:to_s).sort }
    base = batch(ids, script: RAILS_LIKE_SCRIPT, env: { "VCI_RAILS_SLOTS" => "2" })
    one = workers(ids, 1)
    assert(one[:status].none? { |l| l.key?("worker") }, one[:said])
    ids.each { |id| assert_equal norm.call(base[id]), norm.call(one[id]), id }
    w = workers(ids, 2)
    assert_equal ["test/a_test.rb", 0], w[:status].find { |l| l["id"] == "test/a_test.rb" }["worker"], w[:said]
    assert_equal norm.call(base["test/a_test.rb"]), norm.call(w["test/a_test.rb"])
    # b ran after a in its worker: a's records are b's too.
    assert_includes paths(w["test/b_test.rb"], "read"), "test/data/a.txt"
    refute_includes paths(base["test/b_test.rb"], "read"), "test/data/a.txt"
  end

  # A taint in a file of a worker (a child process) is in the output of
  # every later file of that worker: what the child did is unseen, and it
  # may have left what they depend on.
  # Zygotes and workers together (2.12.0): a slot's zygote preloads first
  # (here from hints, at once: English.rb), then forks the slot's workers;
  # each worker's files find what the zygote loaded, a later file records
  # what an earlier one of its worker read, and each file's line says its
  # worker and its CPU. Learnt instead of hinted, the zygote is planned from
  # the loads the first workers' files noted (each file's own, from its
  # output process), and every file still passes.
  def test_batch_zygote_forks_workers
    english = File.join(RbConfig::CONFIG["rubylibdir"], "English.rb")
    skip "no English.rb" unless File.file?(english)
    worker_helper
    put("test/data/a.txt", "a")
    worker_test("a", "assert $LOADED_FEATURES.any? { |f| f.end_with?(\"/English.rb\") }\n    File.read(\"test/data/a.txt\")")
    %w[b c d e f].each { |n| worker_test(n, "assert $LOADED_FEATURES.any? { |f| f.end_with?(\"/English.rb\") }") }
    ids = %w[a b c d e f].map { |n| "test/#{n}_test.rb" }
    hints = File.join(@tmp, "hints.txt")
    File.write(hints, "#{english}\n")
    out = workers(ids, 3, env: { "VCI_RAILS_SLOTS_ASKED" => "1", "VCI_RAILS_ZYGOTE" => "gems",
                                 "VCI_RAILS_ZYGOTE_HINTS" => hints })
    z = out[:status].filter_map { |l| l["zygote"] }
    assert_equal 2, z.size, out[:said]
    assert(z.all? { |x| x["gems"] == 1 && !x.key?("failed") }, z.inspect)
    lines = out[:status].select { |l| l["id"] }
    assert_equal ids, lines.filter_map { |l| l["id"] if l["exit"] == 0 }.sort, out[:said]
    assert(lines.all? { |l| l["worker"].is_a?(Array) && l["cpu"].is_a?(Array) }, lines.inspect)
    assert_equal %w[test/data/a.txt], paths(out["test/b_test.rb"], "read").sort
    assert_empty paths(out["test/d_test.rb"], "read")

    # Learnt: every file requires English itself; two files' loads plan it.
    ids = (1..8).map { |n| "test/f#{n}_test.rb" }
    ids.each_with_index do |id, i|
      put(id, "require \"test_helper\"\nrequire \"English\"\nclass F#{i}Test < Minitest::Test\n  def test_f = assert(true)\nend\n")
    end
    out = workers(ids, 2, env: { "VCI_RAILS_SLOTS_ASKED" => "1", "VCI_RAILS_ZYGOTE" => "gems",
                                 "VCI_RAILS_ZYGOTE_SAMPLES" => "2" })
    z = out[:status].filter_map { |l| l["zygote"] }
    refute_empty z, out[:said]
    assert(z.all? { |x| x["samples"].to_i >= 2 && x["gems"].to_i >= 1 }, z.inspect)
    assert_equal ids, out[:status].filter_map { |l| l["id"] if l["exit"] == 0 }.sort, out[:said]
    # Only a worker's first file notes its loads (a later one's understate
    # what a file loads on its own).
    firsts = out[:status].filter_map { |l| l["id"] if l["worker"] && l["worker"][1].zero? }
    noted = Dir[File.join(@out, "batch", "loads-*.txt")].sum { |f| File.read(f).count("\n") }
    assert_operator noted, :>=, 2
    assert_operator noted, :<=, firsts.size, out[:status].inspect
    # Without a zygote (more samples asked than the batch has), every
    # worker's first file notes, and no other file.
    out = workers(ids, 2, env: { "VCI_RAILS_SLOTS_ASKED" => "1", "VCI_RAILS_ZYGOTE" => "gems",
                                 "VCI_RAILS_ZYGOTE_SAMPLES" => "100" })
    assert_empty out[:status].filter_map { |l| l["zygote"] }, out[:said]
    noted = Dir[File.join(@out, "batch", "loads-*.txt")].sum { |f| File.read(f).count("\n") }
    assert_equal 4, noted, out[:status].inspect
  end

  def test_batch_worker_taint_reaches_later_files
    worker_helper
    worker_test("a")
    worker_test("b", "assert system(\"true\")")
    worker_test("c")
    worker_test("d")
    out = workers(%w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb], 3)
    a, b, c, d = out.values_at(*%w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb])
    assert_empty taints(a), out[:said]
    assert_includes taints(b), "process:system"
    assert_includes taints(c), "process:system"
    assert_empty taints(d)
  end

  # A file that fails ends its worker: the files after it run in a fresh
  # worker (they record nothing of the failed file); the failed file's line
  # says its place, and vci runs it again on its own. A file whose worker
  # dies while it runs has no result (it runs on its own); the files after
  # it run in a fresh worker too.
  def test_batch_worker_stops_after_a_failed_or_crashed_file
    worker_helper
    put("test/data/b.txt", "b")
    worker_test("a")
    worker_test("b", "File.read(\"test/data/b.txt\")\n    assert false, \"b fails\"")
    worker_test("c")
    worker_test("d")
    worker_test("e")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb test/e_test.rb]
    out = workers(ids, 4)
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    assert_equal({ "test/a_test.rb" => 0, "test/b_test.rb" => 1, "test/c_test.rb" => 0, "test/d_test.rb" => 0,
                   "test/e_test.rb" => 0 }, lines.to_h { |l| [l["id"], l["exit"]] }, out[:said])
    assert_equal ["test/a_test.rb", 1], lines.find { |l| l["id"] == "test/b_test.rb" }["worker"]
    # c and d: a fresh worker from c's place.
    assert_equal ["test/c_test.rb", 2], lines.find { |l| l["id"] == "test/c_test.rb" }["worker"], out[:said]
    assert_equal ["test/c_test.rb", 3], lines.find { |l| l["id"] == "test/d_test.rb" }["worker"]
    %w[test/c_test.rb test/d_test.rb].each do |id|
      refute_includes paths(out[id], "read"), "test/data/b.txt", id
      refute_includes paths(out[id], "module"), "test/b_test.rb", id
    end
    assert_equal "failed", out["test/b_test.rb"].last["state"]

    worker_test("b", "Process.kill(:KILL, Process.pid)")
    out = workers(ids, 4)
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    b = lines.select { |l| l["id"] == "test/b_test.rb" }
    assert_equal 1, b.size, out[:said]
    assert_match(/worker process of slot \d that ran it ended \(signal 9\).*runs on its own/, b[0]["why"])
    assert_nil out["test/b_test.rb"]
    assert_equal ["test/c_test.rb", 2], lines.find { |l| l["id"] == "test/c_test.rb" }["worker"], out[:said]
    assert_equal 0, lines.find { |l| l["id"] == "test/d_test.rb" }["exit"]
    refute_includes paths(out["test/d_test.rb"], "module"), "test/b_test.rb"
  end

  # A worker runs a file only as a one-file run would run its tests: a file
  # that reopens a test class an earlier file of the worker defined (its
  # one-file run runs only its own methods of it), a file an earlier file
  # already loaded, and a file that requires a file of the batch an earlier
  # one loaded each go to a fresh worker, where they come first.
  def test_batch_worker_gives_back_what_it_cannot_run_as_a_one_file_run
    worker_helper
    worker_test("a")
    put("test/b_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_b = assert(true)
      end
    RUBY
    worker_test("c")
    worker_test("d")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb]
    out = workers(ids, 3)
    lines = out[:status].select { |l| l["id"] }
    assert_equal ["test/b_test.rb", 1], lines.find { |l| l["id"] == "test/b_test.rb" }["worker"], out[:said]
    assert_equal ["test/b_test.rb", 2], lines.find { |l| l["id"] == "test/c_test.rb" }["worker"], out[:said]
    assert_equal 1, out["test/b_test.rb"].last["tests"]
    refute_includes paths(out["test/b_test.rb"], "module"), "test/a_test.rb"
    ids.each { |id| assert_equal "passed", out[id].last["state"], id }

    # a requires c (a file of the batch): c's tests ran with a, c comes
    # first in a fresh worker. b requires a, which a loaded: b too.
    worker_test("a", "assert true", top: "require_relative \"c_test\"")
    worker_test("b", "assert true", top: "require_relative \"a_test\"")
    out = workers(ids, 3)
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    assert_equal 2, out["test/a_test.rb"].last["tests"], out[:said]
    assert_equal ["test/b_test.rb", 1], lines.find { |l| l["id"] == "test/b_test.rb" }["worker"], out[:said]
    assert_equal ["test/c_test.rb", 2], lines.find { |l| l["id"] == "test/c_test.rb" }["worker"], out[:said]
    assert_equal 1, out["test/c_test.rb"].last["tests"]
    assert_equal 3, out["test/b_test.rb"].last["tests"]
    ids.each { |id| assert_equal "passed", out[id].last["state"], id }
  end

  # VCI_RAILS_FILE_TIMEOUT holds for each file of a worker, from when the
  # file before it ended: three files of 2.5 s each run in a worker under a
  # 6 s limit; a file that sleeps past it stops its worker, has no result
  # (timed out), and the file after it runs in a fresh worker.
  def test_batch_worker_file_timeout_is_each_files
    worker_helper
    %w[a b c].each { |n| worker_test(n, "sleep 2.5") }
    worker_test("d", "sleep 60")
    worker_test("e")
    worker_test("f")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb test/e_test.rb test/f_test.rb]
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    out = workers(ids, 5, env: { "VCI_RAILS_FILE_TIMEOUT" => "6" })
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 55
    lines = out[:status].select { |l| l["id"] }
    assert_equal({ "done" => true }, out[:status].last, out[:said])
    %w[test/a_test.rb test/b_test.rb test/c_test.rb].each do |id|
      line = lines.find { |l| l["id"] == id }
      assert_equal "test/a_test.rb", line&.dig("worker", 0), out[:status].inspect
      assert_equal 0, line["exit"], out[:said]
    end
    d = lines.find { |l| l["id"] == "test/d_test.rb" }
    assert_equal 6, d["timed_out"], out[:status].inspect + out[:said].to_s
    assert_nil out["test/d_test.rb"]
    assert_equal ["test/e_test.rb", 4], lines.find { |l| l["id"] == "test/e_test.rb" }["worker"], out[:said]
    assert_equal 0, lines.find { |l| l["id"] == "test/e_test.rb" }["exit"], out[:said]
  end

  # `fold_target_fast` must agree with `fold_target` across existing files,
  # missing deep paths, symlinked parent directories, broken symlinks,
  # file-as-ancestor, case-variant probes, non-ASCII paths, and non-canonical
  # paths.
  def test_fold_target_fast_matches_fold_target_on_edge_cases
    put("lib/real_dir/present.rb", "# ok\n")
    put("lib/a_file", "not a dir\n")
    put("lib/CaseDir/Item.rb", "# case\n")
    File.symlink(File.join(@repo, "lib/real_dir"), File.join(@repo, "lib/sym_dir"))
    File.symlink(File.join(@repo, "lib/does_not_exist"), File.join(@repo, "lib/broken_link"))

    script = <<~RUBY
      require #{COLLECTOR.inspect}
      repo = VciCollector.repo
      out = VciCollector::Output
      cases = [
        File.join(repo, "lib/real_dir/present.rb"),
        File.join(repo, "lib/real_dir/missing.rb"),
        File.join(repo, "lib/real_dir/deep/nested/missing.rb"),
        File.join(repo, "lib/missing_top/a/b.rb"),
        File.join(repo, "lib/a_file/child.rb"),
        File.join(repo, "lib/sym_dir/missing.rb"),
        File.join(repo, "lib/sym_dir/deep/missing.rb"),
        File.join(repo, "lib/broken_link"),
        File.join(repo, "lib/broken_link/child.rb"),
        File.join(repo, "lib/casedir/item.rb"),
        File.join(repo, "lib/CaseDir/other.rb"),
        File.join(repo, "lib/café/missing.rb"),
        File.join(repo, "lib/real_dir/../real_dir/missing.rb"),
        File.join(repo, "lib//real_dir/missing.rb"),
        repo,
        "/outside/repo/missing.rb"
      ]
      lstats_slow = {}
      lstats_fast = {}
      dir_children = {}
      dir_fold = {}
      mismatches = []
      cases.each do |p|
        slow = out.fold_target(p, repo, lstats_slow)
        fast = out.fold_target_fast(p, repo, lstats_fast, dir_children, dir_fold)
        # fold_target_fast may reject symlinked ancestors earlier (which
        # foldable_dir? also rejects), so compare exact equality on all cases
        # without a symlinked ancestor and verify symlinked cases are non-foldable.
        if slow != fast
          if slow && !out.foldable_dir?(slow[0], repo, {}, lstats_slow, {})
            next if fast.nil?
          end
          mismatches << [p, slow, fast]
        end
      end
      abort("mismatches: \#{mismatches.inspect}") unless mismatches.empty?
    RUBY
    out, err, st = Open3.capture3(
      { "VCI_RAILS_MODE" => "off", "VCI_ROOT" => @repo, "VCI_REPO" => @repo },
      RbConfig.ruby, "-e", script
    )
    assert st.success?, "stdout=#{out} stderr=#{err}"
  end

  # `share_async!` must still fail fast before running any test file when the
  # booted application's probe disagrees with VCI_LIGHT_PROBE_FILE.
  def test_batch_async_share_boot_probe_fail_fast
    marker = File.join(@repo, "ran_test_marker")
    put("test/test_helper.rb", <<~RUBY)
      require "minitest"
      module Rails
        class Application
          def initialize!
            true
          end
        end
        def self.application = (@application ||= Application.new)
      end
      VciCollector.after_require
      Rails.application.initialize!
    RUBY
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          File.write(#{marker.inspect}, "ran")
          assert true
        end
      end
    RUBY
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert(true)\nend\n")
    put("loader/rails/test_unit/runner.rb",
        "module FakeRunner\n  def self.load_tests(files) = files.each { |f| require File.expand_path(f) }\nend\n")
    put("script.rb", <<~RUBY)
      require "minitest/autorun"
      $LOAD_PATH << "test"
      require_relative "loader/rails/test_unit/runner"
      FakeRunner.load_tests(ARGV.grep(/_test\\.rb\\z/))
    RUBY
    bp = File.join(@tmp, "boot-probe.txt")
    lp = File.join(@tmp, "light-probe.txt")
    File.write(lp, "ruby\t0.0.0-mismatch\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    list = File.join(@tmp, "batch-files.txt")
    File.write(list, ids.join("\n"))
    FileUtils.rm_rf(Dir[File.join(@out, "*")])
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}",
      "VCI_RAILS_MODE" => "collect",
      "VCI_OUT" => @out,
      "VCI_ROOT" => @repo,
      "VCI_REPO" => @repo,
      "VCI_RAILS_BATCH" => list,
      "VCI_BOOT_PROBE_FILE" => bp,
      "VCI_LIGHT_PROBE_FILE" => lp,
      "TMPDIR" => @tmpdir,
      "RUBYLIB" => nil,
      "BUNDLE_GEMFILE" => nil
    }
    _, err, st = Open3.capture3(env, RbConfig.ruby, "script.rb", *ids, "--seed", "0", chdir: @repo)
    refute st.success?, "expected non-zero exit on boot probe mismatch; stderr=#{err}"
    assert File.file?(bp), "boot probe file should have been written before aborting"
    refute File.exist?(marker), "test file A must not have executed when boot probe failed"
  end

  # In a single-slot `share_async!` group, File #1 creating a boot-probed path
  # and writing into a folded directory must produce the exact same merged
  # lines as `VCI_RAILS_OWN_OUTPUT=0` and `VCI_RAILS_SHARED_OUTPUT=0`.
  def test_batch_async_share_file1_writes_and_probes_parity
    put("vendor/.keep")
    put("lib/boot_dep.rb", "BOOT_DEP = 7\n")
    put("test/test_helper.rb", <<~RUBY)
      require "minitest"
      $LOAD_PATH.unshift(File.expand_path("../vendor", __dir__))
      60.times do |i|
        begin
          require "missing_\#{i}"
        rescue LoadError
        end
      end
      File.exist?(File.expand_path("../tmp_probed_file.txt", __dir__))
      require_relative "../lib/boot_dep"
    RUBY
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class ATest < Minitest::Test
        def test_a
          p1 = File.expand_path("../tmp_probed_file.txt", __dir__)
          File.write(p1, "created by file 1")
          File.delete(p1)
          p2 = File.expand_path("../vendor/touch_by_file1.txt", __dir__)
          File.write(p2, "v")
          File.delete(p2)
          assert_equal 7, BOOT_DEP
        end
      end
    RUBY
    put("test/b_test.rb", "require \"test_helper\"\nclass BTest < Minitest::Test\n  def test_b = assert_equal(7, BOOT_DEP)\nend\n")
    assert system("git", "init", "-q", @repo)
    ids = %w[test/a_test.rb test/b_test.rb]
    norm = ->(lines) { lines.map { |l| l.sub(/"durationMs":\d+/, "\"durationMs\":0") }.sort }
    full = batch(ids, env: { "VCI_RAILS_SHARED_OUTPUT" => "0" })
    split = batch(ids, env: { "VCI_RAILS_OWN_OUTPUT" => "0" })
    async_own = batch(ids)
    ids.each do |id|
      assert_equal norm.call(full[:lines][id]), norm.call(async_own[:lines][id]), "full vs async #{id}"
      assert_equal norm.call(split[:lines][id]), norm.call(async_own[:lines][id]), "split vs async #{id}"
    end
    refute_includes paths(async_own["test/a_test.rb"], "probe"), "tmp_probed_file.txt"
    assert_includes paths(async_own["test/b_test.rb"], "probe"), "tmp_probed_file.txt"
    # Verify temporary share-data-*.bin file was cleaned up by parent.
    assert_empty Dir.glob(File.join(@out, "batch", "share-data-*.bin"))
  end

  def test_after_require_does_not_pollute_autoload_lookups_while_real_const_defined_records
    put("lib/loaded_mod.rb", "module LoadedMod; end\n")
    put("lib/auto_mod.rb", "module AutoMod; end\n")
    lines = collect(<<~RUBY, env: { "VCI_RAILS_AUTOLOAD_LOOKUPS" => "1" })
      require_relative "lib/loaded_mod"
      autoload :AutoMod, File.expand_path("lib/auto_mod")
      raise "unexpected" if Object.const_defined?(:UserMissingConst, false)
      raise "unexpected" unless Object.const_defined?(:LoadedMod, false)
      raise "unexpected" unless Object.const_defined?(:AutoMod, false)
    RUBY
    misses = lines.select { |r| r["kind"] == "autoload_miss" }.map { |r| r["name"] }
    assert_includes misses, "UserMissingConst"
    assert_includes misses, "AutoMod"
    refute_includes misses, "LoadedMod"
    %w[FFI Vips SimpleCov PG Mysql2 Trilogy PTY Fiddle].each do |hook_const|
      refute_includes misses, hook_const, "after_require should not record #{hook_const} as an autoload_miss"
    end
  end

  def test_collapsed_load_path_probes_on_real_and_symlink_dirs
    put("spec/models/existing.rb", "EXISTING = 1\n")
    put("vendor/.keep", "")
    put("target/active_record/base.rb", "AR_BASE = 1\n")
    put("target/active_record/relation.rb", "AR_REL = 1\n")
    put("target/active_record/associations/has_many.rb", "AR_HM = 1\n")
    put("target/models/from_target.rb", "FROM_TARGET = 1\n")
    put("target/top_only.rb", "TOP_ONLY = 1\n")
    60.times { |i| put("target/deep_pkg/m#{i}.rb", "DM_#{i} = #{i}\n") }
    put("elsewhere/.keep", "")
    File.symlink(File.join(@repo, "elsewhere"), File.join(@repo, "linked"))
    assert system("git", "init", "-q", @repo)

    recs = collect(<<~RUBY, id: "spec/models/a_spec.rb")
      $LOAD_PATH.unshift(File.expand_path("target"))
      $LOAD_PATH.unshift(File.expand_path("linked"))
      $LOAD_PATH.unshift(File.expand_path("vendor"))
      $LOAD_PATH.unshift(File.expand_path("spec"))
      require "active_record/base"
      require "active_record/relation"
      require "active_record/associations/has_many"
      require "models/from_target"
      require "top_only"
      60.times { |i| require "deep_pkg/m\#{i}" }
    RUBY
    assert_empty taints(recs)
    probes = paths(recs, "probe")
    readdirs = paths(recs, "readdir")

    # Under spec/ (holds test file, so not folded to readdir): missing first
    # segments collapse to a single probe per missing subdir.
    assert_includes probes, "spec/active_record"
    refute_includes probes, "spec/active_record/base.rb"
    refute_includes probes, "spec/active_record/relation.rb"
    refute_includes probes, "spec/active_record/associations/has_many.rb"
    assert_includes probes, "spec/deep_pkg"
    refute_includes probes, "spec/deep_pkg/m0.rb"
    # Existing subdir spec/models/ must NOT collapse; top-level feature stays exact.
    assert_includes probes, "spec/models/from_target.rb"
    assert_includes probes, "spec/top_only.rb"
    # Symlinked $LOAD_PATH entry must NEVER collapse.
    assert_includes probes, "linked/active_record/base.rb"
    refute_includes probes, "linked/active_record"
    # vendor/ had 60+ raw features collapsed into ~2 unique subdir probes;
    # weighted fold_probes must still fold vendor/ into a single readdir.
    assert_includes readdirs, "vendor"
    refute_includes probes, "vendor/deep_pkg"
  end

  def test_collapsed_load_path_probes_expand_when_directory_created_mid_run
    put("spec/.keep", "")
    put("target/shadow_pkg/one.rb", "SHADOW_ONE = 1\n")
    put("target/shadow_pkg/two.rb", "SHADOW_TWO = 2\n")
    recs = collect(<<~RUBY, id: "spec/example_spec.rb")
      $LOAD_PATH.unshift(File.expand_path("target"))
      $LOAD_PATH.unshift(File.expand_path("spec"))
      require "shadow_pkg/one"
      require "shadow_pkg/two"
      Dir.mkdir(File.expand_path("spec/shadow_pkg"))
      File.write(File.expand_path("spec/shadow_pkg/tmp.txt"), "x")
      File.delete(File.expand_path("spec/shadow_pkg/tmp.txt"))
      Dir.rmdir(File.expand_path("spec/shadow_pkg"))
    RUBY
    assert_empty taints(recs)
    probes = paths(recs, "probe")
    refute_includes probes, "spec/shadow_pkg"
    assert_includes probes, "spec/shadow_pkg/one.rb"
    assert_includes probes, "spec/shadow_pkg/two.rb"
  end

  def test_vendor_bundle_in_repo_fast_path_preserves_gem_verify_strays_and_local_path_gems
    vroot = File.join(@repo, "vendor/bundle/ruby/3.4.0")
    FileUtils.mkdir_p(File.join(vroot, "cache"))
    FileUtils.mkdir_p(File.join(vroot, "gems/vbfake-1.0/lib"))
    FileUtils.mkdir_p(File.join(vroot, "specifications"))
    FileUtils.mkdir_p(File.join(vroot, "gems/strayfake-1.0/lib"))
    File.write(File.join(vroot, "gems/strayfake-1.0/lib/strayfake.rb"), "STRAY = 1\n")
    File.write(File.join(vroot, "gems/strayfake-1.0/data.txt"), "stray\n")

    # Build a real .gem archive for vbfake-1.0 so GemVerify checks its SHA-256.
    src = File.join(@tmp, "vbfake_src")
    FileUtils.mkdir_p(File.join(src, "lib"))
    File.write(File.join(src, "lib/vbfake.rb"), "VBFAKE = 1\n")
    File.write(File.join(src, "vbfake.gemspec"), <<~SPEC)
      Gem::Specification.new do |s|
        s.name = "vbfake"
        s.version = "1.0"
        s.summary = "test"
        s.authors = ["test"]
        s.files = ["lib/vbfake.rb"]
        s.require_paths = ["lib"]
      end
    SPEC
    assert system(RbConfig.ruby, "-S", "gem", "build", "vbfake.gemspec", chdir: src, out: File::NULL, err: File::NULL)
    gem_file = File.join(src, "vbfake-1.0.gem")
    FileUtils.cp(gem_file, File.join(vroot, "cache/vbfake-1.0.gem"))
    File.write(File.join(vroot, "gems/vbfake-1.0/lib/vbfake.rb"), "VBFAKE = 1\n")
    File.write(File.join(vroot, "specifications/vbfake-1.0.gemspec"), <<~SPEC)
      # -*- encoding: utf-8 -*-
      # stub: vbfake 1.0 ruby lib
      Gem::Specification.new do |s|
        s.name = "vbfake"
        s.version = "1.0"
        s.summary = "test"
        s.authors = ["test"]
        s.require_paths = ["lib"]
      end
    SPEC

    put("app/helper.rb", "APP_HELPER = 1\n")
    put("local_gems/my_local/lib/my_local.rb", "MY_LOCAL = 1\n")

    gem_path = ([vroot] + Gem.path).join(File::PATH_SEPARATOR)

    # 1. Clean vendor/bundle gem + normal app file + local path gem in repo.
    clean = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      require "vbfake"
      require_relative "app/helper"
      # Register a path-sourced spec inside the repository (like Bundler path: gem).
      module FakePathSource
        class Path
          attr_reader :expanded_original_path
          def initialize(p) = @expanded_original_path = p
        end
      end
      local_spec = Gem::Specification.new do |s|
        s.name = "my_local"
        s.version = "0.1.0"
        s.full_gem_path = File.expand_path("local_gems/my_local")
        s.require_paths = ["lib"]
      end
      local_spec.define_singleton_method(:source) { FakePathSource::Path.new(File.expand_path("local_gems/my_local")) }
      Gem.loaded_specs["my_local"] = local_spec
      require_relative "local_gems/my_local/lib/my_local"
      raise "bad" unless VBFAKE == 1 && APP_HELPER == 1 && MY_LOCAL == 1
    RUBY
    assert_empty taints(clean)
    exts = clean.select { |r| r["kind"] == "external" }.map { |r| [r["name"], r["version"]] }
    assert_includes exts, ["vbfake", "1.0"]
    refute_includes exts.map(&:first), "my_local"
    mods = paths(clean, "module")
    assert_includes mods, "app/helper.rb"
    assert_includes mods, "local_gems/my_local/lib/my_local.rb"
    refute(mods.any? { |p| p.start_with?("vendor/bundle/") }, mods.inspect)

    # 2. Stray gem load + stray file read + directory check under vendor/bundle MUST taint.
    stray = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      require File.expand_path("vendor/bundle/ruby/3.4.0/gems/strayfake-1.0/lib/strayfake.rb")
      File.read(File.expand_path("vendor/bundle/ruby/3.4.0/gems/strayfake-1.0/data.txt"))
      File.directory?(File.expand_path("vendor/bundle/ruby/3.4.0"))
    RUBY
    t = taints(stray).join("\n")
    assert_includes t, "ruby:gem-outside-bundle:"
    assert_includes t, "ruby:read-outside-bundle:read"
    assert_includes t, "ruby:read-outside-bundle:stat"

    # 3. Hot-patching an installed gem file inside vendor/bundle MUST still taint.
    File.write(File.join(vroot, "gems/vbfake-1.0/lib/vbfake.rb"), "VBFAKE = 999\n")
    patched = collect(<<~RUBY, env: { "GEM_PATH" => gem_path })
      require "vbfake"
      raise "bad" unless VBFAKE == 999
    RUBY
    assert(taints(patched).any? { |x| x.include?("ruby:gem-modified:vbfake-1.0:lib/vbfake.rb") },
           taints(patched).inspect)
  end

  def test_scoped_alias_guard_only_on_hooked_targets
    recs = collect(<<~RUBY)
      class UnhookedSample
        def greet = "hi"
        alias_method :hello, :greet
      end
      raise "bad" unless UnhookedSample.new.hello == "hi"
      raise "guard leaked" if UnhookedSample.singleton_class.ancestors.include?(VciCollector::AliasGuard)
      raise "guard missing" unless ENV.singleton_class.singleton_class.ancestors.include?(VciCollector::AliasGuard)
      # Alias + redefine + restore on a hooked target must not recurse.
      ENV.singleton_class.alias_method(:__vci_test_orig_bracket, :[])
      ENV.define_singleton_method(:[]) { |k| k == "VCI_AG_TEST" ? "stubbed" : __vci_test_orig_bracket(k) }
      begin
        raise "stub" unless ENV["VCI_AG_TEST"] == "stubbed"
        ENV["VCI_AG_REAL"]
      ensure
        ENV.singleton_class.alias_method(:[], :__vci_test_orig_bracket)
        ENV.singleton_class.remove_method(:__vci_test_orig_bracket)
      end
      ENV["VCI_AG_AFTER"]
    RUBY
    assert_empty taints(recs)
    envs = recs.select { |r| r["kind"] == "env" }.map { |r| r["key"] }
    assert_includes envs, "VCI_AG_REAL"
    assert_includes envs, "VCI_AG_AFTER"
  end

  def test_fast_exit_preserves_exit_status_at_exit_hooks_and_unhandled_exceptions
    put("script_exit.rb", <<~RUBY)
      at_exit { $stdout.write("USER_AT_EXIT_FLUSHED\\n") }
      exit 3
    RUBY
    FileUtils.rm_rf(Dir[File.join(@out, "*")])
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "script_exit.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    out, _err, st = Open3.capture3(env, RbConfig.ruby, "script_exit.rb", chdir: @repo)
    assert_equal 3, st.exitstatus
    assert_includes out, "USER_AT_EXIT_FLUSHED"
    recs = File.readlines(Dir[File.join(@out, "*.jsonl")].first).map { |l| JSON.parse(l) }
    assert_equal 3, recs.find { |r| r["kind"] == "result" }["exitStatus"]

    put("script_boom.rb", "raise 'VCI_UNHANDLED_BOOM'\n")
    FileUtils.rm_rf(Dir[File.join(@out, "*")])
    _out2, err2, st2 = Open3.capture3(env.merge("VCI_TEST_ID" => "script_boom.rb"), RbConfig.ruby, "script_boom.rb", chdir: @repo)
    refute st2.success?
    assert_includes err2, "VCI_UNHANDLED_BOOM"
  end

  def test_probe_emits_boot_deps_json
    put("boot_dep_helper.rb", "BOOT_DEP_HELPER_LOADED = true\n")
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "probe",
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "TMPDIR" => @tmpdir,
      "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    out, err, st = Open3.capture3(env, RbConfig.ruby, "-e", "require_relative 'boot_dep_helper'", chdir: @repo)
    assert st.success?, err
    probe_line = out.lines.find { |l| l.start_with?("VCI-PROBE ") }
    deps_line = out.lines.find { |l| l.start_with?("VCI-PROBE-BOOT-DEPS ") }
    assert probe_line, "expected VCI-PROBE line: #{out}"
    assert deps_line, "expected VCI-PROBE-BOOT-DEPS line: #{out}"
    deps = JSON.parse(deps_line.sub(/\AVCI-PROBE-BOOT-DEPS /, ""))
    assert_equal false, deps["hasPathGem"]
    assert_includes deps["loadedFiles"], File.realpath(File.join(@repo, "boot_dep_helper.rb"))
    assert_kind_of Array, deps["gemPaths"]
    assert_kind_of Array, deps["specFiles"]
    assert_kind_of Array, deps["extFiles"]
    assert_kind_of Array, deps["zoneinfoFiles"]
  end

  def test_json_dump_fast_path_matches_general_escaping_and_key_order
    script = <<~RUBY
      require "json"
      cases = [
        { kind: "read", path: "/repo/app/models/widget.rb" },
        { kind: "probe", path: %(/repo/weird "quote" \\\\slash\\n\\t\\r\\x01end) },
        { kind: "module", path: "/repo/bin/bad_\\xff.rb".b },
        { kind: "env", key: "FOO", where: "test.rb:1" },
        { kind: "shared", base: "shared-1.jsonl", sha256: "abc", drop: [0, 2, 5] },
        { kind: "meta", v: 1, ok: true, empty: nil, nested: [{ a: "x\\"y" }] }
      ]
      cases.each do |c|
        dumped = VciCollector::Json.dump(c)
        parsed = JSON.parse(dumped)
        c.each do |k, v|
          want = if v.is_a?(String) && !(v.encoding == Encoding::UTF_8 && v.valid_encoding?)
                   v.encode("UTF-8", invalid: :replace, undef: :replace)
                 else
                   v
                 end
          if want.is_a?(Array)
            raise "array mismatch: \#{parsed[k.to_s].inspect}" unless parsed[k.to_s].size == want.size
          else
            raise "mismatch for \#{k}: \#{parsed[k.to_s].inspect} != \#{want.inspect}" unless parsed[k.to_s] == want
          end
        end
      end
      fast = VciCollector::Json.dump({ kind: "read", path: "/a/b" })
      raise "bad fast path: \#{fast}" unless fast == '{"kind":"read","path":"/a/b"}'
      puts "JSON_OK"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "json_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    out, err, st = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert st.success?, err
    assert_includes out, "JSON_OK"
  end

  def test_lookup_indexed_load_path_dot_dirs_dotfiles_and_cache_invalidation
    put(".hidden/lib/dot_hit.rb", "DOT_HIT = true\n")
    put("lib/in_repo.rb", "IN_REPO = true\n")
    put("lib/sub/.rb", "DOT_RB_FEATURE = true\n")
    ext_dir = File.join(@tmpdir, "ext_lp")
    FileUtils.mkdir_p(ext_dir)
    File.write(File.join(ext_dir, "ext_first.rb"), "EXT_FIRST = true\n")
    recs = collect(<<~RUBY)
      $LOAD_PATH.unshift(File.expand_path("lib", #{@repo.inspect}))
      $LOAD_PATH.unshift(File.expand_path(".hidden/lib", #{@repo.inspect}))
      $LOAD_PATH.unshift(#{ext_dir.inspect})
      # 1. Hit in external entry ahead of repo entries: no repo probes for ext_first.
      require "ext_first"
      # 2. Hit in repo dot-directory (.hidden/lib): must NOT misclassify as relative /./.
      require "dot_hit"
      # 3. Dotfile feature named "sub/.rb": must resolve cleanly via lookup without false probes.
      require "sub/.rb"
      # 4. Missing subdir collapsed probe, then create the file under repo -> must invalidate!
      $LOAD_PATH.unshift(File.expand_path("lib", #{@repo.inspect}))
      begin
        require "fresh_sub/a"
      rescue LoadError
      end
      Dir.mkdir(File.join(#{@repo.inspect}, "lib/fresh_sub"))
      File.write(File.join(#{@repo.inspect}, "lib/fresh_sub/b.rb"), "FRESH_B = true\\n")
      require "fresh_sub/b"
    RUBY
    assert_empty taints(recs)
    mods = paths(recs, "module")
    probes = paths(recs, "probe")
    assert_includes mods, ".hidden/lib/dot_hit.rb"
    assert_includes mods, "lib/sub/.rb"
    assert_includes mods, "lib/fresh_sub/b.rb"
    refute probes.any? { |p| p.end_with?("ext_first.rb") }, "external hit ahead of repo must not probe repo: #{probes}"
    # After creating lib/fresh_sub, collapsed probe for lib/fresh_sub must have expanded to lib/fresh_sub/a.rb.
    assert_includes probes, "lib/fresh_sub/a.rb"
  end

  def test_gems_extension_dir_and_cache_file_safe_under_minitest_mock
    script = <<~RUBY
      require "minitest/mock"
      fake_stub = Struct.new(:extension_dir, :base_dir, :full_name).new("/ext/foo-1.0", "/gems", "foo-1.0")
      # Plain Object/Gem::Specification gets Object#stub from minitest/mock (arity 2+):
      # extension_dir_of and cache_file_of must never call Object#stub on non-Bundler::StubSpecification.
      plain = Struct.new(:extension_dir, :cache_file).new("/plain/ext", "/plain/cache/p-1.0.gem")
      raise "plain ext" unless VciCollector::Gems.extension_dir_of(plain) == "/plain/ext"
      raise "plain cache" unless VciCollector::Gems.cache_file_of(plain) == "/plain/cache/p-1.0.gem"
      # Bundler::StubSpecification uses s.stub without calling s.extension_dir / s.cache_file.
      module ::Bundler; end unless defined?(::Bundler)
      unless defined?(::Bundler::StubSpecification)
        class ::Bundler::StubSpecification
          attr_reader :stub
          def initialize(st) = @stub = st
          def extension_dir = raise("should not hydrate extension_dir")
          def cache_file = raise("should not hydrate cache_file")
        end
      end
      bs = ::Bundler::StubSpecification.allocate
      bs.instance_variable_set(:@stub, fake_stub)
      raise "stub ext" unless VciCollector::Gems.extension_dir_of(bs) == "/ext/foo-1.0"
      raise "stub cache" unless VciCollector::Gems.cache_file_of(bs) == "/gems/cache/foo-1.0.gem"
      puts "STUB_OK"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "stub_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    out, err, st = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert st.success?, err
    assert_includes out, "STUB_OK"
  end

  def test_batch_pipelined_preserves_order_nonzero_exit_and_crash_handling
    put("test/test_helper.rb", "require 'minitest'\n")
    put("test/a_test.rb", "require 'test_helper'\nclass ATest < Minitest::Test; def test_ok; assert true; end; end\n")
    put("test/b_test.rb", "require 'test_helper'\nclass BTest < Minitest::Test; def test_fail; assert false, 'boom'; end; end\n")
    put("test/c_test.rb", "require 'test_helper'\nclass CTest < Minitest::Test; def test_ok; assert true; end; end\n")
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "1" })
    refute_equal 0, out[:code], "batch must propagate non-zero exit from test/b_test.rb: #{out[:said]}"
    file_rows = out[:status].select { |l| l.key?("id") }
    assert_equal ids, file_rows.map { |l| l["id"] }, out[:said]
    assert_equal [0, 1, 0], file_rows.map { |l| l["exit"] }, out[:said]
    assert_equal({ "done" => true }, out[:status].last)
  end

  def test_lazy_sections_skip_cold_modules_at_boot_and_preserve_line_numbers
    script = <<~RUBY
      # On a non-batch collect run, cold lazy sections must not be loaded at boot.
      %i[profile iseq_cache batch_core batch_slots native openssl_hooks db minitest rspec fast_bundle output_core gem_verify probe].each do |sec|
        raise "section \#{sec} loaded eagerly" if VciCollector::Lazy.loaded?(sec)
      end
      # Json lives in the eager head so Batch.status never loads :output_core.
      raise "json failed" unless VciCollector::Json.dump({ a: 1 }) == '{"a":1}'
      raise "output_core loaded by Json.dump" if VciCollector::Lazy.loaded?(:output_core)
      # Calling into lazy sections on demand loads them cleanly and preserves __FILE__ + line numbers.
      VciCollector::Output.lines_of([], [], {}, {}, {}, {}, [], {}, {}, {}, {}, {}, {}, nil) rescue nil
      raise "output_core not loaded" unless VciCollector::Lazy.loaded?(:output_core)
      raise "probe loaded unnecessarily" if VciCollector::Lazy.loaded?(:probe)
      raise "probe ruby_version failed" if VciCollector::Probe.ruby_version.empty?
      raise "probe still should not load :probe for version helper" if VciCollector::Lazy.loaded?(:probe)
      meth = VciCollector::Output.method(:lines_of)
      file, line = meth.source_location
      end_line = File.read(file).lines.index("__END__\n") + 1
      raise "bad file \#{file}" unless file == #{COLLECTOR.inspect}
      raise "bad line \#{line} <= __END__ \#{end_line}" unless line > end_line
      puts "LAZY_OK"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "lazy_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    out, err, st = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert st.success?, err
    assert_includes out, "LAZY_OK"
  end

  def test_batch_signals_tests_done_before_output_teardown_and_pipelines_with_boot_probe
    put("test/test_helper.rb", "require 'minitest'\n")
    put("test/a_test.rb", "require 'test_helper'\nclass ATest < Minitest::Test; def test_ok; assert true; end; end\n")
    put("test/b_test.rb", "require 'test_helper'\nclass BTest < Minitest::Test; def test_ok; assert true; end; end\n")
    boot_probe = File.join(@tmp, "boot-probe.txt")
    File.write(boot_probe, "already-written\n")
    ids = %w[test/a_test.rb test/b_test.rb]
    out = batch(ids, env: { "VCI_RAILS_SLOTS" => "1", "VCI_BOOT_PROBE_FILE" => boot_probe })
    file_rows = out[:status].select { |l| l.key?("id") }
    assert_equal ids, file_rows.map { |l| l["id"] }, out[:said]
    assert_equal [0, 0], file_rows.map { |l| l["exit"] }, out[:said]

    # Verify Output.write! fires Batch.signal_tests_done! before Lazy.load!(:output_core)
    # and disables GC before loading :output_core, restoring GC afterwards.
    script = <<~RUBY
      r, w = IO.pipe
      VciCollector::Batch.instance_variable_set(:@tests_done_w, w)
      VciCollector::Batch.define_singleton_method(:on?) { true }
      VciCollector::Batch.define_singleton_method(:disconnect) { nil }
      gc_disabled_at_load = nil
      orig_load = VciCollector::Lazy.method(:load!)
      VciCollector::Lazy.define_singleton_method(:load!) do |sec|
        if sec == :output_core
          # GC.disable returns true when GC was already disabled.
          gc_disabled_at_load = ::GC.disable
        end
        orig_load.call(sec)
      end
      VciCollector::Batch.define_singleton_method(:signal_tests_done!) do
        raise "output_core loaded before signal_tests_done!" if VciCollector::Lazy.loaded?(:output_core)
        @tests_done_w.write("D")
        @tests_done_w.close
        @tests_done_w = nil
      end
      VciCollector::Output.write!(0)
      raise "expected D signal" unless r.read(1) == "D"
      raise "expected GC disabled before loading :output_core" unless gc_disabled_at_load == true
      raise "expected GC re-enabled after Output.write!" if ::GC.disable == true
      ::GC.enable
      r.close
      puts "SIGNAL_BEFORE_TEARDOWN_OK"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "signal_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    sout, serr, st = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert st.success?, serr
    assert_includes sout, "SIGNAL_BEFORE_TEARDOWN_OK"
  end

  def test_fast_bundle_capture_replay_hydrate_and_tamper_fallback
    require "bundler/version"
    gem_home = Dir.mktmpdir("vci-fb-gems-")
    cache_dir = Dir.mktmpdir("vci-fb-cache-")
    FileUtils.mkdir_p(File.join(gem_home, "cache"))
    FileUtils.mkdir_p(File.join(gem_home, "gems"))
    FileUtils.mkdir_p(File.join(gem_home, "specifications"))

    src = File.join(gem_home, "src-vci_fb_demo")
    FileUtils.mkdir_p(File.join(src, "lib"))
    File.write(File.join(src, "lib", "vci_fb_demo.rb"), "VCI_FB_DEMO = :loaded\n")
    File.write(File.join(src, "vci_fb_demo.gemspec"), <<~RUBY)
      Gem::Specification.new do |s|
        s.name = "vci_fb_demo"
        s.version = "1.0.0"
        s.summary = "test"
        s.authors = ["vci"]
        s.files = ["lib/vci_fb_demo.rb"]
      end
    RUBY
    gem_env = { "GEM_HOME" => gem_home, "GEM_PATH" => gem_home, "BUNDLE_GEMFILE" => nil, "RUBYOPT" => nil }
    _, err_b, st_b = Open3.capture3(
      gem_env,
      RbConfig.ruby, "-S", "gem", "build", "vci_fb_demo.gemspec", chdir: src
    )
    assert st_b.success?, err_b
    _, err_i, st_i = Open3.capture3(
      gem_env,
      RbConfig.ruby, "-S", "gem", "install", "--local", "--no-document",
      "--install-dir", gem_home, File.join(src, "vci_fb_demo-1.0.0.gem")
    )
    assert st_i.success?, err_i

    put("Gemfile", "source 'https://rubygems.org'\ngem 'vci_fb_demo', '1.0.0'\n")
    put("Gemfile.lock", <<~LOCK)
      GEM
        remote: https://rubygems.org/
        specs:
          vci_fb_demo (1.0.0)

      PLATFORMS
        ruby

      DEPENDENCIES
        vci_fb_demo (= 1.0.0)

      BUNDLED WITH
         #{Bundler::VERSION}
    LOCK

    cache_file = File.join(cache_dir, "fast-bundle.bin")
    base_env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo,
      "VCI_TEST_ID" => "fb_test.rb", "TMPDIR" => @tmpdir,
      "GEM_HOME" => gem_home, "GEM_PATH" => gem_home,
      "BUNDLE_GEMFILE" => File.join(@repo, "Gemfile"), "RUBYLIB" => nil
    }

    # 1. Capture run writes SHA-256 enveloped snapshot at exit via flush_pending_write!.
    out1, err1, st1 = Open3.capture3(
      base_env.merge("VCI_FAST_BUNDLE_WRITE" => cache_file),
      RbConfig.ruby, "-e", 'require "bundler/setup"; puts "CAP:#{VciCollector::FastBundle.active?}"',
      chdir: @repo
    )
    assert st1.success?, err1
    assert_includes out1, "CAP:false"
    assert File.file?(cache_file), "expected FastBundle snapshot at #{cache_file}"
    raw = File.binread(cache_file)
    assert raw.start_with?("VCI-FAST-BUNDLE-V2\n")
    hdr_sha = raw.byteslice(19, 64)
    body = raw.byteslice(84, raw.bytesize - 84)
    assert_equal Digest::SHA256.hexdigest(body), hdr_sha

    # 2. Replay run activates FastBundle, runs Bundler.require, and hydrates real Bundler on unshimmed call.
    replay_code = <<~RUBY
      require "bundler/setup"
      raise "expected FastBundle.active?" unless VciCollector::FastBundle.active?
      Bundler.require(:default)
      raise "expected VCI_FB_DEMO == :loaded" unless defined?(VCI_FB_DEMO) && VCI_FB_DEMO == :loaded
      raise "Bundler.settings failed to hydrate" unless Bundler.settings.respond_to?(:[])
      puts "REPLAY_OK"
    RUBY
    out2, err2, st2 = Open3.capture3(
      base_env.merge("VCI_FAST_BUNDLE" => cache_file),
      RbConfig.ruby, "-e", replay_code,
      chdir: @repo
    )
    assert st2.success?, err2
    assert_includes out2, "REPLAY_OK"

    # 2b. Relocatable cross-clone replay: copy project + in-repo vendor gems to a brand-new clone path.
    clone2 = File.realpath(Dir.mktmpdir("vci-fb-clone2-"))
    clone2_out = File.realpath(Dir.mktmpdir("vci-fb-clone2-out-"))
    clone2_gem = File.join(clone2, "vendor", "bundle")
    FileUtils.cp_r(File.join(@repo, "Gemfile"), File.join(clone2, "Gemfile"))
    FileUtils.cp_r(File.join(@repo, "Gemfile.lock"), File.join(clone2, "Gemfile.lock"))
    FileUtils.mkdir_p(File.dirname(clone2_gem))
    FileUtils.cp_r(gem_home, clone2_gem)
    # Capture inside @repo with an in-repo vendor/bundle so paths are project-relative.
    repo_gem = File.join(@repo, "vendor", "bundle")
    FileUtils.mkdir_p(File.dirname(repo_gem))
    FileUtils.cp_r(gem_home, repo_gem)
    rel_cache = File.join(cache_dir, "fast-bundle-rel.bin")
    rel_env1 = base_env.merge("GEM_HOME" => repo_gem, "GEM_PATH" => repo_gem, "VCI_FAST_BUNDLE_WRITE" => rel_cache)
    _, err_r1, st_r1 = Open3.capture3(rel_env1, RbConfig.ruby, "-e", 'require "bundler/setup"', chdir: @repo)
    assert st_r1.success?, err_r1
    assert File.file?(rel_cache)

    rel_replay = <<~RUBY
      require "bundler/setup"
      raise "expected FastBundle.active?" unless VciCollector::FastBundle.active?
      raise "wrong Bundler.root: \#{Bundler.root}" unless Bundler.root.to_s == #{clone2.inspect}
      raise "wrong default_gemfile: \#{Bundler.default_gemfile}" unless Bundler.default_gemfile.to_s == #{File.join(clone2, "Gemfile").inspect}
      raise "wrong RUBYOPT: \#{ENV["RUBYOPT"]}" unless ENV["RUBYOPT"].include?(#{COLLECTOR.inspect})
      raise "LOAD_PATH leaked clone1" if $LOAD_PATH.any? { |p| p.include?(#{@repo.inspect}) }
      raise "LOAD_PATH missing clone2 gem" unless $LOAD_PATH.any? { |p| p.start_with?(#{clone2_gem.inspect}) }
      Bundler.require(:default)
      raise "expected VCI_FB_DEMO == :loaded" unless defined?(VCI_FB_DEMO) && VCI_FB_DEMO == :loaded
      puts "CROSS_CLONE_REPLAY_OK"
    RUBY
    rel_env2 = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => clone2_out,
      "VCI_ROOT" => clone2, "VCI_REPO" => clone2,
      "VCI_TEST_ID" => "fb_test.rb", "TMPDIR" => @tmpdir,
      "GEM_HOME" => clone2_gem, "GEM_PATH" => clone2_gem,
      "BUNDLE_GEMFILE" => File.join(clone2, "Gemfile"), "RUBYLIB" => nil,
      "VCI_FAST_BUNDLE" => rel_cache
    }
    out_r2, err_r2, st_r2 = Open3.capture3(rel_env2, RbConfig.ruby, "-e", rel_replay, chdir: clone2)
    assert st_r2.success?, err_r2
    assert_includes out_r2, "CROSS_CLONE_REPLAY_OK"

    # 3. Corrupted FastBundle file fails closed and falls back cleanly to real bundler/setup.
    File.binwrite(cache_file, "VCI-FAST-BUNDLE-V2\n#{"0" * 64}\nnot-valid-marshal")
    out3, err3, st3 = Open3.capture3(
      base_env.merge("VCI_FAST_BUNDLE" => cache_file),
      RbConfig.ruby, "-e", 'require "bundler/setup"; puts "FALLBACK:#{VciCollector::FastBundle.active?}"',
      chdir: @repo
    )
    assert st3.success?, err3
    assert_includes out3, "FALLBACK:false"
  ensure
    FileUtils.rm_rf(clone2) if defined?(clone2) && clone2
    FileUtils.rm_rf(clone2_out) if defined?(clone2_out) && clone2_out
    FileUtils.rm_rf(gem_home) if gem_home
    FileUtils.rm_rf(cache_dir) if cache_dir
  end

  def test_gem_verify_bundle_cache_hits_invalidates_and_fails_closed_on_tamper
    verify_dir = Dir.mktmpdir("vci-bvfy-cache-")
    gem_home = Dir.mktmpdir("vci-bvfy-gems-")
    FileUtils.mkdir_p(File.join(gem_home, "cache"))
    FileUtils.mkdir_p(File.join(gem_home, "gems"))
    FileUtils.mkdir_p(File.join(gem_home, "specifications"))

    build_gem = lambda do |name, ver, content|
      src = File.join(gem_home, "src-#{name}")
      FileUtils.mkdir_p(File.join(src, "lib"))
      File.write(File.join(src, "lib", "#{name}.rb"), content)
      spec_rb = <<~RUBY
        Gem::Specification.new do |s|
          s.name = #{name.inspect}
          s.version = #{ver.inspect}
          s.summary = "test"
          s.authors = ["vci"]
          s.files = ["lib/#{name}.rb"]
        end
      RUBY
      File.write(File.join(src, "#{name}.gemspec"), spec_rb)
      gem_env = { "GEM_HOME" => gem_home, "GEM_PATH" => gem_home, "BUNDLE_GEMFILE" => nil, "RUBYOPT" => nil }
      _, err, st = Open3.capture3(
        gem_env,
        RbConfig.ruby, "-S", "gem", "build", "#{name}.gemspec", chdir: src
      )
      raise "gem build failed: #{err}" unless st.success?
      gem_file = File.join(src, "#{name}-#{ver}.gem")
      _, err2, st2 = Open3.capture3(
        gem_env,
        RbConfig.ruby, "-S", "gem", "install", "--local", "--no-document", "--install-dir", gem_home, gem_file
      )
      raise "gem install failed: #{err2}" unless st2.success?
      Digest::SHA256.file(File.join(gem_home, "cache", "#{name}-#{ver}.gem")).hexdigest
    end

    sha_a = build_gem.call("vci_alpha", "1.0.0", "VCI_ALPHA = 1\n")
    sha_b = build_gem.call("vci_beta", "1.0.0", "VCI_BETA = 2\n")
    put("Gemfile", "source 'https://rubygems.org'\ngem 'vci_alpha', '1.0.0'\ngem 'vci_beta', '1.0.0'\n")
    put("Gemfile.lock", <<~LOCK)
      GEM
        remote: https://rubygems.org/
        specs:
          vci_alpha (1.0.0)
          vci_beta (1.0.0)

      PLATFORMS
        ruby

      DEPENDENCIES
        vci_alpha (= 1.0.0)
        vci_beta (= 1.0.0)

      CHECKSUMS
        vci_alpha (1.0.0) sha256=#{sha_a}
        vci_beta (1.0.0) sha256=#{sha_b}
    LOCK

    # Age installed files + cache archives past the racy-clean window so .bvfy can cache them.
    old_t = Time.now - 10
    Dir.glob(File.join(gem_home, "**", "*")).each do |p|
      File.utime(old_t, old_t, p) if File.file?(p)
    end

    check_script = <<~RUBY
      $LOAD_PATH.unshift(File.join(#{gem_home.inspect}, "gems/vci_alpha-1.0.0/lib"))
      $LOAD_PATH.unshift(File.join(#{gem_home.inspect}, "gems/vci_beta-1.0.0/lib"))
      specs = [
        Gem::Specification.load(File.join(#{gem_home.inspect}, "specifications/vci_alpha-1.0.0.gemspec")),
        Gem::Specification.load(File.join(#{gem_home.inspect}, "specifications/vci_beta-1.0.0.gemspec"))
      ]
      files_by_gem = {
        "vci_alpha-1.0.0" => [File.join(#{gem_home.inspect}, "gems/vci_alpha-1.0.0/lib/vci_alpha.rb")],
        "vci_beta-1.0.0" => [File.join(#{gem_home.inspect}, "gems/vci_beta-1.0.0/lib/vci_beta.rb")]
      }
      module ::Bundler
        def self.default_lockfile; File.join(#{@repo.inspect}, "Gemfile.lock"); end
      end unless defined?(::Bundler) && ::Bundler.respond_to?(:default_lockfile)
      taints = VciCollector::GemVerify.check(specs, files_by_gem)
      puts "TAINTS:\#{taints.inspect}"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "bvfy_test.rb",
      "VCI_RAILS_GEM_VERIFY_CACHE_DIR" => verify_dir, "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }

    # 1. Cold run populates bundle-*.bvfy.
    o1, e1, s1 = Open3.capture3(env, RbConfig.ruby, "-e", check_script, chdir: @repo)
    assert s1.success?, e1
    assert_includes o1, "TAINTS:[]"
    bvfy_files = Dir.glob(File.join(verify_dir, "bundle-*.bvfy"))
    assert_equal 1, bvfy_files.size, "expected 1 bundle .bvfy file, got #{bvfy_files}"

    # 2. Warm run hits bundle-*.bvfy cleanly.
    o2, e2, s2 = Open3.capture3(env, RbConfig.ruby, "-e", check_script, chdir: @repo)
    assert s2.success?, e2
    assert_includes o2, "TAINTS:[]"

    # 3. Tampered .bvfy fails closed to full verification (still clean for untampered gems).
    File.binwrite(bvfy_files.first, "VCI-BVFY-CORRUPT\n")
    o3, e3, s3 = Open3.capture3(env, RbConfig.ruby, "-e", check_script, chdir: @repo)
    assert s3.success?, e3
    assert_includes o3, "TAINTS:[]"

    # 4. Modifying an installed gem file invalidates .bvfy and produces a mismatch taint.
    alpha_rb = File.join(gem_home, "gems/vci_alpha-1.0.0/lib/vci_alpha.rb")
    File.write(alpha_rb, "VCI_ALPHA = 999 # tampered!\n")
    o4, e4, s4 = Open3.capture3(env, RbConfig.ruby, "-e", check_script, chdir: @repo)
    assert s4.success?, e4
    refute_includes o4, "TAINTS:[]"
    assert_includes o4, "vci_alpha"
  ensure
    FileUtils.rm_rf(verify_dir) if verify_dir
    FileUtils.rm_rf(gem_home) if gem_home
  end

  def test_gem_verify_bundle_cache_v2_is_portable_across_clones_and_preverifies_children
    verify_dir = Dir.mktmpdir("vci-bvfy-portable-")
    clone1 = File.realpath(Dir.mktmpdir("vci-bvfy-c1-"))
    clone2 = File.realpath(Dir.mktmpdir("vci-bvfy-c2-"))
    out1 = File.realpath(Dir.mktmpdir("vci-bvfy-out1-"))
    out2 = File.realpath(Dir.mktmpdir("vci-bvfy-out2-"))

    gem_home1 = File.join(clone1, "vendor", "bundle")
    FileUtils.mkdir_p(File.join(gem_home1, "cache"))
    FileUtils.mkdir_p(File.join(gem_home1, "gems"))
    FileUtils.mkdir_p(File.join(gem_home1, "specifications"))

    build_gem = lambda do |name, ver, content|
      src = File.join(clone1, "src-#{name}")
      FileUtils.mkdir_p(File.join(src, "lib"))
      File.write(File.join(src, "lib", "#{name}.rb"), content)
      File.write(File.join(src, "lib", "#{name}_extra.rb"), "#{name.upcase}_EXTRA = true\n")
      spec_rb = <<~RUBY
        Gem::Specification.new do |s|
          s.name = #{name.inspect}
          s.version = #{ver.inspect}
          s.summary = "test"
          s.authors = ["vci"]
          s.files = ["lib/#{name}.rb", "lib/#{name}_extra.rb"]
        end
      RUBY
      File.write(File.join(src, "#{name}.gemspec"), spec_rb)
      gem_env = { "GEM_HOME" => gem_home1, "GEM_PATH" => gem_home1, "BUNDLE_GEMFILE" => nil, "RUBYOPT" => nil }
      _, err, st = Open3.capture3(gem_env, RbConfig.ruby, "-S", "gem", "build", "#{name}.gemspec", chdir: src)
      raise "gem build failed: #{err}" unless st.success?
      _, err2, st2 = Open3.capture3(
        gem_env, RbConfig.ruby, "-S", "gem", "install", "--local", "--no-document",
        "--install-dir", gem_home1, File.join(src, "#{name}-#{ver}.gem")
      )
      raise "gem install failed: #{err2}" unless st2.success?
      FileUtils.rm_rf(src)
      Digest::SHA256.file(File.join(gem_home1, "cache", "#{name}-#{ver}.gem")).hexdigest
    end

    sha_a = build_gem.call("vci_pa", "1.0.0", "VCI_PA = 1\n")
    sha_b = build_gem.call("vci_pb", "1.0.0", "VCI_PB = 2\n")
    lock_content = <<~LOCK
      GEM
        remote: https://rubygems.org/
        specs:
          vci_pa (1.0.0)
          vci_pb (1.0.0)

      PLATFORMS
        ruby

      DEPENDENCIES
        vci_pa (= 1.0.0)
        vci_pb (= 1.0.0)

      CHECKSUMS
        vci_pa (1.0.0) sha256=#{sha_a}
        vci_pb (1.0.0) sha256=#{sha_b}
    LOCK
    File.write(File.join(clone1, "Gemfile"), "source 'https://rubygems.org'\ngem 'vci_pa', '1.0.0'\ngem 'vci_pb', '1.0.0'\n")
    File.write(File.join(clone1, "Gemfile.lock"), lock_content)

    # Copy clone1 -> clone2 (fresh inodes + fresh mtimes + different absolute path).
    FileUtils.cp_r(File.join(clone1, "."), clone2)
    old_t = Time.now - 10
    [clone1, clone2].each do |dir|
      Dir.glob(File.join(dir, "vendor", "**", "*")).each { |p| File.utime(old_t, old_t, p) if File.file?(p) }
    end

    make_script = lambda do |repo_dir, check_preverified: false|
      gh = File.join(repo_dir, "vendor", "bundle")
      <<~RUBY
        $LOAD_PATH.unshift(File.join(#{gh.inspect}, "gems/vci_pa-1.0.0/lib"))
        $LOAD_PATH.unshift(File.join(#{gh.inspect}, "gems/vci_pb-1.0.0/lib"))
        specs = [
          Gem::Specification.load(File.join(#{gh.inspect}, "specifications/vci_pa-1.0.0.gemspec")),
          Gem::Specification.load(File.join(#{gh.inspect}, "specifications/vci_pb-1.0.0.gemspec"))
        ]
        files_by_gem = {
          "vci_pa-1.0.0" => [
            File.join(#{gh.inspect}, "gems/vci_pa-1.0.0/lib/vci_pa.rb"),
            File.join(#{gh.inspect}, "gems/vci_pa-1.0.0/lib/vci_pa_extra.rb")
          ],
          "vci_pb-1.0.0" => [File.join(#{gh.inspect}, "gems/vci_pb-1.0.0/lib/vci_pb.rb")]
        }
        module ::Bundler
          def self.default_lockfile; File.join(#{repo_dir.inspect}, "Gemfile.lock"); end
        end unless defined?(::Bundler) && ::Bundler.respond_to?(:default_lockfile)
        if #{check_preverified}
          # Simulate a forked child inheriting parent's preverified map without loading :gem_verify.
          pv = Marshal.load(File.binread(ENV["VCI_TEST_PV_PATH"]))
          VciCollector::GemVerify.learn({ gems: { "vci_pa-1.0.0" => [], "vci_pb-1.0.0" => [] }, files: {} })
          VciCollector::GemVerify.learn_preverified(pv)
          taints = VciCollector::GemVerify.check(specs, files_by_gem)
          puts "LAZY_LOADED:\#{VciCollector::Lazy.loaded?(:gem_verify)}"
          puts "TAINTS:\#{taints.inspect}"
        else
          taints = VciCollector::GemVerify.check(specs, files_by_gem)
          if ENV["VCI_TEST_PV_PATH"]
            File.binwrite(ENV["VCI_TEST_PV_PATH"], Marshal.dump(VciCollector::GemVerify.preverified_for_children))
          end
          puts "IDX_USED:\#{(VciCollector::GemVerify.instance_variable_get(:@indexes) || {}).size}"
          puts "TAINTS:\#{taints.inspect}"
        end
      RUBY
    end

    env_for = lambda do |repo_dir, out_dir, extra = {}|
      {
        "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
        "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "bvfy_port.rb",
        "VCI_RAILS_GEM_VERIFY_CACHE_DIR" => verify_dir, "TMPDIR" => @tmpdir,
        "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil, "GEM_HOME" => File.join(repo_dir, "vendor", "bundle"),
        "GEM_PATH" => File.join(repo_dir, "vendor", "bundle")
      }.merge(extra)
    end

    # 1. Cold run in clone1 writes portable bundle-*.bvfy V2 (and no per-gem .vfy when >= 2 gems).
    o1, e1, s1 = Open3.capture3(env_for.call(clone1, out1), RbConfig.ruby, "-e", make_script.call(clone1), chdir: clone1)
    assert s1.success?, e1
    assert_includes o1, "TAINTS:[]"
    bvfy = Dir.glob(File.join(verify_dir, "bundle-*.bvfy"))
    assert_equal 1, bvfy.size
    assert File.binread(bvfy.first).start_with?("VCI-GEM-BUNDLE-VERIFY-V2\n")
    assert_empty Dir.glob(File.join(verify_dir, "*.vfy")), "expected bundle verify to skip redundant per-gem .vfy writes"

    # 2. Fresh clone2 shares verify_dir: hits portable .bvfy V2 without loading any .idx files!
    pv_path = File.join(verify_dir, "pv.bin")
    o2, e2, s2 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_PV_PATH" => pv_path),
      RbConfig.ruby, "-e", make_script.call(clone2), chdir: clone2
    )
    assert s2.success?, e2
    assert_includes o2, "TAINTS:[]"
    assert_includes o2, "IDX_USED:0", "expected cross-clone .bvfy V2 hit to avoid .idx reads, got: #{o2}"

    # 3. Forked child using preverified fast-path verifies clean files WITHOUT lazy-loading :gem_verify.
    o3, e3, s3 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_PV_PATH" => pv_path),
      RbConfig.ruby, "-e", make_script.call(clone2, check_preverified: true), chdir: clone2
    )
    assert s3.success?, e3
    assert_includes o3, "LAZY_LOADED:false"
    assert_includes o3, "TAINTS:[]"

    # 4. Tampering a gem file in clone2 forces child out of preverified fast-path into full :gem_verify and fails closed.
    File.write(File.join(clone2, "vendor/bundle/gems/vci_pa-1.0.0/lib/vci_pa_extra.rb"), "TAMPERED = true\n")
    o4, e4, s4 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_PV_PATH" => pv_path),
      RbConfig.ruby, "-e", make_script.call(clone2, check_preverified: true), chdir: clone2
    )
    assert s4.success?, e4
    assert_includes o4, "LAZY_LOADED:true"
    refute_includes o4, "TAINTS:[]"
    assert_includes o4, "vci_pa"
  ensure
    [verify_dir, clone1, clone2, out1, out2].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_batch_multi_slot_share_async_matches_single_slot_and_aborts_on_boot_probe_mismatch
    put("test/test_helper.rb", <<~RUBY)
      require "minitest/autorun"
      module ::ActiveSupport
        class TestCase
          @@after = []
          def self.parallelize_setup(&b); @@after << b; end
          def self.after_fork_hooks; @@after; end
          def self.parallel_worker_id=(_); end
        end
      end
      ActiveSupport::TestCase.parallelize_setup { |_i| File.exist?("config/slot_flag") }
    RUBY
    put("test/data/a.txt", "a")
    put("test/data/b.txt", "b")
    put("test/data/c.txt", "c")
    put("test/data/d.txt", "d")
    %w[a b c d].each do |n|
      put("test/#{n}_test.rb", <<~RUBY)
        require "test_helper"
        class MultiSlot#{n.upcase}Test < Minitest::Test
          def test_#{n}
            assert_equal #{n.inspect}, File.read("test/data/#{n}.txt")
          end
        end
      RUBY
    end
    ids = %w[test/a_test.rb test/b_test.rb test/c_test.rb test/d_test.rb]
    norm = ->(recs) { recs.reject { |r| %w[meta result].include?(r["kind"]) }.map(&:to_s).sort }

    one_slot = batch(ids, script: RAILS_LIKE_SCRIPT, env: { "VCI_RAILS_SLOTS" => "1" })
    two_slots = batch(ids, script: RAILS_LIKE_SCRIPT, env: { "VCI_RAILS_SLOTS" => "2" })
    ids.each do |id|
      assert_equal "passed", two_slots[id].last["state"], id
      assert_equal norm.call(one_slot[id]), norm.call(two_slots[id]), "parity mismatch for #{id}"
    end
    assert_equal({ "done" => true }, two_slots[:status].last)

    # Boot-probe mismatch in multi-slot mode aborts before any slot runs a test file.
    marker = File.join(@tmp, "slot-ran-marker")
    put("test/test_helper.rb", <<~RUBY)
      require "minitest/autorun"
      module ::ActiveSupport
        class TestCase
          @@after = []
          def self.parallelize_setup(&b); @@after << b; end
          def self.after_fork_hooks; @@after; end
          def self.parallel_worker_id=(_); end
        end
      end
      ActiveSupport::TestCase.parallelize_setup { |_i| File.exist?("config/slot_flag") }
      VciCollector::Probe.capture_boot!
    RUBY
    put("test/a_test.rb", <<~RUBY)
      require "test_helper"
      class MultiSlotAbortTest < Minitest::Test
        def test_a
          File.write(#{marker.inspect}, "ran")
          assert true
        end
      end
    RUBY
    bp = File.join(@tmp, "multi-boot-probe.txt")
    lp = File.join(@tmp, "multi-light-probe.txt")
    File.write(lp, "ruby\t0.0.0-mismatch\n")
    list = File.join(@tmp, "multi-batch-files.txt")
    File.write(list, ids.join("\n"))
    put("loader/rails/test_unit/runner.rb",
        "module FakeRunner\n  def self.load_tests(files) = files.each { |f| require File.expand_path(f) }\nend\n")
    put("script.rb", <<~RUBY)
      require "minitest/autorun"
      $LOAD_PATH << "test"
      require_relative "loader/rails/test_unit/runner"
      FakeRunner.load_tests(ARGV.grep(/_test\\.rb\\z/))
    RUBY
    abort_env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => @out,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_RAILS_BATCH" => list,
      "VCI_RAILS_SLOTS" => "2", "VCI_BOOT_PROBE_FILE" => bp, "VCI_LIGHT_PROBE_FILE" => lp,
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    _, err, st = Open3.capture3(abort_env, RbConfig.ruby, "script.rb", *ids, "--seed", "0", chdir: @repo)
    refute st.success?, "expected non-zero exit on multi-slot boot probe mismatch; stderr=#{err}"
    assert File.file?(bp), "boot probe file should have been written before aborting"
    refute File.exist?(marker), "no slot test file may execute when boot probe fails"
  end

  def test_cross_clone_bvfy_seeds_non_boot_gems_and_fails_closed_on_post_fork_tamper
    require "rubygems/package"
    verify_dir = Dir.mktmpdir("vci-bvfy-nb-cache-")
    clone1 = Dir.mktmpdir("vci-bvfy-nb-c1-")
    clone2 = Dir.mktmpdir("vci-bvfy-nb-c2-")
    out1 = Dir.mktmpdir("vci-bvfy-nb-o1-")
    out2 = Dir.mktmpdir("vci-bvfy-nb-o2-")
    list_file = File.join(verify_dir, "batch-list.txt")
    File.write(list_file, "test/a_test.rb\ntest/b_test.rb\n")

    old_t = Time.now - 10
    setup_clone = lambda do |repo_dir|
      vb = File.join(repo_dir, "vendor", "bundle")
      FileUtils.mkdir_p(File.join(vb, "cache"))
      FileUtils.mkdir_p(File.join(vb, "specifications"))
      checksums = {}
      [%w[vci_boot vci_boot.rb vci_boot_late.rb], %w[vci_lazy vci_lazy.rb]].each do |gname, *files|
        gdir = File.join(vb, "gems", "#{gname}-1.0.0")
        FileUtils.mkdir_p(File.join(gdir, "lib"))
        files.each do |fn|
          fp = File.join(gdir, "lib", fn)
          File.write(fp, "CONST_#{fn.tr('.', '_').upcase} = 1\n")
          File.utime(old_t, old_t, fp)
        end
        spec = Gem::Specification.new do |s|
          s.name = gname
          s.version = "1.0.0"
          s.summary = "test #{gname}"
          s.authors = ["vci"]
          s.files = files.map { |fn| "lib/#{fn}" }
        end
        gem_path = File.join(vb, "cache", "#{gname}-1.0.0.gem")
        Dir.chdir(gdir) { Gem::Package.build(spec, true, false, gem_path) }
        File.utime(old_t, old_t, gem_path)
        File.write(File.join(vb, "specifications", "#{gname}-1.0.0.gemspec"), spec.to_ruby)
        checksums["#{gname}-1.0.0"] = Digest::SHA256.file(gem_path).hexdigest
      end
      File.write(File.join(repo_dir, "Gemfile"), "source \"https://rubygems.org\"\ngem \"vci_boot\", \"= 1.0.0\"\ngem \"vci_lazy\", \"= 1.0.0\"\n")
      File.write(File.join(repo_dir, "Gemfile.lock"), <<~LOCK)
        GEM
          remote: https://rubygems.org/
          specs:
            vci_boot (1.0.0)
            vci_lazy (1.0.0)

        PLATFORMS
          ruby

        DEPENDENCIES
          vci_boot (= 1.0.0)
          vci_lazy (= 1.0.0)

        CHECKSUMS
          vci_boot (1.0.0) sha256=#{checksums["vci_boot-1.0.0"]}
          vci_lazy (1.0.0) sha256=#{checksums["vci_lazy-1.0.0"]}
      LOCK
    end
    setup_clone.call(clone1)
    setup_clone.call(clone2)

    # Helper script: simulates parent share_pid (only boot file in files_by_gem,
    # both gems in Gems.bundle) and forked child (loads boot_late + vci_lazy).
    make_script = lambda do |repo_dir, mode:|
      <<~RUBY
        vb = File.join(#{repo_dir.inspect}, "vendor", "bundle")
        boot_spec = Gem::Specification.load(File.join(vb, "specifications", "vci_boot-1.0.0.gemspec"))
        lazy_spec = Gem::Specification.load(File.join(vb, "specifications", "vci_lazy-1.0.0.gemspec"))
        all_specs = [boot_spec, lazy_spec]
        VciCollector::Gems.define_singleton_method(:bundle) { all_specs }
        VciCollector::Gems.define_singleton_method(:roots) { [vb] }
        VciCollector::Gems.define_singleton_method(:source_of) { |_s| "rubygems https://rubygems.org/" }
        VciCollector::Gems.define_singleton_method(:cache_file_of) { |s| File.join(vb, "cache", "\#{s.full_name}.gem") }

        f_boot = File.join(vb, "gems", "vci_boot-1.0.0", "lib", "vci_boot.rb")
        f_late = File.join(vb, "gems", "vci_boot-1.0.0", "lib", "vci_boot_late.rb")
        f_lazy = File.join(vb, "gems", "vci_lazy-1.0.0", "lib", "vci_lazy.rb")

        case #{mode.inspect}
        when "seed_all"
          t = VciCollector::GemVerify.check(all_specs, { "vci_boot-1.0.0" => [f_boot, f_late], "vci_lazy-1.0.0" => [f_lazy] })
          puts "TAINTS:\#{t.inspect}"
        when "parent_boot_only"
          t = VciCollector::GemVerify.check([boot_spec], { "vci_boot-1.0.0" => [f_boot] })
          payload = {
            gems: VciCollector::GemVerify.done_for_children,
            pv: VciCollector::GemVerify.preverified_for_children(exclude_known: true)
          }
          File.binwrite(ENV["VCI_TEST_SHARE_PATH"], Marshal.dump(payload))
          puts "TAINTS:\#{t.inspect}"
          puts "PV_KEYS:\#{payload[:pv].keys.sort.inspect}"
          puts "PV_BOOT_FILES:\#{(payload[:pv]["vci_boot-1.0.0"]&.dig(1)&.keys || []).sort.inspect}"
        when "child"
          payload = Marshal.load(File.binread(ENV["VCI_TEST_SHARE_PATH"]))
          VciCollector::GemVerify.learn(payload[:gems])
          VciCollector::GemVerify.learn_preverified(payload[:pv])
          if ENV["VCI_TEST_TAMPER_FILE"]
            File.write(ENV["VCI_TEST_TAMPER_FILE"], "TAMPERED_POST_FORK = true\\n")
          end
          t = VciCollector::GemVerify.check(all_specs, { "vci_boot-1.0.0" => [f_boot, f_late], "vci_lazy-1.0.0" => [f_lazy] })
          puts "LAZY_LOADED:\#{VciCollector::Lazy.loaded?(:gem_verify)}"
          puts "TAINTS:\#{t.inspect}"
        end
      RUBY
    end

    env_for = lambda do |repo_dir, out_dir, extra = {}|
      {
        "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
        "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "nb_test.rb",
        "VCI_RAILS_BATCH" => list_file,
        "VCI_RAILS_GEM_VERIFY_CACHE_DIR" => verify_dir, "TMPDIR" => @tmpdir,
        "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil, "GEM_HOME" => File.join(repo_dir, "vendor", "bundle"),
        "GEM_PATH" => File.join(repo_dir, "vendor", "bundle")
      }.merge(extra)
    end

    share_path = File.join(verify_dir, "share.bin")

    # 1. Clone1 populates .bvfy with both boot + late + lazy files.
    o1, e1, s1 = Open3.capture3(env_for.call(clone1, out1), RbConfig.ruby, "-e", make_script.call(clone1, mode: "seed_all"), chdir: clone1)
    assert s1.success?, e1
    assert_includes o1, "TAINTS:[]"

    # 2. Fresh clone2 parent checks ONLY boot file (`vci_boot.rb`) in batch mode;
    #    must migrate AND preverify `vci_boot_late.rb` (excluding already-known `vci_boot.rb`)
    #    AND non-boot gem `vci_lazy-1.0.0`!
    o2, e2, s2 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_SHARE_PATH" => share_path),
      RbConfig.ruby, "-e", make_script.call(clone2, mode: "parent_boot_only"), chdir: clone2
    )
    assert s2.success?, e2
    assert_includes o2, "TAINTS:[]"
    assert_includes o2, 'PV_KEYS:["vci_boot-1.0.0", "vci_lazy-1.0.0"]'
    assert_includes o2, 'PV_BOOT_FILES:["lib/vci_boot_late.rb"]'

    # 3. Clean child in clone2 verifies boot + late + lazy files via eager stub without loading :gem_verify.
    o3, e3, s3 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_SHARE_PATH" => share_path),
      RbConfig.ruby, "-e", make_script.call(clone2, mode: "child"), chdir: clone2
    )
    assert s3.success?, e3
    assert_includes o3, "LAZY_LOADED:false"
    assert_includes o3, "TAINTS:[]"

    # 4. Post-fork tamper of non-boot gem `vci_lazy.rb` fails closed in child!
    lazy_file = File.join(clone2, "vendor/bundle/gems/vci_lazy-1.0.0/lib/vci_lazy.rb")
    o4, e4, s4 = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_SHARE_PATH" => share_path, "VCI_TEST_TAMPER_FILE" => lazy_file),
      RbConfig.ruby, "-e", make_script.call(clone2, mode: "child"), chdir: clone2
    )
    assert s4.success?, e4
    assert_includes o4, "LAZY_LOADED:true"
    refute_includes o4, "TAINTS:[]"
    assert_includes o4, "vci_lazy"

    # 5. Pre-fork tamper of non-boot file `vci_boot_late.rb` in clone2 is excluded
    #    from preverified during migration and fails closed in child!
    File.write(lazy_file, "CONST_VCI_LAZY_RB = 1\n")
    File.utime(old_t, old_t, lazy_file)
    late_file = File.join(clone2, "vendor/bundle/gems/vci_boot-1.0.0/lib/vci_boot_late.rb")
    File.write(late_file, "PRE_FORK_TAMPER = true\n")
    File.utime(old_t, old_t, late_file)
    # Re-seed .bvfy from clone1 so clone2 runs fresh migration with tampered `vci_boot_late.rb`.
    FileUtils.rm_f(Dir.glob(File.join(verify_dir, "bundle-*.bvfy")))
    _, e5a, s5a = Open3.capture3(env_for.call(clone1, out1), RbConfig.ruby, "-e", make_script.call(clone1, mode: "seed_all"), chdir: clone1)
    assert s5a.success?, e5a
    o5b, e5b, s5b = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_SHARE_PATH" => share_path),
      RbConfig.ruby, "-e", make_script.call(clone2, mode: "parent_boot_only"), chdir: clone2
    )
    assert s5b.success?, e5b
    assert_includes o5b, "PV_BOOT_FILES:[]"
    o5c, e5c, s5c = Open3.capture3(
      env_for.call(clone2, out2, "VCI_TEST_SHARE_PATH" => share_path),
      RbConfig.ruby, "-e", make_script.call(clone2, mode: "child"), chdir: clone2
    )
    assert s5c.success?, e5c
    assert_includes o5c, "LAZY_LOADED:true"
    refute_includes o5c, "TAINTS:[]"
    assert_includes o5c, "vci_boot"
  ensure
    [verify_dir, clone1, clone2, out1, out2].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_write_shared_jsonl_streaming_matches_dump_and_build_base_index
    out_dir = Dir.mktmpdir("vci-stream-out")
    script = <<~RUBY
      require "digest/sha2"
      VciCollector::Lazy.load!(:output_core)
      lines = [
        { kind: "read", path: "/repo/app/models/user.rb" },
        { kind: "stat", path: "/repo/app/models/post.rb" },
        { kind: "probe", path: "/repo/app/missing.rb" },
        { kind: "readdir", path: "/repo/app/models" },
        { kind: "module", path: "/repo/lib/foo\\"bar\\\\baz\\n.rb" },
        { kind: "autoload_dir", path: "/repo/app/jobs", ns: "Object" },
        { kind: "exclude", path: "/repo/storage/test.sqlite3-wal" },
        { kind: "write", path: "/repo/tmp/cache.txt" },
        { kind: "env", key: "RAILS_ENV", where: "ruby" },
        { kind: "autoload_miss", name: "Object::Missing" },
        { kind: "autoload_listed", ns: "Object" },
        { kind: "external", name: "rails", version: "8.1.3", platform: "ruby", source: "rubygems https://rubygems.org/" }
      ]
      # Push total serialized size well past the 64 KiB streaming flush threshold.
      1500.times { |i| lines << { kind: "read", path: "/repo/app/generated/file_\#{i}_\#{"x" * 40}.rb" } }

      expected_text = lines.map { |l| "\#{VciCollector::Json.dump(l)}\\n" }.join
      expected_sha = Digest::SHA256.hexdigest(expected_text)
      expected_idx = VciCollector::Output.build_base_index(lines)

      path = File.join(#{out_dir.inspect}, "shared-stream.jsonl")
      got_sha, got_idx = VciCollector::Output.write_shared_jsonl(path, lines, build_index: true)
      got_text = File.binread(path)

      raise "text mismatch" unless got_text == expected_text.b
      raise "sha mismatch: \#{got_sha} != \#{expected_sha}" unless got_sha == expected_sha
      raise "index mismatch" unless got_idx == expected_idx

      # build_index: false must still produce identical file bytes and SHA-256.
      path2 = File.join(#{out_dir.inspect}, "shared-noindex.jsonl")
      got_sha2, got_idx2 = VciCollector::Output.write_shared_jsonl(path2, lines, build_index: false)
      raise "noindex text mismatch" unless File.binread(path2) == expected_text.b
      raise "noindex sha mismatch" unless got_sha2 == expected_sha
      raise "expected nil index" unless got_idx2.nil?
      puts "STREAM_OK:\#{got_text.bytesize}"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "stream_test.rb", "TMPDIR" => @tmpdir
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, e
    assert_match(/STREAM_OK:\d+/, o)
    assert_operator o[/STREAM_OK:(\d+)/, 1].to_i, :>, 65_536
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_compact_ipc_ignore_memo_and_single_slot_avoids_batch_slots
    out_dir = Dir.mktmpdir("vci-ipc-out")
    script = <<~RUBY
      # 1. Single-slot slots_for must NOT lazy-load :batch_slots.
      VciCollector::Lazy.load!(:batch_core)
      raise "slots != 1" unless VciCollector::Batch.slots_for(["a_test.rb", "b_test.rb"], "test_helper.rb") == 1
      raise ":batch_slots unexpectedly loaded" if VciCollector::Lazy.loaded?(:batch_slots)

      # 2. Packed Output.ignore_memo_for_children round-trips lazily via learn_ignored.
      VciCollector::Lazy.load!(:output_core)
      VciCollector::Output.ignore_memo["/repo/tmp/a"] = true
      VciCollector::Output.ignore_memo["/repo/app/b"] = false
      VciCollector::Output.ignore_memo["/repo/log/test.log"] = true
      packed = VciCollector::Output.ignore_memo_for_children
      raise "expected 2-element packed array" unless packed.is_a?(Array) && packed.size == 2 && packed.all?(String)

      VciCollector::Output.instance_variable_set(:@ignore_memo, nil)
      VciCollector::Output.instance_variable_set(:@ignore_memo_packed, nil)
      VciCollector::Output.learn_ignored(packed)
      # Must stay lazy until ignore_memo is actually queried.
      raise "expected lazy unpack" unless VciCollector::Output.instance_variable_get(:@ignore_memo).nil?
      got = VciCollector::Output.ignore_memo
      raise "ignore_memo mismatch: \#{got.inspect}" unless got == {
        "/repo/tmp/a" => true, "/repo/app/b" => false, "/repo/log/test.log" => true
      }
      puts "IPC_OK"
    RUBY
    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "ipc_test.rb",
      "VCI_RAILS_SLOTS" => "1", "TMPDIR" => @tmpdir
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, e
    assert_includes o, "IPC_OK"
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_bvfy_compiled_extension_zero_sha_warm_hit_and_tamper_fail_closed
    require "rubygems/package"
    verify_dir = Dir.mktmpdir("vci-bvfy-ext-cache")
    repo_dir = Dir.mktmpdir("vci-bvfy-ext-repo")
    out_dir = Dir.mktmpdir("vci-bvfy-ext-out")
    old_t = Time.now - 10

    FileUtils.mkdir_p(File.join(repo_dir, "vendor", "bundle", "cache"))
    FileUtils.mkdir_p(File.join(repo_dir, "vendor", "bundle", "gems", "vci_ext-1.0.0", "lib", "vci_ext"))
    FileUtils.mkdir_p(File.join(repo_dir, "vendor", "bundle", "gems", "vci_pure-1.0.0", "lib"))
    File.write(File.join(repo_dir, "Gemfile"), "source 'https://rubygems.org'\ngem 'vci_ext'\ngem 'vci_pure'\n")
    File.write(File.join(repo_dir, "Gemfile.lock"), "GEM\n  specs:\n    vci_ext (1.0.0)\n    vci_pure (1.0.0)\n")

    # Build two real .gem archives containing ONLY .rb files (no .so in archive).
    [["vci_ext", "lib/vci_ext.rb"], ["vci_pure", "lib/vci_pure.rb"]].each do |gname, rel|
      src = Dir.mktmpdir("vci-ext-src")
      FileUtils.mkdir_p(File.join(src, File.dirname(rel)))
      File.write(File.join(src, rel), "CONST_\#{gname.upcase} = 1\n")
      spec = Gem::Specification.new do |s|
        s.name = gname
        s.version = "1.0.0"
        s.summary = "test"
        s.authors = ["vci"]
        s.files = [rel]
      end
      gem_file = nil
      Dir.chdir(src) do
        gem_file = if defined?(Gem::Package)
                     Gem::Package.build(spec)
                   else
                     raise "Gem::Package unavailable"
                   end
      end
      FileUtils.cp(File.join(src, gem_file), File.join(repo_dir, "vendor", "bundle", "cache", "#{gname}-1.0.0.gem"))
      FileUtils.cp(File.join(src, rel), File.join(repo_dir, "vendor", "bundle", "gems", "#{gname}-1.0.0", rel))
      FileUtils.rm_rf(src)
    end

    # Add a source-compiled .so inside gems/vci_ext-1.0.0/lib/vci_ext/native.so (absent from archive).
    ext_so = File.join(repo_dir, "vendor", "bundle", "gems", "vci_ext-1.0.0", "lib", "vci_ext", "native.so")
    File.binwrite(ext_so, "\x7fELFcompiled-native-extension")
    Dir.glob(File.join(repo_dir, "**", "*")).each { |p| File.utime(old_t, old_t, p) if File.file?(p) }

    make_script = lambda do |check_packed: false|
      <<~RUBY
        VciCollector::Lazy.load!(:output_core)
        vb = File.join(#{repo_dir.inspect}, "vendor", "bundle")
        mk = lambda do |name|
          Struct.new(:name, :full_name, :full_gem_path).new(name, "\#{name}-1.0.0", File.join(vb, "gems", "\#{name}-1.0.0"))
        end
        specs = [mk.call("vci_ext"), mk.call("vci_pure")]
        VciCollector::Gems.define_singleton_method(:source_of) { |_| "rubygems https://rubygems.org/" }
        VciCollector::Gems.define_singleton_method(:cache_file_of) { |s| File.join(vb, "cache", "\#{s.full_name}.gem") }
        f_ext_rb = File.join(vb, "gems", "vci_ext-1.0.0", "lib", "vci_ext.rb")
        f_ext_so = File.join(vb, "gems", "vci_ext-1.0.0", "lib", "vci_ext", "native.so")
        f_pure_rb = File.join(vb, "gems", "vci_pure-1.0.0", "lib", "vci_pure.rb")
        taints = VciCollector::GemVerify.check(specs, {
          "vci_ext-1.0.0" => [f_ext_rb, f_ext_so],
          "vci_pure-1.0.0" => [f_pure_rb]
        })
        puts "IDX_USED:\#{(VciCollector::GemVerify.instance_variable_get(:@indexes) || {}).size}"
        puts "TAINTS:\#{taints.inspect}"
        if #{check_packed.inspect}
          done = VciCollector::GemVerify.done_for_children
          cbg = done[:clean_by_gem]
          puts "PACKED_STR:\#{cbg.values.all? { |pair| pair[1].is_a?(String) }}"
        end
      RUBY
    end

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "bvfy_ext.rb",
      "VCI_RAILS_GEM_VERIFY_CACHE_DIR" => verify_dir, "TMPDIR" => @tmpdir,
      "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil, "GEM_HOME" => File.join(repo_dir, "vendor", "bundle"),
      "GEM_PATH" => File.join(repo_dir, "vendor", "bundle")
    }

    # 1. Cold run populates .bvfy including ZERO_SHA entry for source-compiled native.so.
    o1, e1, s1 = Open3.capture3(env, RbConfig.ruby, "-e", make_script.call(check_packed: true), chdir: repo_dir)
    assert s1.success?, e1
    assert_includes o1, "TAINTS:[]"
    assert_includes o1, "PACKED_STR:true"

    # 2. Warm run hits .bvfy for BOTH vci_ext (with native.so) and vci_pure with ZERO .idx reads!
    o2, e2, s2 = Open3.capture3(env, RbConfig.ruby, "-e", make_script.call, chdir: repo_dir)
    assert s2.success?, e2
    assert_includes o2, "TAINTS:[]"
    assert_includes o2, "IDX_USED:0", "expected warm .bvfy hit for compiled .so extension to avoid .idx reads, got: #{o2}"

    # 3. Tampering vci_ext.rb fails closed even when native.so is cached in .bvfy.
    File.write(File.join(repo_dir, "vendor/bundle/gems/vci_ext-1.0.0/lib/vci_ext.rb"), "TAMPERED = 1\n")
    o3, e3, s3 = Open3.capture3(env, RbConfig.ruby, "-e", make_script.call, chdir: repo_dir)
    assert s3.success?, e3
    refute_includes o3, "TAINTS:[]"
    assert_includes o3, "ruby:gem-modified:vci_ext-1.0.0:lib/vci_ext.rb"
  ensure
    [verify_dir, repo_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_prefork_ignore_rules_avoid_git_spawn_and_fail_closed
    repo_dir = Dir.mktmpdir("vci-prefork-ign-repo-")
    nongit_dir = Dir.mktmpdir("vci-prefork-ign-nongit-")
    out_dir = Dir.mktmpdir("vci-prefork-ign-out-")

    system("git", "init", "-q", repo_dir) || raise("git init failed")
    FileUtils.mkdir_p(File.join(repo_dir, "lib"))
    FileUtils.mkdir_p(File.join(repo_dir, "vendor"))
    FileUtils.mkdir_p(File.join(repo_dir, "log"))
    FileUtils.mkdir_p(File.join(repo_dir, "app", "services"))
    FileUtils.mkdir_p(File.join(nongit_dir, "lib"))
    File.write(
      File.join(repo_dir, ".gitignore"),
      "/vendor/bundle\n/log/*\n!/log/.keep\n*.pyc\n"
    )

    script = <<~RUBY
      VciCollector::Lazy.load!(:output_core)
      out_mod = VciCollector::Output
      real_mod = VciCollector::Real

      git_spawns = 0
      orig_popen = real_mod.method(:popen)
      real_mod.define_singleton_method(:popen) do |cmd, *args, **kw, &blk|
        git_spawns += 1 if cmd.is_a?(Array) && cmd[0] == "git" && cmd.include?("check-ignore")
        orig_popen.call(cmd, *args, **kw, &blk)
      end

      repo = File.realpath(#{repo_dir.inspect})
      lib_dir = File.join(repo, "lib")
      vendor_dir = File.join(repo, "vendor")
      log_dir = File.join(repo, "log")
      svc_dir = File.join(repo, "app", "services")

      # 1. Pre-fork: 60 absent probes under lib/ fold with 0 git check-ignore spawns.
      lines = (1..60).map { |i| { kind: "probe", path: File.join(lib_dir, "m_\#{i}.rb") } }
      seen = Hash.new { |h, k| h[k] = {} }
      listed = {}
      folded = {}
      prep = out_mod.prepare_fold_probes(lines, seen, {})
      raise "expected prep" unless prep
      handle = out_mod.start_fold_ignores(prep, written: {}, allow_build: true)
      raise "expected :resolved handle, got \#{handle.inspect}" unless handle && handle[0] == :resolved
      res = out_mod.apply_fold_probes(lines, prep, seen, listed, folded, ignore_handle: handle, written: {}, allow_build: true)
      raise "expected 0 git spawns pre-fork, got \#{git_spawns}" unless git_spawns == 0
      raise "expected folded readdir for lib/, got \#{res.inspect}" unless res == [{ kind: "readdir", path: lib_dir }]

      # 2. Marshal round-trip pre-fork rules into a child (allow_build: false):
      #    new absent probes under known dir lib/ still incur 0 git spawns.
      rules_blob = Marshal.dump(out_mod.ignore_rules_for_children)
      out_mod.instance_variable_set(:@ignore_memo, nil)
      out_mod.learn_ignore_rules(Marshal.load(rules_blob))
      child_lines = (1..5).map { |i| { kind: "probe", path: File.join(lib_dir, "child_\#{i}.rb") } }
      c_seen = Hash.new { |h, k| h[k] = {} }
      c_prep = out_mod.prepare_fold_probes(child_lines, c_seen, {}, into: { lib_dir => true })
      c_handle = out_mod.start_fold_ignores(c_prep, written: {}, allow_build: false)
      raise "expected child :resolved handle, got \#{c_handle.inspect}" unless c_handle && c_handle[0] == :resolved
      c_res = out_mod.apply_fold_probes(child_lines, c_prep, c_seen, {}, nil, ignore_handle: c_handle, written: {}, allow_build: false)
      raise "expected 0 git spawns in child on known dir, got \#{git_spawns}" unless git_spawns == 0
      raise "expected child folded readdir, got \#{c_res.inspect}" unless c_res == [{ kind: "readdir", path: lib_dir }]

      # 3. New directory appearing in child (not in known_dirs) MUST fail closed to git check-ignore.
      svc_lines = (1..55).map { |i| { kind: "probe", path: File.join(svc_dir, "s_\#{i}.rb") } }
      s_seen = Hash.new { |h, k| h[k] = {} }
      s_prep = out_mod.prepare_fold_probes(svc_lines, s_seen, {})
      s_handle = out_mod.start_fold_ignores(s_prep, written: {}, allow_build: false)
      raise "expected git fallback for new dir in child" if s_handle && s_handle[0] == :resolved
      out_mod.apply_fold_probes(svc_lines, s_prep, s_seen, {}, nil, ignore_handle: s_handle, written: {}, allow_build: false)
      raise "expected 1 git spawn for new child dir, got \#{git_spawns}" unless git_spawns == 1

      # 4. Ignored path (/vendor/bundle) & negated path (/log/.keep) fall back to git check-ignore with exact parity.
      out_mod.instance_variable_set(:@ignore_memo, nil)
      out_mod.learn_ignore_rules(nil)
      mix_lines = [
        { kind: "probe", path: File.join(vendor_dir, "bundle") },
        { kind: "probe", path: File.join(log_dir, ".keep") },
        { kind: "probe", path: File.join(log_dir, "test.log") }
      ]
      m_seen = Hash.new { |h, k| h[k] = {} }
      m_prep = out_mod.prepare_fold_probes(mix_lines, m_seen, {}, into: { vendor_dir => true, log_dir => true })
      m_handle = out_mod.start_fold_ignores(m_prep, written: {}, allow_build: true)
      m_res = out_mod.apply_fold_probes(mix_lines, m_prep, m_seen, {}, nil, ignore_handle: m_handle, written: {}, allow_build: true)
      raise "expected git fallback for ignored/negated paths, got spawns=\#{git_spawns}" unless git_spawns == 2
      # vendor/bundle and log/test.log stay probes (ignored by git); log/.keep is negated (NOT ignored) -> folded into readdir log/.
      raise "unexpected mix_res: \#{m_res.inspect}" unless m_res == [
        { kind: "probe", path: File.join(vendor_dir, "bundle") },
        { kind: "readdir", path: log_dir },
        { kind: "probe", path: File.join(log_dir, "test.log") }
      ]

      # 5. Mid-run .gitignore modification invalidates pre-fork snapshot and fails closed.
      out_mod.instance_variable_set(:@ignore_memo, nil)
      out_mod.learn_ignore_rules(Marshal.load(rules_blob))
      File.write(File.join(lib_dir, ".gitignore"), "child_1.rb\\n")
      gi_lines = [{ kind: "probe", path: File.join(lib_dir, "child_1.rb") }]
      g_seen = Hash.new { |h, k| h[k] = {} }
      g_prep = out_mod.prepare_fold_probes(gi_lines, g_seen, {}, into: { lib_dir => true })
      g_handle = out_mod.start_fold_ignores(g_prep, written: {}, allow_build: false)
      raise "expected stat invalidation on new .gitignore" if g_handle && g_handle[0] == :resolved
      g_res = out_mod.apply_fold_probes(gi_lines, g_prep, g_seen, {}, nil, ignore_handle: g_handle, written: {}, allow_build: false)
      raise "expected child_1.rb ignored after new .gitignore, got \#{g_res.inspect}" unless g_res == gi_lines
      raise "expected git spawn after .gitignore change, got \#{git_spawns}" unless git_spawns == 3

      # 6. Unsupported gitignore syntax (**) and non-git dir fail closed (return nil from build_ignore_rules).
      File.write(File.join(lib_dir, ".gitignore"), "**/*.rb\\n")
      raise "expected nil for ** syntax" unless out_mod.build_ignore_rules(repo, [lib_dir]).nil?
      nongit = File.realpath(#{nongit_dir.inspect})
      raise "expected nil for non-git dir" unless out_mod.build_ignore_rules(nongit, [File.join(nongit, "lib")]).nil?

      puts "PREFORK_IGNORE_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "ign_test.rb",
      "GIT_CONFIG_GLOBAL" => "/dev/null", "GIT_CONFIG_NOSYSTEM" => "1",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: repo_dir)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "PREFORK_IGNORE_OK"
  ensure
    [repo_dir, nongit_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_lazy_sections_ignore_rules_and_gem_verify_cold_isolated
    out_dir = Dir.mktmpdir("vci-lazy-iso-")
    script = <<~RUBY
      lazy = VciCollector::Lazy
      raise "output_core loaded eagerly" if lazy.loaded?(:output_core)
      raise "ignore_rules loaded eagerly" if lazy.loaded?(:ignore_rules)
      raise "gem_verify loaded eagerly" if lazy.loaded?(:gem_verify)
      raise "gem_verify_cold loaded eagerly" if lazy.loaded?(:gem_verify_cold)
      raise "probe loaded eagerly" if lazy.loaded?(:probe)

      # Eager Probe.capture_boot! must not load :probe or :output_core.
      VciCollector::Probe.capture_boot!
      raise "boot_captured? should be true" unless VciCollector::Probe.boot_captured?
      raise "capture_boot! loaded :probe" if lazy.loaded?(:probe)
      raise "capture_boot! loaded :output_core" if lazy.loaded?(:output_core)

      # Loading :output_core must keep :ignore_rules unloaded until invoked.
      lazy.load!(:output_core)
      raise "loading :output_core also loaded :ignore_rules" if lazy.loaded?(:ignore_rules)

      # Checks.run_from_boot matches Checks.run on the captured snapshot.
      boot = VciCollector::Probe.instance_variable_get(:@boot_probe)
      from_boot = VciCollector::Checks.run_from_boot(boot)
      direct = VciCollector::Checks.run
      raise "Checks.run_from_boot mismatch: \#{from_boot.inspect} vs \#{direct.inspect}" unless from_boot == direct

      # Loading :gem_verify (warm path) must keep :gem_verify_cold unloaded.
      lazy.load!(:gem_verify)
      raise "loading :gem_verify also loaded :gem_verify_cold" if lazy.loaded?(:gem_verify_cold)

      # Calling a cold helper loads :gem_verify_cold on demand.
      VciCollector::GemVerify.encode_bundle_verify("0" * 64, {})
      raise "expected :gem_verify_cold to load on demand" unless lazy.loaded?(:gem_verify_cold)

      puts "LAZY_ISO_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "lazy_iso_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "LAZY_ISO_OK"
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_bundle_verify_only_gems_selective_decode_and_fail_closed
    out_dir = Dir.mktmpdir("vci-bvfy-sel-")
    script = <<~RUBY
      VciCollector::Lazy.load!(:gem_verify)
      VciCollector::Lazy.load!(:gem_verify_cold)
      gv = VciCollector::GemVerify
      key = "a" * 64
      stat = ("S" * gv::STAT_BYTES).b
      sha1 = ("1" * 32).b
      sha2 = ("2" * 32).b
      entries = {
        "alpha-1.0.0" => {
          rel_root: "P:gems/alpha-1.0.0",
          rel_archive: "P:cache/alpha-1.0.0.gem",
          origin_root: "/tmp/gems/alpha-1.0.0",
          archive_sha_hex: "b" * 64,
          archive_stat: stat,
          files: { "lib/alpha.rb" => [stat, sha1], "lib/alpha/util.rb" => [stat, sha2] }
        },
        "beta-2.0.0" => {
          rel_root: "P:gems/beta-2.0.0",
          rel_archive: "P:cache/beta-2.0.0.gem",
          origin_root: "/tmp/gems/beta-2.0.0",
          archive_sha_hex: "c" * 64,
          archive_stat: stat,
          files: { "lib/beta.rb" => [stat, sha2] }
        },
        "gamma-3.0.0" => {
          rel_root: "P:gems/gamma-3.0.0",
          rel_archive: "P:cache/gamma-3.0.0.gem",
          origin_root: "/tmp/gems/gamma-3.0.0",
          archive_sha_hex: "d" * 64,
          archive_stat: stat,
          files: { "lib/gamma.rb" => [stat, sha1] }
        }
      }
      raw = gv.encode_bundle_verify(key, entries)
      full = gv.decode_bundle_verify(raw, key)
      raise "full decode failed" unless full && full.keys.sort == %w[alpha-1.0.0 beta-2.0.0 gamma-3.0.0]

      subset = gv.decode_bundle_verify(raw, key, only_gems: { "beta-2.0.0" => true })
      raise "subset keys mismatch: \#{subset.inspect}" unless subset && subset.keys == ["beta-2.0.0"]
      raise "subset entry mismatch" unless subset["beta-2.0.0"] == full["beta-2.0.0"]

      empty_sub = gv.decode_bundle_verify(raw, key, only_gems: { "missing-0.1" => true })
      raise "empty subset mismatch" unless empty_sub == {}

      # Fail closed on tampered byte inside a skipped gem (body SHA-256 still covers entire payload).
      tampered = raw.dup
      idx = tampered.index("alpha/util.rb")
      raise "missing marker" unless idx
      tampered.setbyte(idx, tampered.getbyte(idx) ^ 1)
      raise "tampered payload must fail closed" unless gv.decode_bundle_verify(tampered, key, only_gems: { "beta-2.0.0" => true }).nil?

      puts "BVFY_ONLY_GEMS_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "bvfy_sel_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "BVFY_ONLY_GEMS_OK"
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_ignore_rules_regexp_union_and_written_clean_fail_closed
    repo_dir = Dir.mktmpdir("vci-ign-union-")
    out_dir = Dir.mktmpdir("vci-ign-union-out-")
    _, e, s = Open3.capture3({ "GIT_CONFIG_GLOBAL" => "/dev/null", "GIT_CONFIG_NOSYSTEM" => "1" },
                             "git", "init", "-q", chdir: repo_dir)
    assert s.success?, e
    FileUtils.mkdir_p(File.join(repo_dir, "app", "models"))
    FileUtils.mkdir_p(File.join(repo_dir, "tmp", "cache"))
    FileUtils.mkdir_p(File.join(repo_dir, "build"))
    File.write(
      File.join(repo_dir, ".gitignore"),
      "*.tmp\n*.log\n*.bak\n/build/\n/tmp/cache/\napp/models/gen_*.rb\n"
    )

    script = <<~RUBY
      VciCollector::Lazy.load!(:output_core)
      out_mod = VciCollector::Output
      repo = File.realpath(#{repo_dir.inspect})
      models = File.join(repo, "app", "models")
      cache = File.join(repo, "tmp", "cache")
      build = File.join(repo, "build")

      rules = out_mod.build_ignore_rules(repo, [models, cache, build])
      raise "expected rules" unless rules
      raise "expected :ignore_rules loaded" unless VciCollector::Lazy.loaded?(:ignore_rules)

      # Unmatched paths under non-ignored dirs return true (definitely not ignored).
      repo_prefix = "\#{repo}/"
      ok_paths = [
        File.join(models, "user.rb"),
        File.join(models, "post.rb"),
        File.join(repo, "app", "helper.rb")
      ]
      ok_paths.each do |p|
        unless out_mod.ignore_rules_definitely_not_ignored?(rules, p, repo_prefix)
          raise "expected definitely not ignored for \#{p}"
        end
      end

      # Each pattern class (unanchored ext, anchored dir, path-anchored glob) fails closed (returns false).
      [
        File.join(models, "scratch.tmp"),
        File.join(models, "debug.log"),
        File.join(models, "gen_foo.rb"),
        File.join(build, "out.rb"),
        File.join(cache, "entry.bin")
      ].each do |p|
        if out_mod.ignore_rules_definitely_not_ignored?(rules, p, repo_prefix)
          raise "expected fail-closed false for \#{p}"
        end
      end

      # Writing .gitignore or a nested .git must fail closed via ignore_rules_written_clean?.
      raise "clean written should pass" unless out_mod.ignore_rules_written_clean?(rules, { File.join(models, "ok.rb") => true })
      raise "writing .gitignore must fail closed" if out_mod.ignore_rules_written_clean?(rules, { File.join(repo, ".gitignore") => true })
      raise "writing nested .git must fail closed" if out_mod.ignore_rules_written_clean?(rules, { File.join(models, ".git") => true })
      raise "writing .git/info/exclude must fail closed" if out_mod.ignore_rules_written_clean?(rules, { File.join(repo, ".git", "info", "exclude") => true })

      puts "IGN_UNION_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "ign_union_test.rb",
      "GIT_CONFIG_GLOBAL" => "/dev/null", "GIT_CONFIG_NOSYSTEM" => "1",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: repo_dir)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "IGN_UNION_OK"
  ensure
    [repo_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_batch_gc_mode_for_fork_thresholds
    out_dir = Dir.mktmpdir("vci-gc-mode-")
    script = <<~RUBY
      VciCollector::Lazy.load!(:batch_core)
      b = VciCollector::Batch
      raise "n=0 should be nil" unless b.gc_mode_for_fork(0).nil?
      raise "n=1 should be nil" unless b.gc_mode_for_fork(1).nil?
      raise "n=6 should be :major" unless b.gc_mode_for_fork(6) == :major
      raise "n=20 should be :major" unless b.gc_mode_for_fork(20) == :major
      mid = b.gc_mode_for_fork(3)
      raise "n=3 should be :minor or nil, got \#{mid.inspect}" unless mid.nil? || mid == :minor

      # Verify near_old && over_oldmalloc triggers :major, while over_oldmalloc alone does not.
      orig_stat = ::GC.method(:stat)
      fake_both = {
        oldmalloc_increase_bytes: 25_000_000,
        oldmalloc_increase_bytes_limit: 20_000_000,
        old_objects: 120_000,
        old_objects_limit: 150_000,
        malloc_increase_bytes: 0,
        malloc_increase_bytes_limit: 20_000_000,
        heap_free_slots: 50_000
      }
      fake_only_oldmalloc = fake_both.merge(old_objects: 90_000)
      ::GC.define_singleton_method(:stat) { fake_both }
      raise "expected :major for near_old && over_oldmalloc" unless b.gc_mode_for_fork(4) == :major
      ::GC.define_singleton_method(:stat) { fake_only_oldmalloc }
      raise "expected nil when old_objects < 75%" unless b.gc_mode_for_fork(4).nil?
      ::GC.define_singleton_method(:stat) { |*a| orig_stat.call(*a) }
      puts "GC_MODE_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => @repo, "VCI_REPO" => @repo, "VCI_TEST_ID" => "gc_mode_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "GC_MODE_OK"
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_batch_share_async_skips_probe_section_when_no_boot_probe_file
    out_dir = Dir.mktmpdir("vci-async-nopr-")
    FileUtils.mkdir_p(File.join(out_dir, "batch"))
    script = <<~RUBY
      require "digest"
      VciCollector::Lazy.load!(:batch_core)
      raise "probe should not be loaded before share_async!" if VciCollector::Lazy.loaded?(:probe)
      pending = VciCollector::Batch.share_async!
      raise "expected pending share hash, got \#{pending.inspect}" unless pending.is_a?(Hash) && pending[:pid].is_a?(Integer)
      raise "probe must remain unloaded without BOOT_PROBE_FILE" if VciCollector::Lazy.loaded?(:probe)
      _, status = Process.waitpid2(pending[:pid])
      raise "share helper failed: \#{status}" unless status.success?
      pending[:p_done_r].close unless pending[:p_done_r].closed?
      pending[:f_done_r].close unless pending[:f_done_r].closed?
      shared_files = Dir.glob(File.join(#{out_dir.inspect}, "batch", "shared-*.jsonl"))
      raise "expected shared-*.jsonl" if shared_files.empty?
      puts "ASYNC_NOPROBE_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_RAILS_BATCH" => "1",
      "VCI_OUT" => out_dir, "VCI_ROOT" => @repo, "VCI_REPO" => @repo,
      "VCI_RAILS_BOOT_PROBE_FILE" => nil, "TMPDIR" => @tmpdir,
      "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: @repo)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "ASYNC_NOPROBE_OK"
  ensure
    FileUtils.rm_rf(out_dir) if out_dir
  end

  def test_require_lookup_miss_then_load_path_update
    repo_dir = Dir.mktmpdir("vci-lp-coll-")
    out_dir = Dir.mktmpdir("vci-lp-coll-out-")
    FileUtils.mkdir_p(File.join(repo_dir, "lib"))
    FileUtils.mkdir_p(File.join(repo_dir, "extra"))
    File.write(File.join(repo_dir, "lib", "exists_mod.rb"), "EXISTS_MOD = 1\n")

    script = <<~RUBY
      $LOAD_PATH.unshift(File.join(#{repo_dir.inspect}, "lib"))
      15.times do |i|
        begin
          require "ghost_ns/missing_\#{i}"
        rescue LoadError
        end
      end
      Dir.mkdir(File.join(#{repo_dir.inspect}, "extra", "ghost_ns"))
      File.write(File.join(#{repo_dir.inspect}, "extra", "ghost_ns", "late.rb"), "GHOST_LATE = 42\n")
      $LOAD_PATH.unshift(File.join(#{repo_dir.inspect}, "extra"))
      require "ghost_ns/late"
      raise "expected GHOST_LATE" unless GHOST_LATE == 42
      puts "LP_COLL_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "lp_coll_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: repo_dir)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "LP_COLL_OK"
    jsonl = Dir.glob(File.join(out_dir, "*.jsonl")).first
    assert jsonl, "expected collector output jsonl in #{out_dir}"
    recs = File.readlines(jsonl).map { |l| JSON.parse(l) }
    mods = recs.select { |r| r["kind"] == "module" || r["kind"] == "read" }.map { |r| r["path"] }
    assert(mods.any? { |p| p.end_with?("extra/ghost_ns/late.rb") }, "expected late.rb in #{mods.inspect}")
  ensure
    [repo_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_relative_feature_snapshot_load_path_and_buffered_output
    repo_dir = Dir.mktmpdir("vci-snap-buf-")
    out_dir = Dir.mktmpdir("vci-snap-buf-out-")
    FileUtils.mkdir_p(File.join(repo_dir, "lib"))
    # Generate enough reads (> 32 KiB of JSONL) to cross buffered flush boundary.
    420.times { |i| File.write(File.join(repo_dir, "lib", "f_#{i}_#{"x" * 60}.txt"), "v#{i}") }

    script = <<~RUBY
      raise "rel foo" unless VciCollector.relative_feature?("foo")
      raise "rel .hidden" unless VciCollector.relative_feature?(".hidden")
      raise "rel ..weird" unless VciCollector.relative_feature?("..weird")
      raise "abs /" if VciCollector.relative_feature?("/abs/path")
      raise "rel ./" if VciCollector.relative_feature?("./local")
      raise "rel ../" if VciCollector.relative_feature?("../up")
      raise "rel ~" if VciCollector.relative_feature?("~/home")

      $LOAD_PATH.unshift(File.join(#{repo_dir.inspect}, "lib"))
      VciCollector.compiled_load_path($LOAD_PATH.dup)
      s1 = VciCollector.snapshot_load_path
      s2 = VciCollector.snapshot_load_path
      raise "expected reused snapshot" unless s1.equal?(s2)

      # Mutating $LOAD_PATH in place with the same length must return a fresh snapshot.
      saved = $LOAD_PATH[0]
      $LOAD_PATH[0] = File.join(#{repo_dir.inspect}, "other")
      s3 = VciCollector.snapshot_load_path
      raise "expected fresh snapshot after in-place replace" if s3.equal?(s1)
      $LOAD_PATH[0] = saved

      Dir.glob(File.join(#{repo_dir.inspect}, "lib", "f_*.txt")).sort.each { |p| File.read(p) }
      puts "SNAP_BUF_OK"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "snap_buf_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: repo_dir)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "SNAP_BUF_OK"
    jsonl = Dir.glob(File.join(out_dir, "*.jsonl")).first
    assert jsonl, "expected output jsonl"
    assert_operator File.size(jsonl), :>, 32_768
    recs = File.readlines(jsonl).map { |l| JSON.parse(l) }
    reads = recs.select { |r| r["kind"] == "read" && r["path"].to_s.include?("/lib/f_") }
    assert_equal 420, reads.size
  ensure
    [repo_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  def test_collapsed_all_load_path_cache_invalidates_on_file_creation
    repo_dir = Dir.mktmpdir("vci-collapsed-all-repo-")
    out_dir = Dir.mktmpdir("vci-collapsed-all-out-")
    FileUtils.mkdir_p(File.join(repo_dir, "lib"))
    FileUtils.mkdir_p(File.join(repo_dir, "spec"))
    FileUtils.mkdir_p(File.join(repo_dir, "ext_gem", "missing_pkg"))
    File.write(File.join(repo_dir, "ext_gem", "missing_pkg", "a.rb"), "MOD_A = 1\n")
    File.write(File.join(repo_dir, "ext_gem", "missing_pkg", "b.rb"), "MOD_B = 2\n")
    File.write(File.join(repo_dir, "ext_gem", "missing_pkg", "c.rb"), "MOD_C = 3\n")

    script = <<~RUBY
      $LOAD_PATH.unshift(File.join(#{repo_dir.inspect}, "lib"))
      $LOAD_PATH.unshift(File.join(#{repo_dir.inspect}, "spec"))
      $LOAD_PATH.push(File.join(#{repo_dir.inspect}, "ext_gem"))
      # All three miss both spec/ and lib/ under missing_pkg -> exercises @collapsed_all.
      require "missing_pkg/a"
      require "missing_pkg/b"
      require "missing_pkg/c"
      # Now create lib/missing_pkg/d.rb inside the repo: must invalidate @collapsed_all
      # and expand prior collapsed probes accurately.
      Dir.mkdir(File.join(#{repo_dir.inspect}, "lib", "missing_pkg"))
      File.write(File.join(#{repo_dir.inspect}, "lib", "missing_pkg", "d.rb"), "MOD_D = 4\\n")
      require "missing_pkg/d"
      # Defining common watched constant names after hooks finish must not taint or break late hooks.
      module DummyAfterHooks
        class Configuration; end
        class Node; end
        class Document; end
        class Config; end
        class Store; end
      end
      puts "COLLAPSED_ALL_OK:\#{MOD_A + MOD_B + MOD_C + MOD_D}"
    RUBY

    env = {
      "RUBYOPT" => "-r#{COLLECTOR}", "VCI_RAILS_MODE" => "collect", "VCI_OUT" => out_dir,
      "VCI_ROOT" => repo_dir, "VCI_REPO" => repo_dir, "VCI_TEST_ID" => "collapsed_all_test.rb",
      "TMPDIR" => @tmpdir, "RUBYLIB" => nil, "BUNDLE_GEMFILE" => nil
    }
    o, e, s = Open3.capture3(env, RbConfig.ruby, "-e", script, chdir: repo_dir)
    assert s.success?, "stdout:\n#{o}\nstderr:\n#{e}"
    assert_includes o, "COLLAPSED_ALL_OK:10"
    jsonl = Dir.glob(File.join(out_dir, "*.jsonl")).first
    assert jsonl, "expected output jsonl"
    recs = File.readlines(jsonl).map { |l| JSON.parse(l) }
    taints = recs.select { |r| r["kind"] == "taint" && !r["reason"].to_s.start_with?("ruby:no-bundler") }
    assert_empty taints
    probes = recs.select { |r| r["kind"] == "probe" }.map { |r| r["path"] }
    # spec/missing_pkg remains collapsed, while lib/missing_pkg was expanded into lib/missing_pkg/{a,b,c}.rb!
    assert_includes probes, File.join(repo_dir, "spec/missing_pkg")
    assert_includes probes, File.join(repo_dir, "lib/missing_pkg/a.rb")
    assert_includes probes, File.join(repo_dir, "lib/missing_pkg/b.rb")
    assert_includes probes, File.join(repo_dir, "lib/missing_pkg/c.rb")
    assert_includes recs.select { |r| r["kind"] == "read" || r["kind"] == "module" }.map { |r| r["path"] },
                    File.join(repo_dir, "lib/missing_pkg/d.rb")
  ensure
    [repo_dir, out_dir].each { |d| FileUtils.rm_rf(d) if d }
  end

  # A batch file's output lines as vci reads them (rails.rs, read_batch):
  # when they name the lines the files of their boot share, those lines
  # (their content as named, but those dropped), then the file's own.
  def merged(own)
    refs = own.select { |l| JSON.parse(l)["kind"] == "shared" }
    return own if refs.empty?
    assert_equal 1, refs.size
    ref = JSON.parse(refs[0])
    assert_match(/\Ashared-\d+\.jsonl\z/, ref["base"])
    text = File.read(File.join(@out, "batch", ref["base"]))
    assert_equal ref["sha256"], Digest::SHA256.hexdigest(text)
    drop = ref["drop"].to_h { |i| [i, true] }
    text.lines.each_with_index.reject { |_, i| drop[i] }.map(&:first) + (own - refs)
  end
end
