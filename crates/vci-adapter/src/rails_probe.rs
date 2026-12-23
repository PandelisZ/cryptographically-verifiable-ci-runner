//! Cold-start fast-path for [`crate::rails::RailsAdapter`] light probes.
//!
//! When the warm `rails-light-v2` cache misses (e.g. on a fresh CI runner or
//! first local `vci plan`), spawning Ruby with RubyGems and `bundler/setup`
//! costs ~175–235 ms per Ruby project just to activate Bundler and read
//! `Gemfile.lock`. When the project has a static `Gemfile` matching a
//! `Gemfile.lock` with only registry gems (no `GIT`/`PATH`/`PLUGIN` sources),
//! benign `.bundle/config` and env, no ERB in `config/database.yml`, and all
//! locked specs verified on disk, we can collect the exact same runtime facts
//! via a single `ruby --disable-gems` invocation (~20–25 ms) and assemble the
//! identical `VCI-PROBE` JSON and `RailsLightDeps` in Rust.
//!
//! Every check fails closed: returning `None` falls back transparently to the
//! full Bundler `vci_probe.rb` subprocess.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use camino::{Utf8Path, Utf8PathBuf};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ChildEnv;
use crate::pytest::{env_var_pub, resolve_native_executable};
use crate::rails::{RailsLightDeps, gemfile_is_dynamic};
use crate::vitest::apply_env;

const DIRECT_PROBE_ENV: &str = "VCI_RAILS_DIRECT_PROBE";
const RUBY_PROBE_FILE: &str = "vci_probe.rb";
const RSPEC_GEMS: &[&str] = &[
    "rspec-core",
    "rspec-expectations",
    "rspec-mocks",
    "rspec-rails",
    "rspec-support",
];

/// Inline `ruby --disable-gems` helper: checks runtime taints, reports Ruby /
/// RbConfig metadata, optionally loads `psych`, parses `config/database.yml`,
/// loads `sqlite3` from a verified gem dir, and collects loaded `.so` and
/// `/proc/self/maps` dependencies. Emits `VCI-DP-OK <json>` or
/// `VCI-DP-FALLBACK`.
const DIRECT_RUBY_SCRIPT: &str = r##"# frozen_string_literal: true
require "rbconfig"

def dp_inside?(abs, dir)
  abs == dir || abs.start_with?(dir.end_with?("/") ? dir : "#{dir}/")
end

def dp_both(dir)
  d = File.expand_path(dir)
  [d, (File.realpath(d) rescue d)].uniq
end

def dp_json_str(s)
  s = s.to_s
  unless (s.encoding == Encoding::UTF_8 && s.valid_encoding?) || (s.encoding.ascii_compatible? && s.ascii_only?)
    s = s.encode("UTF-8", invalid: :replace, undef: :replace)
  end
  return "\"#{s}\"" unless /["\\\x00-\x1f]/.match?(s)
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

def dp_json(v)
  case v
  when Hash then "{" + v.map { |k, x| "#{dp_json_str(k)}:#{dp_json(x)}" }.join(",") + "}"
  when Array then "[" + v.map { |x| dp_json(x) }.join(",") + "]"
  when Integer then v.to_s
  when true then "true"
  when false then "false"
  when nil then "null"
  else dp_json_str(v)
  end
end

def dp_fallback!
  $stdout.puts "VCI-DP-FALLBACK"
  exit 0
end

dp_fallback! if RubyVM::InstructionSequence.respond_to?(:load_iseq)
dp_fallback! if defined?(::Bootsnap) || defined?(::Spring)

root = File.realpath(ENV["VCI_ROOT"] || Dir.pwd)
repo = File.realpath(ENV["VCI_REPO"] || root)

ruby_dirs = %w[rubylibdir rubyarchdir rubyhdrdir].filter_map { |k|
  d = RbConfig::CONFIG[k]
  d && !d.empty? ? dp_both(d) : nil
}.flatten.uniq

ruby_load_dirs = (ruby_dirs + %w[sitedir sitelibdir sitearchdir vendordir vendorlibdir vendorarchdir].filter_map { |k|
  d = RbConfig::CONFIG[k]
  d && !d.empty? ? File.expand_path(d) : nil
}).uniq

tmp = ENV["TMPDIR"]
ignored_prefixes = (tmp && !tmp.empty?) ? dp_both(tmp) : []

$LOAD_PATH.each do |e|
  s = e.respond_to?(:to_path) ? e.to_path : e.to_s
  exp = File.expand_path(s)
  next if dp_inside?(exp, repo)
  next if ruby_load_dirs.any? { |d| dp_inside?(exp, d) }
  next if ignored_prefixes.any? { |p| dp_inside?(exp, p) }
  dp_fallback!
end

rails_app = ENV["VCI_DP_RAILS_APP"] == "1"
api_ver = RbConfig::CONFIG["ruby_version"].to_s
rubylibprefix = RbConfig::CONFIG["rubylibprefix"].to_s
default_gem_dir = rubylibprefix.empty? || api_ver.empty? ? "" : File.expand_path(File.join(rubylibprefix, "gems", api_ver))
arch = RbConfig::CONFIG["arch"].to_s

yaml_ver = nil
sqlite_ver = nil
sqlite_loaded_full_name = nil
db_adapters = ""

if rails_app
  verbose = $VERBOSE
  $VERBOSE = nil
  Encoding.default_external = Encoding::UTF_8
  Encoding.default_internal = Encoding::UTF_8
  $VERBOSE = verbose

  begin
    require "psych"
    yaml_ver = ::Psych::LIBYAML_VERSION if defined?(::Psych::LIBYAML_VERSION)
  rescue LoadError, StandardError
    dp_fallback!
  end

  ar_ver = ENV["VCI_DP_AR_VER"].to_s
  db_yml = File.join(root, "config", "database.yml")
  if !ar_ver.empty? && (File.exist?(db_yml) || ENV["DATABASE_URL"])
    begin
      require "yaml" unless defined?(::YAML)
      protocol_adapters = { "sqlite" => "sqlite3", "mysql" => "mysql2", "postgres" => "postgresql" }.freeze

      hash_value = lambda do |h, k|
        next nil unless h.is_a?(Hash)
        next h[k] if h.key?(k)
        ks = k.to_s
        next h[ks] if h.key?(ks)
        ksym = k.to_sym
        h.key?(ksym) ? h[ksym] : nil
      end
      hash_key = lambda do |h, k|
        h.is_a?(Hash) && (h.key?(k) || h.key?(k.to_s) || h.key?(k.to_sym))
      end
      reverse_merge = lambda do |h, other|
        next h unless h.is_a?(Hash) && other.is_a?(Hash)
        other.each { |k, v| h[k] = v unless h.key?(k) }
        h
      end
      ar_current_env = lambda do
        e = ENV["RAILS_ENV"]
        e = nil if e.nil? || e.empty?
        unless e
          e = ENV["RACK_ENV"]
          e = nil if e.nil? || e.empty?
        end
        e || "default_env"
      end
      blank_url = lambda { |u| u.nil? || u.to_s.empty? || u.to_s.match?(/\A[[:space:]]*\z/) }
      env_val_for = lambda do |name|
        u = ENV["#{name.to_s.upcase}_DATABASE_URL"]
        u ||= ENV["DATABASE_URL"] if name.to_s == "primary"
        u
      end
      url_query = lambda do |u|
        require "uri" unless defined?(::URI)
        uri = ::URI.parse(u.to_s)
        uri.opaque ? uri.opaque.to_s.split("?", 2)[1] : uri.query
      rescue StandardError
        nil
      end
      query_value = lambda do |q, key|
        found = nil
        (q || "").split("&").each do |pair|
          k, v = pair.split("=", 2)
          if k == key
            found = v
            break
          end
        end
        found
      end
      url_adapter = lambda do |u|
        raise "empty" if blank_url.call(u)
        s = u.to_s
        next nil if s.start_with?("jdbc:", "http:", "https:")
        require "uri" unless defined?(::URI)
        uri = ::URI.parse(s)
        fq = query_value.call(uri.opaque ? uri.opaque.to_s.split("?", 2)[1] : uri.query, "adapter")
        next fq unless fq.nil? || fq.empty?
        a = uri.scheme && uri.scheme.tr("-", "_")
        protocol_adapters[a] || a
      end
      url_flag = lambda do |q, key, cur|
        v = query_value.call(q, key)
        v.nil? ? cur : v != "false"
      end
      validate_pool = lambda do |h|
        pool = hash_value.call(h, :pool)
        max_c = hash_value.call(h, :max_connections)
        min_c = hash_value.call(h, :min_connections)
        raise "ambiguous" if pool && max_c && pool.to_i != max_c.to_i
        raise "ambiguous" if pool && min_c
      end
      cfg_adapter_hidden = lambda do |raw|
        case raw
        when String
          a = url_adapter.call(raw)
          q = url_query.call(raw)
          rep = url_flag.call(q, "replica", false)
          dt = url_flag.call(q, "database_tasks", true)
          [a.to_s, rep || !dt]
        when Hash
          validate_pool.call(raw)
          u = hash_value.call(raw, :url)
          rep = hash_value.call(raw, :replica)
          dt = hash_key.call(raw, :database_tasks) ? hash_value.call(raw, :database_tasks) : true
          a = hash_value.call(raw, :adapter)
          if u
            fu = url_adapter.call(u)
            a = fu unless fu.nil?
            unless u.to_s.start_with?("jdbc:", "http:", "https:")
              q = url_query.call(u)
              rep = url_flag.call(q, "replica", rep)
              dt = url_flag.call(q, "database_tasks", dt)
            end
          end
          [a.nil? ? "" : a.to_s, rep || !dt]
        else
          raise "invalid"
        end
      end
      merge_url = lambda do |raw, u|
        if raw.is_a?(Hash)
          h = raw.dup
          h.delete("url")
          h.delete(:url)
          h["url"] = u
          h
        else
          { "url" => u }
        end
      end
      build_one = lambda do |env_n, name, raw|
        urlcfg = raw.is_a?(String) || (raw.is_a?(Hash) && hash_value.call(raw, :url))
        if raw.is_a?(String)
          require "uri" unless defined?(::URI)
          uri = ::URI.parse(raw)
          raise "invalid" unless uri.scheme
        elsif !raw.is_a?(Hash)
          raise "invalid"
        end
        a, hid = cfg_adapter_hidden.call(raw)
        { env: env_n, name: name, adapter: a, hidden: hid, urlconfig: urlcfg, raw: raw }
      end

      config = {}
      if File.exist?(db_yml)
        loaded = if ::YAML.respond_to?(:unsafe_load_file)
          ::YAML.unsafe_load_file(db_yml) || {}
        else
          ::YAML.load_file(db_yml) || {}
        end
        shared = loaded.delete("shared") if loaded.is_a?(Hash)
        shared = loaded.delete(:shared) if shared.nil? && loaded.is_a?(Hash) && loaded.key?(:shared)
        if shared
          loaded.each do |_env, cfg|
            if cfg.is_a?(Hash) && cfg.values.all?(Hash)
              if shared.is_a?(Hash) && shared.values.all?(Hash)
                cfg.each do |name, sub|
                  reverse_merge.call(sub, shared[name] || shared[name.to_s] || (name.respond_to?(:to_sym) ? shared[name.to_sym] : nil))
                end
              else
                cfg.each { |_name, sub| reverse_merge.call(sub, shared) }
              end
            else
              reverse_merge.call(cfg, shared)
            end
          end
        end
        config = loaded
      end

      env_name = ENV["RAILS_ENV"] || ENV["RACK_ENV"] || "development"
      current = ar_current_env.call
      built = []
      config.each do |ename, raw|
        ename = ename.to_s
        if raw.is_a?(Hash) && raw.values.all?(Hash)
          raw.each { |name, sub| built << build_one.call(ename, name.to_s, sub) }
        else
          built << build_one.call(ename, "primary", raw)
        end
      end
      unless built.any? { |c| c[:env] == current }
        u = env_val_for.call("primary")
        built << build_one.call(current, "primary", u) if u
      end
      built.map! do |c|
        next c if c[:urlconfig] || c[:env] != current
        u = env_val_for.call(c[:name])
        u ? build_one.call(c[:env], c[:name], merge_url.call(c[:raw], u)) : c
      end
      ar_parts = ar_ver.split(".").map(&:to_i)
      include_hidden = ar_parts[0].to_i > 6 || (ar_parts[0].to_i == 6 && ar_parts[1].to_i >= 1)
      list = built.select { |c| c[:env] == env_name.to_s }
      list = list.reject { |c| c[:hidden] } unless include_hidden
      db_adapters = list.map { |c| c[:adapter] }.reject(&:empty?).uniq.sort.join(";")
    rescue Exception
      dp_fallback!
    end
  end

  if ENV["VCI_DP_SQLITE_AUTOREQ"] == "1"
    cands = ENV["VCI_DP_SQLITE_CANDIDATES"].to_s.split(",").reject(&:empty?)
    bp = ENV["VCI_DP_BUNDLE_PATH"].to_s
    isolated = ENV["VCI_DP_BUNDLE_ISOLATED"] == "1"
    roots = []
    roots << File.join(bp, "ruby", api_ver) unless bp.empty? || api_ver.empty?
    unless isolated && !bp.empty?
      roots << ENV["GEM_HOME"] if ENV["GEM_HOME"] && !ENV["GEM_HOME"].empty?
      if ENV["GEM_PATH"] && !ENV["GEM_PATH"].empty?
        roots.concat(ENV["GEM_PATH"].split(File::PATH_SEPARATOR).reject(&:empty?))
      end
      roots << default_gem_dir unless default_gem_dir.empty?
      if ENV["XDG_DATA_HOME"] && !ENV["XDG_DATA_HOME"].empty?
        roots << File.join(ENV["XDG_DATA_HOME"], "gem", "ruby", api_ver)
      elsif ENV["HOME"] && !ENV["HOME"].empty?
        roots << File.join(ENV["HOME"], ".local", "share", "gem", "ruby", api_ver)
        roots << File.join(ENV["HOME"], ".gem", "ruby", api_ver)
      end
    end
    roots = roots.map { |r| File.expand_path(r) }.uniq

    found_lib = nil
    found_ext = nil
    cands.each do |fn|
      roots.each do |r|
        spec = File.join(r, "specifications", "#{fn}.gemspec")
        lib = File.join(r, "gems", fn, "lib")
        if File.file?(spec) && File.file?(File.join(lib, "sqlite3.rb"))
          found_lib = lib
          ext = File.join(r, "extensions", arch, api_ver, fn)
          found_ext = ext if File.directory?(ext)
          sqlite_loaded_full_name = fn
          break
        end
      end
      break if found_lib
    end

    dp_fallback! unless found_lib
    $LOAD_PATH.unshift(found_lib)
    $LOAD_PATH.unshift(found_ext) if found_ext
    begin
      require "sqlite3"
      dp_fallback! if defined?(::FFI::DynamicLibrary)
      sqlite_ver = ::SQLite3::SQLITE_LOADED_VERSION if defined?(::SQLite3::SQLITE_LOADED_VERSION)
    rescue LoadError, StandardError
      dp_fallback!
    end
  end
end

ext_files = $LOADED_FEATURES.select do |f|
  f.end_with?(".so", ".bundle", ".dylib", ".dll") && File.file?(f)
end
if RbConfig::CONFIG["ENABLE_SHARED"] == "yes"
  libdir = RbConfig::CONFIG["libdir"].to_s
  libruby = RbConfig::CONFIG["LIBRUBY"].to_s
  if !libdir.empty? && !libruby.empty?
    cand = File.join(libdir, libruby)
    ext_files << cand if File.file?(cand)
  end
end
if File.readable?("/proc/self/maps")
  File.readlines("/proc/self/maps").each do |line|
    p = line.split[5]
    next unless p && p.start_with?("/")
    next unless p.include?(".so") || p.end_with?(".bundle", ".dylib")
    ext_files << p if File.file?(p)
  end
end
ext_files = ext_files.map { |f| File.expand_path(f) }.uniq.sort

out = {
  rubyVersion: RUBY_VERSION,
  rubyPatchlevel: RUBY_PATCHLEVEL,
  rubyEngine: RUBY_ENGINE,
  rubyEngineVersion: RUBY_ENGINE_VERSION,
  platform: RUBY_PLATFORM,
  arch: arch,
  hostCpu: RbConfig::CONFIG["host_cpu"].to_s,
  hostOs: RbConfig::CONFIG["host_os"].to_s,
  rubyApiVersion: api_ver,
  defaultGemDir: default_gem_dir,
  encoding: "#{Encoding.default_external}/#{Encoding.default_internal || "none"}",
  yamlVersion: yaml_ver,
  sqliteVersion: sqlite_ver,
  sqliteLoadedFullName: sqlite_loaded_full_name,
  dbAdapters: db_adapters,
  extFiles: ext_files
}
$stdout.puts "VCI-DP-OK #{dp_json(out)}"
"##;

pub(crate) struct DirectProbeInput<'a> {
    pub ruby: &'a OsStr,
    pub project_dir: &'a Utf8Path,
    pub repo_root: &'a Utf8Path,
    pub gemfile: &'a Utf8Path,
    pub loaded: &'a Utf8Path,
    pub rails_app: bool,
    pub env: &'a ChildEnv,
}

pub(crate) struct DirectProbeOutput {
    pub probe_line: String,
    pub deps: RailsLightDeps,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectRubyOutput {
    ruby_version: String,
    ruby_patchlevel: i64,
    ruby_engine: String,
    ruby_engine_version: String,
    platform: String,
    arch: String,
    host_cpu: String,
    host_os: String,
    ruby_api_version: String,
    default_gem_dir: String,
    encoding: String,
    yaml_version: Option<String>,
    sqlite_version: Option<String>,
    sqlite_loaded_full_name: Option<String>,
    db_adapters: String,
    ext_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BundleConfig {
    path: Option<PathBuf>,
    isolated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GemfileDecl {
    name: String,
    reqs: Vec<String>,
    groups: Vec<String>,
    autorequire: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StaticGemfile {
    ruby_constraint: Option<String>,
    deps: BTreeMap<String, GemfileDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockSpec {
    name: String,
    version: String,
    platform: String,
    deps: Vec<String>,
}

impl LockSpec {
    fn full_name(&self) -> String {
        if self.platform == "ruby" {
            format!("{}-{}", self.name, self.version)
        } else {
            format!("{}-{}-{}", self.name, self.version, self.platform)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedLockfile {
    specs_by_name: BTreeMap<String, Vec<LockSpec>>,
    platforms: Vec<String>,
    dependencies: BTreeMap<String, Vec<String>>,
    ruby_version: Option<String>,
    bundled_with: String,
}

pub(crate) fn try_direct_ruby_light_probe(
    input: &DirectProbeInput<'_>,
) -> Option<DirectProbeOutput> {
    if direct_probe_disabled(input.env) {
        return None;
    }
    if input.loaded.file_name() != Some(RUBY_PROBE_FILE) {
        return None;
    }
    resolve_native_executable(input.ruby, input.env)?;

    let collector_version = read_probe_collector_version(input.loaded.as_std_path())?;

    // Check env + .bundle/config files before doing any lockfile work.
    let bundle_cfg = parse_bundle_env_and_configs(input.project_dir, input.repo_root, input.env)?;

    // Check Gemfile + Gemfile.lock exist and are strictly static / registry-only.
    let lockfile = if input.gemfile.file_name() == Some("gems.rb") {
        input.project_dir.join("gems.locked")
    } else {
        input.project_dir.join("Gemfile.lock")
    };
    if !input.gemfile.is_file() || !lockfile.is_file() {
        return None;
    }

    let gemfile_text = std::fs::read_to_string(input.gemfile).ok()?;
    if gemfile_is_dynamic(&gemfile_text) {
        return None;
    }
    let static_gemfile = parse_static_gemfile(&gemfile_text, input.project_dir)?;

    let lock_text = std::fs::read_to_string(&lockfile).ok()?;
    let lock = parse_gemfile_lock(&lock_text)?;

    // Verify Gemfile declarations match Gemfile.lock DEPENDENCIES 1-for-1.
    if !gemfile_matches_lockfile(&static_gemfile, &lock) {
        return None;
    }

    // Reject ERB in config/database.yml (falls back to full probe / boot probe).
    if input.rails_app {
        let db_yml = input.project_dir.join("config").join("database.yml");
        match std::fs::read(&db_yml) {
            Ok(bytes) => {
                if bytes.windows(2).any(|w| w == b"<%") {
                    return None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }

    let sqlite_autoreq = input.rails_app && gemfile_autorequires(&static_gemfile, "sqlite3");
    let sqlite_candidates = if sqlite_autoreq {
        lock.specs_by_name
            .get("sqlite3")
            .map(|specs| {
                // Order specs matching the current OS/arch first, then other
                // platform specs, then pure-ruby.
                let os_hint = match std::env::consts::OS {
                    "macos" => "darwin",
                    other => other,
                };
                let arch_hint = match std::env::consts::ARCH {
                    "aarch64" if os_hint == "darwin" => "arm64",
                    other => other,
                };
                let mut ordered: Vec<&LockSpec> = specs.iter().collect();
                ordered.sort_by_key(|s| {
                    if s.platform == "ruby" {
                        2
                    } else if s.platform.contains(os_hint) && s.platform.contains(arch_hint) {
                        0
                    } else {
                        1
                    }
                });
                ordered
                    .into_iter()
                    .map(LockSpec::full_name)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    if sqlite_autoreq && sqlite_candidates.is_empty() {
        return None;
    }

    let ar_ver = lock
        .specs_by_name
        .get("activerecord")
        .and_then(|v| v.first())
        .map(|s| s.version.as_str())
        .unwrap_or("");

    // Run single `ruby --disable-gems` invocation.
    let ruby_out = run_direct_ruby(
        input,
        &bundle_cfg,
        sqlite_autoreq,
        &sqlite_candidates,
        ar_ver,
    )?;

    if ruby_out.ruby_engine != "ruby" {
        return None;
    }

    // Verify ruby version pins in Gemfile and Gemfile.lock.
    if let Some(req) = static_gemfile.ruby_constraint.as_deref()
        && req != ruby_out.ruby_version
    {
        return None;
    }
    if let Some(lock_ruby) = lock.ruby_version.as_deref()
        && !lock_ruby_matches(lock_ruby, &ruby_out.ruby_version, ruby_out.ruby_patchlevel)
    {
        return None;
    }

    let pref_platforms = preferred_platforms(
        &ruby_out.platform,
        &ruby_out.host_cpu,
        &ruby_out.host_os,
        &ruby_out.arch,
        &ruby_out.ext_files,
    );
    if !lock
        .platforms
        .iter()
        .any(|p| pref_platforms.iter().any(|cand| cand == p))
    {
        return None;
    }

    // Compute reachable transitive closure from Gemfile dependencies for this
    // platform, plus Bundler at `BUNDLED WITH`.
    let mut selected = resolve_reachable_specs(&static_gemfile, &lock, &pref_platforms)?;
    selected.insert(
        "bundler".to_owned(),
        LockSpec {
            name: "bundler".to_owned(),
            version: lock.bundled_with.clone(),
            platform: "ruby".to_owned(),
            deps: Vec::new(),
        },
    );

    // If sqlite3 was autorequired, verify Ruby loaded the exact selected spec
    // and reported SQLITE_LOADED_VERSION.
    if sqlite_autoreq {
        let chosen = selected.get("sqlite3")?;
        if ruby_out.sqlite_loaded_full_name.as_deref() != Some(chosen.full_name().as_str()) {
            return None;
        }
        if ruby_out.sqlite_version.as_deref().is_none_or(str::is_empty) {
            return None;
        }
    }

    // Verify every selected spec exists on disk and gather cache_deps.
    let verified = verify_specs_on_disk(
        &selected,
        &bundle_cfg,
        &ruby_out.ruby_api_version,
        &ruby_out.default_gem_dir,
        input.env,
    )?;

    // Compute Rails, runner, tz, and libs strings matching vci_probe.rb.
    let rails_version = selected
        .get("railties")
        .map(|s| s.version.clone())
        .unwrap_or_default();

    let runner_version = compute_runner_version(&selected);
    let (tz_source, zoneinfo_files) = if input.rails_app {
        compute_tz_source(&selected, &verified.gem_dirs_by_name)?
    } else {
        (String::new(), Vec::new())
    };

    let mut libs_parts = Vec::with_capacity(5);
    if let Some(sv) = ruby_out.sqlite_version.as_deref()
        && !sv.is_empty()
    {
        libs_parts.push(format!("sqlite={sv}"));
    }
    if let Some(yv) = ruby_out.yaml_version.as_deref()
        && !yv.is_empty()
    {
        libs_parts.push(format!("yaml={yv}"));
    }
    libs_parts.push(format!("tz={tz_source}"));
    libs_parts.push(format!("encoding={}", ruby_out.encoding));
    libs_parts.push(format!("collector={collector_version}"));
    let libs = libs_parts.join(";");

    let gems_json: Vec<Value> = selected
        .values()
        .map(|s| {
            json!({
                "name": s.name,
                "version": s.version,
                "platform": s.platform,
                "source": "",
            })
        })
        .collect();

    let probe_json = json!({
        "ruby": format!("{}p{}", ruby_out.ruby_version, ruby_out.ruby_patchlevel),
        "engine": format!("{} {}", ruby_out.ruby_engine, ruby_out.ruby_engine_version),
        "rails": rails_version,
        "bundler": lock.bundled_with,
        "runner": runner_version,
        "platform": ruby_out.platform,
        "libs": libs,
        "db": if input.rails_app { ruby_out.db_adapters } else { String::new() },
        "gems": gems_json,
        "gemfile": input.gemfile.as_str(),
        "taints": [],
        "natives": [],
    });

    let probe_line = serde_json::to_string(&probe_json).ok()?;
    let deps = RailsLightDeps {
        has_path_gem: false,
        gem_paths: verified.gem_paths,
        spec_files: verified.spec_files,
        ext_files: ruby_out.ext_files,
        zoneinfo_files,
    };

    Some(DirectProbeOutput { probe_line, deps })
}

fn direct_probe_disabled(env: &ChildEnv) -> bool {
    env_var_pub(env, DIRECT_PROBE_ENV).is_some_and(|v| {
        let s = v.to_string_lossy();
        let t = s.trim();
        t == "0"
            || t.eq_ignore_ascii_case("false")
            || t.eq_ignore_ascii_case("no")
            || t.eq_ignore_ascii_case("off")
    })
}

fn read_probe_collector_version(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("VERSION = ") {
            let v = rest.trim();
            if v.len() >= 2
                && ((v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\'')))
            {
                let inner = &v[1..v.len() - 1];
                if !inner.is_empty() {
                    return Some(inner.to_owned());
                }
            }
        }
    }
    None
}

fn is_truthy_bundle_bool(v: &str) -> Option<bool> {
    let t = v.trim();
    if t.eq_ignore_ascii_case("true") || t == "1" {
        Some(true)
    } else if t.eq_ignore_ascii_case("false") || t == "0" || t.is_empty() {
        Some(false)
    } else {
        None
    }
}

fn is_benign_bundle_key(k: &str) -> bool {
    matches!(
        k,
        "BUNDLE_JOBS"
            | "BUNDLE_RETRY"
            | "BUNDLE_CLEAN"
            | "BUNDLE_CACHE_ALL"
            | "BUNDLE_SILENCE_ROOT_WARNING"
            | "BUNDLE_DISABLE_EXEC_LOAD"
            | "BUNDLE_NO_PRUNE"
            | "BUNDLE_AUTO_INSTALL"
            | "BUNDLE_CACHE_PATH"
            | "BUNDLE_PREFER_PATCH"
    )
}

fn parse_simple_bundle_config_file(
    path: &Path,
    base_dir: Option<&Utf8Path>,
    cfg: &mut BundleConfig,
) -> Option<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
        Err(_) => return None,
    };
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t == "---" || t.starts_with('#') {
            continue;
        }
        // Reject indented/nested YAML or list items.
        if raw.starts_with(' ') || raw.starts_with('\t') || t.starts_with('-') {
            return None;
        }
        let (k, v_raw) = t.split_once(':')?;
        let key = k.trim();
        let val = unquote_yaml_scalar(v_raw.trim())?;
        if key == "BUNDLE_PATH" {
            if val.is_empty() {
                return None;
            }
            let p = PathBuf::from(&val);
            cfg.path = Some(if p.is_absolute() {
                p
            } else if let Some(base) = base_dir {
                base.as_std_path().join(p)
            } else {
                return None;
            });
        } else if key == "BUNDLE_PATH__SYSTEM" {
            if is_truthy_bundle_bool(&val)? {
                cfg.path = None;
            }
        } else if matches!(
            key,
            "BUNDLE_DEPLOYMENT" | "BUNDLE_FROZEN" | "BUNDLE_DISABLE_SHARED_GEMS"
        ) {
            if is_truthy_bundle_bool(&val)? {
                cfg.isolated = true;
            }
        } else if is_benign_bundle_key(key) {
            continue;
        } else {
            return None;
        }
    }
    Some(())
}

fn unquote_yaml_scalar(s: &str) -> Option<String> {
    if s.is_empty() {
        return Some(String::new());
    }
    if s.starts_with('[') || s.starts_with('{') || s.starts_with('|') || s.starts_with('>') {
        return None;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        let inner = &s[1..s.len() - 1];
        if inner.contains('\'') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        if inner.contains('\\') || inner.contains('"') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if s.contains('#') {
        return None;
    }
    Some(s.to_owned())
}

fn parse_bundle_env_and_configs(
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    env: &ChildEnv,
) -> Option<BundleConfig> {
    // Reject env vars that alter Bundler resolution, groups, or config paths.
    let mut env_bundle_path: Option<String> = None;
    let mut env_isolated: Option<bool> = None;

    for (k, v) in effective_env_vars(env) {
        if v.is_empty() {
            continue;
        }
        if k == "RUBYGEMS_GEMDEPS" || k == "RAILS_GROUPS" || k.starts_with("BUNDLER_") {
            return None;
        }
        if k.starts_with("GEM_") && !matches!(k.as_str(), "GEM_HOME" | "GEM_PATH") {
            return None;
        }
        if k.starts_with("BUNDLE_") {
            if k == "BUNDLE_GEMFILE" {
                // Overwritten to self.gemfile() by ruby_cmd.
                continue;
            } else if k == "BUNDLE_PATH" {
                env_bundle_path = Some(v);
            } else if matches!(
                k.as_str(),
                "BUNDLE_DEPLOYMENT" | "BUNDLE_FROZEN" | "BUNDLE_DISABLE_SHARED_GEMS"
            ) {
                if is_truthy_bundle_bool(&v)? {
                    env_isolated = Some(true);
                }
            } else if is_benign_bundle_key(&k) {
                continue;
            } else {
                return None;
            }
        }
    }

    let mut cfg = BundleConfig {
        path: None,
        isolated: false,
    };

    // Global config ($HOME/.bundle/config) first, then repo root, then project.
    if let Some(home) = env_var_pub(env, "HOME")
        && !home.is_empty()
    {
        let p = PathBuf::from(home).join(".bundle").join("config");
        parse_simple_bundle_config_file(&p, None, &mut cfg)?;
    }
    if repo_root != project_dir {
        let p = repo_root.join(".bundle").join("config");
        parse_simple_bundle_config_file(p.as_std_path(), Some(repo_root), &mut cfg)?;
    }
    let proj_cfg = project_dir.join(".bundle").join("config");
    parse_simple_bundle_config_file(proj_cfg.as_std_path(), Some(project_dir), &mut cfg)?;

    // Env overrides file config.
    if let Some(bp) = env_bundle_path {
        let p = PathBuf::from(&bp);
        cfg.path = Some(if p.is_absolute() {
            p
        } else {
            project_dir.as_std_path().join(p)
        });
    }
    if let Some(iso) = env_isolated {
        cfg.isolated = iso;
    }

    Some(cfg)
}

fn effective_env_vars(env: &ChildEnv) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    match env {
        Some(vars) => {
            for (k, v) in vars {
                out.insert(
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                );
            }
        }
        None => {
            for (k, v) in std::env::vars_os() {
                out.insert(
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                );
            }
        }
    }
    out
}

/// Strict static Gemfile parser. Returns `None` on any unrecognized statement,
/// block, conditional, or non-registry option so the caller falls back to
/// Bundler.
fn parse_static_gemfile(content: &str, project_dir: &Utf8Path) -> Option<StaticGemfile> {
    let mut ruby_constraint: Option<String> = None;
    let mut deps: BTreeMap<String, GemfileDecl> = BTreeMap::new();
    let mut group_stack: Vec<Vec<String>> = Vec::new();

    for raw_line in content.lines() {
        let stripped = strip_ruby_comment(raw_line)?;
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        // Reject statement separators, line continuations, and blocks other
        // than `group ... do`.
        if line.contains(';') || line.ends_with('\\') || line.contains("<<") {
            return None;
        }

        if line == "end" {
            group_stack.pop()?;
            continue;
        }

        if let Some(rest) = strip_keyword(line, "source") {
            if rest.ends_with(" do") || rest == "do" || rest.contains('{') {
                return None;
            }
            let args = split_top_level_args(rest)?;
            if args.len() != 1 {
                return None;
            }
            parse_ruby_string(&args[0])?;
            continue;
        }

        if let Some(rest) = strip_keyword(line, "ruby") {
            if ruby_constraint.is_some() {
                return None;
            }
            let args = split_top_level_args(rest)?;
            if args.len() != 1 {
                return None;
            }
            let arg = args[0].trim();
            let ver = if let Some(s) = parse_ruby_string(arg) {
                s
            } else if let Some(file_arg) = arg.strip_prefix("file:") {
                let fname = parse_ruby_string(file_arg.trim())?;
                if fname != ".ruby-version" {
                    return None;
                }
                let rv_raw = std::fs::read_to_string(project_dir.join(".ruby-version")).ok()?;
                let rv = rv_raw.trim();
                let rv = rv
                    .strip_prefix("ruby-")
                    .or_else(|| rv.strip_prefix("ruby "))
                    .unwrap_or(rv)
                    .trim();
                rv.to_owned()
            } else {
                return None;
            };
            // Only accept an exact numeric Ruby version (e.g. `3.4.9`); let
            // Bundler evaluate constraints like `~> 3.4` or patchlevels.
            if ver.is_empty() || !ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return None;
            }
            ruby_constraint = Some(ver);
            continue;
        }

        if let Some(rest) = strip_keyword(line, "group") {
            let body = rest.strip_suffix(" do")?.trim();
            if body.is_empty() || body.contains('{') {
                return None;
            }
            let args = split_top_level_args(body)?;
            if args.is_empty() {
                return None;
            }
            let mut names = Vec::with_capacity(args.len());
            for a in args {
                names.push(parse_ruby_sym_or_str(a.trim())?);
            }
            group_stack.push(names);
            continue;
        }

        if let Some(rest) = strip_keyword(line, "gem") {
            if rest.ends_with(" do") || rest.contains(" if ") || rest.contains(" unless ") {
                return None;
            }
            let args = split_top_level_args(rest)?;
            if args.is_empty() {
                return None;
            }
            let name = parse_ruby_string(args[0].trim())?;
            if name.is_empty() || name == "bundler" || deps.contains_key(&name) {
                return None;
            }
            let mut reqs = Vec::new();
            let mut groups: Vec<String> = if group_stack.is_empty() {
                vec!["default".to_owned()]
            } else {
                group_stack.iter().flatten().cloned().collect()
            };
            let mut autorequire: Option<Vec<String>> = None;
            let mut saw_kw = false;

            for arg in &args[1..] {
                let a = arg.trim();
                if let Some((k, v)) = split_ruby_kwarg(a) {
                    saw_kw = true;
                    match k {
                        "require" => {
                            let val = v.trim();
                            if val == "false" || val == "nil" {
                                autorequire = Some(Vec::new());
                            } else if val == "true" {
                                autorequire = Some(vec![name.clone()]);
                            } else if let Some(s) = parse_ruby_string(val) {
                                autorequire = Some(vec![s]);
                            } else if let Some(arr) = parse_ruby_string_array(val) {
                                autorequire = Some(arr);
                            } else {
                                return None;
                            }
                        }
                        "group" => {
                            if !group_stack.is_empty() {
                                return None;
                            }
                            groups = vec![parse_ruby_sym_or_str(v.trim())?];
                        }
                        "groups" => {
                            if !group_stack.is_empty() {
                                return None;
                            }
                            groups = parse_ruby_sym_or_str_array(v.trim())?;
                        }
                        _ => return None,
                    }
                } else {
                    if saw_kw {
                        return None;
                    }
                    let req = parse_ruby_string(a)?;
                    reqs.push(normalize_gem_req(&req)?);
                }
            }

            let autorequire = autorequire.unwrap_or_else(|| vec![name.clone()]);
            deps.insert(
                name.clone(),
                GemfileDecl {
                    name,
                    reqs,
                    groups,
                    autorequire,
                },
            );
            continue;
        }

        // Any other Ruby statement → fall back to Bundler.
        return None;
    }

    if !group_stack.is_empty() {
        return None;
    }

    Some(StaticGemfile {
        ruby_constraint,
        deps,
    })
}

fn strip_ruby_comment(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if q == b'"' && b == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                return None;
            } else if b == q {
                quote = None;
            }
            out.push(b as char);
            i += 1;
            continue;
        }
        match b {
            b'#' => break,
            b'"' | b'\'' => {
                quote = Some(b);
                out.push(b as char);
            }
            b'`' => return None,
            _ => out.push(b as char),
        }
        i += 1;
    }
    if quote.is_some() {
        return None;
    }
    Some(out)
}

fn strip_keyword<'a>(line: &'a str, kw: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(kw)?;
    let first = rest.as_bytes().first().copied()?;
    if first == b' ' || first == b'\t' {
        Some(rest.trim())
    } else if first == b'(' && rest.ends_with(')') {
        Some(rest[1..rest.len() - 1].trim())
    } else {
        None
    }
}

fn split_top_level_args(s: &str) -> Option<Vec<String>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut bracket_depth: i32 = 0;
    let mut paren_depth: i32 = 0;
    for &b in bytes {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            cur.push(b as char);
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                cur.push(b as char);
            }
            b'[' => {
                bracket_depth += 1;
                cur.push('[');
            }
            b']' => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return None;
                }
                cur.push(']');
            }
            b'(' => {
                paren_depth += 1;
                cur.push('(');
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return None;
                }
                cur.push(')');
            }
            b',' if bracket_depth == 0 && paren_depth == 0 => {
                out.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(b as char),
        }
    }
    if quote.is_some() || bracket_depth != 0 || paren_depth != 0 {
        return None;
    }
    let last = cur.trim();
    if !last.is_empty() {
        out.push(last.to_owned());
    }
    Some(out)
}

fn parse_ruby_string(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() < 2 {
        return None;
    }
    let bytes = t.as_bytes();
    let q = bytes[0];
    if (q != b'"' && q != b'\'') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    // Reject escaped quotes/backslashes or internal unescaped quotes.
    if inner.contains('\\') || inner.as_bytes().contains(&q) {
        return None;
    }
    Some(inner.to_owned())
}

fn parse_ruby_sym_or_str(s: &str) -> Option<String> {
    let t = s.trim();
    if let Some(sym) = t.strip_prefix(':') {
        if sym.is_empty() || !sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        return Some(sym.to_owned());
    }
    parse_ruby_string(t)
}

fn parse_ruby_string_array(s: &str) -> Option<Vec<String>> {
    let t = s.trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let items = split_top_level_args(inner)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_ruby_string(&item)?);
    }
    Some(out)
}

fn parse_ruby_sym_or_str_array(s: &str) -> Option<Vec<String>> {
    let t = s.trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let items = split_top_level_args(inner)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_ruby_sym_or_str(&item)?);
    }
    Some(out)
}

fn split_ruby_kwarg(s: &str) -> Option<(&str, &str)> {
    let t = s.trim();
    // Hash-rocket `:key => val`
    if let Some(rest) = t.strip_prefix(':')
        && let Some((k, v)) = rest.split_once("=>")
    {
        let key = k.trim();
        if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some((key, v.trim()));
        }
    }
    // New-style `key: val` (only when identifier precedes `:`)
    if let Some((k, v)) = t.split_once(':') {
        let key = k.trim();
        if !key.is_empty()
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !v.starts_with(':')
        {
            return Some((key, v.trim()));
        }
    }
    None
}

fn normalize_gem_req(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let (op, ver) = if let Some(rest) = t.strip_prefix("~>") {
        ("~>", rest.trim())
    } else if let Some(rest) = t.strip_prefix(">=") {
        (">=", rest.trim())
    } else if let Some(rest) = t.strip_prefix("<=") {
        ("<=", rest.trim())
    } else if let Some(rest) = t.strip_prefix("!=") {
        ("!=", rest.trim())
    } else if let Some(rest) = t.strip_prefix('>') {
        (">", rest.trim())
    } else if let Some(rest) = t.strip_prefix('<') {
        ("<", rest.trim())
    } else if let Some(rest) = t.strip_prefix('=') {
        ("=", rest.trim())
    } else {
        ("=", t)
    };
    if ver.is_empty() || ver.contains(char::is_whitespace) {
        return None;
    }
    Some(format!("{op} {ver}"))
}

fn parse_gemfile_lock(content: &str) -> Option<ParsedLockfile> {
    let mut specs_by_name: BTreeMap<String, Vec<LockSpec>> = BTreeMap::new();
    let mut platforms: Vec<String> = Vec::new();
    let mut dependencies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ruby_version: Option<String> = None;
    let mut bundled_with: Option<String> = None;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Gem,
        GemSpecs,
        Platforms,
        Dependencies,
        Checksums,
        RubyVersion,
        BundledWith,
    }

    let mut sec = Section::None;
    let mut current_spec: Option<(String, usize)> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            sec = Section::None;
            current_spec = None;
            continue;
        }
        if !line.starts_with(' ') {
            current_spec = None;
            sec = match line {
                "GEM" => Section::Gem,
                "PLATFORMS" => Section::Platforms,
                "DEPENDENCIES" => Section::Dependencies,
                "CHECKSUMS" => Section::Checksums,
                "RUBY VERSION" => Section::RubyVersion,
                "BUNDLED WITH" => Section::BundledWith,
                // GIT, PATH, PLUGIN, or unknown section -> fall back to Bundler.
                _ => return None,
            };
            continue;
        }

        match sec {
            Section::Gem => {
                if line == "  specs:" {
                    sec = Section::GemSpecs;
                } else if line.starts_with("  remote: ") {
                    continue;
                } else {
                    return None;
                }
            }
            Section::GemSpecs => {
                if let Some(dep_line) = line.strip_prefix("      ") {
                    if dep_line.starts_with(' ') {
                        return None;
                    }
                    let (cur_name, cur_idx) = current_spec.as_ref()?;
                    let dep_name = dep_line.split_once(' ').map_or(dep_line, |(n, _)| n).trim();
                    if dep_name.is_empty() {
                        return None;
                    }
                    specs_by_name.get_mut(cur_name)?[*cur_idx]
                        .deps
                        .push(dep_name.to_owned());
                } else if let Some(spec_line) = line.strip_prefix("    ") {
                    if spec_line.starts_with(' ') {
                        return None;
                    }
                    let (name, rest) = spec_line.split_once(" (")?;
                    let ver_plat = rest.strip_suffix(')')?;
                    let (version, platform) = match ver_plat.split_once('-') {
                        Some((v, p)) => (v.to_owned(), p.to_owned()),
                        None => (ver_plat.to_owned(), "ruby".to_owned()),
                    };
                    if name.is_empty() || version.is_empty() || platform.is_empty() {
                        return None;
                    }
                    let entry = specs_by_name.entry(name.to_owned()).or_default();
                    let idx = entry.len();
                    entry.push(LockSpec {
                        name: name.to_owned(),
                        version,
                        platform,
                        deps: Vec::new(),
                    });
                    current_spec = Some((name.to_owned(), idx));
                } else {
                    return None;
                }
            }
            Section::Platforms => {
                let p = line.strip_prefix("  ")?.trim();
                if p.is_empty() {
                    return None;
                }
                platforms.push(p.to_owned());
            }
            Section::Dependencies => {
                let dep = line.strip_prefix("  ")?.trim();
                if dep.ends_with('!') {
                    // Pinned to a non-default source (path/git).
                    return None;
                }
                let (name, reqs) = if let Some((n, rest)) = dep.split_once(" (") {
                    let inner = rest.strip_suffix(')')?;
                    let mut parsed = Vec::new();
                    for part in inner.split(',') {
                        parsed.push(normalize_gem_req(part)?);
                    }
                    (n.trim(), parsed)
                } else {
                    (dep, Vec::new())
                };
                if name.is_empty() {
                    return None;
                }
                dependencies.insert(name.to_owned(), reqs);
            }
            Section::Checksums => continue,
            Section::RubyVersion => {
                let rv = line.strip_prefix("  ")?.trim();
                if rv.is_empty() || ruby_version.is_some() {
                    return None;
                }
                ruby_version = Some(rv.to_owned());
            }
            Section::BundledWith => {
                let bw = line.strip_prefix("  ")?.trim();
                if bw.is_empty() || bundled_with.is_some() {
                    return None;
                }
                bundled_with = Some(bw.to_owned());
            }
            Section::None => return None,
        }
    }

    let bundled_with = bundled_with?;
    if specs_by_name.is_empty() || platforms.is_empty() || dependencies.is_empty() {
        return None;
    }

    Some(ParsedLockfile {
        specs_by_name,
        platforms,
        dependencies,
        ruby_version,
        bundled_with,
    })
}

fn gemfile_matches_lockfile(gf: &StaticGemfile, lock: &ParsedLockfile) -> bool {
    if gf.deps.len() != lock.dependencies.len() {
        return false;
    }
    for (name, decl) in &gf.deps {
        let Some(lock_reqs) = lock.dependencies.get(name) else {
            return false;
        };
        let mut a = decl.reqs.clone();
        let mut b = lock_reqs.clone();
        a.sort();
        b.sort();
        // Bundler omits `>= 0` in DEPENDENCIES when no version was given.
        a.retain(|r| r != ">= 0");
        b.retain(|r| r != ">= 0");
        if a != b {
            return false;
        }
    }
    true
}

fn gemfile_autorequires(gf: &StaticGemfile, feature: &str) -> bool {
    gf.deps.values().any(|decl| {
        decl.groups.iter().any(|g| g == "default" || g == "test")
            && decl.autorequire.iter().any(|f| f == feature)
    })
}

fn lock_ruby_matches(lock_ruby: &str, ruby_ver: &str, patchlevel: i64) -> bool {
    let Some(rest) = lock_ruby.strip_prefix("ruby ") else {
        return false;
    };
    let rest = rest.trim();
    rest == ruby_ver || rest == format!("{ruby_ver}p{patchlevel}")
}

fn preferred_platforms(
    platform: &str,
    host_cpu: &str,
    host_os: &str,
    arch: &str,
    ext_files: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };

    let cpu = match host_cpu {
        "aarch64" if host_os.starts_with("darwin") => "arm64",
        "arm64" if host_os.starts_with("linux") => "aarch64",
        other => other,
    };

    if host_os.starts_with("linux") {
        let is_musl = host_os.contains("musl") || ext_files.iter().any(|p| p.contains("ld-musl"));
        let is_gnu = !is_musl
            && (host_os.contains("gnu")
                || ext_files
                    .iter()
                    .any(|p| p.contains("/libc.so.") || p.contains("ld-linux")));
        if is_musl {
            push(format!("{cpu}-linux-musl"));
        } else if is_gnu {
            push(format!("{cpu}-linux-gnu"));
        }
        push(format!("{cpu}-linux"));
    } else if let Some(ver_raw) = host_os.strip_prefix("darwin") {
        let major: String = ver_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !major.is_empty() {
            push(format!("{cpu}-darwin-{major}"));
            push(format!("{cpu}-darwin{major}"));
        }
        push(format!("{cpu}-darwin"));
    }

    push(platform.to_owned());
    push(arch.to_owned());
    push("ruby".to_owned());
    out
}

fn resolve_reachable_specs(
    gf: &StaticGemfile,
    lock: &ParsedLockfile,
    pref_platforms: &[String],
) -> Option<BTreeMap<String, LockSpec>> {
    let mut resolved: BTreeMap<String, LockSpec> = BTreeMap::new();
    let mut queue: VecDeque<String> = gf.deps.keys().cloned().collect();

    while let Some(name) = queue.pop_front() {
        if resolved.contains_key(&name) {
            continue;
        }
        let candidates = lock.specs_by_name.get(&name)?;
        let mut best_rank = usize::MAX;
        let mut best: Vec<&LockSpec> = Vec::new();
        for spec in candidates {
            if let Some(rank) = pref_platforms.iter().position(|p| p == &spec.platform) {
                if rank < best_rank {
                    best_rank = rank;
                    best.clear();
                    best.push(spec);
                } else if rank == best_rank {
                    best.push(spec);
                }
            }
        }
        if best.len() != 1 {
            return None;
        }
        let chosen = best[0].clone();
        for dep in &chosen.deps {
            if !resolved.contains_key(dep) {
                queue.push_back(dep.clone());
            }
        }
        resolved.insert(name, chosen);
    }

    Some(resolved)
}

struct VerifiedSpecs {
    gem_paths: Vec<String>,
    spec_files: Vec<String>,
    gem_dirs_by_name: BTreeMap<String, PathBuf>,
}

fn verify_specs_on_disk(
    selected: &BTreeMap<String, LockSpec>,
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    env: &ChildEnv,
) -> Option<VerifiedSpecs> {
    if api_ver.is_empty() || default_gem_dir.is_empty() {
        return None;
    }

    let mut all_roots: Vec<PathBuf> = Vec::new();
    let push_unique = |vec: &mut Vec<PathBuf>, p: PathBuf| {
        if !vec.contains(&p) {
            vec.push(p);
        }
    };

    if let Some(bp) = bundle_cfg.path.as_ref() {
        push_unique(&mut all_roots, bp.join("ruby").join(api_ver));
    }

    let mut shared_roots: Vec<PathBuf> = Vec::new();
    if let Some(gh) = env_var_pub(env, "GEM_HOME")
        && !gh.is_empty()
    {
        push_unique(&mut shared_roots, PathBuf::from(gh));
    }
    if let Some(gp) = env_var_pub(env, "GEM_PATH")
        && !gp.is_empty()
    {
        for entry in std::env::split_paths(&gp) {
            if !entry.as_os_str().is_empty() {
                push_unique(&mut shared_roots, entry);
            }
        }
    }
    let default_root = PathBuf::from(default_gem_dir);
    push_unique(&mut shared_roots, default_root.clone());
    if let Some(xdg) = env_var_pub(env, "XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        push_unique(
            &mut shared_roots,
            PathBuf::from(xdg).join("gem").join("ruby").join(api_ver),
        );
    } else if let Some(home) = env_var_pub(env, "HOME")
        && !home.is_empty()
    {
        let h = PathBuf::from(home);
        push_unique(
            &mut shared_roots,
            h.join(".local")
                .join("share")
                .join("gem")
                .join("ruby")
                .join(api_ver),
        );
        push_unique(&mut shared_roots, h.join(".gem").join("ruby").join(api_ver));
    }

    let project_roots: Vec<PathBuf> = if bundle_cfg.isolated && bundle_cfg.path.is_some() {
        all_roots.clone()
    } else {
        let mut r = all_roots.clone();
        for s in &shared_roots {
            push_unique(&mut r, s.clone());
        }
        r
    };

    let mut bundler_roots = all_roots;
    for s in &shared_roots {
        push_unique(&mut bundler_roots, s.clone());
    }

    let default_specs_dir = default_root.join("specifications").join("default");
    let mut gem_paths_set = BTreeSet::new();
    let mut spec_files_set = BTreeSet::new();
    let mut gem_dirs_by_name = BTreeMap::new();

    for spec in selected.values() {
        let full_name = spec.full_name();
        let roots = if spec.name == "bundler" {
            &bundler_roots
        } else {
            &project_roots
        };
        let mut found = false;
        for root in roots {
            let spec_file = root
                .join("specifications")
                .join(format!("{full_name}.gemspec"));
            let gem_dir = root.join("gems").join(&full_name);
            if spec_file.is_file() && gem_dir.is_dir() {
                spec_files_set.insert(spec_file.to_string_lossy().into_owned());
                gem_paths_set.insert(gem_dir.to_string_lossy().into_owned());
                gem_dirs_by_name.insert(spec.name.clone(), gem_dir);
                found = true;
                break;
            }
        }
        if !found && spec.platform == "ruby" {
            let def_spec = default_specs_dir.join(format!("{full_name}.gemspec"));
            if def_spec.is_file() {
                spec_files_set.insert(def_spec.to_string_lossy().into_owned());
                let gem_dir = default_root.join("gems").join(&full_name);
                if gem_dir.is_dir() {
                    gem_paths_set.insert(gem_dir.to_string_lossy().into_owned());
                    gem_dirs_by_name.insert(spec.name.clone(), gem_dir);
                }
                found = true;
            }
        }
        if !found {
            return None;
        }
    }

    Some(VerifiedSpecs {
        gem_paths: gem_paths_set.into_iter().collect(),
        spec_files: spec_files_set.into_iter().collect(),
        gem_dirs_by_name,
    })
}

fn compute_runner_version(selected: &BTreeMap<String, LockSpec>) -> String {
    let mut parts = Vec::new();
    if let Some(mt) = selected.get("minitest") {
        parts.push(format!("minitest {}", mt.version));
    }
    let rs: Vec<String> = RSPEC_GEMS
        .iter()
        .filter_map(|&n| selected.get(n).map(|s| format!("{n} {}", s.version)))
        .collect();
    if !rs.is_empty() {
        parts.push(rs.join(", "));
    }
    parts.join("; ")
}

fn compute_tz_source(
    selected: &BTreeMap<String, LockSpec>,
    gem_dirs: &BTreeMap<String, PathBuf>,
) -> Option<(String, Vec<String>)> {
    if !selected.contains_key("tzinfo") {
        return Some((String::new(), Vec::new()));
    }
    if selected.contains_key("tzinfo-data") {
        let dir = gem_dirs.get("tzinfo-data")?;
        if !dir.join("lib").join("tzinfo").join("data.rb").is_file() {
            return None;
        }
        return Some(("tzinfo-data".to_owned(), Vec::new()));
    }
    let iso = Path::new("/usr/share/misc/iso3166.tab").is_file()
        || Path::new("/usr/share/misc/iso3166").is_file();
    let dir = [
        "/usr/share/zoneinfo",
        "/usr/share/lib/zoneinfo",
        "/etc/zoneinfo",
    ]
    .iter()
    .map(Path::new)
    .find(|d| {
        d.is_dir()
            && (d.join("zone1970.tab").is_file() || d.join("zone.tab").is_file())
            && (d.join("iso3166.tab").is_file() || iso)
    });
    let Some(dir) = dir else {
        return Some(("unknown TZInfo::DataSourceNotFound".to_owned(), Vec::new()));
    };
    let ver = std::fs::read_to_string(dir.join("+VERSION"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let content = std::fs::read_to_string(dir.join("tzdata.zi")).ok()?;
            let first = content.lines().next()?;
            let after = first.split("version").nth(1)?.trim_start();
            let tok = after.split_whitespace().next()?;
            Some(tok.to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let mut files: Vec<String> = ["+VERSION", "tzdata.zi", "zone1970.tab", "zone.tab"]
        .iter()
        .map(|leaf| dir.join(leaf).to_string_lossy().into_owned())
        .collect();
    files.sort();
    files.dedup();
    Some((format!("zoneinfo {ver}"), files))
}

fn run_direct_ruby(
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
) -> Option<DirectRubyOutput> {
    let _s = vci_core::span!(
        info,
        "vci.adapter.tool",
        tool = "ruby (direct light probe)",
        boot = false
    );

    let tmp = tempfile::Builder::new().prefix("vci-dp-").tempdir().ok()?;
    let tmp_utf8 = Utf8PathBuf::try_from(tmp.path().to_path_buf()).ok()?;

    let mut cmd = Command::new(input.ruby);
    cmd.current_dir(input.project_dir).stdin(Stdio::null());
    apply_env(&mut cmd, input.env);
    for k in [
        "RUBYOPT",
        "RUBYLIB",
        "VCI_OUT",
        "VCI_TEST_ID",
        "VCI_RAILS_BATCH",
        "VCI_RAILS_BATCH_PID",
        "SPRING_SERVER_COMMAND",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("VCI_ROOT", input.project_dir.as_str())
        .env("VCI_REPO", input.repo_root.as_str())
        .env("TMPDIR", tmp_utf8.as_str())
        .env("RAILS_ENV", "test")
        .env("RACK_ENV", "test")
        .env("PARALLEL_WORKERS", "1")
        .env("DISABLE_SPRING", "1")
        .env("DISABLE_BOOTSNAP", "1")
        .env("BUNDLE_GEMFILE", input.gemfile.as_str())
        .env("VCI_DP_RAILS_APP", if input.rails_app { "1" } else { "0" })
        .env(
            "VCI_DP_SQLITE_AUTOREQ",
            if sqlite_autoreq { "1" } else { "0" },
        )
        .env("VCI_DP_SQLITE_CANDIDATES", sqlite_candidates)
        .env("VCI_DP_AR_VER", ar_ver)
        .env(
            "VCI_DP_BUNDLE_PATH",
            bundle_cfg
                .path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        )
        .env(
            "VCI_DP_BUNDLE_ISOLATED",
            if bundle_cfg.isolated { "1" } else { "0" },
        )
        .arg("--disable-gems")
        .arg("-e")
        .arg(DIRECT_RUBY_SCRIPT);

    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("VCI-DP-OK "))?;
    serde_json::from_str::<DirectRubyOutput>(line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_gemfile_parses_demo_rails_and_rspec() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".ruby-version"), "3.4.9\n").unwrap();
        let dir_u = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();

        let gf = r#"
source "https://rubygems.org"

ruby file: ".ruby-version"

gem "railties", "8.1.3.1"
gem "sqlite3", ">= 2.1"
gem "tzinfo-data"
gem "bootsnap", require: false

group :development, :test do
  gem "rspec-rails", "8.0.4"
  gem "factory_bot_rails", "6.5.1"
end
"#;
        let parsed = parse_static_gemfile(gf, &dir_u).expect("static gemfile parses");
        assert_eq!(parsed.ruby_constraint.as_deref(), Some("3.4.9"));
        assert_eq!(parsed.deps["railties"].reqs, vec!["= 8.1.3.1"]);
        assert_eq!(parsed.deps["sqlite3"].reqs, vec![">= 2.1"]);
        assert!(gemfile_autorequires(&parsed, "sqlite3"));
        assert!(!gemfile_autorequires(&parsed, "bootsnap"));
        assert_eq!(
            parsed.deps["rspec-rails"].groups,
            vec!["development", "test"]
        );
    }

    #[test]
    fn static_gemfile_rejects_path_git_platforms_and_bundler() {
        let dir = tempfile::tempdir().unwrap();
        let dir_u = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();

        for bad in [
            "gem \"foo\", path: \"../foo\"",
            "gem \"foo\", git: \"https://example.com/foo.git\"",
            "gem \"foo\", platforms: :mri",
            "gem \"bundler\", \"4.0.9\"",
            "gem \"foo\" if RUBY_VERSION >= \"3\"",
            "platforms :ruby do\n  gem \"foo\"\nend",
        ] {
            assert!(
                parse_static_gemfile(bad, &dir_u).is_none(),
                "expected fallback for: {bad}"
            );
        }
    }

    #[test]
    fn lockfile_parser_rejects_git_path_and_mismatched_deps() {
        let lock_ok = r#"GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.19.4-arm64-darwin)
      racc (~> 1.4)
    nokogiri (1.19.4-x86_64-linux-gnu)
      racc (~> 1.4)
    racc (1.8.1)

PLATFORMS
  arm64-darwin
  x86_64-linux-gnu

DEPENDENCIES
  nokogiri (= 1.19.4)

RUBY VERSION
  ruby 3.4.9

BUNDLED WITH
  4.0.9
"#;
        let parsed = parse_gemfile_lock(lock_ok).expect("valid lockfile");
        assert_eq!(parsed.bundled_with, "4.0.9");
        assert_eq!(parsed.specs_by_name["nokogiri"].len(), 2);

        let dir = tempfile::tempdir().unwrap();
        let dir_u = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();
        let gf_match = parse_static_gemfile("gem \"nokogiri\", \"1.19.4\"\n", &dir_u).unwrap();
        assert!(gemfile_matches_lockfile(&gf_match, &parsed));

        let gf_mismatch = parse_static_gemfile("gem \"nokogiri\", \"1.19.5\"\n", &dir_u).unwrap();
        assert!(!gemfile_matches_lockfile(&gf_mismatch, &parsed));

        let lock_path = format!("PATH\n  remote: .\n  specs:\n    a (1.0)\n\n{lock_ok}");
        assert!(parse_gemfile_lock(&lock_path).is_none());

        let lock_git = format!(
            "GIT\n  remote: https://x/y.git\n  revision: abc\n  specs:\n    a (1.0)\n\n{lock_ok}"
        );
        assert!(parse_gemfile_lock(&lock_git).is_none());
    }

    #[test]
    fn bundle_config_allows_ci_vendor_bundle_and_rejects_without() {
        let dir = tempfile::tempdir().unwrap();
        let dir_u = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();
        std::fs::create_dir_all(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_DEPLOYMENT: \"true\"\n",
        )
        .unwrap();

        let env = ChildEnv::default();
        let cfg = parse_bundle_env_and_configs(&dir_u, &dir_u, &env).expect("CI config allowed");
        assert_eq!(cfg.path, Some(dir.path().join("vendor/bundle")));
        assert!(cfg.isolated);

        std::fs::write(
            dir.path().join(".bundle/config"),
            "---\nBUNDLE_WITHOUT: \"development\"\n",
        )
        .unwrap();
        assert!(parse_bundle_env_and_configs(&dir_u, &dir_u, &env).is_none());
    }

    #[test]
    fn reachable_specs_excludes_other_platform_only_transitive_deps() {
        let lock = parse_gemfile_lock(
            r#"GEM
  remote: https://rubygems.org/
  specs:
    mac-only (1.0.0)
    top (1.0.0-arm64-darwin)
      mac-only (= 1.0.0)
    top (1.0.0-x86_64-linux-gnu)

PLATFORMS
  arm64-darwin
  x86_64-linux-gnu

DEPENDENCIES
  top (= 1.0.0)

BUNDLED WITH
  4.0.9
"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dir_u = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();
        let gf = parse_static_gemfile("gem \"top\", \"1.0.0\"\n", &dir_u).unwrap();
        let linux_prefs =
            preferred_platforms("x86_64-linux", "x86_64", "linux-gnu", "x86_64-linux", &[]);
        let resolved = resolve_reachable_specs(&gf, &lock, &linux_prefs).unwrap();
        assert!(resolved.contains_key("top"));
        assert_eq!(resolved["top"].platform, "x86_64-linux-gnu");
        assert!(!resolved.contains_key("mac-only"));
    }

    #[test]
    fn direct_probe_matches_bundler_probe_on_demo_apps() {
        use crate::Adapter;
        use crate::rails::RailsAdapter;

        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let probe_file = repo_root
            .join("ruby")
            .join("vci-collector")
            .join("vci_probe.rb");

        for app in ["demo/rails-app", "demo/rspec-app"] {
            let proj = repo_root.join(app);
            if !proj.join("Gemfile.lock").is_file() {
                continue;
            }
            let gemfile = proj.join("Gemfile");

            let mut no_cache_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> =
                std::env::vars_os().collect();
            no_cache_vars.push(("VCI_RAILS_PROBE_CACHE".into(), "0".into()));
            let direct_env: ChildEnv = Some(no_cache_vars.clone());

            no_cache_vars.push((DIRECT_PROBE_ENV.into(), "0".into()));
            let bundler_env: ChildEnv = Some(no_cache_vars);

            let bundler_adapter = RailsAdapter::new(&proj);
            let Ok(tv_bundler) = bundler_adapter.tool_versions_with_env(&bundler_env) else {
                // Ruby or demo bundle not installed in this test environment.
                continue;
            };

            // Confirm direct fast-path succeeds and is disabled by VCI_RAILS_DIRECT_PROBE=0.
            let direct = try_direct_ruby_light_probe(&DirectProbeInput {
                ruby: OsStr::new("ruby"),
                project_dir: &proj,
                repo_root: &repo_root,
                gemfile: &gemfile,
                loaded: &probe_file,
                rails_app: true,
                env: &direct_env,
            })
            .unwrap_or_else(|| panic!("expected direct probe to hit for {app}"));

            assert!(
                try_direct_ruby_light_probe(&DirectProbeInput {
                    ruby: OsStr::new("ruby"),
                    project_dir: &proj,
                    repo_root: &repo_root,
                    gemfile: &gemfile,
                    loaded: &probe_file,
                    rails_app: true,
                    env: &bundler_env,
                })
                .is_none()
            );

            let direct_adapter = RailsAdapter::new(&proj);
            let tv_direct = direct_adapter.tool_versions_with_env(&direct_env).unwrap();

            assert_eq!(tv_direct, tv_bundler, "ToolVersions mismatch for {app}");
            assert!(!direct.deps.gem_paths.is_empty());
            assert!(!direct.deps.spec_files.is_empty());
            assert!(!direct.deps.ext_files.is_empty());
        }
    }
}
