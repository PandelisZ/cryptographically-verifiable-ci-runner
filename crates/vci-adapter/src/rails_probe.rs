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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::ChildEnv;
use crate::cache_util::{
    GitRepo, canonicalize_path_cached, find_git_repo, looks_like_shim_path,
    resolve_executable_path, resolve_for_containment,
};
#[cfg(test)]
use crate::pytest::resolve_native_executable;
use crate::pytest::{
    NativeBinaryIdentity, StatFingerprint, env_var_pub, hash_env_matching, probe_cache_disabled,
    read_checked_cache, stat_fingerprint, write_checked_cache,
};
use crate::rails::{RailsLightDeps, gemfile_is_dynamic};
use crate::vitest::apply_env;

const DIRECT_PROBE_ENV: &str = "VCI_RAILS_DIRECT_PROBE";
const NATIVE_DIRECT_PROBE_ENV: &str = "VCI_RAILS_NATIVE_PROBE";
const FAST_BUNDLE_ENV: &str = "VCI_RAILS_FAST_BUNDLE";
const RAILS_BASE_RUBY_CACHE_BUCKET: &str = "rails-base-ruby-v1";
const RAILS_LD_CACHE_BUCKET: &str = "rails-ld-cache-v1";
const RAILS_RBCONFIG_CACHE_BUCKET: &str = "rails-rbconfig-v1";
const RAILS_SQLITE3_DSO_CACHE_BUCKET: &str = "rails-sqlite3-dso-v1";
const RAILS_DIRECT_PROBE_CACHE_BUCKET: &str = "rails-direct-probe-v2";
const RAILS_FAST_BUNDLE_CACHE_BUCKET: &str = "rails-fast-bundle-v2";
const RAILS_INODE_SHA256_CACHE_BUCKET: &str = "rails-so-sha256-v1";
pub(crate) const RAILS_PROBE_SCRIPT_CACHE_BUCKET: &str = "rails-probe-script-v1";
/// Minimum regular-file byte size eligible for the XDG inode->SHA-256 cache.
/// Small files (`.rb`, `.gemspec`) are faster to read and hash directly than
/// to look up in a separate cache file; large native `.so` extensions
/// (>= 256 KiB) benefit substantially across repeated cross-clone verifications.
const INODE_SHA256_MIN_BYTES: u64 = 256 * 1024;
/// Minimum total bytes beyond the single largest file before spawning worker
/// threads to parallelize SHA-256 hashing. Avoids thread-spawn overhead when
/// only one `.so` plus tiny `.rb`/`.gemspec` files need hashing.
const PARALLEL_HASH_MIN_REMAINING_BYTES: u64 = 512 * 1024;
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
    require "psych.so"
    if defined?(::Psych) && ::Psych.respond_to?(:libyaml_version)
      yaml_ver = ::Psych.libyaml_version.join(".")
    end
  rescue LoadError, StandardError
    yaml_ver = nil
  end
  if yaml_ver.nil?
    begin
      require "psych"
      yaml_ver = ::Psych::LIBYAML_VERSION if defined?(::Psych::LIBYAML_VERSION)
    rescue LoadError, StandardError
      dp_fallback!
    end
  end

  ar_ver = ENV["VCI_DP_AR_VER"].to_s
  db_yml = File.join(root, "config", "database.yml")
  if ENV["VCI_DP_SKIP_DB"] != "1" && !ar_ver.empty? && (File.exist?(db_yml) || ENV["DATABASE_URL"])
    begin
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
        loaded = nil
        unless defined?(::YAML)
          begin
            require "psych/parser"
            fast_yaml_handler = Class.new do
              attr_reader :root
              def initialize
                @stack = []
                @anchors = {}
                @root = nil
                @docs = 0
              end
              def event_location(*); end
              def start_stream(_); end
              def end_stream; end
              def start_document(*)
                @docs += 1
                throw(:dp_yaml_fallback) if @docs > 1
              end
              def end_document(_); end
              def empty; end
              def start_mapping(anchor, tag, _implicit, _style)
                throw(:dp_yaml_fallback) if tag && tag != "tag:yaml.org,2002:map"
                h = {}
                @anchors[anchor] = h if anchor
                @stack.push([:map, h, nil])
              end
              def end_mapping
                _, h, _ = @stack.pop
                push_val(h)
              end
              def start_sequence(anchor, tag, _implicit, _style)
                throw(:dp_yaml_fallback) if tag && tag != "tag:yaml.org,2002:seq"
                a = []
                @anchors[anchor] = a if anchor
                @stack.push([:seq, a])
              end
              def end_sequence
                _, a = @stack.pop
                push_val(a)
              end
              def alias(anchor)
                throw(:dp_yaml_fallback) unless @anchors.key?(anchor)
                push_val(@anchors[anchor])
              end
              def scalar(value, anchor, tag, _plain, quoted, _style)
                throw(:dp_yaml_fallback) if tag
                throw(:dp_yaml_fallback) if quoted && value == "<<"
                v = if quoted
                      value
                    else
                      case value
                      when "", "~", "null", "Null", "NULL" then nil
                      when "true", "True", "TRUE" then true
                      when "false", "False", "FALSE" then false
                      when /\A[+-]?(?:0|[1-9]\d*)\z/ then value.to_i
                      when /\A(?:y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF)\z/,
                           /\A:/,
                           /\A[+-]?0[0-7]+\z/,
                           /\A[+-]?0x[0-9a-fA-F]+\z/,
                           /\A[+-]?\d[\d_]*\.\d/,
                           /\A[+-]?\d+_\d/,
                           /\A\d{4}-\d{2}-\d{2}/,
                           /\A[+-]?\.(?:inf|Inf|INF|nan|NaN|NAN)\z/
                        throw(:dp_yaml_fallback)
                      else
                        value
                      end
                    end
                @anchors[anchor] = v if anchor
                push_val(v)
              end
              def push_val(v)
                if @stack.empty?
                  @root = v
                  return
                end
                top = @stack.last
                if top[0] == :seq
                  top[1] << v
                elsif top[2].nil?
                  top[2] = [v]
                else
                  k = top[2][0]
                  top[2] = nil
                  if k == "<<"
                    if v.is_a?(Hash)
                      v.each { |mk, mv| top[1][mk] = mv unless top[1].key?(mk) }
                    elsif v.is_a?(Array) && v.all?(Hash)
                      v.each { |mh| mh.each { |mk, mv| top[1][mk] = mv unless top[1].key?(mk) } }
                    else
                      throw(:dp_yaml_fallback)
                    end
                  else
                    top[1][k] = v
                  end
                end
              end
            end
            handler = fast_yaml_handler.new
            parsed = catch(:dp_yaml_fallback) do
              ::Psych::Parser.new(handler).parse(File.read(db_yml))
              :ok
            end
            loaded = (handler.root || {}) if parsed == :ok
          rescue LoadError, StandardError
            loaded = nil
          end
        end
        if loaded.nil?
          require "psych" unless defined?(::Psych::LIBYAML_VERSION)
          require "yaml" unless defined?(::YAML)
          loaded = if ::YAML.respond_to?(:unsafe_load_file)
            ::YAML.unsafe_load_file(db_yml) || {}
          else
            ::YAML.load_file(db_yml) || {}
          end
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
      rb_src = File.read(File.join(found_lib, "sqlite3.rb"))
      rb_code = rb_src.gsub(/^\s*#[^\n]*/, "")
      req_matches = rb_code.scan(/\brequire(?:_relative)?\s*\(?\s*["']([^"']+)["']/)
      standard_sqlite_loader = rb_code.include?("sqlite3_native") &&
        !rb_code.match?(/\b(?:FFI|Fiddle|DL|dlopen|SQLITE_LOADED_VERSION|load|autoload)\b/) &&
        req_matches.size == rb_code.scan(/\brequire(?:_relative)?\b/).size &&
        req_matches.all? do |m|
          %w[
            sqlite3/sqlite3_native
            sqlite3/#{$1}/sqlite3_native
            sqlite3/database
            sqlite3/version
            sqlite3/version_info
            sqlite3/constants
            sqlite3/errors
            sqlite3/pragmas
            sqlite3/resultset
            sqlite3/statement
            sqlite3/translator
            sqlite3/value
          ].include?(m[0])
        end
      loaded_native = false
      if standard_sqlite_loader
        begin
          minor = RUBY_VERSION[/\A\d+\.\d+/]
          begin
            require "sqlite3/#{minor}/sqlite3_native"
          rescue LoadError
            require "sqlite3/sqlite3_native"
          end
          loaded_native = defined?(::SQLite3::SQLITE_LOADED_VERSION) && !defined?(::FFI::DynamicLibrary)
        rescue LoadError, StandardError
          loaded_native = false
        end
      end
      require "sqlite3" unless loaded_native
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
  seen_maps = {}
  File.foreach("/proc/self/maps") do |line|
    p = line.split[5]
    next unless p && p.start_with?("/") && !seen_maps[p]
    seen_maps[p] = true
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeScriptMeta {
    pub size: u64,
    pub blake3: String,
    pub collector_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProbeScriptCacheEntry {
    written_at_sec: i64,
    canonical_path: String,
    stat: StatFingerprint,
    blake3: String,
    collector_version: Option<String>,
}

pub(crate) struct PendingProbeScriptCache {
    cache_dirs: Vec<Utf8PathBuf>,
    cache_key: String,
    canonical_path: String,
    stat: StatFingerprint,
    blake3: String,
    collector_version: Option<String>,
}

impl PendingProbeScriptCache {
    pub(crate) fn write(self) {
        self.write_at(current_unix_secs());
    }

    fn write_at(self, written_at_sec: i64) {
        if self.cache_dirs.is_empty() {
            return;
        }
        if self.stat.ino == 0 || is_stat_racy(&self.stat, written_at_sec) {
            return;
        }
        let entry = ProbeScriptCacheEntry {
            written_at_sec,
            canonical_path: self.canonical_path,
            stat: self.stat,
            blake3: self.blake3,
            collector_version: self.collector_version,
        };
        write_checked_cache(&self.cache_dirs, &self.cache_key, &entry);
    }
}

pub(crate) struct PreparedDirectInputs {
    pub ruby_bin: NativeBinaryIdentity,
    pub gemfile_bytes: Vec<u8>,
    pub lockfile_bytes: Arc<Vec<u8>>,
    pub db_yml_bytes: Option<Vec<u8>>,
    pub loaded_bytes: Option<Arc<Vec<u8>>>,
    /// Pre-parsed collector version from `vci_probe.rb` (populated from
    /// `read_probe_script_meta_cached` or `read_probe_file_cached_with_version`
    /// to avoid reading or rescanning `vci_probe.rb` on native-ELF plans).
    pub collector_version: Option<String>,
    /// Preloaded optional `.ruby-version` (`None` = not preloaded, `Some(None)` = confirmed absent).
    pub ruby_version_bytes: Option<Option<Vec<u8>>>,
    /// Preloaded optional `<project>/.bundle/config`.
    pub project_bundle_config_bytes: Option<Option<Vec<u8>>>,
    /// Preloaded optional `<repo>/.bundle/config`.
    pub repo_bundle_config_bytes: Option<Option<Vec<u8>>>,
    /// Preloaded optional `$HOME/.bundle/config`.
    pub home_bundle_config_bytes: Option<Option<Vec<u8>>>,
    /// True when `DirectProbeInput::project_dir` is already canonicalized.
    pub project_dir_canonical: bool,
    /// Already-resolved `rails-light-v3` XDG cache directories used to derive
    /// sibling bucket directories (`rails-base-ruby-v1`, `rails-direct-probe-v2`)
    /// without re-walking `.git` or re-canonicalizing cache roots.
    pub light_cache_dirs: Vec<Utf8PathBuf>,
    /// Per-entry existence flags for the parent `vci/` root of each directory
    /// in `light_cache_dirs`, captured in the same `run_light` pass so sibling
    /// bucket lookups (`rails-base-ruby-v1`) skip doomed `ENOENT` `statx` calls
    /// when a parent `vci/` root does not exist yet.
    pub light_cache_parent_exists: Vec<bool>,
    /// Already-resolved external cache roots snapshot from the same `run_light`
    /// pass (including cached immediate entries of each existing `vci/` parent)
    /// so sibling bucket lookups (`rails-sqlite3-dso-v1`, `rails-base-ruby-v1`)
    /// avoid repeating `statx` ENOENTs on absent bucket subdirectories.
    pub(crate) light_cache_roots: Option<Arc<RailsExternalCacheRoots>>,
}

pub(crate) struct DirectProbeInput<'a> {
    pub ruby: &'a OsStr,
    pub project_dir: &'a Utf8Path,
    pub raw_project_dir: &'a Utf8Path,
    pub repo_root: &'a Utf8Path,
    pub gemfile: &'a Utf8Path,
    pub loaded: &'a Utf8Path,
    pub rails_app: bool,
    pub env: &'a ChildEnv,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectProbeData {
    pub ruby: String,
    pub engine: String,
    pub rails: String,
    pub bundler: String,
    pub runner: String,
    pub platform: String,
    pub libs: String,
    pub db: String,
    /// `(name, version, platform)` tuples matching `vci_probe.rb`'s `gems` entries.
    pub gems: Vec<(String, String, String)>,
    pub gemfile: String,
}

impl DirectProbeData {
    /// Serialize into the canonical `VCI-PROBE` JSON line format used by the
    /// `rails-light-v3` cache (called off the foreground critical path).
    pub(crate) fn to_probe_line(&self) -> Option<String> {
        let gems_json: Vec<Value> = self
            .gems
            .iter()
            .map(|(name, version, platform)| {
                json!({
                    "name": name,
                    "version": version,
                    "platform": platform,
                    "source": "",
                })
            })
            .collect();
        let probe_json = json!({
            "ruby": self.ruby,
            "engine": self.engine,
            "rails": self.rails,
            "bundler": self.bundler,
            "runner": self.runner,
            "platform": self.platform,
            "libs": self.libs,
            "db": self.db,
            "gems": gems_json,
            "gemfile": self.gemfile,
            "taints": [],
            "natives": [],
        });
        serde_json::to_string(&probe_json).ok()
    }
}

pub(crate) struct DirectProbeOutput {
    pub data: DirectProbeData,
    pub deps: RailsLightDeps,
    pub pending_base_cache: Option<PendingBaseRubyCache>,
    pub pending_sqlite_cache: Option<PendingSqliteDsoCache>,
}

#[derive(Debug, Clone)]
struct SpeculativeBundleWork {
    hint_api_ver: String,
    hint_pref_platforms: Vec<String>,
    selected: BTreeMap<String, LockSpec>,
    vendor_gem_paths: BTreeSet<String>,
    vendor_spec_files: BTreeSet<String>,
    vendor_gem_dirs_by_name: BTreeMap<String, PathBuf>,
    vendor_spec_files_by_name: BTreeMap<String, PathBuf>,
    vendor_gem_path_stats: BTreeMap<String, StatFingerprint>,
    vendor_spec_file_stats: BTreeMap<String, StatFingerprint>,
    vendor_non_symlink_paths: HashSet<String>,
    remaining_spec_names: Vec<String>,
    tz_result: Option<(String, Vec<String>)>,
    tz_stats: BTreeMap<String, StatFingerprint>,
    tz_non_symlink_paths: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(skip)]
    precomputed_sha256s: BTreeMap<String, String>,
    #[serde(skip)]
    precomputed_blake3s: BTreeMap<String, String>,
    #[serde(skip)]
    precomputed_elf_witnesses: BTreeMap<String, SqliteTrackedWitness>,
    #[serde(skip)]
    precomputed_stats: BTreeMap<String, StatFingerprint>,
    #[serde(skip)]
    non_symlink_paths: HashSet<String>,
    #[serde(skip)]
    ext_files_canonical: bool,
    #[serde(skip)]
    extra_canonical_dirs: Vec<PathBuf>,
    #[serde(skip)]
    speculative_bundle: Option<SpeculativeBundleWork>,
    #[serde(skip)]
    pending_sqlite_cache: Option<Box<PendingSqliteDsoCache>>,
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

#[cfg(test)]
pub(crate) fn try_direct_ruby_light_probe(
    input: &DirectProbeInput<'_>,
) -> Option<DirectProbeOutput> {
    try_direct_ruby_light_probe_with_preloaded(input, None)
}

pub(crate) fn try_direct_ruby_light_probe_with_preloaded(
    input: &DirectProbeInput<'_>,
    preloaded: Option<&PreparedDirectInputs>,
) -> Option<DirectProbeOutput> {
    if direct_probe_disabled(input.env) {
        return None;
    }
    if input.loaded.file_name() != Some(RUBY_PROBE_FILE) {
        return None;
    }
    let ruby_bin = match preloaded {
        Some(pre) => pre.ruby_bin.clone(),
        None => resolve_ruby_native_executable(input.ruby, input.env)?,
    };

    let collector_version = match preloaded {
        Some(pre) => match pre.collector_version.as_ref() {
            Some(v) => v.clone(),
            None => match pre.loaded_bytes.as_ref() {
                Some(bytes) => parse_probe_collector_version(std::str::from_utf8(bytes).ok()?)?,
                None => read_probe_collector_version(input.loaded.as_std_path())?,
            },
        },
        None => read_probe_collector_version(input.loaded.as_std_path())?,
    };

    // Check env + .bundle/config files before doing any lockfile work.
    let bundle_cfg = parse_bundle_env_and_configs_with_preloaded(
        input.project_dir,
        input.repo_root,
        input.env,
        preloaded,
    )?;

    let (gemfile_text_owned, lock_text_owned);
    let (gemfile_text, lock_text) = match preloaded {
        Some(pre) => (
            std::str::from_utf8(&pre.gemfile_bytes).ok()?,
            std::str::from_utf8(&pre.lockfile_bytes).ok()?,
        ),
        None => {
            // Check Gemfile + Gemfile.lock exist and are strictly static / registry-only.
            let lockfile = if input.gemfile.file_name() == Some("gems.rb") {
                input.project_dir.join("gems.locked")
            } else {
                input.project_dir.join("Gemfile.lock")
            };
            let (_, gemfile_bytes) = read_regular_file_with_stat(input.gemfile.as_std_path())?;
            let (_, lockfile_bytes) = read_regular_file_with_stat(lockfile.as_std_path())?;
            gemfile_text_owned = String::from_utf8(gemfile_bytes).ok()?;
            lock_text_owned = String::from_utf8(lockfile_bytes).ok()?;
            (gemfile_text_owned.as_str(), lock_text_owned.as_str())
        }
    };
    if gemfile_is_dynamic(gemfile_text) {
        return None;
    }
    let static_gemfile = parse_static_gemfile_with_preloaded(
        gemfile_text,
        input.project_dir,
        preloaded.and_then(|p| p.ruby_version_bytes.as_ref()),
    )?;
    let lock = parse_gemfile_lock(lock_text)?;

    // Verify Gemfile declarations match Gemfile.lock DEPENDENCIES 1-for-1.
    if !gemfile_matches_lockfile(&static_gemfile, &lock) {
        return None;
    }

    // Reject ERB in config/database.yml (falls back to full probe / boot probe).
    let db_yml_owned: Option<Vec<u8>>;
    let db_yml_bytes: Option<&[u8]> = if input.rails_app {
        match preloaded {
            Some(pre) => pre.db_yml_bytes.as_deref(),
            None => {
                let db_yml = input.project_dir.join("config").join("database.yml");
                db_yml_owned = match read_regular_file_with_stat_or_missing(db_yml.as_std_path())? {
                    Some((_, bytes)) => {
                        if bytes.windows(2).any(|w| w == b"<%") {
                            return None;
                        }
                        Some(bytes)
                    }
                    None => None,
                };
                db_yml_owned.as_deref()
            }
        }
    } else {
        None
    };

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

    let ruby_version_hint = derive_ruby_version_hint(&static_gemfile, &lock);
    let project_dir_canonical = preloaded.is_some_and(|p| p.project_dir_canonical);
    let light_cache_dirs = preloaded
        .filter(|p| !p.light_cache_dirs.is_empty())
        .map(|p| p.light_cache_dirs.as_slice());
    let light_cache_parent_exists = preloaded
        .filter(|p| p.light_cache_parent_exists.len() == p.light_cache_dirs.len())
        .map(|p| p.light_cache_parent_exists.as_slice());
    let light_cache_roots = preloaded.and_then(|p| p.light_cache_roots.as_deref());

    // Reuse XDG-first cached direct Ruby probe across fresh clones/worktrees
    // when ruby/env/database.yml/sqlite3 and loaded shared libs match fail-closed,
    // otherwise run a single `ruby --disable-gems` invocation.
    let (mut ruby_out, pending_base_cache) = run_direct_ruby_cached_with_pending(
        input,
        &ruby_bin,
        &bundle_cfg,
        db_yml_bytes,
        sqlite_autoreq,
        &sqlite_candidates,
        ar_ver,
        ruby_version_hint
            .as_ref()
            .map(|(a, m)| (a.as_str(), m.as_str())),
        Some((&static_gemfile, &lock)),
        project_dir_canonical,
        light_cache_dirs,
        light_cache_parent_exists,
        light_cache_roots,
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

    // Fail-closed consumption of speculative vendored-bundle work overlapped
    // with `BASE_RUBY_INFLIGHT`: reuse only when `ruby_api_version` and the
    // full `preferred_platforms` list match verbatim.
    let matched_spec_bundle = ruby_out.speculative_bundle.take().filter(|sb| {
        sb.hint_api_ver == ruby_out.ruby_api_version && sb.hint_pref_platforms == pref_platforms
    });

    // Compute reachable transitive closure from Gemfile dependencies for this
    // platform, plus Bundler at `BUNDLED WITH`.
    let (selected, spec_bundle_for_verify) = if let Some(mut sb) = matched_spec_bundle {
        let sel = std::mem::take(&mut sb.selected);
        (sel, Some(sb))
    } else {
        let mut sel = resolve_reachable_specs(&static_gemfile, &lock, &pref_platforms)?;
        sel.insert(
            "bundler".to_owned(),
            LockSpec {
                name: "bundler".to_owned(),
                version: lock.bundled_with.clone(),
                platform: "ruby".to_owned(),
                deps: Vec::new(),
            },
        );
        (sel, None)
    };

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
    let (mut verified, precomputed_tz) = if let Some(sb) = spec_bundle_for_verify {
        for (k, v) in sb.tz_stats {
            ruby_out.precomputed_stats.entry(k).or_insert(v);
        }
        let tz_opt = sb.tz_result;
        let mut verified = finish_verify_specs_on_disk(
            &selected,
            sb.vendor_gem_paths,
            sb.vendor_spec_files,
            sb.vendor_gem_dirs_by_name,
            sb.vendor_spec_files_by_name,
            sb.vendor_gem_path_stats,
            sb.vendor_spec_file_stats,
            sb.vendor_non_symlink_paths,
            &sb.remaining_spec_names,
            &bundle_cfg,
            &ruby_out.ruby_api_version,
            &ruby_out.default_gem_dir,
            input.env,
            &ruby_out.precomputed_stats,
        )?;
        verified.non_symlink_paths.extend(sb.tz_non_symlink_paths);
        (verified, tz_opt)
    } else {
        let verified = verify_specs_on_disk(
            &selected,
            &bundle_cfg,
            &ruby_out.ruby_api_version,
            &ruby_out.default_gem_dir,
            input.env,
            &ruby_out.precomputed_stats,
        )?;
        (verified, None)
    };
    verified
        .non_symlink_paths
        .extend(ruby_out.non_symlink_paths);

    // Compute Rails, runner, tz, and libs strings matching vci_probe.rb.
    let rails_version = selected
        .get("railties")
        .map(|s| s.version.clone())
        .unwrap_or_default();

    let runner_version = compute_runner_version(&selected);
    let (tz_source, zoneinfo_files) = if input.rails_app {
        if let Some(tz) = precomputed_tz {
            tz
        } else {
            compute_tz_source(
                &selected,
                &verified.gem_dirs_by_name,
                &mut ruby_out.precomputed_stats,
                &mut verified.non_symlink_paths,
            )?
        }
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

    let gems_tuples: Vec<(String, String, String)> = selected
        .values()
        .map(|s| (s.name.clone(), s.version.clone(), s.platform.clone()))
        .collect();

    let data = DirectProbeData {
        ruby: format!("{}p{}", ruby_out.ruby_version, ruby_out.ruby_patchlevel),
        engine: format!("{} {}", ruby_out.ruby_engine, ruby_out.ruby_engine_version),
        rails: rails_version,
        bundler: lock.bundled_with,
        runner: runner_version,
        platform: ruby_out.platform,
        libs,
        db: if input.rails_app {
            ruby_out.db_adapters
        } else {
            String::new()
        },
        gems: gems_tuples,
        gemfile: input.gemfile.as_str().to_owned(),
    };

    let mut extra_verified_files = Vec::new();
    if sqlite_autoreq {
        if let Some(dir) = verified.gem_dirs_by_name.get("sqlite3") {
            extra_verified_files.push(
                dir.join("lib")
                    .join("sqlite3.rb")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        if let Some(spec_path) = verified.spec_files_by_name.get("sqlite3") {
            let spec_s = spec_path.to_string_lossy().into_owned();
            if let Some(st) = verified.spec_file_stats.get(&spec_s) {
                ruby_out
                    .precomputed_stats
                    .entry(spec_s.clone())
                    .or_insert_with(|| st.clone());
            }
            extra_verified_files.push(spec_s);
        }
    }
    if selected.contains_key("tzinfo-data")
        && let Some(dir) = verified.gem_dirs_by_name.get("tzinfo-data")
    {
        extra_verified_files.push(
            dir.join("lib")
                .join("tzinfo")
                .join("data.rb")
                .to_string_lossy()
                .into_owned(),
        );
    }
    extra_verified_files.sort();
    extra_verified_files.dedup();

    let mut canonical_prefixes = ruby_out.extra_canonical_dirs;
    if let Some(prefix) = Path::new(&ruby_bin.canonical_path)
        .parent()
        .and_then(Path::parent)
    {
        let p = prefix.to_path_buf();
        if !canonical_prefixes.contains(&p) {
            canonical_prefixes.push(p);
        }
    }

    let pending_sqlite_cache = ruby_out.pending_sqlite_cache.take().map(|b| *b);
    let deps = RailsLightDeps {
        has_path_gem: false,
        gem_paths: verified.gem_paths,
        spec_files: verified.spec_files,
        ext_files: ruby_out.ext_files,
        zoneinfo_files,
        extra_verified_files,
        gem_path_stats: verified.gem_path_stats,
        spec_file_stats: verified.spec_file_stats,
        non_symlink_gem_and_spec_paths: verified.non_symlink_paths,
        precomputed_sha256s: ruby_out.precomputed_sha256s,
        precomputed_blake3s: ruby_out.precomputed_blake3s,
        precomputed_elf_witnesses: ruby_out.precomputed_elf_witnesses,
        precomputed_stats: ruby_out.precomputed_stats,
        ext_files_canonical: ruby_out.ext_files_canonical,
        project_dir_canonical,
        canonical_prefixes,
    };

    Some(DirectProbeOutput {
        data,
        deps,
        pending_base_cache,
        pending_sqlite_cache,
    })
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

fn parse_probe_collector_version(text: &str) -> Option<String> {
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

/// Read a regular file and its [`StatFingerprint`] in a single `open`, `fstat`,
/// and direct `read(2)` loop sized to `meta.len() + 1` (avoiding `File::read_to_end`'s
/// second `fstat` and `Take::read_to_end`'s 8 KiB split-read probe). Returns
/// `None` when the file is not a regular file or exceeds `max_bytes` (when `Some`).
pub(crate) fn read_regular_file_with_stat_max(
    path: &Path,
    max_bytes: Option<u64>,
) -> Option<(StatFingerprint, Vec<u8>)> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if let Some(limit) = max_bytes
        && len > limit
    {
        return None;
    }
    let st = stat_fingerprint_from_meta(&meta);
    let init_cap = usize::try_from(len)
        .ok()?
        .min(64 * 1024 * 1024)
        .saturating_add(1);
    let mut buf = vec![0u8; init_cap];
    let mut pos = 0usize;
    loop {
        if pos == buf.len() {
            let next_len = buf.len().saturating_mul(2).max(pos.saturating_add(4096));
            let capped_len = match max_bytes.and_then(|l| usize::try_from(l).ok()) {
                Some(limit) => next_len.min(limit.saturating_add(1)),
                None => next_len,
            };
            if capped_len <= pos {
                return None;
            }
            buf.resize(capped_len, 0);
        }
        match f.read(&mut buf[pos..]) {
            Ok(0) => {
                buf.truncate(pos);
                break;
            }
            Ok(n) => {
                pos += n;
                if let Some(limit) = max_bytes
                    && (pos as u64) > limit
                {
                    return None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some((st, buf))
}

pub(crate) fn read_regular_file_with_stat(path: &Path) -> Option<(StatFingerprint, Vec<u8>)> {
    read_regular_file_with_stat_max(path, None)
}

/// Like [`read_regular_file_with_stat`], also returning whether `path`'s leaf
/// component is guaranteed not to be a symlink. On Unix this opens with
/// `O_NOFOLLOW` first (1 `openat` + 1 `fstat` for the common non-symlink case)
/// and falls back to following the symlink on `ELOOP` (`is_non_symlink = false`),
/// avoiding a separate leaf `statx(AT_SYMLINK_NOFOLLOW)` later.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_regular_file_with_stat_nonsymlink(path: &Path) -> Option<(StatFingerprint, Vec<u8>, bool)> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let (mut f, is_non_symlink) = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => (f, true),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => (std::fs::File::open(path).ok()?, false),
        Err(_) => return None,
    };
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let st = stat_fingerprint_from_meta(&meta);
    let init_cap = usize::try_from(len)
        .ok()?
        .min(64 * 1024 * 1024)
        .saturating_add(1);
    let mut buf = vec![0u8; init_cap];
    let mut pos = 0usize;
    loop {
        if pos == buf.len() {
            let next_len = buf.len().saturating_mul(2).max(pos.saturating_add(4096));
            buf.resize(next_len, 0);
        }
        match f.read(&mut buf[pos..]) {
            Ok(0) => {
                buf.truncate(pos);
                break;
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some((st, buf, is_non_symlink))
}

/// Like [`read_regular_file_with_stat`], distinguishing `NotFound` (`Some(None)`)
/// from other I/O errors or non-regular files (`None`) in a single `openat` +
/// `fstat` + sized `read` pass.
pub(crate) fn read_regular_file_with_stat_or_missing(
    path: &Path,
) -> Option<Option<(StatFingerprint, Vec<u8>)>> {
    use std::io::Read as _;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let st = stat_fingerprint_from_meta(&meta);
    let init_cap = usize::try_from(len)
        .ok()?
        .min(64 * 1024 * 1024)
        .saturating_add(1);
    let mut buf = vec![0u8; init_cap];
    let mut pos = 0usize;
    loop {
        if pos == buf.len() {
            let next_len = buf.len().saturating_mul(2).max(pos.saturating_add(4096));
            buf.resize(next_len, 0);
        }
        match f.read(&mut buf[pos..]) {
            Ok(0) => {
                buf.truncate(pos);
                break;
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(Some((st, buf)))
}

/// Process-wide singleflight + stat-validated cache for `vci_probe.rb` bytes +
/// parsed collector version so co-located Rails/RSpec projects share a single
/// read and version scan with zero-copy `Arc` hits, no lock held across disk
/// I/O, no redundant `statx` for waiters joining an active flight, and
/// fail-closed stat invalidation on subsequent calls.
pub(crate) fn read_probe_file_cached_with_version(
    path: &Path,
) -> Option<(Arc<Vec<u8>>, Option<String>)> {
    type ProbeFlightResult = Arc<OnceLock<Option<(Arc<Vec<u8>>, Option<String>)>>>;
    enum ProbeFlight {
        InFlight(ProbeFlightResult),
        Ready(StatFingerprint, Arc<Vec<u8>>, Option<String>),
        Failed,
    }
    type ProbeSlot = Arc<(Mutex<ProbeFlight>, Condvar)>;
    type ProbeCacheMap = Mutex<HashMap<PathBuf, ProbeSlot>>;
    static PROBE_FILE_CACHE: OnceLock<ProbeCacheMap> = OnceLock::new();

    struct ProbeFlightGuard {
        slot: ProbeSlot,
        result: ProbeFlightResult,
        done: bool,
    }
    impl Drop for ProbeFlightGuard {
        fn drop(&mut self) {
            if !self.done {
                let _ = self.result.set(None);
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, ProbeFlight::InFlight(_)) {
                    *st = ProbeFlight::Failed;
                    cv.notify_all();
                }
            }
        }
    }

    let now = current_unix_secs();
    let (slot, is_owner, inflight_result, cached_ready) = {
        let mut map = PROBE_FILE_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= 16 && !map.contains_key(path) {
            map.clear();
        }
        match map.get(path) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    ProbeFlight::Ready(cst, bytes, ver) => (
                        Arc::clone(existing),
                        false,
                        None,
                        Some((cst.clone(), Arc::clone(bytes), ver.clone())),
                    ),
                    ProbeFlight::InFlight(res) => {
                        (Arc::clone(existing), false, Some(Arc::clone(res)), None)
                    }
                    ProbeFlight::Failed => {
                        let res = Arc::new(OnceLock::new());
                        *st = ProbeFlight::InFlight(Arc::clone(&res));
                        (Arc::clone(existing), true, Some(res), None)
                    }
                }
            }
            None => {
                let res = Arc::new(OnceLock::new());
                let fresh = Arc::new((
                    Mutex::new(ProbeFlight::InFlight(Arc::clone(&res))),
                    Condvar::new(),
                ));
                map.insert(path.to_path_buf(), Arc::clone(&fresh));
                (fresh, true, Some(res), None)
            }
        }
    };

    if let Some((cached_st, bytes, ver)) = cached_ready {
        if !is_stat_racy(&cached_st, now) && stat_fingerprint(path).as_ref() == Some(&cached_st) {
            return Some((bytes, ver));
        }
        let (st, fresh_bytes) = read_regular_file_with_stat(path)?;
        let fresh_ver = std::str::from_utf8(&fresh_bytes)
            .ok()
            .and_then(parse_probe_collector_version);
        let arc = Arc::new(fresh_bytes);
        let (lock, cv) = &*slot;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !is_stat_racy(&st, now) {
            *state = ProbeFlight::Ready(st, Arc::clone(&arc), fresh_ver.clone());
        } else {
            *state = ProbeFlight::Failed;
        }
        cv.notify_all();
        return Some((arc, fresh_ver));
    }

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while matches!(*st, ProbeFlight::InFlight(_)) {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        // Share the exact flight's bytes even when the file's mtime was racy
        // (e.g. fresh CI checkout), while keeping persistent caching disabled
        // for subsequent non-concurrent calls.
        if let Some(Some((bytes, ver))) = inflight_result.as_ref().and_then(|r| r.get()) {
            return Some((Arc::clone(bytes), ver.clone()));
        }
        if let ProbeFlight::Ready(_, bytes, ver) = &*st {
            return Some((Arc::clone(bytes), ver.clone()));
        }
        drop(st);
        let (_, bytes) = read_regular_file_with_stat(path)?;
        let ver = std::str::from_utf8(&bytes)
            .ok()
            .and_then(parse_probe_collector_version);
        return Some((Arc::new(bytes), ver));
    }

    let result = inflight_result.expect("owner must have flight result");
    let mut guard = ProbeFlightGuard {
        slot: Arc::clone(&slot),
        result: Arc::clone(&result),
        done: false,
    };
    let (st, bytes) = read_regular_file_with_stat(path)?;
    let ver = std::str::from_utf8(&bytes)
        .ok()
        .and_then(parse_probe_collector_version);
    let arc = Arc::new(bytes);
    let _ = result.set(Some((Arc::clone(&arc), ver.clone())));
    {
        let (lock, cv) = &*slot;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !is_stat_racy(&st, now) {
            *state = ProbeFlight::Ready(st, Arc::clone(&arc), ver.clone());
        } else {
            *state = ProbeFlight::Failed;
        }
        cv.notify_all();
        guard.done = true;
    }
    Some((arc, ver))
}

fn probe_script_cache_key(path: &Path) -> String {
    let key_input = format!("vci-rails-probe-script-v1\0{}", path.to_string_lossy());
    vci_core::blake3_hex(key_input.as_bytes())
}

/// Stat-validated XDG + in-process singleflight lookup for `vci_probe.rb`'s
/// `(size, blake3, collector_version)`. Native-ELF plans only need those
/// fields (never the raw ~30 KiB Ruby source), so a warm XDG cache hit skips
/// opening and reading `vci_probe.rb` entirely while still invalidating
/// fail-closed on any mtime/ctime/size/inode/mode change or racy write.
///
/// On a cold XDG miss, returns `Some(PendingProbeScriptCache)` to the singleflight
/// owner so the caller can persist it in an existing background write thread
/// with zero foreground write overhead.
pub(crate) fn read_probe_script_meta_cached(
    path: &Path,
    existing_xdg_dirs: &[Utf8PathBuf],
    write_xdg_dirs: &[Utf8PathBuf],
) -> Option<(ProbeScriptMeta, Option<PendingProbeScriptCache>)> {
    read_probe_script_meta_cached_with_roots_at(
        path,
        existing_xdg_dirs,
        write_xdg_dirs,
        None,
        current_unix_secs(),
    )
}

pub(crate) fn read_probe_script_meta_cached_with_roots(
    path: &Path,
    cache_roots: Option<&RailsExternalCacheRoots>,
) -> Option<(ProbeScriptMeta, Option<PendingProbeScriptCache>)> {
    let write_dirs = cache_roots
        .map(|r| r.write_dirs(RAILS_PROBE_SCRIPT_CACHE_BUCKET))
        .unwrap_or_default();
    read_probe_script_meta_cached_with_roots_at(
        path,
        &[],
        &write_dirs,
        cache_roots,
        current_unix_secs(),
    )
}

#[cfg(test)]
fn read_probe_script_meta_cached_at(
    path: &Path,
    existing_xdg_dirs: &[Utf8PathBuf],
    write_xdg_dirs: &[Utf8PathBuf],
    now: i64,
) -> Option<(ProbeScriptMeta, Option<PendingProbeScriptCache>)> {
    read_probe_script_meta_cached_with_roots_at(path, existing_xdg_dirs, write_xdg_dirs, None, now)
}

fn read_probe_script_meta_cached_with_roots_at(
    path: &Path,
    existing_xdg_dirs: &[Utf8PathBuf],
    write_xdg_dirs: &[Utf8PathBuf],
    cache_roots: Option<&RailsExternalCacheRoots>,
    now: i64,
) -> Option<(ProbeScriptMeta, Option<PendingProbeScriptCache>)> {
    type MetaFlightResult = Arc<OnceLock<Option<ProbeScriptMeta>>>;
    enum MetaFlight {
        InFlight(MetaFlightResult),
        Ready(StatFingerprint, ProbeScriptMeta, Vec<Utf8PathBuf>),
        Failed,
    }
    type MetaSlot = Arc<(Mutex<MetaFlight>, Condvar)>;
    type MetaCacheMap = Mutex<HashMap<PathBuf, MetaSlot>>;
    static PROBE_SCRIPT_META_CACHE: OnceLock<MetaCacheMap> = OnceLock::new();

    struct MetaFlightGuard {
        slot: MetaSlot,
        result: MetaFlightResult,
        done: bool,
    }
    impl Drop for MetaFlightGuard {
        fn drop(&mut self) {
            if !self.done {
                let _ = self.result.set(None);
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, MetaFlight::InFlight(_)) {
                    *st = MetaFlight::Failed;
                    cv.notify_all();
                }
            }
        }
    }

    let read_from_dirs = |dirs: &[Utf8PathBuf],
                          cur_stat: &StatFingerprint,
                          now: i64|
     -> Option<(String, String, ProbeScriptMeta)> {
        if dirs.is_empty() || cur_stat.ino == 0 || is_stat_racy(cur_stat, now) {
            return None;
        }
        let path_str = path.to_string_lossy().into_owned();
        let cache_key = probe_script_cache_key(path);
        let entry: ProbeScriptCacheEntry = read_checked_cache(dirs, &cache_key)?;
        if entry.canonical_path != path_str
            || entry.stat != *cur_stat
            || is_stat_racy(&entry.stat, entry.written_at_sec)
        {
            return None;
        }
        let meta = ProbeScriptMeta {
            size: entry.stat.size,
            blake3: entry.blake3,
            collector_version: entry.collector_version,
        };
        Some((path_str, cache_key, meta))
    };

    let read_from_xdg =
        |cur_stat: &StatFingerprint, now: i64| -> Option<(String, String, ProbeScriptMeta)> {
            if let Some(roots) = cache_roots {
                roots.read_bucket_with_lazy_fallback(RAILS_PROBE_SCRIPT_CACHE_BUCKET, |dirs| {
                    read_from_dirs(dirs, cur_stat, now)
                })
            } else {
                read_from_dirs(existing_xdg_dirs, cur_stat, now)
            }
        };

    let has_xdg_reader = if let Some(roots) = cache_roots {
        roots
            .primary_existing_dir(RAILS_PROBE_SCRIPT_CACHE_BUCKET)
            .is_some()
            || roots
                .git_fallback_existing_dir(RAILS_PROBE_SCRIPT_CACHE_BUCKET)
                .is_some()
    } else {
        !existing_xdg_dirs.is_empty()
    };

    let read_from_disk =
        |now: i64| -> Option<(
            StatFingerprint,
            ProbeScriptMeta,
            Option<PendingProbeScriptCache>,
        )> {
            let (st, bytes) = read_regular_file_with_stat(path)?;
            let blake3 = vci_core::blake3_hex(&bytes);
            let collector_version = std::str::from_utf8(&bytes)
                .ok()
                .and_then(parse_probe_collector_version);
            let meta = ProbeScriptMeta {
                size: bytes.len() as u64,
                blake3: blake3.clone(),
                collector_version: collector_version.clone(),
            };
            let pending = (!write_xdg_dirs.is_empty() && st.ino != 0 && !is_stat_racy(&st, now))
                .then(|| PendingProbeScriptCache {
                    cache_dirs: write_xdg_dirs.to_vec(),
                    cache_key: probe_script_cache_key(path),
                    canonical_path: path.to_string_lossy().into_owned(),
                    stat: st.clone(),
                    blake3,
                    collector_version,
                });
            Some((st, meta, pending))
        };

    let (slot, is_owner, inflight_result, cached_ready) = {
        let mut map = PROBE_SCRIPT_META_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= 16 && !map.contains_key(path) {
            map.clear();
        }
        match map.get(path) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    MetaFlight::Ready(cst, meta, scheduled_dirs) => (
                        Arc::clone(existing),
                        false,
                        None,
                        Some((cst.clone(), meta.clone(), scheduled_dirs.clone())),
                    ),
                    MetaFlight::InFlight(res) => {
                        (Arc::clone(existing), false, Some(Arc::clone(res)), None)
                    }
                    MetaFlight::Failed => {
                        let res = Arc::new(OnceLock::new());
                        *st = MetaFlight::InFlight(Arc::clone(&res));
                        (Arc::clone(existing), true, Some(res), None)
                    }
                }
            }
            None => {
                let res = Arc::new(OnceLock::new());
                let fresh = Arc::new((
                    Mutex::new(MetaFlight::InFlight(Arc::clone(&res))),
                    Condvar::new(),
                ));
                map.insert(path.to_path_buf(), Arc::clone(&fresh));
                (fresh, true, Some(res), None)
            }
        }
    };

    if let Some((cached_st, meta, scheduled_dirs)) = cached_ready {
        let cur_stat = stat_fingerprint(path)?;
        if !is_stat_racy(&cached_st, now) && cur_stat == cached_st {
            let missing_write_dirs: Vec<Utf8PathBuf> = write_xdg_dirs
                .iter()
                .filter(|d| !scheduled_dirs.contains(*d))
                .cloned()
                .collect();
            let pending = (!missing_write_dirs.is_empty()
                && cur_stat.ino != 0
                && !is_stat_racy(&cur_stat, now)
                && read_from_xdg(&cur_stat, now).is_none())
            .then(|| {
                let (lock, _) = &*slot;
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                if let MetaFlight::Ready(ref st_cur, _, ref mut dirs) = *state
                    && *st_cur == cur_stat
                {
                    for d in &missing_write_dirs {
                        if !dirs.contains(d) {
                            dirs.push(d.clone());
                        }
                    }
                }
                PendingProbeScriptCache {
                    cache_dirs: missing_write_dirs,
                    cache_key: probe_script_cache_key(path),
                    canonical_path: path.to_string_lossy().into_owned(),
                    stat: cur_stat,
                    blake3: meta.blake3.clone(),
                    collector_version: meta.collector_version.clone(),
                }
            });
            return Some((meta, pending));
        }
        if let Some((_, _, xdg_meta)) = read_from_xdg(&cur_stat, now) {
            let (lock, cv) = &*slot;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            *state = MetaFlight::Ready(cur_stat, xdg_meta.clone(), write_xdg_dirs.to_vec());
            cv.notify_all();
            return Some((xdg_meta, None));
        }
        let (st, fresh_meta, pending) = read_from_disk(now)?;
        let (lock, cv) = &*slot;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !is_stat_racy(&st, now) {
            let dirs = if pending.is_some() {
                write_xdg_dirs.to_vec()
            } else {
                Vec::new()
            };
            *state = MetaFlight::Ready(st, fresh_meta.clone(), dirs);
        } else {
            *state = MetaFlight::Failed;
        }
        cv.notify_all();
        return Some((fresh_meta, pending));
    }

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while matches!(*st, MetaFlight::InFlight(_)) {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        // Share the active flight's metadata with concurrent waiters even when
        // `vci_probe.rb` has a racy mtime (fresh checkout), while keeping
        // persistent caching disabled for subsequent non-concurrent calls.
        if let Some(Some(meta)) = inflight_result.as_ref().and_then(|r| r.get()) {
            return Some((meta.clone(), None));
        }
        if let MetaFlight::Ready(_, meta, _) = &*st {
            return Some((meta.clone(), None));
        }
        drop(st);
        if has_xdg_reader {
            let cur_stat = stat_fingerprint(path)?;
            if let Some((_, _, xdg_meta)) = read_from_xdg(&cur_stat, now) {
                return Some((xdg_meta, None));
            }
        }
        let (_, meta, pending) = read_from_disk(now)?;
        return Some((meta, pending));
    }

    let result = inflight_result.expect("owner must have flight result");
    let mut guard = MetaFlightGuard {
        slot: Arc::clone(&slot),
        result: Arc::clone(&result),
        done: false,
    };
    if has_xdg_reader {
        let cur_stat = stat_fingerprint(path)?;
        if let Some((_, _, xdg_meta)) = read_from_xdg(&cur_stat, now) {
            let _ = result.set(Some(xdg_meta.clone()));
            let (lock, cv) = &*slot;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            *state = MetaFlight::Ready(cur_stat, xdg_meta.clone(), write_xdg_dirs.to_vec());
            cv.notify_all();
            guard.done = true;
            return Some((xdg_meta, None));
        }
    }
    let (st, meta, pending) = read_from_disk(now)?;
    let _ = result.set(Some(meta.clone()));
    {
        let (lock, cv) = &*slot;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !is_stat_racy(&st, now) {
            let dirs = if pending.is_some() {
                write_xdg_dirs.to_vec()
            } else {
                Vec::new()
            };
            *state = MetaFlight::Ready(st, meta.clone(), dirs);
        } else {
            *state = MetaFlight::Failed;
        }
        cv.notify_all();
        guard.done = true;
    }
    Some((meta, pending))
}

#[cfg(test)]
pub(crate) fn read_probe_file_cached(path: &Path) -> Option<Arc<Vec<u8>>> {
    read_probe_file_cached_with_version(path).map(|(b, _)| b)
}

fn read_probe_collector_version(path: &Path) -> Option<String> {
    read_probe_file_cached_with_version(path)?.1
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
    parse_simple_bundle_config_text(&text, base_dir, cfg)
}

fn parse_simple_bundle_config_maybe_preloaded(
    path: &Path,
    base_dir: Option<&Utf8Path>,
    preloaded: Option<&Option<Vec<u8>>>,
    cfg: &mut BundleConfig,
) -> Option<()> {
    match preloaded {
        Some(None) => Some(()),
        Some(Some(bytes)) => {
            let text = std::str::from_utf8(bytes).ok()?;
            parse_simple_bundle_config_text(text, base_dir, cfg)
        }
        None => parse_simple_bundle_config_file(path, base_dir, cfg),
    }
}

fn parse_simple_bundle_config_text(
    text: &str,
    base_dir: Option<&Utf8Path>,
    cfg: &mut BundleConfig,
) -> Option<()> {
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
            } else {
                base_dir?.as_std_path().join(p)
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
    parse_bundle_env_and_configs_with_preloaded(project_dir, repo_root, env, None)
}

fn parse_bundle_env_and_configs_with_preloaded(
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    env: &ChildEnv,
    preloaded: Option<&PreparedDirectInputs>,
) -> Option<BundleConfig> {
    // Reject env vars that alter Bundler resolution, groups, or config paths.
    let mut env_bundle_path: Option<String> = None;
    let mut env_isolated: Option<bool> = None;
    let mut reject = false;

    for_each_env_var(env, |k, v| {
        if v.is_empty() {
            return true;
        }
        let Some(k_str) = k.to_str() else {
            return true;
        };
        if k_str == "RUBYGEMS_GEMDEPS" || k_str == "RAILS_GROUPS" || k_str.starts_with("BUNDLER_") {
            reject = true;
            return false;
        }
        if k_str.starts_with("GEM_") && !matches!(k_str, "GEM_HOME" | "GEM_PATH") {
            reject = true;
            return false;
        }
        if k_str.starts_with("BUNDLE_") {
            if k_str == "BUNDLE_GEMFILE" {
                // Overwritten to self.gemfile() by ruby_cmd.
                return true;
            } else if k_str == "BUNDLE_PATH" {
                env_bundle_path = Some(v.to_string_lossy().into_owned());
            } else if matches!(
                k_str,
                "BUNDLE_DEPLOYMENT" | "BUNDLE_FROZEN" | "BUNDLE_DISABLE_SHARED_GEMS"
            ) {
                let v_str = v.to_string_lossy();
                match is_truthy_bundle_bool(&v_str) {
                    Some(true) => env_isolated = Some(true),
                    Some(false) => {}
                    None => {
                        reject = true;
                        return false;
                    }
                }
            } else if is_benign_bundle_key(k_str) {
                return true;
            } else {
                reject = true;
                return false;
            }
        }
        true
    });
    if reject {
        return None;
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
        parse_simple_bundle_config_maybe_preloaded(
            &p,
            None,
            preloaded.and_then(|pr| pr.home_bundle_config_bytes.as_ref()),
            &mut cfg,
        )?;
    }
    if repo_root != project_dir {
        let p = repo_root.join(".bundle").join("config");
        parse_simple_bundle_config_maybe_preloaded(
            p.as_std_path(),
            Some(repo_root),
            preloaded.and_then(|pr| pr.repo_bundle_config_bytes.as_ref()),
            &mut cfg,
        )?;
    }
    let proj_cfg = project_dir.join(".bundle").join("config");
    parse_simple_bundle_config_maybe_preloaded(
        proj_cfg.as_std_path(),
        Some(project_dir),
        preloaded.and_then(|pr| pr.project_bundle_config_bytes.as_ref()),
        &mut cfg,
    )?;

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

fn for_each_env_var(env: &ChildEnv, mut f: impl FnMut(&OsStr, &OsStr) -> bool) {
    match env {
        Some(vars) => {
            // Preserve last-wins semantics when a caller passes duplicate keys.
            let mut seen: std::collections::HashSet<&OsStr> =
                std::collections::HashSet::with_capacity(vars.len());
            for (k, v) in vars.iter().rev() {
                if seen.insert(k.as_os_str()) && !f(k.as_os_str(), v.as_os_str()) {
                    break;
                }
            }
        }
        None => {
            for (k, v) in std::env::vars_os() {
                if !f(k.as_os_str(), v.as_os_str()) {
                    break;
                }
            }
        }
    }
}

/// Strict static Gemfile parser. Returns `None` on any unrecognized statement,
/// block, conditional, or non-registry option so the caller falls back to
/// Bundler.
fn parse_static_gemfile(content: &str, project_dir: &Utf8Path) -> Option<StaticGemfile> {
    parse_static_gemfile_with_preloaded(content, project_dir, None)
}

fn parse_static_gemfile_with_preloaded(
    content: &str,
    project_dir: &Utf8Path,
    preloaded_ruby_version: Option<&Option<Vec<u8>>>,
) -> Option<StaticGemfile> {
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
            } else {
                let file_arg = arg.strip_prefix("file:")?;
                let fname = parse_ruby_string(file_arg.trim())?;
                if fname != ".ruby-version" {
                    return None;
                }
                let rv_raw = match preloaded_ruby_version {
                    Some(Some(bytes)) => std::str::from_utf8(bytes).ok()?.to_owned(),
                    Some(None) => return None,
                    None => std::fs::read_to_string(project_dir.join(".ruby-version")).ok()?,
                };
                let rv = rv_raw.trim();
                let rv = rv
                    .strip_prefix("ruby-")
                    .or_else(|| rv.strip_prefix("ruby "))
                    .unwrap_or(rv)
                    .trim();
                rv.to_owned()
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
                            } else {
                                autorequire = Some(parse_ruby_string_array(val)?);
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
                } else {
                    let spec_line = line.strip_prefix("    ")?;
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
    spec_files_by_name: BTreeMap<String, PathBuf>,
    gem_path_stats: BTreeMap<String, StatFingerprint>,
    spec_file_stats: BTreeMap<String, StatFingerprint>,
    /// Verified non-symlink gem directories and gemspec paths observed during
    /// `verify_specs_on_disk` so `RelocatablePath` encoding can skip redundant
    /// leaf `symlink_metadata` syscalls.
    non_symlink_paths: HashSet<String>,
}

/// Stat `path` with `symlink_metadata` first so non-symlink paths return both
/// their [`StatFingerprint`] and `is_non_symlink == true` in a single `statx`
/// syscall; symlinks fall back to `stat_fingerprint` with `is_non_symlink == false`.
fn stat_fingerprint_with_nonsymlink(path: &Path) -> Option<(StatFingerprint, bool)> {
    let lmeta = std::fs::symlink_metadata(path).ok()?;
    if !lmeta.file_type().is_symlink() {
        return Some((stat_fingerprint_from_meta(&lmeta), true));
    }
    stat_fingerprint(path).map(|st| (st, false))
}

fn stat_is_regular_file(st: &StatFingerprint, path: &Path) -> bool {
    #[cfg(unix)]
    {
        let _ = path;
        (st.mode & 0o170000) == 0o100000
    }
    #[cfg(not(unix))]
    {
        let _ = st;
        path.is_file()
    }
}

fn stat_is_directory(st: &StatFingerprint, path: &Path) -> bool {
    #[cfg(unix)]
    {
        let _ = path;
        (st.mode & 0o170000) == 0o040000
    }
    #[cfg(not(unix))]
    {
        let _ = st;
        path.is_dir()
    }
}

/// Derive a speculative `(ruby_api_version, minor_ver)` hint (e.g. `("3.4.0", "3.4")`)
/// from the parsed Gemfile/Gemfile.lock so `sqlite3_native.so` probing can overlap
/// with `probe_base_ruby`. The hint is verified fail-closed against the actual
/// base Ruby `ruby_api_version`, `minor_ver`, and `arch` before any speculative
/// result is used.
fn derive_ruby_version_hint(
    static_gemfile: &StaticGemfile,
    lock: &ParsedLockfile,
) -> Option<(String, String)> {
    let raw = static_gemfile
        .ruby_constraint
        .as_deref()
        .or(lock.ruby_version.as_deref())?;
    let s = raw
        .trim()
        .strip_prefix("ruby ")
        .or_else(|| raw.trim().strip_prefix("ruby-"))
        .unwrap_or(raw.trim());
    let mut parts = s.split('.');
    let major = parts.next()?;
    let minor_raw = parts.next()?;
    let minor: String = minor_raw
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .map(|b| b as char)
        .collect();
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) || minor.is_empty() {
        return None;
    }
    Some((format!("{major}.{minor}.0"), format!("{major}.{minor}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirEntryKind {
    RegularFile,
    Directory,
    Other,
}

#[cfg(target_os = "linux")]
fn read_dir_kinds(dir: &Path) -> Option<HashMap<OsString, DirEntryKind>> {
    use std::ffi::CString;
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};

    let c_path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };

    // Direct `SYS_getdents64` into an 8 KiB aligned stack buffer avoids glibc
    // `opendir`'s `fstat` syscall + 32 KiB heap allocation with 0 `fcntl`.
    // Kernel ABI layout on all Linux architectures:
    //   0..8   d_ino    (u64)
    //   8..16  d_off    (i64)
    //   16..18 d_reclen (u16, native endian)
    //   18     d_type   (u8)
    //   19..   d_name   (NUL-terminated byte string)
    const DIRENT64_HEADER_LEN: usize = 19;
    let mut buf = std::mem::MaybeUninit::<[u64; 1024]>::uninit();
    let buf_len = std::mem::size_of_val(&buf);
    let raw_fd = file.as_raw_fd();
    let mut map = HashMap::with_capacity(64);
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                raw_fd as libc::c_uint,
                buf.as_mut_ptr(),
                buf_len as libc::size_t,
            )
        };
        if n == 0 {
            break;
        }
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        let nread = usize::try_from(n).ok()?;
        if nread > buf_len {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), nread) };
        let mut offset = 0usize;
        while offset + DIRENT64_HEADER_LEN <= nread {
            let reclen = usize::from(u16::from_ne_bytes([bytes[offset + 16], bytes[offset + 17]]));
            if reclen < DIRENT64_HEADER_LEN || offset + reclen > nread {
                return None;
            }
            let d_type = bytes[offset + 18];
            let name_field = &bytes[offset + DIRENT64_HEADER_LEN..offset + reclen];
            let name_len = name_field
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_field.len());
            let name_bytes = &name_field[..name_len];
            if name_bytes != b"." && name_bytes != b".." {
                // Only `DT_REG` and `DT_DIR` guarantee a non-symlink entry.
                // `DT_LNK`, `DT_UNKNOWN`, and special files map to `Other`
                // so callers fall back to `statx` fail-closed.
                let kind = match d_type {
                    libc::DT_REG => DirEntryKind::RegularFile,
                    libc::DT_DIR => DirEntryKind::Directory,
                    _ => DirEntryKind::Other,
                };
                map.insert(OsString::from_vec(name_bytes.to_vec()), kind);
            }
            offset += reclen;
        }
    }
    Some(map)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_dir_kinds(dir: &Path) -> Option<HashMap<OsString, DirEntryKind>> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut map = HashMap::new();
    for entry in rd {
        let Ok(entry) = entry else {
            return None;
        };
        let kind = match entry.file_type() {
            Ok(ft) if ft.is_file() => DirEntryKind::RegularFile,
            Ok(ft) if ft.is_dir() => DirEntryKind::Directory,
            _ => DirEntryKind::Other,
        };
        map.insert(entry.file_name(), kind);
    }
    Some(map)
}

/// Active-flight-only singleflight wrapper around [`read_dir_kinds`] so
/// concurrent `rails` + `rspec` probes sharing a `BUNDLE_PATH` or `GEM_HOME`
/// coalesce overlapping `<root>/{gems,specifications}` scans into one
/// `getdents64` pass.
///
/// The in-flight slot is removed unconditionally on completion (including on
/// panic via `Drop`), so zero state is retained across sequential calls and
/// any filesystem mutation between calls always observes fresh entries.
#[cfg(unix)]
fn read_dir_kinds_inflight(dir: &Path) -> Option<Arc<HashMap<OsString, DirEntryKind>>> {
    type DirKindsResult = Option<Arc<HashMap<OsString, DirEntryKind>>>;
    type DirKindsSlot = Arc<(Mutex<Option<DirKindsResult>>, Condvar)>;
    static INFLIGHT: OnceLock<Mutex<HashMap<PathBuf, DirKindsSlot>>> = OnceLock::new();

    struct Cleanup {
        key: PathBuf,
        slot: DirKindsSlot,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(map) = INFLIGHT.get() {
                let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
                if g.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
                    g.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
            if res.is_none() {
                *res = Some(None);
            }
            cv.notify_all();
        }
    }

    let key = dir.to_path_buf();
    let (slot, is_owner) = {
        let map = INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
        let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let s: DirKindsSlot = Arc::new((Mutex::new(None), Condvar::new()));
            g.insert(key.clone(), Arc::clone(&s));
            (s, true)
        }
    };

    if is_owner {
        let _cleanup = Cleanup {
            key,
            slot: Arc::clone(&slot),
        };
        let result = read_dir_kinds(dir).map(Arc::new);
        let (lock, cv) = &*slot;
        {
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            *g = Some(result.clone());
        }
        cv.notify_all();
        result
    } else {
        let (lock, cv) = &*slot;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() {
            g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g.as_ref().cloned().flatten()
    }
}

/// Verify that a batch of paths exist with the expected kind (`expect_dir`),
/// using one `read_dir` (`getdents64`) per shared parent directory on Unix
/// when multiple paths share a parent and falling back to `stat` for symlinks
/// (`DT_LNK`) or `DT_UNKNOWN` entries.
pub(crate) fn verify_paths_exist_batched(paths: &[(PathBuf, bool)]) -> bool {
    if paths.is_empty() {
        return true;
    }
    #[cfg(unix)]
    {
        let mut counts: HashMap<&Path, usize> = HashMap::new();
        for (p, _) in paths {
            if let Some(parent) = p.parent() {
                *counts.entry(parent).or_insert(0) += 1;
            }
        }
        let mut dir_cache: HashMap<&Path, Option<Arc<HashMap<OsString, DirEntryKind>>>> =
            HashMap::new();
        for (p, expect_dir) in paths {
            let Some(parent) = p.parent() else {
                let ok = if *expect_dir { p.is_dir() } else { p.is_file() };
                if !ok {
                    return false;
                }
                continue;
            };
            let Some(name) = p.file_name() else {
                let ok = if *expect_dir { p.is_dir() } else { p.is_file() };
                if !ok {
                    return false;
                }
                continue;
            };
            if counts.get(parent).copied().unwrap_or(0) >= DIR_SCAN_MIN_ENTRIES {
                let listing = dir_cache
                    .entry(parent)
                    .or_insert_with(|| read_dir_kinds_inflight(parent));
                if let Some(map) = listing.as_ref() {
                    match map.get(name) {
                        Some(DirEntryKind::Directory) if *expect_dir => continue,
                        Some(DirEntryKind::RegularFile) if !*expect_dir => continue,
                        Some(DirEntryKind::Other) => {
                            let ok = if *expect_dir { p.is_dir() } else { p.is_file() };
                            if !ok {
                                return false;
                            }
                            continue;
                        }
                        _ => return false,
                    }
                }
            }
            let ok = if *expect_dir { p.is_dir() } else { p.is_file() };
            if !ok {
                return false;
            }
        }
        true
    }
    #[cfg(not(unix))]
    {
        paths
            .iter()
            .all(|(p, expect_dir)| if *expect_dir { p.is_dir() } else { p.is_file() })
    }
}

fn verify_specs_on_disk(
    selected: &BTreeMap<String, LockSpec>,
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    env: &ChildEnv,
    precomputed_stats: &BTreeMap<String, StatFingerprint>,
) -> Option<VerifiedSpecs> {
    verify_specs_on_disk_impl(
        selected,
        bundle_cfg,
        api_ver,
        default_gem_dir,
        env,
        precomputed_stats,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_verify_specs_on_disk(
    selected: &BTreeMap<String, LockSpec>,
    mut gem_paths_set: BTreeSet<String>,
    mut spec_files_set: BTreeSet<String>,
    mut gem_dirs_by_name: BTreeMap<String, PathBuf>,
    mut spec_files_by_name: BTreeMap<String, PathBuf>,
    mut gem_path_stats: BTreeMap<String, StatFingerprint>,
    mut spec_file_stats: BTreeMap<String, StatFingerprint>,
    mut non_symlink_paths: HashSet<String>,
    remaining_spec_names: &[String],
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    env: &ChildEnv,
    precomputed_stats: &BTreeMap<String, StatFingerprint>,
) -> Option<VerifiedSpecs> {
    if api_ver.is_empty() || default_gem_dir.is_empty() {
        return None;
    }
    if !remaining_spec_names.is_empty() {
        let mut remaining = BTreeMap::new();
        for name in remaining_spec_names {
            let spec = selected.get(name)?;
            remaining.insert(name.clone(), spec.clone());
        }
        let rem = verify_specs_on_disk_impl(
            &remaining,
            bundle_cfg,
            api_ver,
            default_gem_dir,
            env,
            precomputed_stats,
            true,
        )?;
        gem_paths_set.extend(rem.gem_paths);
        spec_files_set.extend(rem.spec_files);
        gem_dirs_by_name.extend(rem.gem_dirs_by_name);
        spec_files_by_name.extend(rem.spec_files_by_name);
        gem_path_stats.extend(rem.gem_path_stats);
        spec_file_stats.extend(rem.spec_file_stats);
        non_symlink_paths.extend(rem.non_symlink_paths);
    }
    Some(VerifiedSpecs {
        gem_paths: gem_paths_set.into_iter().collect(),
        spec_files: spec_files_set.into_iter().collect(),
        gem_dirs_by_name,
        spec_files_by_name,
        gem_path_stats,
        spec_file_stats,
        non_symlink_paths,
    })
}

/// Minimum number of probed entries sharing a directory before `read_dir`
/// (`openat` + `getdents64` + `close` + map build) beats direct `statx` calls.
#[cfg(unix)]
const DIR_SCAN_MIN_ENTRIES: usize = 6;

#[cfg(unix)]
struct PreverifiedVendorRoot {
    gem_paths: BTreeSet<String>,
    spec_files: BTreeSet<String>,
    gem_dirs_by_name: BTreeMap<String, PathBuf>,
    spec_files_by_name: BTreeMap<String, PathBuf>,
    gem_path_stats: BTreeMap<String, StatFingerprint>,
    spec_file_stats: BTreeMap<String, StatFingerprint>,
    non_symlink_paths: HashSet<String>,
    remaining_spec_names: Vec<String>,
}

/// Pre-verify specs present under `<bundle_path>/ruby/<api_ver>` via batched
/// `read_dir_kinds_inflight` so a waiting sibling probe (`rspec`) can finish its
/// vendored-bundle verification while blocked on `BASE_RUBY_INFLIGHT`.
#[cfg(unix)]
fn preverify_vendor_root_specs(
    selected: &BTreeMap<String, LockSpec>,
    vendor_root: &Path,
    precomputed_stats: &BTreeMap<String, StatFingerprint>,
) -> Option<PreverifiedVendorRoot> {
    if selected.len() < DIR_SCAN_MIN_ENTRIES {
        return None;
    }
    let smap = read_dir_kinds_inflight(&vendor_root.join("specifications"))?;
    let gmap = read_dir_kinds_inflight(&vendor_root.join("gems"));

    let mut gem_paths_set = BTreeSet::new();
    let mut spec_files_set = BTreeSet::new();
    let mut gem_dirs_by_name = BTreeMap::new();
    let mut spec_files_by_name = BTreeMap::new();
    let mut gem_path_stats = BTreeMap::new();
    let mut spec_file_stats = BTreeMap::new();
    let mut non_symlink_paths = HashSet::with_capacity(selected.len() * 2);
    let mut remaining_spec_names = Vec::new();

    for spec in selected.values() {
        let full_name = spec.full_name();
        let spec_filename = format!("{full_name}.gemspec");
        let spec_file = vendor_root.join("specifications").join(&spec_filename);
        let gem_dir = vendor_root.join("gems").join(&full_name);

        let spec_ok_and_stat: Option<(Option<StatFingerprint>, bool)> =
            match smap.get(OsStr::new(&spec_filename)) {
                Some(DirEntryKind::RegularFile) => {
                    let spec_s_cand = spec_file.to_string_lossy();
                    Some((precomputed_stats.get(spec_s_cand.as_ref()).cloned(), true))
                }
                Some(DirEntryKind::Other) => {
                    let spec_s_cand = spec_file.to_string_lossy();
                    let st = precomputed_stats
                        .get(spec_s_cand.as_ref())
                        .cloned()
                        .or_else(|| stat_fingerprint(&spec_file));
                    st.filter(|s| stat_is_regular_file(s, &spec_file))
                        .map(|s| (Some(s), false))
                }
                _ => None,
            };
        let mut matched = false;
        if let Some((spec_st_opt, spec_non_symlink)) = spec_ok_and_stat {
            let dir_ok_and_stat: Option<(Option<StatFingerprint>, bool)> =
                if let Some(gmap) = gmap.as_ref() {
                    match gmap.get(OsStr::new(&full_name)) {
                        Some(DirEntryKind::Directory) => {
                            let dir_s_cand = gem_dir.to_string_lossy();
                            Some((precomputed_stats.get(dir_s_cand.as_ref()).cloned(), true))
                        }
                        Some(DirEntryKind::Other) => {
                            let dir_s_cand = gem_dir.to_string_lossy();
                            let st = precomputed_stats
                                .get(dir_s_cand.as_ref())
                                .cloned()
                                .or_else(|| stat_fingerprint(&gem_dir));
                            st.filter(|s| stat_is_directory(s, &gem_dir))
                                .map(|s| (Some(s), false))
                        }
                        _ => None,
                    }
                } else {
                    let dir_s_cand = gem_dir.to_string_lossy();
                    let (st, dir_ns) = match precomputed_stats.get(dir_s_cand.as_ref()) {
                        Some(s) => (Some(s.clone()), false),
                        None => match stat_fingerprint_with_nonsymlink(&gem_dir) {
                            Some((s, ns)) => (Some(s), ns),
                            None => (None, false),
                        },
                    };
                    st.filter(|s| stat_is_directory(s, &gem_dir))
                        .map(|s| (Some(s), dir_ns))
                };
            if let Some((dir_st_opt, dir_non_symlink)) = dir_ok_and_stat {
                let spec_s = spec_file.to_string_lossy().into_owned();
                let dir_s = gem_dir.to_string_lossy().into_owned();
                if spec_non_symlink {
                    non_symlink_paths.insert(spec_s.clone());
                }
                if dir_non_symlink {
                    non_symlink_paths.insert(dir_s.clone());
                }
                if let Some(st) = spec_st_opt {
                    spec_file_stats.insert(spec_s.clone(), st);
                }
                if let Some(st) = dir_st_opt {
                    gem_path_stats.insert(dir_s.clone(), st);
                }
                spec_files_set.insert(spec_s);
                gem_paths_set.insert(dir_s);
                spec_files_by_name.insert(spec.name.clone(), spec_file);
                gem_dirs_by_name.insert(spec.name.clone(), gem_dir);
                matched = true;
            }
        }
        if !matched {
            remaining_spec_names.push(spec.name.clone());
        }
    }

    Some(PreverifiedVendorRoot {
        gem_paths: gem_paths_set,
        spec_files: spec_files_set,
        gem_dirs_by_name,
        spec_files_by_name,
        gem_path_stats,
        spec_file_stats,
        non_symlink_paths,
        remaining_spec_names,
    })
}

fn verify_specs_on_disk_impl(
    selected: &BTreeMap<String, LockSpec>,
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    env: &ChildEnv,
    precomputed_stats: &BTreeMap<String, StatFingerprint>,
    skip_vendor_root: bool,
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

    if !skip_vendor_root && let Some(bp) = bundle_cfg.path.as_ref() {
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
    let mut spec_files_by_name = BTreeMap::new();
    let mut gem_path_stats = BTreeMap::new();
    let mut spec_file_stats = BTreeMap::new();
    let mut non_symlink_paths = HashSet::with_capacity(selected.len() * 2);

    #[cfg(unix)]
    let use_dir_scan = selected.len() >= DIR_SCAN_MIN_ENTRIES;
    #[cfg(unix)]
    let mut specs_dir_cache: HashMap<PathBuf, Option<Arc<HashMap<OsString, DirEntryKind>>>> =
        HashMap::new();
    #[cfg(unix)]
    let mut gems_dir_cache: HashMap<PathBuf, Option<Arc<HashMap<OsString, DirEntryKind>>>> =
        HashMap::new();

    for spec in selected.values() {
        let full_name = spec.full_name();
        let is_bundler = spec.name == "bundler";
        let roots = if is_bundler {
            &bundler_roots
        } else {
            &project_roots
        };
        let mut found = false;
        let spec_filename = format!("{full_name}.gemspec");
        for root in roots {
            let spec_file = root.join("specifications").join(&spec_filename);
            let gem_dir = root.join("gems").join(&full_name);

            // On Unix, scan `<root>/specifications` and `<root>/gems` once via
            // `read_dir_kinds_inflight` (`getdents64`) for project roots instead of
            // issuing 2 `statx` calls per gem (112 syscalls -> ~6 syscalls on RSpec).
            // Skip `read_dir` on `shared_roots` for single-gem `bundler` lookups
            // so we avoid listing large system gem dirs for 1 gem.
            #[cfg(unix)]
            let allow_scan_root =
                use_dir_scan && (!is_bundler || project_roots.iter().any(|r| r == root));
            #[cfg(unix)]
            if allow_scan_root {
                let specs_map = specs_dir_cache
                    .entry(root.clone())
                    .or_insert_with(|| read_dir_kinds_inflight(&root.join("specifications")));
                if let Some(smap) = specs_map.as_ref() {
                    let spec_ok_and_stat: Option<(Option<StatFingerprint>, bool)> =
                        match smap.get(OsStr::new(&spec_filename)) {
                            Some(DirEntryKind::RegularFile) => {
                                let spec_s_cand = spec_file.to_string_lossy();
                                Some((precomputed_stats.get(spec_s_cand.as_ref()).cloned(), true))
                            }
                            Some(DirEntryKind::Other) => {
                                let spec_s_cand = spec_file.to_string_lossy();
                                let st = precomputed_stats
                                    .get(spec_s_cand.as_ref())
                                    .cloned()
                                    .or_else(|| stat_fingerprint(&spec_file));
                                st.filter(|s| stat_is_regular_file(s, &spec_file))
                                    .map(|s| (Some(s), false))
                            }
                            _ => None,
                        };
                    if let Some((spec_st_opt, spec_non_symlink)) = spec_ok_and_stat {
                        let gems_map = gems_dir_cache
                            .entry(root.clone())
                            .or_insert_with(|| read_dir_kinds_inflight(&root.join("gems")));
                        let dir_ok_and_stat: Option<(Option<StatFingerprint>, bool)> =
                            if let Some(gmap) = gems_map.as_ref() {
                                match gmap.get(OsStr::new(&full_name)) {
                                    Some(DirEntryKind::Directory) => {
                                        let dir_s_cand = gem_dir.to_string_lossy();
                                        Some((
                                            precomputed_stats.get(dir_s_cand.as_ref()).cloned(),
                                            true,
                                        ))
                                    }
                                    Some(DirEntryKind::Other) => {
                                        let dir_s_cand = gem_dir.to_string_lossy();
                                        let st = precomputed_stats
                                            .get(dir_s_cand.as_ref())
                                            .cloned()
                                            .or_else(|| stat_fingerprint(&gem_dir));
                                        st.filter(|s| stat_is_directory(s, &gem_dir))
                                            .map(|s| (Some(s), false))
                                    }
                                    _ => None,
                                }
                            } else {
                                let dir_s_cand = gem_dir.to_string_lossy();
                                let (st, dir_ns) = match precomputed_stats.get(dir_s_cand.as_ref())
                                {
                                    Some(s) => (Some(s.clone()), false),
                                    None => match stat_fingerprint_with_nonsymlink(&gem_dir) {
                                        Some((s, ns)) => (Some(s), ns),
                                        None => (None, false),
                                    },
                                };
                                st.filter(|s| stat_is_directory(s, &gem_dir))
                                    .map(|s| (Some(s), dir_ns))
                            };
                        if let Some((dir_st_opt, dir_non_symlink)) = dir_ok_and_stat {
                            let spec_s = spec_file.to_string_lossy().into_owned();
                            let dir_s = gem_dir.to_string_lossy().into_owned();
                            if spec_non_symlink {
                                non_symlink_paths.insert(spec_s.clone());
                            }
                            if dir_non_symlink {
                                non_symlink_paths.insert(dir_s.clone());
                            }
                            if let Some(st) = spec_st_opt {
                                spec_file_stats.insert(spec_s.clone(), st);
                            }
                            if let Some(st) = dir_st_opt {
                                gem_path_stats.insert(dir_s.clone(), st);
                            }
                            spec_files_set.insert(spec_s);
                            gem_paths_set.insert(dir_s);
                            spec_files_by_name.insert(spec.name.clone(), spec_file);
                            gem_dirs_by_name.insert(spec.name.clone(), gem_dir);
                            found = true;
                            break;
                        }
                    }
                    continue;
                }
            }

            let spec_s_cand = spec_file.to_string_lossy();
            let (spec_st, spec_non_symlink) = match precomputed_stats.get(spec_s_cand.as_ref()) {
                Some(st) => (Some(st.clone()), false),
                None => match stat_fingerprint_with_nonsymlink(&spec_file) {
                    Some((st, ns)) => (Some(st), ns),
                    None => (None, false),
                },
            };
            if let Some(spec_st) = spec_st
                && stat_is_regular_file(&spec_st, &spec_file)
            {
                let dir_s_cand = gem_dir.to_string_lossy();
                let (dir_st, dir_non_symlink) = match precomputed_stats.get(dir_s_cand.as_ref()) {
                    Some(st) => (Some(st.clone()), false),
                    None => match stat_fingerprint_with_nonsymlink(&gem_dir) {
                        Some((st, ns)) => (Some(st), ns),
                        None => (None, false),
                    },
                };
                if let Some(dir_st) = dir_st
                    && stat_is_directory(&dir_st, &gem_dir)
                {
                    let spec_s = spec_s_cand.into_owned();
                    let dir_s = dir_s_cand.into_owned();
                    if spec_non_symlink {
                        non_symlink_paths.insert(spec_s.clone());
                    }
                    if dir_non_symlink {
                        non_symlink_paths.insert(dir_s.clone());
                    }
                    spec_file_stats.insert(spec_s.clone(), spec_st);
                    gem_path_stats.insert(dir_s.clone(), dir_st);
                    spec_files_set.insert(spec_s);
                    gem_paths_set.insert(dir_s);
                    spec_files_by_name.insert(spec.name.clone(), spec_file);
                    gem_dirs_by_name.insert(spec.name.clone(), gem_dir);
                    found = true;
                    break;
                }
            }
        }
        if !found && spec.platform == "ruby" {
            let def_spec = default_specs_dir.join(&spec_filename);
            if let Some((spec_st, spec_non_symlink)) = stat_fingerprint_with_nonsymlink(&def_spec)
                && stat_is_regular_file(&spec_st, &def_spec)
            {
                let spec_s = def_spec.to_string_lossy().into_owned();
                if spec_non_symlink {
                    non_symlink_paths.insert(spec_s.clone());
                }
                spec_file_stats.insert(spec_s.clone(), spec_st);
                spec_files_set.insert(spec_s);
                spec_files_by_name.insert(spec.name.clone(), def_spec);
                let gem_dir = default_root.join("gems").join(&full_name);
                if let Some((dir_st, dir_non_symlink)) = stat_fingerprint_with_nonsymlink(&gem_dir)
                    && stat_is_directory(&dir_st, &gem_dir)
                {
                    let dir_s = gem_dir.to_string_lossy().into_owned();
                    if dir_non_symlink {
                        non_symlink_paths.insert(dir_s.clone());
                    }
                    gem_path_stats.insert(dir_s.clone(), dir_st);
                    gem_paths_set.insert(dir_s);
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
        spec_files_by_name,
        gem_path_stats,
        spec_file_stats,
        non_symlink_paths,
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
    precomputed_stats: &mut BTreeMap<String, StatFingerprint>,
    non_symlink_paths: &mut HashSet<String>,
) -> Option<(String, Vec<String>)> {
    if !selected.contains_key("tzinfo") {
        return Some((String::new(), Vec::new()));
    }
    if selected.contains_key("tzinfo-data") {
        let dir = gem_dirs.get("tzinfo-data")?;
        let data_rb = dir.join("lib").join("tzinfo").join("data.rb");
        let (st, is_non_symlink) = stat_fingerprint_with_nonsymlink(&data_rb)?;
        if !stat_is_regular_file(&st, &data_rb) {
            return None;
        }
        let data_rb_s = data_rb.to_string_lossy().into_owned();
        if is_non_symlink {
            non_symlink_paths.insert(data_rb_s.clone());
        }
        precomputed_stats.entry(data_rb_s).or_insert(st);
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

#[cfg(test)]
fn run_direct_ruby(
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
) -> Option<DirectRubyOutput> {
    run_direct_ruby_inner(
        input,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        ar_ver,
        false,
    )
}

fn run_direct_ruby_inner(
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
    skip_db: bool,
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
        .env("VCI_DP_SKIP_DB", if skip_db { "1" } else { "0" })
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
        .arg("--disable=all")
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

pub(crate) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TrackedFileEntry {
    pub(crate) path: String,
    pub(crate) stat: StatFingerprint,
    #[serde(default)]
    pub(crate) sha256: Option<String>,
}

pub(crate) fn is_stat_racy(st: &StatFingerprint, written_at_sec: i64) -> bool {
    st.mtime_sec >= written_at_sec
        || st.ctime_sec >= written_at_sec
        || (st.mtime_nsec == 0 && st.mtime_sec.saturating_add(1) >= written_at_sec)
        || (st.ctime_nsec == 0 && st.ctime_sec.saturating_add(1) >= written_at_sec)
}

/// Path representation that stays identical across fresh clones/worktrees for
/// files inside `project_dir` or `repo_root` while keeping external system
/// paths absolute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RelocatablePath {
    Project(String),
    Repo(String),
    Absolute(String),
}

/// Lazily canonicalized `(project_dir, repo_root)` pair reused across a batch
/// of `RelocatablePath::from_path_with_roots` calls so external paths (system
/// `.so` libraries, global gems, etc.) don't repeat `canonicalize` on the same
/// project/repo roots or shared parent directories.
pub(crate) struct RelocatableRoots<'a> {
    project_dir: &'a Path,
    repo_root: &'a Path,
    canon_project: OnceLock<Option<PathBuf>>,
    canon_repo: OnceLock<Option<PathBuf>>,
    canon_parents: Mutex<HashMap<PathBuf, Option<PathBuf>>>,
}

impl<'a> RelocatableRoots<'a> {
    pub(crate) fn new(project_dir: &'a Utf8Path, repo_root: &'a Utf8Path) -> Self {
        Self::new_with_canonical(project_dir, repo_root, false, &[])
    }

    /// Construct [`RelocatableRoots`] pre-seeded with already-canonicalized
    /// roots and directory prefixes (e.g. `project_dir`, `repo_root`, Ruby
    /// install prefix) so external and vendored paths avoid repeated
    /// `canonicalize` syscalls across ancestor directories.
    pub(crate) fn new_with_canonical(
        project_dir: &'a Utf8Path,
        repo_root: &'a Utf8Path,
        project_dir_canonical: bool,
        extra_canonical_dirs: &[PathBuf],
    ) -> Self {
        let canon_project = OnceLock::new();
        let canon_repo = OnceLock::new();
        let mut parents = HashMap::new();
        if project_dir_canonical {
            let cp = project_dir.as_std_path().to_path_buf();
            for anc in cp.ancestors() {
                if !anc.as_os_str().is_empty() {
                    parents.insert(anc.to_path_buf(), Some(anc.to_path_buf()));
                }
            }
            if repo_root != project_dir && cp.starts_with(repo_root.as_std_path()) {
                let _ = canon_repo.set(Some(repo_root.as_std_path().to_path_buf()));
            }
            let _ = canon_project.set(Some(cp));
        }
        for dir in extra_canonical_dirs {
            for anc in dir.ancestors() {
                if !anc.as_os_str().is_empty() {
                    parents.insert(anc.to_path_buf(), Some(anc.to_path_buf()));
                }
            }
        }
        Self {
            project_dir: project_dir.as_std_path(),
            repo_root: repo_root.as_std_path(),
            canon_project,
            canon_repo,
            canon_parents: Mutex::new(parents),
        }
    }

    fn canon_project(&self) -> Option<&Path> {
        self.canon_project
            .get_or_init(|| canonicalize_path_cached(self.project_dir).ok())
            .as_deref()
    }

    fn canon_repo(&self) -> Option<&Path> {
        if self.repo_root == self.project_dir {
            return self.canon_project();
        }
        self.canon_repo
            .get_or_init(|| canonicalize_path_cached(self.repo_root).ok())
            .as_deref()
    }

    fn canonicalize_dir_locked(
        map: &mut HashMap<PathBuf, Option<PathBuf>>,
        dir: &Path,
        depth: u8,
    ) -> Option<PathBuf> {
        if let Some(cached) = map.get(dir) {
            return cached.clone();
        }
        if depth > 32 {
            let c = canonicalize_path_cached(dir).ok();
            map.insert(dir.to_path_buf(), c.clone());
            return c;
        }
        let Some(parent) = dir.parent() else {
            let c = canonicalize_path_cached(dir).ok();
            map.insert(dir.to_path_buf(), c.clone());
            return c;
        };
        let Some(name) = dir.file_name() else {
            let c = canonicalize_path_cached(dir).ok();
            map.insert(dir.to_path_buf(), c.clone());
            return c;
        };
        if parent.as_os_str().is_empty() {
            let c = canonicalize_path_cached(dir).ok();
            map.insert(dir.to_path_buf(), c.clone());
            return c;
        }
        let Ok(lmeta) = std::fs::symlink_metadata(dir) else {
            map.insert(dir.to_path_buf(), None);
            return None;
        };
        let res = if !lmeta.file_type().is_symlink() {
            Self::canonicalize_dir_locked(map, parent, depth + 1).map(|cp| cp.join(name))
        } else {
            canonicalize_path_cached(dir).ok()
        };
        map.insert(dir.to_path_buf(), res.clone());
        res
    }

    fn canonicalize_path(&self, path: &Path) -> Option<PathBuf> {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && !parent.as_os_str().is_empty()
            && let Ok(lmeta) = std::fs::symlink_metadata(path)
            && !lmeta.file_type().is_symlink()
            && let Ok(mut map) = self.canon_parents.lock()
        {
            let res = Self::canonicalize_dir_locked(&mut map, parent, 0).map(|cp| cp.join(name));
            if lmeta.file_type().is_dir() {
                map.insert(path.to_path_buf(), res.clone());
            }
            return res;
        }
        canonicalize_path_cached(path).ok()
    }

    /// Canonicalize `path` when the caller has already verified via
    /// `symlink_metadata` or `d_type` (`DT_REG`/`DT_DIR`) that the leaf
    /// component itself is not a symlink, avoiding a redundant leaf `statx`
    /// syscall while still resolving any uncached parent directories fail-closed.
    /// When `cache_as_dir` is true, the caller has also verified the leaf is a
    /// real directory (not a symlink), so it is cached in `canon_parents` for
    /// descendant file lookups (e.g. `gems/<gem>/lib/...`).
    fn canonicalize_non_symlink_path_inner(
        &self,
        path: &Path,
        cache_as_dir: bool,
    ) -> Option<PathBuf> {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && !parent.as_os_str().is_empty()
            && let Ok(mut map) = self.canon_parents.lock()
        {
            let res = Self::canonicalize_dir_locked(&mut map, parent, 0).map(|cp| cp.join(name));
            if cache_as_dir {
                map.insert(path.to_path_buf(), res.clone());
            }
            return res;
        }
        canonicalize_path_cached(path).ok()
    }
}

impl RelocatablePath {
    pub(crate) fn from_path(
        path: &Path,
        project_dir: &Utf8Path,
        repo_root: &Utf8Path,
    ) -> Option<Self> {
        let roots = RelocatableRoots::new(project_dir, repo_root);
        Self::from_path_with_roots(path, &roots)
    }

    pub(crate) fn from_path_with_roots(path: &Path, roots: &RelocatableRoots<'_>) -> Option<Self> {
        if let Ok(rel) = path.strip_prefix(roots.project_dir) {
            return Some(Self::Project(rel.to_str()?.to_owned()));
        }
        if roots.repo_root != roots.project_dir
            && let Ok(rel) = path.strip_prefix(roots.repo_root)
        {
            return Some(Self::Repo(rel.to_str()?.to_owned()));
        }
        if let Some(canon_p) = roots.canonicalize_path(path) {
            if let Some(canon_proj) = roots.canon_project()
                && let Ok(rel) = canon_p.strip_prefix(canon_proj)
            {
                return Some(Self::Project(rel.to_str()?.to_owned()));
            }
            if roots.repo_root != roots.project_dir
                && let Some(canon_repo) = roots.canon_repo()
                && let Ok(rel) = canon_p.strip_prefix(canon_repo)
            {
                return Some(Self::Repo(rel.to_str()?.to_owned()));
            }
        }
        Some(Self::Absolute(path.to_str()?.to_owned()))
    }

    /// Fast-path of [`Self::from_path_with_roots`] when the caller has already
    /// verified via `symlink_metadata` / `d_type` that `path`'s leaf is not a
    /// symlink (e.g. external gems verified in `verify_specs_on_disk`),
    /// resolving the parent directory against `roots`'s canonical-parent cache
    /// (`0` syscalls when seeded with `default_gem_dir/{gems,specifications}`).
    pub(crate) fn from_non_symlink_path_with_roots(
        path: &Path,
        roots: &RelocatableRoots<'_>,
    ) -> Option<Self> {
        Self::from_non_symlink_path_with_roots_inner(path, roots, false)
    }

    /// Like [`Self::from_non_symlink_path_with_roots`] for a path already
    /// verified to be a non-symlink directory (e.g. `DT_DIR` gem directories),
    /// also seeding `roots.canon_parents` so descendant file paths avoid
    /// re-statting the gem directory.
    pub(crate) fn from_non_symlink_dir_with_roots(
        path: &Path,
        roots: &RelocatableRoots<'_>,
    ) -> Option<Self> {
        Self::from_non_symlink_path_with_roots_inner(path, roots, true)
    }

    fn from_non_symlink_path_with_roots_inner(
        path: &Path,
        roots: &RelocatableRoots<'_>,
        cache_as_dir: bool,
    ) -> Option<Self> {
        if let Ok(rel) = path.strip_prefix(roots.project_dir) {
            return Some(Self::Project(rel.to_str()?.to_owned()));
        }
        if roots.repo_root != roots.project_dir
            && let Ok(rel) = path.strip_prefix(roots.repo_root)
        {
            return Some(Self::Repo(rel.to_str()?.to_owned()));
        }
        if let Some(canon_p) = roots.canonicalize_non_symlink_path_inner(path, cache_as_dir) {
            if let Some(canon_proj) = roots.canon_project()
                && let Ok(rel) = canon_p.strip_prefix(canon_proj)
            {
                return Some(Self::Project(rel.to_str()?.to_owned()));
            }
            if roots.repo_root != roots.project_dir
                && let Some(canon_repo) = roots.canon_repo()
                && let Ok(rel) = canon_p.strip_prefix(canon_repo)
            {
                return Some(Self::Repo(rel.to_str()?.to_owned()));
            }
        }
        Some(Self::Absolute(path.to_str()?.to_owned()))
    }

    /// Fast-path of [`Self::from_path_with_roots`] when the caller guarantees
    /// `path` is already canonicalized (e.g. from `std::fs::canonicalize`),
    /// avoiding redundant `symlink_metadata` and `readlink` walks.
    pub(crate) fn from_canonical_path_with_roots(
        path: &Path,
        roots: &RelocatableRoots<'_>,
    ) -> Option<Self> {
        if let Ok(rel) = path.strip_prefix(roots.project_dir) {
            return Some(Self::Project(rel.to_str()?.to_owned()));
        }
        if roots.repo_root != roots.project_dir
            && let Ok(rel) = path.strip_prefix(roots.repo_root)
        {
            return Some(Self::Repo(rel.to_str()?.to_owned()));
        }
        if let Some(canon_proj) = roots.canon_project()
            && let Ok(rel) = path.strip_prefix(canon_proj)
        {
            return Some(Self::Project(rel.to_str()?.to_owned()));
        }
        if roots.repo_root != roots.project_dir
            && let Some(canon_repo) = roots.canon_repo()
            && let Ok(rel) = path.strip_prefix(canon_repo)
        {
            return Some(Self::Repo(rel.to_str()?.to_owned()));
        }
        Some(Self::Absolute(path.to_str()?.to_owned()))
    }

    pub(crate) fn resolve(&self, project_dir: &Utf8Path, repo_root: &Utf8Path) -> PathBuf {
        match self {
            Self::Project(rel) if rel.is_empty() => project_dir.as_std_path().to_path_buf(),
            Self::Project(rel) => project_dir.as_std_path().join(rel),
            Self::Repo(rel) if rel.is_empty() => repo_root.as_std_path().to_path_buf(),
            Self::Repo(rel) => repo_root.as_std_path().join(rel),
            Self::Absolute(abs) => PathBuf::from(abs),
        }
    }

    pub(crate) fn is_in_repo(&self) -> bool {
        matches!(self, Self::Project(_) | Self::Repo(_))
    }

    pub(crate) fn hash_into(&self, h: &mut Sha256) {
        match self {
            Self::Project(rel) => {
                h.update(b"P\0");
                h.update(rel.as_bytes());
                h.update(b"\0");
            }
            Self::Repo(rel) => {
                h.update(b"R\0");
                h.update(rel.as_bytes());
                h.update(b"\0");
            }
            Self::Absolute(abs) => {
                h.update(b"A\0");
                h.update(abs.as_bytes());
                h.update(b"\0");
            }
        }
    }
}

/// Maximum byte length of a single witness slice outside `[0..head_len)`.
const SQLITE_TRACKED_WITNESS_MAX_SLICE: usize = 4_096;
/// Maximum number of witness slices outside `[0..head_len)`.
const SQLITE_TRACKED_WITNESS_MAX_SLICES: usize = 12;
/// Stack buffer for page-tight coalesced witness verification (`<= 2` pages).
const SQLITE_TRACKED_WITNESS_VERIFY_BUF: usize = 8_192;

/// Serializable fail-closed exact ELF witness for `sqlite3_native.so`.
///
/// Covers EVERY byte inspected by `Elf64File` + FFI scanner + x86-64
/// `read_static_sqlite_loaded_version`: the full `[0..head_len)` head via
/// 256-bit BLAKE3 plus exact byte slices for `PT_DYNAMIC` and static version
/// symbols/rodata outside `[0..head_len)`. Used both in `rails-sqlite3-dso-v1`
/// and in `RelocatableTrackedFile` so cold cache writes and cross-clone
/// verification never fault or read the unused ~1.2 MiB `.text`/`.rodata`
/// body of `sqlite3_native.so`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SqliteTrackedWitness {
    pub(crate) file_len: u64,
    pub(crate) head_len: usize,
    pub(crate) head_blake3: String,
    /// Sorted, deduplicated `(offset, hex_bytes)` slices outside `[0..head_len)`.
    pub(crate) extra_slices: Vec<(u64, String)>,
}

fn read_exact_at_file_buf(file: &std::fs::File, offset: u64, buf: &mut [u8]) -> Option<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let off = offset.checked_add(done as u64)?;
            let n = file.read_at(&mut buf[done..], off).ok()?;
            if n == 0 {
                return None;
            }
            done += n;
        }
        Some(())
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = file.try_clone().ok()?;
        f.seek(SeekFrom::Start(offset)).ok()?;
        f.read_exact(buf).ok()?;
        Some(())
    }
}

/// Verify a [`SqliteTrackedWitness`] fail-closed against `path` (re-checking
/// `fstat` on the open fd against `expected_stat` to prevent TOCTOU).
pub(crate) fn verify_sqlite_tracked_witness(
    path: &Path,
    expected_stat: &StatFingerprint,
    w: &SqliteTrackedWitness,
) -> bool {
    if expected_stat.size != w.file_len
        || w.head_len < 64
        || w.head_len > SQLITE_TRACKED_WITNESS_VERIFY_BUF
        || (w.head_len as u64) > w.file_len
        || w.head_blake3.len() != 64
        || w.extra_slices.len() > SQLITE_TRACKED_WITNESS_MAX_SLICES
    {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if stat_fingerprint_from_meta(&meta) != *expected_stat {
        return false;
    }
    let mut head_buf = [0u8; SQLITE_TRACKED_WITNESS_VERIFY_BUF];
    if read_exact_at_file_buf(&file, 0, &mut head_buf[..w.head_len]).is_none() {
        return false;
    }
    if vci_core::blake3_hex(&head_buf[..w.head_len]) != w.head_blake3 {
        return false;
    }
    if w.extra_slices.is_empty() {
        return true;
    }
    let mut decoded: Vec<(u64, Vec<u8>)> = Vec::with_capacity(w.extra_slices.len());
    for (off, hex_bytes) in &w.extra_slices {
        let Ok(bytes) = hex::decode(hex_bytes) else {
            return false;
        };
        if bytes.is_empty() || bytes.len() > SQLITE_TRACKED_WITNESS_MAX_SLICE {
            return false;
        }
        let Some(end) = off.checked_add(bytes.len() as u64) else {
            return false;
        };
        if end > w.file_len {
            return false;
        }
        decoded.push((*off, bytes));
    }
    decoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.len().cmp(&b.1.len())));

    let mut verify_buf = [0u8; SQLITE_TRACKED_WITNESS_VERIFY_BUF];
    let mut i = 0usize;
    while i < decoded.len() {
        let batch_start = decoded[i].0;
        let mut batch_end = batch_start.saturating_add(decoded[i].1.len() as u64);
        let mut j = i + 1;
        while j < decoded.len() {
            let next_start = decoded[j].0;
            let next_end = next_start.saturating_add(decoded[j].1.len() as u64);
            let merged_end = batch_end.max(next_end);
            let page_gap = ((merged_end - 1) >> 12).saturating_sub(batch_start >> 12);
            let page_tight = next_start >= batch_start
                && merged_end > batch_start
                && page_gap <= 1
                && (merged_end - batch_start) <= verify_buf.len() as u64;
            if page_tight {
                batch_end = merged_end;
                j += 1;
            } else {
                break;
            }
        }
        let Ok(batch_len) = usize::try_from(batch_end.saturating_sub(batch_start)) else {
            return false;
        };
        if batch_len > verify_buf.len() {
            return false;
        }
        if read_exact_at_file_buf(&file, batch_start, &mut verify_buf[..batch_len]).is_none() {
            return false;
        }
        for (off, expected) in &decoded[i..j] {
            let Ok(rel) = usize::try_from(off.saturating_sub(batch_start)) else {
                return false;
            };
            let Some(end) = rel.checked_add(expected.len()) else {
                return false;
            };
            if end > batch_len || &verify_buf[rel..end] != expected.as_slice() {
                return false;
            }
        }
        i = j;
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RelocatableTrackedFile {
    pub(crate) path: RelocatablePath,
    pub(crate) origin_path: String,
    pub(crate) stat: StatFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) elf_witness: Option<Box<SqliteTrackedWitness>>,
}

pub(crate) fn collect_relocatable_tracked_file_with_sha_at(
    path: &Path,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    reject_symlinks: bool,
    written_at_sec: i64,
    precomputed_sha256: Option<&str>,
) -> Option<RelocatableTrackedFile> {
    let rpath = RelocatablePath::from_path(path, project_dir, repo_root)?;
    if reject_symlinks {
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
    }
    let stat = stat_fingerprint(path)?;
    #[cfg(unix)]
    if (stat.mode & 0o170000) != 0o100000 {
        return None;
    }
    #[cfg(not(unix))]
    if !path.is_file() {
        return None;
    }
    let sha256 = if rpath.is_in_repo() || is_stat_racy(&stat, written_at_sec) {
        Some(match precomputed_sha256 {
            Some(sha) => sha.to_owned(),
            None => sha256_file_hex(path)?,
        })
    } else {
        None
    };
    Some(RelocatableTrackedFile {
        path: rpath,
        origin_path: path.to_string_lossy().into_owned(),
        stat,
        sha256,
        blake3: None,
        elf_witness: None,
    })
}

pub(crate) fn collect_relocatable_tracked_file_at(
    path: &Path,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    reject_symlinks: bool,
    written_at_sec: i64,
) -> Option<RelocatableTrackedFile> {
    collect_relocatable_tracked_file_with_sha_at(
        path,
        project_dir,
        repo_root,
        reject_symlinks,
        written_at_sec,
        None,
    )
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedInodeSha256 {
    written_at_sec: i64,
    stat: StatFingerprint,
    sha256: String,
}

/// Derive sibling `rails-so-sha256-v1` XDG cache directories from any existing
/// `rails-*` cache bucket directories.
pub(crate) fn inode_sha256_cache_dirs(bucket_dirs: &[Utf8PathBuf]) -> Vec<Utf8PathBuf> {
    let mut out = Vec::with_capacity(bucket_dirs.len());
    for d in bucket_dirs {
        if let Some(parent) = d.parent() {
            let sibling = parent.join(RAILS_INODE_SHA256_CACHE_BUCKET);
            if !out.contains(&sibling) {
                out.push(sibling);
            }
        }
    }
    out
}

#[cfg(unix)]
fn inode_sha256_key(st: &StatFingerprint) -> String {
    format!("{:016x}-{:016x}", st.dev, st.ino)
}

#[cfg(unix)]
fn lookup_cached_inode_sha256(dirs: &[Utf8PathBuf], st: &StatFingerprint) -> Option<String> {
    if dirs.is_empty() || st.ino == 0 || st.size < INODE_SHA256_MIN_BYTES {
        return None;
    }
    let key = inode_sha256_key(st);
    let entry: CachedInodeSha256 = read_checked_cache(dirs, &key)?;
    if entry.stat == *st && !is_stat_racy(st, entry.written_at_sec) {
        Some(entry.sha256)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn lookup_cached_inode_sha256(_dirs: &[Utf8PathBuf], _st: &StatFingerprint) -> Option<String> {
    None
}

#[cfg(unix)]
fn store_cached_inode_sha256(dirs: &[Utf8PathBuf], st: &StatFingerprint, sha256: &str) {
    if dirs.is_empty() || st.ino == 0 || st.size < INODE_SHA256_MIN_BYTES {
        return;
    }
    let written_at_sec = current_unix_secs();
    if is_stat_racy(st, written_at_sec) {
        return;
    }
    let key = inode_sha256_key(st);
    let entry = CachedInodeSha256 {
        written_at_sec,
        stat: st.clone(),
        sha256: sha256.to_owned(),
    };
    write_checked_cache(dirs, &key, &entry);
}

#[cfg(not(unix))]
fn store_cached_inode_sha256(_dirs: &[Utf8PathBuf], _st: &StatFingerprint, _sha256: &str) {}

#[cfg(unix)]
type InprocInodeSha256Map = Mutex<HashMap<(u64, u64), (StatFingerprint, String)>>;

#[cfg(unix)]
fn inproc_inode_sha256_map() -> &'static InprocInodeSha256Map {
    static MAP: OnceLock<InprocInodeSha256Map> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
fn lookup_inproc_inode_sha256(st: &StatFingerprint) -> Option<String> {
    if st.ino == 0 || is_stat_racy(st, current_unix_secs()) {
        return None;
    }
    inproc_inode_sha256_map().lock().ok().and_then(|m| {
        m.get(&(st.dev, st.ino))
            .and_then(|(cached_st, sha)| (cached_st == st).then(|| sha.clone()))
    })
}

#[cfg(not(unix))]
fn lookup_inproc_inode_sha256(_st: &StatFingerprint) -> Option<String> {
    None
}

#[cfg(unix)]
fn store_inproc_inode_sha256(st: &StatFingerprint, sha256: &str) {
    if st.ino == 0 || is_stat_racy(st, current_unix_secs()) {
        return;
    }
    if let Ok(mut m) = inproc_inode_sha256_map().lock() {
        m.insert((st.dev, st.ino), (st.clone(), sha256.to_owned()));
    }
}

#[cfg(not(unix))]
fn store_inproc_inode_sha256(_st: &StatFingerprint, _sha256: &str) {}

pub(crate) fn sha256_file_hex_cached(
    path: &Path,
    st: &StatFingerprint,
    digest_dirs: &[Utf8PathBuf],
) -> Option<String> {
    if let Some(hit) = lookup_inproc_inode_sha256(st) {
        return Some(hit);
    }
    if let Some(hit) = lookup_cached_inode_sha256(digest_dirs, st) {
        store_inproc_inode_sha256(st, &hit);
        return Some(hit);
    }
    let got = sha256_file_hex(path)?;
    store_inproc_inode_sha256(st, &got);
    store_cached_inode_sha256(digest_dirs, st, &got);
    Some(got)
}

fn sha256_file_hex_inproc(path: &Path) -> Option<(StatFingerprint, String)> {
    let st = stat_fingerprint(path)?;
    if let Some(hit) = lookup_inproc_inode_sha256(&st) {
        return Some((st, hit));
    }
    let got = sha256_file_hex(path)?;
    store_inproc_inode_sha256(&st, &got);
    Some((st, got))
}

#[cfg(unix)]
type InprocInodeBlake3Map = Mutex<HashMap<(u64, u64), (StatFingerprint, String)>>;

#[cfg(unix)]
fn inproc_inode_blake3_map() -> &'static InprocInodeBlake3Map {
    static MAP: OnceLock<InprocInodeBlake3Map> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn blake3_file_hex_cached(path: &Path, st: &StatFingerprint) -> Option<String> {
    #[cfg(unix)]
    if st.ino != 0
        && !is_stat_racy(st, current_unix_secs())
        && let Ok(m) = inproc_inode_blake3_map().lock()
        && let Some((cached_st, digest)) = m.get(&(st.dev, st.ino))
        && cached_st == st
    {
        return Some(digest.clone());
    }
    let (actual_st, bytes) = read_regular_file_with_stat(path)?;
    if actual_st != *st || bytes.len() as u64 != st.size {
        return None;
    }
    let got = vci_core::blake3_hex(&bytes);
    #[cfg(unix)]
    if st.ino != 0
        && !is_stat_racy(st, current_unix_secs())
        && let Ok(mut m) = inproc_inode_blake3_map().lock()
    {
        m.insert((st.dev, st.ino), (st.clone(), got.clone()));
    }
    Some(got)
}

#[cfg(unix)]
fn is_same_inode(st: &StatFingerprint, expected: &StatFingerprint) -> bool {
    st.ino != 0 && st == expected
}

#[cfg(not(unix))]
fn is_same_inode(_st: &StatFingerprint, _expected: &StatFingerprint) -> bool {
    false
}

pub(crate) fn insert_inproc_inode_blake3(st: &StatFingerprint, hex: &str) {
    #[cfg(unix)]
    if st.ino != 0
        && !is_stat_racy(st, current_unix_secs())
        && let Ok(mut m) = inproc_inode_blake3_map().lock()
    {
        m.insert((st.dev, st.ino), (st.clone(), hex.to_owned()));
    }
    #[cfg(not(unix))]
    let _ = (st, hex);
}

fn cached_available_parallelism() -> usize {
    static CPUS: OnceLock<usize> = OnceLock::new();
    *CPUS.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            // Fast single-syscall CPU affinity check avoids `available_parallelism()`'s
            // `/proc/self/cgroup` + `/sys/fs/cgroup/.../cpu.max` open/read storm on
            // every cold process startup (~16 syscalls).
            // SAFETY: zero-initialized `cpu_set_t` passed to `sched_getaffinity(0, ...)`.
            let n = unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0
                {
                    usize::try_from(libc::CPU_COUNT(&set)).unwrap_or(0)
                } else {
                    0
                }
            };
            if n > 0 {
                return n;
            }
        }
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    })
}

/// Coalesce concurrent `stat_fingerprint` batches for identical sets of
/// external (`!is_in_repo`) paths (e.g. concurrent `rails` + `rspec` verifying
/// the same system `.so` libraries or shared `bundler` paths during warm
/// `read_rails_light_cache`).
///
/// The in-flight slot is removed unconditionally on completion (including on
/// panic via `Drop`), so zero state is retained across sequential calls and
/// any filesystem mutation between calls always observes fresh metadata.
pub(crate) fn stat_fingerprints_batch_inflight(paths: &[PathBuf]) -> Vec<Option<StatFingerprint>> {
    if paths.len() < 2 {
        return paths.iter().map(|p| stat_fingerprint(p)).collect();
    }
    type BatchResult = Vec<Option<StatFingerprint>>;
    type BatchSlot = Arc<(Mutex<Option<BatchResult>>, Condvar)>;
    static INFLIGHT: OnceLock<Mutex<HashMap<Vec<PathBuf>, BatchSlot>>> = OnceLock::new();

    struct Cleanup {
        key: Vec<PathBuf>,
        slot: BatchSlot,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(map) = INFLIGHT.get() {
                let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
                if g.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
                    g.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
            if res.is_none() {
                *res = Some(vec![None; self.key.len()]);
            }
            cv.notify_all();
        }
    }

    let key = paths.to_vec();
    let (slot, is_owner) = {
        let mut map = INFLIGHT
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let fresh = Arc::new((Mutex::new(None), Condvar::new()));
            map.insert(key.clone(), Arc::clone(&fresh));
            (fresh, true)
        }
    };

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        while res.is_none() {
            res = cv.wait(res).unwrap_or_else(|e| e.into_inner());
        }
        return res.clone().unwrap_or_else(|| vec![None; paths.len()]);
    }

    let cleanup = Cleanup {
        key,
        slot: Arc::clone(&slot),
    };
    let computed: BatchResult = paths.iter().map(|p| stat_fingerprint(p)).collect();
    {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        *res = Some(computed.clone());
        cv.notify_all();
    }
    drop(cleanup);
    computed
}

/// Verify a batch of [`RelocatableTrackedFile`] entries, running any required
/// content-hash checks in parallel (largest files first) across available CPU
/// threads with fail-closed early abort. Returns `Some(any_relocated)` on full
/// success, or `None` if any file fails verification.
pub(crate) fn verify_relocatable_tracked_files_parallel(
    entries: &[(&RelocatableTrackedFile, bool)],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    written_at_sec: i64,
    digest_dirs: &[Utf8PathBuf],
) -> Option<bool> {
    #[derive(Clone, Copy)]
    enum ExpectedDigest<'a> {
        ElfWitness(&'a SqliteTrackedWitness),
        Blake3(&'a str),
        Sha256(&'a str),
    }

    let check_one = |resolved: &Path, st: &StatFingerprint, expected: ExpectedDigest<'_>| -> bool {
        match expected {
            ExpectedDigest::ElfWitness(w) => verify_sqlite_tracked_witness(resolved, st, w),
            ExpectedDigest::Blake3(exp) => {
                blake3_file_hex_cached(resolved, st).is_some_and(|got| got == exp)
            }
            ExpectedDigest::Sha256(exp) => {
                sha256_file_hex_cached(resolved, st, digest_dirs).is_some_and(|got| got == exp)
            }
        }
    };

    // Resolve paths once and batch-stat external (`!is_in_repo`, `!reject_symlinks`)
    // entries through active-flight-only singleflight so concurrent `rails` + `rspec`
    // warm checks coalesce duplicate `statx` calls on identical system `.so` files.
    let resolved_paths: Vec<PathBuf> = entries
        .iter()
        .map(|&(entry, _)| entry.path.resolve(project_dir, repo_root))
        .collect();
    let mut external_indices: Vec<usize> = Vec::new();
    let mut external_paths: Vec<PathBuf> = Vec::new();
    for (i, &(entry, reject_symlinks)) in entries.iter().enumerate() {
        if !reject_symlinks && !entry.path.is_in_repo() {
            external_indices.push(i);
            external_paths.push(resolved_paths[i].clone());
        }
    }
    let mut pre_stats: Vec<Option<StatFingerprint>> = vec![None; entries.len()];
    if external_paths.len() >= 2 {
        let batch = stat_fingerprints_batch_inflight(&external_paths);
        for (idx, st) in external_indices.into_iter().zip(batch) {
            pre_stats[idx] = st;
        }
    }

    let mut relocated = false;
    let mut need_hash: Vec<(PathBuf, StatFingerprint, ExpectedDigest<'_>)> = Vec::new();
    for (i, (&(entry, reject_symlinks), resolved)) in entries.iter().zip(resolved_paths).enumerate()
    {
        if reject_symlinks {
            let lmeta = std::fs::symlink_metadata(&resolved).ok()?;
            if !lmeta.file_type().is_file() {
                return None;
            }
        }
        let st = match pre_stats[i].take() {
            Some(st) => st,
            None => stat_fingerprint(&resolved)?,
        };
        #[cfg(unix)]
        if (st.mode & 0o170000) != 0o100000 {
            return None;
        }
        let same_origin = !entry.origin_path.is_empty()
            && resolved.to_string_lossy().as_ref() == entry.origin_path;
        if !same_origin {
            relocated = true;
        }
        if (same_origin || is_same_inode(&st, &entry.stat))
            && st == entry.stat
            && !is_stat_racy(&st, written_at_sec)
        {
            continue;
        }
        if st.size != entry.stat.size {
            return None;
        }
        let expected = if let Some(w) = entry.elf_witness.as_deref() {
            ExpectedDigest::ElfWitness(w)
        } else if let Some(b3) = entry.blake3.as_deref() {
            ExpectedDigest::Blake3(b3)
        } else {
            ExpectedDigest::Sha256(entry.sha256.as_deref()?)
        };
        need_hash.push((resolved, st, expected));
    }

    if need_hash.is_empty() {
        return Some(relocated);
    }
    if need_hash.len() == 1 {
        let (resolved, st, expected) = &need_hash[0];
        return check_one(resolved, st, *expected).then_some(relocated);
    }

    // LPT order: start the largest `.so` extensions first so no tail straggler
    // extends the parallel wall time.
    need_hash.sort_by_key(|a| std::cmp::Reverse(a.1.size));
    let total_bytes: u64 = need_hash.iter().map(|a| a.1.size).sum();
    let max_bytes = need_hash[0].1.size;
    let remaining_bytes = total_bytes.saturating_sub(max_bytes);
    let jobs = if remaining_bytes < PARALLEL_HASH_MIN_REMAINING_BYTES {
        1
    } else {
        let max_cpus = cached_available_parallelism();
        ((total_bytes / PARALLEL_HASH_MIN_REMAINING_BYTES) as usize)
            .max(2)
            .min(max_cpus)
            .min(need_hash.len())
    };
    if jobs <= 1 {
        for (resolved, st, expected) in &need_hash {
            if !check_one(resolved, st, *expected) {
                return None;
            }
        }
        return Some(relocated);
    }

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some((resolved, st, expected)) = need_hash.get(idx) else {
                        return;
                    };
                    if !check_one(resolved, st, *expected) {
                        failed.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            });
        }
    });
    (!failed.load(Ordering::Relaxed)).then_some(relocated)
}

/// Collect a batch of [`RelocatableTrackedFile`] entries in parallel when
/// multiple files require SHA-256 hashing. Preserves input order.
pub(crate) fn collect_relocatable_tracked_files_parallel(
    items: &[(&Path, bool, Option<&str>)],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    written_at_sec: i64,
    digest_dirs: &[Utf8PathBuf],
) -> Option<Vec<RelocatableTrackedFile>> {
    let roots = RelocatableRoots::new(project_dir, repo_root);
    collect_relocatable_tracked_files_parallel_with_roots(
        items,
        &roots,
        written_at_sec,
        digest_dirs,
        None,
    )
}

pub(crate) fn collect_relocatable_tracked_files_parallel_with_roots(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    digest_dirs: &[Utf8PathBuf],
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
) -> Option<Vec<RelocatableTrackedFile>> {
    collect_relocatable_tracked_files_parallel_with_roots_hint(
        items,
        roots,
        written_at_sec,
        digest_dirs,
        precomputed_stats,
        false,
    )
}

#[cfg(test)]
pub(crate) fn collect_relocatable_tracked_files_blake3_with_roots_hint(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
    paths_canonical: bool,
) -> Option<Vec<RelocatableTrackedFile>> {
    collect_relocatable_tracked_files_impl(
        items,
        roots,
        written_at_sec,
        &[],
        precomputed_stats,
        None,
        None,
        paths_canonical,
        true,
    )
}

pub(crate) fn collect_relocatable_tracked_files_blake3_with_roots_and_nonsymlink(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
    non_symlink_paths: Option<&HashSet<String>>,
    paths_canonical: bool,
) -> Option<Vec<RelocatableTrackedFile>> {
    collect_relocatable_tracked_files_impl(
        items,
        roots,
        written_at_sec,
        &[],
        precomputed_stats,
        None,
        non_symlink_paths,
        paths_canonical,
        true,
    )
}

pub(crate) fn collect_relocatable_tracked_files_blake3_with_roots_hint_and_witnesses(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
    precomputed_witnesses: Option<&BTreeMap<String, SqliteTrackedWitness>>,
    paths_canonical: bool,
) -> Option<Vec<RelocatableTrackedFile>> {
    collect_relocatable_tracked_files_impl(
        items,
        roots,
        written_at_sec,
        &[],
        precomputed_stats,
        precomputed_witnesses,
        None,
        paths_canonical,
        true,
    )
}

pub(crate) fn collect_relocatable_tracked_files_parallel_with_roots_hint(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    digest_dirs: &[Utf8PathBuf],
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
    paths_canonical: bool,
) -> Option<Vec<RelocatableTrackedFile>> {
    collect_relocatable_tracked_files_impl(
        items,
        roots,
        written_at_sec,
        digest_dirs,
        precomputed_stats,
        None,
        None,
        paths_canonical,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_relocatable_tracked_files_impl(
    items: &[(&Path, bool, Option<&str>)],
    roots: &RelocatableRoots<'_>,
    written_at_sec: i64,
    digest_dirs: &[Utf8PathBuf],
    precomputed_stats: Option<&BTreeMap<String, StatFingerprint>>,
    precomputed_witnesses: Option<&BTreeMap<String, SqliteTrackedWitness>>,
    non_symlink_paths: Option<&HashSet<String>>,
    paths_canonical: bool,
    use_blake3: bool,
) -> Option<Vec<RelocatableTrackedFile>> {
    if items.is_empty() {
        return Some(Vec::new());
    }
    let mut out: Vec<RelocatableTrackedFile> = Vec::with_capacity(items.len());
    let mut need_hash: Vec<(usize, &Path)> = Vec::new();
    for &(path, reject_symlinks, precomputed) in items {
        let rpath = if paths_canonical {
            RelocatablePath::from_canonical_path_with_roots(path, roots)?
        } else if non_symlink_paths.is_some_and(|ns| {
            path.to_str()
                .map(|s| ns.contains(s))
                .unwrap_or_else(|| ns.contains(path.to_string_lossy().as_ref()))
        }) {
            RelocatablePath::from_non_symlink_path_with_roots(path, roots)?
        } else {
            RelocatablePath::from_path_with_roots(path, roots)?
        };
        if reject_symlinks {
            let lmeta = std::fs::symlink_metadata(path).ok()?;
            if !lmeta.file_type().is_file() {
                return None;
            }
        }
        let origin_path = path.to_string_lossy().into_owned();
        let stat = match precomputed_stats.and_then(|m| m.get(&origin_path)) {
            Some(st) => st.clone(),
            None => stat_fingerprint(path)?,
        };
        #[cfg(unix)]
        if (stat.mode & 0o170000) != 0o100000 {
            return None;
        }
        #[cfg(not(unix))]
        if !path.is_file() {
            return None;
        }
        let (sha256, blake3, elf_witness) =
            if rpath.is_in_repo() || is_stat_racy(&stat, written_at_sec) {
                if let Some(pre) = precomputed {
                    if use_blake3 {
                        (None, Some(pre.to_owned()), None)
                    } else {
                        (Some(pre.to_owned()), None, None)
                    }
                } else if use_blake3
                    && let Some(w) = precomputed_witnesses.and_then(|m| m.get(&origin_path))
                    && w.file_len == stat.size
                {
                    (None, None, Some(Box::new(w.clone())))
                } else {
                    need_hash.push((out.len(), path));
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };
        out.push(RelocatableTrackedFile {
            path: rpath,
            origin_path,
            stat,
            sha256,
            blake3,
            elf_witness,
        });
    }

    if need_hash.is_empty() {
        return Some(out);
    }
    let hash_one = |path: &Path, st: &StatFingerprint| -> Option<String> {
        if use_blake3 {
            blake3_file_hex_cached(path, st)
        } else {
            sha256_file_hex_cached(path, st, digest_dirs)
        }
    };
    let set_digest = |slot: &mut RelocatableTrackedFile, digest: String| {
        if use_blake3 {
            slot.blake3 = Some(digest);
        } else {
            slot.sha256 = Some(digest);
        }
    };
    if need_hash.len() == 1 {
        let (idx, path) = need_hash[0];
        let got = hash_one(path, &out[idx].stat)?;
        set_digest(&mut out[idx], got);
        return Some(out);
    }

    need_hash.sort_by_key(|&(idx, _)| std::cmp::Reverse(out[idx].stat.size));
    let total_bytes: u64 = need_hash.iter().map(|&(idx, _)| out[idx].stat.size).sum();
    let max_bytes = out[need_hash[0].0].stat.size;
    let remaining_bytes = total_bytes.saturating_sub(max_bytes);
    let jobs = if remaining_bytes < PARALLEL_HASH_MIN_REMAINING_BYTES {
        1
    } else {
        let max_cpus = cached_available_parallelism();
        ((total_bytes / PARALLEL_HASH_MIN_REMAINING_BYTES) as usize)
            .max(2)
            .min(max_cpus)
            .min(need_hash.len())
    };
    if jobs <= 1 {
        for &(idx, path) in &need_hash {
            let got = hash_one(path, &out[idx].stat)?;
            set_digest(&mut out[idx], got);
        }
        return Some(out);
    }

    let results: Vec<std::sync::Mutex<Option<String>>> = (0..need_hash.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    let pos = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(idx, path)) = need_hash.get(pos) else {
                        return;
                    };
                    match hash_one(path, &out[idx].stat) {
                        Some(digest) => {
                            if let Ok(mut g) = results[pos].lock() {
                                *g = Some(digest);
                            }
                        }
                        None => {
                            failed.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            });
        }
    });
    if failed.load(Ordering::Relaxed) {
        return None;
    }
    for (pos, &(idx, _)) in need_hash.iter().enumerate() {
        let digest = results[pos].lock().ok()?.take()?;
        set_digest(&mut out[idx], digest);
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryFastKind {
    /// `d_type` confirmed a non-symlink directory (`DT_DIR`), so
    /// `symlink_metadata` is unnecessary when hashing `D\0`.
    Dir,
    /// `d_type` confirmed a non-symlink regular file (`DT_REG`).
    File,
    /// Symlink, special file, `DT_UNKNOWN`, or `file_type()` error: must
    /// fall back fail-closed to `std::fs::symlink_metadata`.
    Fallback,
}

fn classify_dir_entry(entry: &std::fs::DirEntry) -> EntryFastKind {
    match entry.file_type() {
        Ok(ft) if ft.is_symlink() => EntryFastKind::Fallback,
        Ok(ft) if ft.is_dir() => EntryFastKind::Dir,
        Ok(ft) if ft.is_file() => EntryFastKind::File,
        _ => EntryFastKind::Fallback,
    }
}

fn hash_dir_immediate_entries_with_kinds(
    entries: &[(String, PathBuf, EntryFastKind)],
) -> Option<String> {
    let mut h = Sha256::new();
    h.update(b"vci-dir-entries-v1\0");
    h.update((entries.len() as u64).to_le_bytes());
    for (name, path, fast_kind) in entries {
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update(b"\0");
        if *fast_kind == EntryFastKind::Dir {
            h.update(b"D\0");
            continue;
        }
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        let ft = lmeta.file_type();
        if ft.is_dir() {
            h.update(b"D\0");
        } else if ft.is_file() {
            h.update(b"F");
            h.update(lmeta.len().to_le_bytes());
            h.update(b"\0");
        } else if ft.is_symlink() {
            let target = std::fs::read_link(path).ok()?;
            let tstr = target.to_string_lossy();
            h.update(b"L");
            h.update((tstr.len() as u64).to_le_bytes());
            h.update(tstr.as_bytes());
            h.update(b"\0");
        } else {
            return None;
        }
    }
    Some(hex::encode(h.finalize()))
}

/// Deterministic SHA-256 of immediate directory entries (sorted `(name, kind,
/// size)`), independent of inodes, timestamps, and absolute parent paths.
pub(crate) fn hash_dir_immediate_entries(dir: &Path) -> Option<String> {
    let meta = std::fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mut entries: Vec<(String, PathBuf, EntryFastKind)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let kind = classify_dir_entry(&entry);
        entries.push((name, entry.path(), kind));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    hash_dir_immediate_entries_with_kinds(&entries)
}

pub(crate) fn collect_tracked_file_at(
    path: &Path,
    reject_symlinks: bool,
    written_at_sec: i64,
) -> Option<TrackedFileEntry> {
    collect_tracked_file_at_with_stat(path, reject_symlinks, written_at_sec, None)
}

fn collect_tracked_file_at_with_stat(
    path: &Path,
    reject_symlinks: bool,
    written_at_sec: i64,
    precomputed_stat: Option<&StatFingerprint>,
) -> Option<TrackedFileEntry> {
    let lmeta_stat = if reject_symlinks {
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
        Some(stat_fingerprint_from_meta(&lmeta))
    } else {
        None
    };
    let stat = match precomputed_stat {
        Some(st) => st.clone(),
        None => match lmeta_stat {
            Some(st) => st,
            None => stat_fingerprint(path)?,
        },
    };
    #[cfg(unix)]
    if (stat.mode & 0o170000) != 0o100000 {
        return None;
    }
    #[cfg(not(unix))]
    if !path.is_file() {
        return None;
    }
    let sha256 = if is_stat_racy(&stat, written_at_sec) {
        Some(sha256_file_hex(path)?)
    } else {
        None
    };
    Some(TrackedFileEntry {
        path: path.to_string_lossy().into_owned(),
        stat,
        sha256,
    })
}

pub(crate) fn verify_tracked_file(
    entry: &TrackedFileEntry,
    written_at_sec: i64,
    reject_symlinks: bool,
) -> bool {
    let path = Path::new(&entry.path);
    let st = if reject_symlinks {
        let Ok(lmeta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !lmeta.file_type().is_file() {
            return false;
        }
        stat_fingerprint_from_meta(&lmeta)
    } else {
        let Some(st) = stat_fingerprint(path) else {
            return false;
        };
        st
    };
    if st != entry.stat {
        return false;
    }
    if is_stat_racy(&st, written_at_sec) {
        let Some(expected_sha256) = entry.sha256.as_deref() else {
            return false;
        };
        let Some(actual_sha256) = sha256_file_hex(path) else {
            return false;
        };
        if actual_sha256 != expected_sha256 {
            return false;
        }
    }
    true
}

/// Cached 4 KiB head/tail slices from [`native_binary_identity_file_and_edges`]
/// so `Elf64File` can reuse the already-open file descriptor and edge bytes of
/// `bin/ruby` without a second `openat`, `fstat`, or `pread64(0, ...)`.
pub(crate) struct RubyElfFileEdges {
    head: Vec<u8>,
    tail_offset: u64,
    tail: Vec<u8>,
}

impl RubyElfFileEdges {
    fn slice(&self, off: usize, len: usize) -> Option<&[u8]> {
        let end = off.checked_add(len)?;
        if end <= self.head.len() {
            return self.head.get(off..end);
        }
        let off_u64 = u64::try_from(off).ok()?;
        let end_u64 = u64::try_from(end).ok()?;
        if !self.tail.is_empty()
            && off_u64 >= self.tail_offset
            && end_u64 <= self.tail_offset.saturating_add(self.tail.len() as u64)
        {
            let s = usize::try_from(off_u64 - self.tail_offset).ok()?;
            let e = usize::try_from(end_u64 - self.tail_offset).ok()?;
            return self.tail.get(s..e);
        }
        None
    }
}

fn is_native_binary_magic_bytes(head: &[u8]) -> bool {
    if head.len() >= 4 {
        let m = &head[..4];
        if m == b"\x7fELF"
            || m == [0xfe, 0xed, 0xfa, 0xce]
            || m == [0xfe, 0xed, 0xfa, 0xcf]
            || m == [0xce, 0xfa, 0xed, 0xfe]
            || m == [0xcf, 0xfa, 0xed, 0xfe]
            || m == [0xca, 0xfe, 0xba, 0xbe]
            || m == [0xbe, 0xba, 0xfe, 0xca]
        {
            return true;
        }
    }
    head.len() >= 2 && &head[..2] == b"MZ"
}

fn read_exact_file_at(file: &std::fs::File, off: u64, buf: &mut [u8]) -> Option<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file
                .read_at(&mut buf[done..], off.checked_add(done as u64)?)
                .ok()?;
            if n == 0 {
                return None;
            }
            done += n;
        }
        Some(())
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut f = file.try_clone().ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(buf).ok()?;
        Some(())
    }
}

fn canonicalize_open_file(original: &Path, file: &std::fs::File) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd as _;
        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        if let Ok(resolved) = std::fs::read_link(&fd_link)
            && resolved.is_absolute()
            && !resolved.to_string_lossy().ends_with(" (deleted)")
        {
            return Some(resolved);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    std::fs::canonicalize(original).ok()
}

#[cfg(target_os = "linux")]
const ELF_FADV_RANDOM_MIN_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn advise_elf_random(file: &std::fs::File, file_len: usize) {
    use std::os::unix::io::AsRawFd as _;
    // Disables Linux sequential/context readahead on sparse ELF seeks so
    // non-contiguous `pread64` reads fault only the pages actually inspected.
    // Small DSOs (`<= 64 KiB`) skip the `fadvise64` syscall overhead while
    // keeping `POSIX_FADV_RANDOM` active on `encdb.so` (~100 KiB), `transdb.so`
    // (~91 KiB), `psych.so`, `ruby`, `libruby.so`, and `sqlite3_native.so`.
    if file_len > ELF_FADV_RANDOM_MIN_BYTES {
        let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM) };
    }
}

#[cfg(not(target_os = "linux"))]
fn advise_elf_random(_file: &std::fs::File, _file_len: usize) {}

fn native_binary_identity_file_and_edges(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<(
    NativeBinaryIdentity,
    Arc<std::fs::File>,
    Arc<RubyElfFileEdges>,
)> {
    let resolved = resolve_executable_path(program, env)?;
    let file = std::fs::File::open(&resolved).ok()?;
    let canonical = canonicalize_open_file(&resolved, &file)?;
    if looks_like_shim_path(&resolved, &canonical) {
        return None;
    }
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stat = stat_fingerprint_from_meta(&meta);
    let file_len = meta.len();
    advise_elf_random(&file, usize::try_from(file_len).unwrap_or(usize::MAX));
    const EDGE: usize = 4096;
    let head_len = EDGE.min(usize::try_from(file_len).ok()?);
    let mut head = vec![0u8; head_len];
    read_exact_file_at(&file, 0, &mut head)?;
    if !is_native_binary_magic_bytes(&head) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head);
    let (tail_offset, tail) = if file_len > EDGE as u64 {
        let off = file_len - EDGE as u64;
        let mut tail = vec![0u8; EDGE];
        read_exact_file_at(&file, off, &mut tail)?;
        h.update(&tail);
        (off, tail)
    } else {
        (0, Vec::new())
    };
    Some((
        NativeBinaryIdentity {
            canonical_path: canonical.to_string_lossy().into_owned(),
            stat,
            edge_sha256: hex::encode(h.finalize()),
        },
        Arc::new(file),
        Arc::new(RubyElfFileEdges {
            head,
            tail_offset,
            tail,
        }),
    ))
}

type RubyExecEdgesStatKey = (u64, u64, u64, i64, u32, i64, u32, u32);
type RubyExecEdgesKey = (String, RubyExecEdgesStatKey);
type RubyExecEdgesVal = (Arc<std::fs::File>, Arc<RubyElfFileEdges>);

fn ruby_exec_edges_stat_key(st: &StatFingerprint) -> RubyExecEdgesStatKey {
    (
        st.dev,
        st.ino,
        st.size,
        st.mtime_sec,
        st.mtime_nsec,
        st.ctime_sec,
        st.ctime_nsec,
        st.mode,
    )
}

fn ruby_native_exec_edges_cache() -> &'static Mutex<HashMap<RubyExecEdgesKey, RubyExecEdgesVal>> {
    static CACHE: OnceLock<Mutex<HashMap<RubyExecEdgesKey, RubyExecEdgesVal>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn store_ruby_native_exec_edges(
    id: &NativeBinaryIdentity,
    file: Arc<std::fs::File>,
    edges: Arc<RubyElfFileEdges>,
) {
    let mut map = ruby_native_exec_edges_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= 16 {
        map.clear();
    }
    map.insert(
        (
            id.canonical_path.clone(),
            ruby_exec_edges_stat_key(&id.stat),
        ),
        (file, edges),
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn lookup_ruby_native_exec_edges(
    canonical_path: &str,
    stat: &StatFingerprint,
) -> Option<RubyExecEdgesVal> {
    let map = ruby_native_exec_edges_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.get(&(canonical_path.to_owned(), ruby_exec_edges_stat_key(stat)))
        .map(|(f, e)| (Arc::clone(f), Arc::clone(e)))
}

enum RubyNativeExecFlightState {
    InFlight,
    Ready(NativeBinaryIdentity),
    Failed,
}

type RubyNativeExecKey = (OsString, Option<OsString>);
type RubyNativeExecSlot = Arc<(Mutex<RubyNativeExecFlightState>, Condvar)>;

fn ruby_native_exec_cache() -> &'static Mutex<HashMap<RubyNativeExecKey, RubyNativeExecSlot>> {
    static CACHE: OnceLock<Mutex<HashMap<RubyNativeExecKey, RubyNativeExecSlot>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Non-blocking check whether another thread is actively resolving `program`
/// on the current `PATH` inside [`resolve_ruby_native_executable`]. Sibling
/// projects use this to overlap their own `Gemfile`/`Gemfile.lock`/`database.yml`
/// reads instead of immediately stalling on the singleflight condvar.
pub(crate) fn ruby_native_executable_is_in_flight(program: &OsStr, env: &ChildEnv) -> bool {
    let key: RubyNativeExecKey = (program.to_os_string(), env_var_pub(env, "PATH"));
    let Ok(map) = ruby_native_exec_cache().try_lock() else {
        return true;
    };
    let Some(slot) = map.get(&key) else {
        return false;
    };
    let (lock, _) = &**slot;
    match lock.try_lock() {
        Ok(st) => matches!(*st, RubyNativeExecFlightState::InFlight),
        Err(_) => true,
    }
}

fn resolve_ruby_native_executable_uncached(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<NativeBinaryIdentity> {
    let (id, file, edges) = native_binary_identity_file_and_edges(program, env)?;
    store_ruby_native_exec_edges(&id, file, edges);
    Some(id)
}

/// Process-wide singleflight + stat-validated cache for Ruby native executable
/// identity (`PATH` + program -> `NativeBinaryIdentity`). Avoids repeating
/// `canonicalize` (`readlink` chain) + binary edge-SHA256 reads when multiple
/// Ruby/Rails/RSpec projects run in the same `vci plan` process, while failing
/// closed on any stat change or racy mtime. Also retains the open file handle
/// and 4 KiB head/tail edges so `Elf64File` skips re-opening and re-reading
/// `bin/ruby`.
pub(crate) fn resolve_ruby_native_executable(
    program: &OsStr,
    env: &ChildEnv,
) -> Option<NativeBinaryIdentity> {
    let key: RubyNativeExecKey = (program.to_os_string(), env_var_pub(env, "PATH"));
    let now = current_unix_secs();

    let (slot, is_owner, cached_ready) = {
        let mut map = ruby_native_exec_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(&key) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    RubyNativeExecFlightState::Ready(id) => {
                        (Arc::clone(existing), false, Some(id.clone()))
                    }
                    RubyNativeExecFlightState::Failed => {
                        *st = RubyNativeExecFlightState::InFlight;
                        (Arc::clone(existing), true, None)
                    }
                    RubyNativeExecFlightState::InFlight => (Arc::clone(existing), false, None),
                }
            }
            None => {
                let new_slot = Arc::new((
                    Mutex::new(RubyNativeExecFlightState::InFlight),
                    Condvar::new(),
                ));
                map.insert(key, Arc::clone(&new_slot));
                (new_slot, true, None)
            }
        }
    };

    if let Some(id) = cached_ready {
        if !is_stat_racy(&id.stat, now)
            && stat_fingerprint(Path::new(&id.canonical_path)).as_ref() == Some(&id.stat)
        {
            return Some(id);
        }
        let fresh = resolve_ruby_native_executable_uncached(program, env);
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        *st = match &fresh {
            Some(id) => RubyNativeExecFlightState::Ready(id.clone()),
            None => RubyNativeExecFlightState::Failed,
        };
        cv.notify_all();
        return fresh;
    }

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while matches!(*st, RubyNativeExecFlightState::InFlight) {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if let RubyNativeExecFlightState::Ready(id) = &*st {
            return Some(id.clone());
        }
        drop(st);
        return resolve_ruby_native_executable_uncached(program, env);
    }

    let fresh = resolve_ruby_native_executable_uncached(program, env);
    let (lock, cv) = &*slot;
    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
    *st = match &fresh {
        Some(id) => RubyNativeExecFlightState::Ready(id.clone()),
        None => RubyNativeExecFlightState::Failed,
    };
    cv.notify_all();
    fresh
}

#[derive(Clone)]
enum SharedOptionalFileEntry {
    Present {
        file_stat: StatFingerprint,
        bytes: Arc<Vec<u8>>,
    },
    Absent {
        watched_dir: PathBuf,
        watched_stat: StatFingerprint,
    },
}

enum SharedOptFlightState {
    InFlight,
    Done {
        entry: Option<SharedOptionalFileEntry>,
        last_bytes: Option<Arc<Vec<u8>>>,
    },
}

type SharedOptFlightSlot = Arc<(Mutex<SharedOptFlightState>, Condvar)>;

fn shared_optional_file_cache() -> &'static Mutex<HashMap<PathBuf, SharedOptFlightSlot>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, SharedOptFlightSlot>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct SharedOptFlightGuard {
    slot: SharedOptFlightSlot,
    done: bool,
}

impl SharedOptFlightGuard {
    fn complete(
        mut self,
        entry: Option<SharedOptionalFileEntry>,
        last_bytes: Option<Arc<Vec<u8>>>,
    ) {
        let (lock, cv) = &*self.slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        *st = SharedOptFlightState::Done { entry, last_bytes };
        cv.notify_all();
        self.done = true;
    }
}

impl Drop for SharedOptFlightGuard {
    fn drop(&mut self) {
        if !self.done {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*st, SharedOptFlightState::InFlight) {
                *st = SharedOptFlightState::Done {
                    entry: None,
                    last_bytes: None,
                };
                cv.notify_all();
            }
        }
    }
}

fn memoized_dir_lstat(
    dir: &Path,
    memo: &mut HashMap<PathBuf, Option<(StatFingerprint, bool)>>,
) -> Option<(StatFingerprint, bool)> {
    if let Some(hit) = memo.get(dir) {
        return hit.clone();
    }
    let res = std::fs::symlink_metadata(dir).ok().map(|meta| {
        let ft = meta.file_type();
        (stat_fingerprint_from_meta(&meta), ft.is_dir())
    });
    memo.insert(dir.to_path_buf(), res.clone());
    res
}

/// Process-wide singleflight + stat-validated positive & negative cache for
/// shared optional ancestor/home config files (e.g., `<repo>/.bundle/config`,
/// `$HOME/.bundle/config`, `$HOME/.gemrc`, `<ancestor>/.mise/config.toml`,
/// `<ancestor>/.config/mise.toml`).
///
/// Fail-closed invariants:
/// - Positive entries re-validate the file's `StatFingerprint` and bypass when
///   racy (`is_stat_racy`).
/// - Negative entries watch the nearest existing non-symlink ancestor directory
///   (at most 2 levels up, refusing to negative-cache through any symlinked
///   intermediate directory) and bypass whenever the watched directory's stat
///   changes or is racy (`is_stat_racy`).
/// - Concurrent callers join the active in-flight check via singleflight; all
///   subsequent callers re-validate against the current directory/file stat.
/// - `dir_stat_memo` shares the watched directory's `lstat` across sibling
///   lookups in the same call (e.g., `$HOME/.bundle/config` + `$HOME/.gemrc`).
pub(crate) fn read_shared_optional_file_cached(
    path: &Path,
    dir_stat_memo: &mut HashMap<PathBuf, Option<(StatFingerprint, bool)>>,
) -> std::io::Result<Option<Arc<Vec<u8>>>> {
    let now = current_unix_secs();

    enum LookupAction {
        Owner(SharedOptFlightSlot),
        Wait(SharedOptFlightSlot),
        Validate(SharedOptFlightSlot, Option<SharedOptionalFileEntry>),
    }

    let action = {
        let mut map = shared_optional_file_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= 256 && !map.contains_key(path) {
            map.clear();
        }
        match map.get(path) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    SharedOptFlightState::InFlight => LookupAction::Wait(Arc::clone(existing)),
                    SharedOptFlightState::Done { entry, .. } => {
                        LookupAction::Validate(Arc::clone(existing), entry.clone())
                    }
                }
            }
            None => {
                let slot = Arc::new((Mutex::new(SharedOptFlightState::InFlight), Condvar::new()));
                map.insert(path.to_path_buf(), Arc::clone(&slot));
                LookupAction::Owner(slot)
            }
        }
    };

    let owner_slot = match action {
        LookupAction::Wait(slot) => {
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*st, SharedOptFlightState::InFlight) {
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            if let SharedOptFlightState::Done { last_bytes, .. } = &*st {
                return Ok(last_bytes.clone());
            }
            drop(st);
            return read_file_and_stat_optional(path).map(|opt| opt.map(|(_, b)| Arc::new(b)));
        }
        LookupAction::Validate(slot, cached_entry) => {
            if let Some(entry) = cached_entry {
                match entry {
                    SharedOptionalFileEntry::Present { file_stat, bytes } => {
                        if !is_stat_racy(&file_stat, now)
                            && stat_fingerprint(path).as_ref() == Some(&file_stat)
                        {
                            return Ok(Some(bytes));
                        }
                    }
                    SharedOptionalFileEntry::Absent {
                        watched_dir,
                        watched_stat,
                    } => {
                        if !is_stat_racy(&watched_stat, now)
                            && let Some((cur_stat, is_real_dir)) =
                                memoized_dir_lstat(&watched_dir, dir_stat_memo)
                            && is_real_dir
                            && cur_stat == watched_stat
                        {
                            return Ok(None);
                        }
                    }
                }
            }
            // Stale or racy: claim the slot (or wait if another thread just claimed it).
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*st, SharedOptFlightState::InFlight) {
                while matches!(*st, SharedOptFlightState::InFlight) {
                    st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if let SharedOptFlightState::Done { last_bytes, .. } = &*st {
                    return Ok(last_bytes.clone());
                }
                drop(st);
                return read_file_and_stat_optional(path).map(|opt| opt.map(|(_, b)| Arc::new(b)));
            }
            *st = SharedOptFlightState::InFlight;
            drop(st);
            slot
        }
        LookupAction::Owner(slot) => slot,
    };

    let guard = SharedOptFlightGuard {
        slot: owner_slot,
        done: false,
    };

    // For two-level optional config files whose immediate parent directory is
    // commonly absent (e.g. `.bundle/config`, `.mise/config.toml`,
    // `.config/mise.toml`), checking the parent with `lstat` first proves
    // absence in 1 syscall instead of `openat(ENOENT)` + `lstat(ENOENT)`.
    if let Some(pdir) = path.parent() {
        if let Some((pstat, is_real_dir)) = memoized_dir_lstat(pdir, dir_stat_memo) {
            if is_real_dir {
                return match read_file_and_stat_optional(path)? {
                    Some((file_stat, bytes)) => {
                        let arc = Arc::new(bytes);
                        let entry =
                            (file_stat.ino != 0 && !is_stat_racy(&file_stat, now)).then(|| {
                                SharedOptionalFileEntry::Present {
                                    file_stat,
                                    bytes: Arc::clone(&arc),
                                }
                            });
                        guard.complete(entry, Some(Arc::clone(&arc)));
                        Ok(Some(arc))
                    }
                    None => {
                        let entry = (pstat.ino != 0 && !is_stat_racy(&pstat, now)).then(|| {
                            SharedOptionalFileEntry::Absent {
                                watched_dir: pdir.to_path_buf(),
                                watched_stat: pstat,
                            }
                        });
                        guard.complete(entry, None);
                        Ok(None)
                    }
                };
            }
        } else if let Some(grandparent) = pdir.parent()
            && let Some((gpstat, gp_is_dir)) = memoized_dir_lstat(grandparent, dir_stat_memo)
            && gp_is_dir
        {
            let entry = (gpstat.ino != 0 && !is_stat_racy(&gpstat, now)).then(|| {
                SharedOptionalFileEntry::Absent {
                    watched_dir: grandparent.to_path_buf(),
                    watched_stat: gpstat,
                }
            });
            guard.complete(entry, None);
            return Ok(None);
        }
    }

    match read_file_and_stat_optional(path)? {
        Some((file_stat, bytes)) => {
            let arc = Arc::new(bytes);
            let entry = (file_stat.ino != 0 && !is_stat_racy(&file_stat, now)).then(|| {
                SharedOptionalFileEntry::Present {
                    file_stat,
                    bytes: Arc::clone(&arc),
                }
            });
            guard.complete(entry, Some(Arc::clone(&arc)));
            Ok(Some(arc))
        }
        None => {
            guard.complete(None, None);
            Ok(None)
        }
    }
}

fn read_file_and_stat_optional(path: &Path) -> std::io::Result<Option<(StatFingerprint, Vec<u8>)>> {
    use std::io::Read as _;
    match std::fs::File::open(path) {
        Ok(mut f) => {
            let meta = f.metadata()?;
            let st = stat_fingerprint_from_meta(&meta);
            let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
            f.read_to_end(&mut buf)?;
            Ok(Some((st, buf)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Fast canonicalization for an absolute path when one of `known_canonical`
/// already shares a non-root ancestor with `path` (every ancestor of a
/// canonical path is itself canonical). Verifies only the remaining suffix
/// components with `symlink_metadata`, avoiding per-component `readlink`
/// walks from `/`; returns `None` on any symlink, non-normal component, or
/// missing component so callers fall back to full `canonicalize`.
fn try_verify_canonical_via_known_ancestors(
    path: &Utf8Path,
    known_canonical: &[Utf8PathBuf],
) -> Option<Utf8PathBuf> {
    if !path.is_absolute() || known_canonical.is_empty() {
        return None;
    }
    let std_path = path.as_std_path();
    for comp in std_path.components() {
        if !matches!(
            comp,
            std::path::Component::RootDir
                | std::path::Component::Prefix(_)
                | std::path::Component::Normal(_)
        ) {
            return None;
        }
    }
    // Find the deepest non-root ancestor of `path` that is also an ancestor
    // of some known-canonical path.
    let mut best_anc: Option<&Path> = None;
    for anc in std_path.ancestors() {
        if anc.parent().is_none() || anc.as_os_str().is_empty() {
            break;
        }
        if known_canonical
            .iter()
            .any(|kc| kc.as_std_path().starts_with(anc))
        {
            best_anc = Some(anc);
            break;
        }
    }
    let anc = best_anc?;
    let rel = std_path.strip_prefix(anc).ok()?;
    let mut cur = anc.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        let lmeta = std::fs::symlink_metadata(&cur).ok()?;
        if lmeta.file_type().is_symlink() {
            return None;
        }
    }
    Some(path.to_owned())
}

fn rails_is_inside_any(path: &Utf8Path, roots: &[Utf8PathBuf]) -> bool {
    rails_is_inside_any_with_canonical(path, roots, &[])
}

fn rails_is_inside_any_with_canonical(
    path: &Utf8Path,
    roots: &[Utf8PathBuf],
    known_canonical: &[Utf8PathBuf],
) -> bool {
    if roots.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    let resolved = try_verify_canonical_via_known_ancestors(path, known_canonical)
        .or_else(|| resolve_for_containment(path));
    resolved
        .as_deref()
        .is_some_and(|r| roots.iter().any(|root| r.starts_with(root)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheDirEntryKind {
    Dir,
    NonDir,
    SymlinkOrUnknown,
}

fn read_dir_entry_kinds(dir: &Path) -> Option<HashMap<OsString, CacheDirEntryKind>> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut entries = HashMap::new();
    for ent in rd {
        let ent = ent.ok()?;
        #[cfg(unix)]
        let kind = match ent.file_type() {
            Ok(ft) if ft.is_symlink() => CacheDirEntryKind::SymlinkOrUnknown,
            Ok(ft) if ft.is_dir() => CacheDirEntryKind::Dir,
            Ok(_) => CacheDirEntryKind::NonDir,
            Err(_) => CacheDirEntryKind::SymlinkOrUnknown,
        };
        #[cfg(not(unix))]
        let kind = CacheDirEntryKind::SymlinkOrUnknown;
        entries.insert(ent.file_name(), kind);
    }
    Some(entries)
}

fn stat_fingerprint_from_meta(meta: &std::fs::Metadata) -> StatFingerprint {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        StatFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            ctime_sec: meta.ctime(),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mode: meta.mode(),
        }
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .unwrap_or_default();
        StatFingerprint {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_sec: i64::try_from(mtime.as_secs()).unwrap_or(0),
            mtime_nsec: mtime.subsec_nanos(),
            ctime_sec: 0,
            ctime_nsec: 0,
            mode: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct GitCommonDirState {
    exists: bool,
    entries: Option<HashMap<OsString, CacheDirEntryKind>>,
    checked: Option<(Utf8PathBuf, Option<StatFingerprint>)>,
}

#[derive(Debug, Clone)]
pub(crate) struct RailsExternalCacheRoots {
    working_tree_roots: Vec<Utf8PathBuf>,
    explicit_xdg_active: bool,
    primary_user: Option<Utf8PathBuf>,
    primary_user_exists: bool,
    primary_user_entries: Option<HashMap<OsString, CacheDirEntryKind>>,
    primary_user_lazy_entries: Arc<OnceLock<Option<HashMap<OsString, CacheDirEntryKind>>>>,
    primary_checked: Option<(Utf8PathBuf, Option<StatFingerprint>)>,
    git_common: Option<Utf8PathBuf>,
    git_common_lazy: Arc<OnceLock<GitCommonDirState>>,
}

impl RailsExternalCacheRoots {
    fn probe_git_common_vci(vci_dir: &Utf8Path, read_entries_when_racy: bool) -> GitCommonDirState {
        let now_sec = current_unix_secs();
        let (exists, is_real_dir, st) = match std::fs::symlink_metadata(vci_dir.as_std_path()) {
            Ok(m) if !m.file_type().is_symlink() => (
                m.file_type().is_dir(),
                m.file_type().is_dir(),
                Some(stat_fingerprint_from_meta(&m)),
            ),
            Ok(_) => (true, false, None),
            Err(_) => (false, false, None),
        };
        let entries = if is_real_dir
            && (read_entries_when_racy || st.as_ref().is_some_and(|s| !is_stat_racy(s, now_sec)))
        {
            read_dir_entry_kinds(vci_dir.as_std_path())
        } else {
            None
        };
        GitCommonDirState {
            exists,
            entries,
            checked: Some((vci_dir.to_owned(), st)),
        }
    }

    fn resolve(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        known_repo_root: Option<&Utf8Path>,
        known_git_repo: Option<&GitRepo>,
        project_dir_canonical: bool,
        env: &ChildEnv,
    ) -> Self {
        let push_unique = |out: &mut Vec<Utf8PathBuf>, p: Utf8PathBuf| {
            if !out.contains(&p) {
                out.push(p);
            }
        };
        let git_repo = known_git_repo
            .cloned()
            .or_else(|| known_repo_root.and_then(find_git_repo))
            .or_else(|| find_git_repo(project_dir));
        let raw_git_repo = if raw_project_dir != project_dir {
            find_git_repo(raw_project_dir)
        } else {
            None
        };

        let mut working_tree_roots = Vec::new();
        let mut known_canonical_roots = Vec::new();
        if let Some(ref g) = git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
            push_unique(&mut known_canonical_roots, g.root.clone());
        }
        if let Some(ref g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
            push_unique(&mut known_canonical_roots, g.root.clone());
        }
        push_unique(&mut working_tree_roots, project_dir.to_owned());
        push_unique(&mut working_tree_roots, raw_project_dir.to_owned());
        if project_dir_canonical {
            push_unique(&mut known_canonical_roots, project_dir.to_owned());
        }

        struct CheckedVciDir {
            dir: Utf8PathBuf,
            exists: bool,
            entries: Option<HashMap<OsString, CacheDirEntryKind>>,
            checked: (Utf8PathBuf, Option<StatFingerprint>),
        }
        let now_sec = current_unix_secs();
        let check_vci_dir = |root: Utf8PathBuf| -> Option<CheckedVciDir> {
            let vci_dir = root.join("vci");
            let (exists, is_real_dir, st, check_containment_on) =
                match std::fs::symlink_metadata(vci_dir.as_std_path()) {
                    Ok(m) if !m.file_type().is_symlink() => (
                        m.file_type().is_dir(),
                        m.file_type().is_dir(),
                        Some(stat_fingerprint_from_meta(&m)),
                        &root,
                    ),
                    Ok(_) => (true, false, None, &vci_dir),
                    Err(_) => (false, false, None, &root),
                };
            if rails_is_inside_any_with_canonical(
                check_containment_on,
                &working_tree_roots,
                &known_canonical_roots,
            ) || working_tree_roots.iter().any(|r| vci_dir.starts_with(r))
            {
                return None;
            }
            let entries = if is_real_dir && st.as_ref().is_some_and(|s| !is_stat_racy(s, now_sec)) {
                read_dir_entry_kinds(vci_dir.as_std_path())
            } else {
                None
            };
            Some(CheckedVciDir {
                dir: vci_dir.clone(),
                exists,
                entries,
                checked: (vci_dir, st),
            })
        };

        let explicit_xdg = env_var_pub(env, "XDG_CACHE_HOME")
            .and_then(|v| Utf8PathBuf::from_path_buf(v.into()).ok())
            .filter(|p| p.is_absolute())
            .and_then(check_vci_dir);
        let explicit_xdg_active = explicit_xdg.is_some();

        // Only inspect `$HOME/.cache` / `$LOCALAPPDATA` when explicit
        // `$XDG_CACHE_HOME` is unset or rejected as in-tree.
        let primary = explicit_xdg.or_else(|| {
            #[cfg(windows)]
            let base = env_var_pub(env, "LOCALAPPDATA")
                .and_then(|v| Utf8PathBuf::from_path_buf(v.into()).ok())
                .filter(|p| p.is_absolute());
            #[cfg(not(windows))]
            let base = env_var_pub(env, "HOME")
                .and_then(|v| Utf8PathBuf::from_path_buf(v.into()).ok())
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cache"));
            base.and_then(check_vci_dir)
        });

        let (primary_user, primary_user_exists, primary_user_entries, primary_checked) =
            match primary {
                Some(CheckedVciDir {
                    dir,
                    exists,
                    entries,
                    checked,
                }) => (Some(dir), exists, entries, Some(checked)),
                None => (None, false, None, None),
            };
        let git_common = git_repo.map(|g| g.common_dir.join("vci"));
        let git_common_lazy = Arc::new(OnceLock::new());
        // Under explicit `$XDG_CACHE_HOME`, defer probing `<git-common>/vci`
        // until an explicit XDG read actually misses. When explicit XDG is
        // unset or rejected, probe `<git-common>/vci` eagerly as before.
        if !explicit_xdg_active && let Some(ref vci_dir) = git_common {
            let _ = git_common_lazy.set(Self::probe_git_common_vci(vci_dir, false));
        }

        Self {
            working_tree_roots,
            explicit_xdg_active,
            primary_user,
            primary_user_exists,
            primary_user_entries,
            primary_user_lazy_entries: Arc::new(OnceLock::new()),
            primary_checked,
            git_common,
            git_common_lazy,
        }
    }

    fn git_common_state(&self) -> Option<&GitCommonDirState> {
        let vci_dir = self.git_common.as_ref()?;
        Some(self.git_common_lazy.get_or_init(|| {
            // Read entries once even when `<git-common>/vci` was just created
            // (e.g. `repo-id` written in the same second) so all Rails cache
            // buckets skip doomed `ENOENT` `statx` calls on `.git/vci/<bucket>`.
            Self::probe_git_common_vci(vci_dir, true)
        }))
    }

    fn primary_entries_for_lazy_read(&self) -> Option<&HashMap<OsString, CacheDirEntryKind>> {
        if let Some(ref entries) = self.primary_user_entries {
            return Some(entries);
        }
        if !self.primary_user_exists {
            return None;
        }
        let vci_dir = self.primary_user.as_ref()?;
        // Only snapshot real directories (never symlinks) so a freshly-created
        // `<xdg>/vci` (containing e.g. only `repo-id`) shares one `read_dir`
        // across all 6 Rails cache buckets and both `rails`/`rspec` threads.
        let is_real_dir = self
            .primary_checked
            .as_ref()
            .is_some_and(|(_, st)| st.is_some());
        if !is_real_dir {
            return None;
        }
        self.primary_user_lazy_entries
            .get_or_init(|| read_dir_entry_kinds(vci_dir.as_std_path()))
            .as_ref()
    }

    fn still_valid(&self) -> bool {
        let now_sec = current_unix_secs();
        let check_entry =
            |entry: &Option<(Utf8PathBuf, Option<StatFingerprint>)>, has_entries: bool| -> bool {
                if let Some((path, expected_st)) = entry {
                    match std::fs::symlink_metadata(path.as_std_path()) {
                        Ok(m) if !m.file_type().is_symlink() => {
                            let Some(exp) = expected_st else {
                                return false;
                            };
                            let cur = stat_fingerprint_from_meta(&m);
                            if cur != *exp || (has_entries && is_stat_racy(&cur, now_sec)) {
                                return false;
                            }
                        }
                        Ok(_) => return false,
                        Err(_) if expected_st.is_some() => return false,
                        Err(_) => {}
                    }
                }
                true
            };
        let primary_has_entries = self.primary_user_entries.is_some()
            || self
                .primary_user_lazy_entries
                .get()
                .is_some_and(Option::is_some);
        if !check_entry(&self.primary_checked, primary_has_entries) {
            return false;
        }
        if let Some(git_state) = self.git_common_lazy.get()
            && !check_entry(&git_state.checked, git_state.entries.is_some())
        {
            return false;
        }
        true
    }

    fn check_bucket_under(
        &self,
        base: &Utf8Path,
        base_exists: bool,
        base_entries: Option<&HashMap<OsString, CacheDirEntryKind>>,
        check_symlink_containment: bool,
        bucket: &str,
    ) -> Option<(Utf8PathBuf, bool)> {
        let dir = base.join(bucket);
        if !base_exists {
            return Some((dir, false));
        }
        if let Some(entries) = base_entries {
            match entries.get(OsStr::new(bucket)) {
                None => return Some((dir, false)),
                Some(CacheDirEntryKind::Dir) => return Some((dir, true)),
                Some(CacheDirEntryKind::NonDir) => return Some((dir, false)),
                Some(CacheDirEntryKind::SymlinkOrUnknown) => {}
            }
        }
        match std::fs::symlink_metadata(dir.as_std_path()) {
            Ok(m) if m.file_type().is_symlink() => {
                if check_symlink_containment && rails_is_inside_any(&dir, &self.working_tree_roots)
                {
                    return None;
                }
                let is_dir = dir.is_dir();
                Some((dir, is_dir))
            }
            Ok(m) if m.file_type().is_dir() => Some((dir, true)),
            _ => Some((dir, false)),
        }
    }

    /// Ordered write destination directories for `bucket` (`primary_user`
    /// before `<git-common>/vci`) without probing `<git-common>/vci` on disk.
    pub(crate) fn write_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        let mut out = Vec::with_capacity(2);
        if let Some(ref d) = self.primary_user
            && let Some((dir, _)) = self.check_bucket_under(
                d,
                self.primary_user_exists,
                self.primary_entries_for_lazy_read(),
                true,
                bucket,
            )
        {
            out.push(dir);
        }
        if let Some(ref d) = self.git_common {
            let dir = d.join(bucket);
            if !out.contains(&dir) {
                out.push(dir);
            }
        }
        out
    }

    /// Existing `primary_user/<bucket>` directory (if present on disk), without
    /// touching `<git-common>/vci`.
    pub(crate) fn primary_existing_dir(&self, bucket: &str) -> Option<Utf8PathBuf> {
        let d = self.primary_user.as_ref()?;
        let (dir, exists) = self.check_bucket_under(
            d,
            self.primary_user_exists,
            self.primary_entries_for_lazy_read(),
            true,
            bucket,
        )?;
        exists.then_some(dir)
    }

    /// Lazily probe `<git-common>/vci/<bucket>` as a repo-local read fallback.
    /// Under explicit `$XDG_CACHE_HOME`, this is only invoked when the primary
    /// XDG directory misses, and shares one `read_dir` of `<git-common>/vci`
    /// across all Rails cache buckets and sibling projects (`rails` + `rspec`).
    pub(crate) fn git_fallback_existing_dir(&self, bucket: &str) -> Option<Utf8PathBuf> {
        let d = self.git_common.as_ref()?;
        let git_dir = d.join(bucket);
        if self
            .primary_user
            .as_ref()
            .is_some_and(|p| p.join(bucket) == git_dir)
        {
            return None;
        }
        let state = self.git_common_state()?;
        let (dir, exists) =
            self.check_bucket_under(d, state.exists, state.entries.as_ref(), false, bucket)?;
        exists.then_some(dir)
    }

    /// Read from `primary_user/<bucket>` first, touching `<git-common>/vci`
    /// lazily only on a primary miss. Preserves full repo-local fallback
    /// semantics when explicit `$XDG_CACHE_HOME` misses or is unset, while
    /// avoiding all `.git/vci/` syscalls on warm explicit XDG hits.
    pub(crate) fn read_bucket_with_lazy_fallback<T>(
        &self,
        bucket: &str,
        mut read: impl FnMut(&[Utf8PathBuf]) -> Option<T>,
    ) -> Option<T> {
        if let Some(primary) = self.primary_existing_dir(bucket)
            && let Some(hit) = read(std::slice::from_ref(&primary))
        {
            return Some(hit);
        }
        if let Some(fallback) = self.git_fallback_existing_dir(bucket) {
            return read(std::slice::from_ref(&fallback));
        }
        None
    }

    pub(crate) fn xdg_first_dirs_with_existing_and_parent_status(
        &self,
        bucket: &str,
    ) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>, Vec<bool>) {
        let mut all = Vec::with_capacity(2);
        let mut existing = Vec::with_capacity(2);
        let mut parent_exists_flags = Vec::with_capacity(2);
        let mut push_checked = |base: &Utf8Path,
                                base_exists: bool,
                                base_entries: Option<&HashMap<OsString, CacheDirEntryKind>>,
                                check_symlink_containment: bool| {
            let dir = base.join(bucket);
            if all.contains(&dir) {
                return;
            }
            if let Some((checked_dir, exists)) = self.check_bucket_under(
                base,
                base_exists,
                base_entries,
                check_symlink_containment,
                bucket,
            ) {
                if exists {
                    existing.push(checked_dir.clone());
                }
                all.push(checked_dir);
                parent_exists_flags.push(base_exists);
            }
        };

        if let Some(ref d) = self.primary_user {
            push_checked(
                d,
                self.primary_user_exists,
                self.primary_user_entries.as_ref(),
                true,
            );
        }
        if let Some(ref d) = self.git_common
            && let Some(state) = self.git_common_state()
        {
            push_checked(d, state.exists, state.entries.as_ref(), false);
        }
        (all, existing, parent_exists_flags)
    }

    pub(crate) fn xdg_first_dirs_with_existing(
        &self,
        bucket: &str,
    ) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
        let (all, existing, _) = self.xdg_first_dirs_with_existing_and_parent_status(bucket);
        (all, existing)
    }

    /// Return `(write_dirs, existing_dirs)` for `bucket` using the lazy
    /// `primary_user` snapshot and lazy `<git-common>/vci` fallback (when
    /// primary does not exist, checks `<git-common>/vci` once via `OnceLock`).
    pub(crate) fn lazy_dirs_for_bucket(
        &self,
        bucket: &str,
    ) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
        let write = self.write_dirs(bucket);
        let mut existing = Vec::with_capacity(2);
        if let Some(primary) = self.primary_existing_dir(bucket) {
            existing.push(primary);
        }
        // Only check `.git/vci/<bucket>` eagerly when no explicit XDG dir
        // exists for this bucket (or explicit XDG is inactive); when explicit
        // XDG exists, callers using `read_bucket_with_lazy_fallback` fall back
        // to `.git/vci` only if the primary XDG lookup misses.
        if (!self.explicit_xdg_active || existing.is_empty())
            && let Some(fallback) = self.git_fallback_existing_dir(bucket)
            && !existing.contains(&fallback)
        {
            existing.push(fallback);
        }
        (write, existing)
    }
}

fn cached_rails_external_cache_roots(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    known_repo_root: Option<&Utf8Path>,
    known_git_repo: Option<&GitRepo>,
    project_dir_canonical: bool,
    env: &ChildEnv,
) -> Arc<RailsExternalCacheRoots> {
    enum FlightState {
        InFlight,
        Ready(Arc<RailsExternalCacheRoots>),
    }
    type CacheKey = (String, Option<String>, Option<OsString>, Option<OsString>);
    type Slot = Arc<(Mutex<FlightState>, Condvar)>;
    static ROOTS_CACHE: OnceLock<Mutex<HashMap<CacheKey, Slot>>> = OnceLock::new();

    // Key by repo_root when available so co-located projects (`demo/rails-app`
    // and `demo/rspec-app`) share one validated external-cache-roots lookup
    // via singleflight (avoiding duplicate `.git` + XDG `canonicalize` walks).
    let anchor = known_repo_root.unwrap_or(project_dir).as_str().to_owned();
    let raw_diff = (raw_project_dir != project_dir).then(|| raw_project_dir.as_str().to_owned());
    let xdg_env = env_var_pub(env, "XDG_CACHE_HOME");
    #[cfg(windows)]
    let user_env = env_var_pub(env, "LOCALAPPDATA");
    #[cfg(not(windows))]
    let user_env = env_var_pub(env, "HOME");
    let key: CacheKey = (anchor, raw_diff, xdg_env, user_env);

    let (slot, is_owner, cached_ready) = {
        let mut map = ROOTS_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(&key) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    FlightState::Ready(hit) => (Arc::clone(existing), false, Some(Arc::clone(hit))),
                    FlightState::InFlight => (Arc::clone(existing), false, None),
                }
            }
            None => {
                let new_slot = Arc::new((Mutex::new(FlightState::InFlight), Condvar::new()));
                map.insert(key, Arc::clone(&new_slot));
                (new_slot, true, None)
            }
        }
    };

    if let Some(hit) = cached_ready {
        if hit.still_valid() {
            return hit;
        }
        let fresh = Arc::new(RailsExternalCacheRoots::resolve(
            project_dir,
            raw_project_dir,
            known_repo_root,
            known_git_repo,
            project_dir_canonical,
            env,
        ));
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        *st = FlightState::Ready(Arc::clone(&fresh));
        cv.notify_all();
        return fresh;
    }

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while matches!(*st, FlightState::InFlight) {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if let FlightState::Ready(hit) = &*st {
            // The owner just resolved and validated `hit` moments ago on this
            // exact flight; return it directly without a redundant `statx`.
            return Arc::clone(hit);
        }
        drop(st);
        return Arc::new(RailsExternalCacheRoots::resolve(
            project_dir,
            raw_project_dir,
            known_repo_root,
            known_git_repo,
            project_dir_canonical,
            env,
        ));
    }

    let resolved = Arc::new(RailsExternalCacheRoots::resolve(
        project_dir,
        raw_project_dir,
        known_repo_root,
        known_git_repo,
        project_dir_canonical,
        env,
    ));
    let (lock, cv) = &*slot;
    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
    *st = FlightState::Ready(Arc::clone(&resolved));
    cv.notify_all();
    resolved
}

/// Fast XDG-first cache directories for Rails/RSpec adapter caches using known
/// `repo_root` and canonicalization state. Returns `(all_dirs, existing_dirs)`
/// where `existing_dirs` contains only directories confirmed to exist on disk
/// so cold cache reads avoid doomed `ENOENT` `openat` syscalls.
#[cfg(test)]
pub(crate) fn rails_xdg_cache_dirs_for(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    project_dir_canonical: bool,
    env: &ChildEnv,
    bucket: &str,
) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
    cached_rails_external_cache_roots(
        project_dir,
        raw_project_dir,
        Some(repo_root),
        None,
        project_dir_canonical,
        env,
    )
    .xdg_first_dirs_with_existing(bucket)
}

/// Resolve and cache the external XDG/git-common cache roots for a Rails/RSpec
/// project (reusing `cache_util`'s shared git-root and containment caches and
/// snapshotting existing `vci/` bucket listings once per pass).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn rails_xdg_cache_roots_for(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    project_dir_canonical: bool,
    env: &ChildEnv,
) -> Arc<RailsExternalCacheRoots> {
    rails_xdg_cache_roots_for_git_repo(
        project_dir,
        raw_project_dir,
        repo_root,
        None,
        project_dir_canonical,
        env,
    )
}

/// Like [`rails_xdg_cache_roots_for`], reusing an already-resolved [`GitRepo`]
/// from `find_git_repo_with_raw_root` so `.git` / `.git/commondir` is never
/// probed twice.
pub(crate) fn rails_xdg_cache_roots_for_git_repo(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    known_git_repo: Option<&GitRepo>,
    project_dir_canonical: bool,
    env: &ChildEnv,
) -> Arc<RailsExternalCacheRoots> {
    cached_rails_external_cache_roots(
        project_dir,
        raw_project_dir,
        Some(repo_root),
        known_git_repo,
        project_dir_canonical,
        env,
    )
}

/// Like [`rails_xdg_cache_dirs_for`], additionally returning per-entry parent
/// `vci/` existence flags so sibling bucket lookups (`rails-base-ruby-v1`)
/// within the same probe pass skip doomed `ENOENT` `statx` calls when a parent
/// `vci/` root does not exist yet.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn rails_xdg_cache_dirs_with_parent_status_for(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    project_dir_canonical: bool,
    env: &ChildEnv,
    bucket: &str,
) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>, Vec<bool>) {
    rails_xdg_cache_roots_for(
        project_dir,
        raw_project_dir,
        repo_root,
        project_dir_canonical,
        env,
    )
    .xdg_first_dirs_with_existing_and_parent_status(bucket)
}

/// XDG-first cache directories for Rails/RSpec adapter caches:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside working tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset and outside working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback.
///
/// Unlike `probe_cache_dirs`, user XDG cache always precedes `<git-common-dir>`
/// so fresh clones and separate checkouts share verified probe/gem caches.
pub(crate) fn rails_xdg_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    cached_rails_external_cache_roots(project_dir, raw_project_dir, None, None, false, env)
        .xdg_first_dirs_with_existing(bucket)
        .0
}

/// Derive sibling bucket directories (e.g. `rails-base-ruby-v1` or
/// `rails-direct-probe-v2`) from already-validated `rails-light-v3` cache
/// directories without re-walking `.git` or re-canonicalizing parent trees.
/// Returns `(all_dirs, existing_dirs)` and falls back to
/// [`rails_xdg_cache_dirs_for`] if any derived candidate is a symlink or
/// non-directory so fail-closed containment semantics are exact.
fn sibling_rails_cache_dirs_with_existing(
    light_cache_dirs: Option<&[Utf8PathBuf]>,
    light_cache_parent_exists: Option<&[bool]>,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
    if let Some(base_dirs) = light_cache_dirs
        && !base_dirs.is_empty()
    {
        let mut all = Vec::with_capacity(base_dirs.len());
        let mut existing = Vec::with_capacity(base_dirs.len());
        let mut all_safe = true;
        for (idx, dir) in base_dirs.iter().enumerate() {
            let Some(parent) = dir.parent() else {
                all_safe = false;
                break;
            };
            let cand = parent.join(bucket);
            if light_cache_parent_exists.and_then(|flags| flags.get(idx)) == Some(&false) {
                // Parent `vci/` root was just confirmed absent in this same
                // `run_light` pass, so `<parent>/<bucket>` cannot exist or be
                // a symlink.
                all.push(cand);
                continue;
            }
            match std::fs::symlink_metadata(cand.as_std_path()) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {
                    existing.push(cand.clone());
                    all.push(cand);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    all.push(cand);
                }
                _ => {
                    all_safe = false;
                    break;
                }
            }
        }
        if all_safe {
            return (all, existing);
        }
    }
    cached_rails_external_cache_roots(project_dir, raw_project_dir, None, None, false, env)
        .xdg_first_dirs_with_existing(bucket)
}

fn sibling_rails_cache_dirs(
    light_cache_dirs: Option<&[Utf8PathBuf]>,
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    sibling_rails_cache_dirs_with_existing(
        light_cache_dirs,
        None,
        project_dir,
        raw_project_dir,
        env,
        bucket,
    )
    .0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedRelExtFile {
    rel_path: String,
    sha256: String,
    stat: StatFingerprint,
    #[serde(default)]
    origin_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedSqliteGem {
    full_name: String,
    gemspec_sha256: String,
    sqlite3_rb_sha256: String,
    rel_ext_files: Vec<CachedRelExtFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectRubyCacheEntry {
    written_at_sec: i64,
    output: DirectRubyOutput,
    abs_ext_files: Vec<TrackedFileEntry>,
    sqlite_gem: Option<CachedSqliteGem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SimpleYamlScalar {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone)]
enum SimpleYamlVal {
    Scalar(SimpleYamlScalar),
    Map(Vec<(String, SimpleYamlVal)>),
}

fn strip_simple_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' if i == 0 || bytes[i - 1] == b' ' => in_single = true,
                b'"' if i == 0 || bytes[i - 1] == b' ' => in_double = true,
                b'#' if i == 0 || bytes[i - 1] == b' ' => return s[..i].trim_end(),
                _ => {}
            }
        }
        i += 1;
    }
    s.trim_end()
}

fn is_valid_simple_yaml_anchor(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_simple_yaml_key(s: &str) -> bool {
    if s == "<<" {
        return true;
    }
    if s.is_empty() || s.starts_with(':') || s.starts_with('-') || s.starts_with('?') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

fn is_yaml_11_ambiguous_plain(s: &str) -> bool {
    if matches!(
        s,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
    ) {
        return true;
    }
    if s.starts_with(':') {
        return true;
    }
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if matches!(
        unsigned,
        ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN"
    ) {
        return true;
    }
    if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
        return true;
    }
    if unsigned.len() >= 2
        && unsigned.starts_with('0')
        && unsigned.bytes().all(|b| matches!(b, b'0'..=b'7'))
    {
        return true;
    }
    if unsigned.contains('.') && unsigned.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return true;
    }
    if unsigned.contains('_') && unsigned.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return true;
    }
    let b = s.as_bytes();
    b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn parse_simple_yaml_scalar(raw: &str) -> Option<SimpleYamlScalar> {
    let s = raw.trim();
    if s.is_empty() {
        return Some(SimpleYamlScalar::Null);
    }
    if let Some(rest) = s.strip_prefix('"') {
        let inner = rest.strip_suffix('"')?;
        if inner.contains('"') || inner.contains('\\') {
            return None;
        }
        return Some(SimpleYamlScalar::Str(inner.to_owned()));
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let inner = rest.strip_suffix('\'')?;
        if inner.contains('\'') {
            return None;
        }
        return Some(SimpleYamlScalar::Str(inner.to_owned()));
    }
    // Reject special YAML syntax in plain scalars (tags, aliases, anchors,
    // flow collections, block scalars, escapes, nested colons).
    if s.contains(": ")
        || s.ends_with(':')
        || s.bytes().any(|b| {
            matches!(
                b,
                b'&' | b'*'
                    | b'!'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b','
                    | b'|'
                    | b'>'
                    | b'\''
                    | b'"'
                    | b'%'
                    | b'@'
                    | b'`'
                    | b'\\'
                    | b'#'
            )
        })
    {
        return None;
    }
    match s {
        "~" | "null" | "Null" | "NULL" => Some(SimpleYamlScalar::Null),
        "true" | "True" | "TRUE" => Some(SimpleYamlScalar::Bool(true)),
        "false" | "False" | "FALSE" => Some(SimpleYamlScalar::Bool(false)),
        _ => {
            if is_yaml_11_ambiguous_plain(s) {
                return None;
            }
            let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
            let is_dec_int = unsigned == "0"
                || (!unsigned.is_empty()
                    && !unsigned.starts_with('0')
                    && unsigned.bytes().all(|b| b.is_ascii_digit()));
            if is_dec_int {
                return s.parse::<i64>().ok().map(SimpleYamlScalar::Int);
            }
            Some(SimpleYamlScalar::Str(s.to_owned()))
        }
    }
}

fn map_set(map: &mut Vec<(String, SimpleYamlVal)>, key: String, val: SimpleYamlVal) {
    if let Some((_, slot)) = map.iter_mut().find(|(k, _)| k == &key) {
        *slot = val;
    } else {
        map.push((key, val));
    }
}

fn map_get<'a>(map: &'a [(String, SimpleYamlVal)], key: &str) -> Option<&'a SimpleYamlVal> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn map_reverse_merge(target: &mut Vec<(String, SimpleYamlVal)>, other: &[(String, SimpleYamlVal)]) {
    for (k, v) in other {
        if !target.iter().any(|(tk, _)| tk == k) {
            target.push((k.clone(), v.clone()));
        }
    }
}

fn parse_simple_yaml_mapping(
    lines: &[(usize, &str)],
    idx: &mut usize,
    expected_indent: usize,
    anchors: &mut HashMap<String, Vec<(String, SimpleYamlVal)>>,
    depth: usize,
) -> Option<Vec<(String, SimpleYamlVal)>> {
    if depth > 4 {
        return None;
    }
    let mut map: Vec<(String, SimpleYamlVal)> = Vec::new();
    while *idx < lines.len() {
        let (indent, text) = lines[*idx];
        if indent < expected_indent {
            break;
        }
        if indent > expected_indent {
            return None;
        }
        if text.starts_with('-') || text.starts_with('?') {
            return None;
        }
        let colon = text.find(':')?;
        let key = &text[..colon];
        let after = &text[colon + 1..];
        if !after.is_empty() && !after.starts_with(' ') {
            return None;
        }
        if !is_valid_simple_yaml_key(key) {
            return None;
        }
        let rest = after.trim();
        *idx += 1;

        if key == "<<" {
            let alias = rest.strip_prefix('*')?;
            if !is_valid_simple_yaml_anchor(alias) {
                return None;
            }
            let src = anchors.get(alias)?.clone();
            map_reverse_merge(&mut map, &src);
            continue;
        }

        if let Some(anchor) = rest.strip_prefix('&') {
            if !is_valid_simple_yaml_anchor(anchor) || anchors.contains_key(anchor) {
                return None;
            }
            let next_indent = lines.get(*idx).map(|(i, _)| *i)?;
            if next_indent <= expected_indent {
                return None;
            }
            let child = parse_simple_yaml_mapping(lines, idx, next_indent, anchors, depth + 1)?;
            if child.is_empty() {
                return None;
            }
            anchors.insert(anchor.to_owned(), child.clone());
            map_set(&mut map, key.to_owned(), SimpleYamlVal::Map(child));
            continue;
        }

        if rest.is_empty() {
            if let Some(&(next_indent, _)) = lines.get(*idx)
                && next_indent > expected_indent
            {
                let child = parse_simple_yaml_mapping(lines, idx, next_indent, anchors, depth + 1)?;
                if child.is_empty() {
                    return None;
                }
                map_set(&mut map, key.to_owned(), SimpleYamlVal::Map(child));
            } else {
                map_set(
                    &mut map,
                    key.to_owned(),
                    SimpleYamlVal::Scalar(SimpleYamlScalar::Null),
                );
            }
            continue;
        }

        let scalar = parse_simple_yaml_scalar(rest)?;
        map_set(&mut map, key.to_owned(), SimpleYamlVal::Scalar(scalar));
    }
    Some(map)
}

fn scalar_truthy(val: Option<&SimpleYamlVal>) -> Option<bool> {
    match val {
        None | Some(SimpleYamlVal::Scalar(SimpleYamlScalar::Null)) => Some(false),
        Some(SimpleYamlVal::Scalar(SimpleYamlScalar::Bool(b))) => Some(*b),
        Some(SimpleYamlVal::Scalar(SimpleYamlScalar::Int(_) | SimpleYamlScalar::Str(_))) => {
            Some(true)
        }
        Some(SimpleYamlVal::Map(_)) => None,
    }
}

fn scalar_to_i64(val: &SimpleYamlVal) -> Option<i64> {
    match val {
        SimpleYamlVal::Scalar(SimpleYamlScalar::Int(n)) => Some(*n),
        _ => None,
    }
}

fn eval_simple_db_config(cfg: &[(String, SimpleYamlVal)]) -> Option<(String, bool)> {
    // Reject `url:` keys so URI parsing always runs in Ruby.
    if map_get(cfg, "url").is_some() {
        return None;
    }
    let pool = map_get(cfg, "pool");
    let max_c = map_get(cfg, "max_connections");
    let min_c = map_get(cfg, "min_connections");
    let pool_t = scalar_truthy(pool)?;
    let max_t = scalar_truthy(max_c)?;
    let min_t = scalar_truthy(min_c)?;
    if pool_t && min_t {
        return None;
    }
    if pool_t && max_t {
        let p_i = scalar_to_i64(pool?)?;
        let m_i = scalar_to_i64(max_c?)?;
        if p_i != m_i {
            return None;
        }
    }
    let rep = scalar_truthy(map_get(cfg, "replica"))?;
    let dt = match map_get(cfg, "database_tasks") {
        Some(v) => scalar_truthy(Some(v))?,
        None => true,
    };
    let adapter = match map_get(cfg, "adapter") {
        None | Some(SimpleYamlVal::Scalar(SimpleYamlScalar::Null)) => String::new(),
        Some(SimpleYamlVal::Scalar(SimpleYamlScalar::Str(s))) => s.clone(),
        _ => return None,
    };
    Some((adapter, rep || !dt))
}

/// Fail-closed pure-Rust evaluator for simple non-ERB `config/database.yml`
/// files, matching `DIRECT_RUBY_SCRIPT`'s ActiveRecord adapter extraction.
///
/// Returning `Some(db_adapters)` allows `run_direct_ruby_cached` to skip
/// `config/database.yml` parsing inside Ruby and decouple the cross-project
/// Ruby interpreter probe cache key from project-specific `database.yml` and
/// ActiveRecord version. Returning `None` falls back to parsing inside Ruby.
fn parse_simple_database_yml(
    rails_app: bool,
    db_yml_bytes: Option<&[u8]>,
    ar_ver: &str,
    env: &ChildEnv,
) -> Option<String> {
    if !rails_app || ar_ver.is_empty() {
        return Some(String::new());
    }
    // Any DATABASE_URL or *_DATABASE_URL env var falls back to Ruby's URI logic.
    let mut has_db_url = false;
    for_each_env_var(env, |k, _| {
        if k.to_str()
            .is_some_and(|ks| ks == "DATABASE_URL" || ks.ends_with("_DATABASE_URL"))
        {
            has_db_url = true;
            return false;
        }
        true
    });
    if has_db_url {
        return None;
    }
    let Some(bytes) = db_yml_bytes else {
        return Some(String::new());
    };
    let text = std::str::from_utf8(bytes).ok()?;
    if text.contains("<%") || text.contains('\0') || text.contains('\t') {
        return None;
    }

    let mut lines: Vec<(usize, &str)> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let stripped = strip_simple_yaml_comment(line);
        let trimmed = stripped.trim_start_matches(' ');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---"
            || trimmed == "..."
            || trimmed.starts_with("--- ")
            || trimmed.starts_with("... ")
            || trimmed.starts_with('%')
        {
            return None;
        }
        let indent = stripped.len() - trimmed.len();
        lines.push((indent, trimmed));
    }
    if lines.is_empty() {
        return Some(String::new());
    }
    let root_indent = lines[0].0;
    let mut idx = 0usize;
    let mut anchors = HashMap::new();
    let mut root = parse_simple_yaml_mapping(&lines, &mut idx, root_indent, &mut anchors, 0)?;
    if idx != lines.len() {
        return None;
    }

    // Apply top-level `shared:` reverse-merge identically to ActiveRecord / DIRECT_RUBY_SCRIPT.
    let shared = root
        .iter()
        .position(|(k, _)| k == "shared")
        .map(|pos| root.remove(pos).1);
    if let Some(shared_val) = shared {
        match shared_val {
            SimpleYamlVal::Scalar(SimpleYamlScalar::Null) => {}
            SimpleYamlVal::Map(shared_map) => {
                if shared_map.is_empty() {
                    return None;
                }
                let shared_all_maps = shared_map
                    .iter()
                    .all(|(_, v)| matches!(v, SimpleYamlVal::Map(_)));
                for (_, cfg_val) in &mut root {
                    let SimpleYamlVal::Map(cfg_map) = cfg_val else {
                        return None;
                    };
                    if cfg_map.is_empty() {
                        return None;
                    }
                    let cfg_all_maps = cfg_map
                        .iter()
                        .all(|(_, v)| matches!(v, SimpleYamlVal::Map(_)));
                    if cfg_all_maps {
                        for (sub_name, sub_val) in cfg_map {
                            let SimpleYamlVal::Map(sub_map) = sub_val else {
                                return None;
                            };
                            if shared_all_maps {
                                if let Some(SimpleYamlVal::Map(sm)) = map_get(&shared_map, sub_name)
                                {
                                    map_reverse_merge(sub_map, sm);
                                }
                            } else {
                                map_reverse_merge(sub_map, &shared_map);
                            }
                        }
                    } else if shared_all_maps {
                        return None;
                    } else {
                        map_reverse_merge(cfg_map, &shared_map);
                    }
                }
            }
            _ => return None,
        }
    }

    // Evaluate every top-level environment (matching DIRECT_RUBY_SCRIPT's validation
    // of all entries) and keep `test` (`run_direct_ruby` sets RAILS_ENV=test).
    let mut ar_parts = ar_ver.split('.');
    let ar_major: i64 = ar_parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let ar_minor: i64 = ar_parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let include_hidden = ar_major > 6 || (ar_major == 6 && ar_minor >= 1);

    let mut test_adapters = BTreeSet::new();
    for (ename, raw) in &root {
        let SimpleYamlVal::Map(cfg_map) = raw else {
            return None;
        };
        if cfg_map.is_empty() {
            return None;
        }
        let all_maps = cfg_map
            .iter()
            .all(|(_, v)| matches!(v, SimpleYamlVal::Map(_)));
        if all_maps {
            for (_, sub_val) in cfg_map {
                let SimpleYamlVal::Map(sub_map) = sub_val else {
                    return None;
                };
                if sub_map.is_empty() {
                    return None;
                }
                let (adapter, hidden) = eval_simple_db_config(sub_map)?;
                if ename == "test" && (include_hidden || !hidden) && !adapter.is_empty() {
                    test_adapters.insert(adapter);
                }
            }
        } else {
            let (adapter, hidden) = eval_simple_db_config(cfg_map)?;
            if ename == "test" && (include_hidden || !hidden) && !adapter.is_empty() {
                test_adapters.insert(adapter);
            }
        }
    }
    Some(test_adapters.into_iter().collect::<Vec<_>>().join(";"))
}

#[allow(clippy::too_many_arguments)]
fn direct_ruby_cache_key(
    input: &DirectProbeInput<'_>,
    ruby_bin: &NativeBinaryIdentity,
    db_yml_bytes: Option<&[u8]>,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
    skip_db: bool,
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-direct-ruby-v3\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(if input.rails_app {
        b"rails\0"
    } else {
        b"plain\0"
    });
    h.update(if skip_db { b"DB0\0" } else { b"DB1\0" });
    ruby_bin.hash_into(&mut h);
    h.update(Sha256::digest(DIRECT_RUBY_SCRIPT.as_bytes()));
    if !skip_db {
        h.update(ar_ver.as_bytes());
        h.update(b"\0");
        match db_yml_bytes {
            Some(bytes) => {
                h.update(b"F");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(bytes);
                h.update(b"\0");
            }
            None => h.update(b"A\0"),
        }
    }
    h.update(if sqlite_autoreq { b"1\0" } else { b"0\0" });
    h.update(sqlite_candidates.as_bytes());
    h.update(b"\0");
    hash_env_matching(&mut h, input.env, |k| {
        matches!(
            k,
            "LANG"
                | "LC_ALL"
                | "LC_CTYPE"
                | "LD_LIBRARY_PATH"
                | "LD_PRELOAD"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
        ) || (!skip_db && (k == "DATABASE_URL" || k.ends_with("_DATABASE_URL")))
            || (k.starts_with("RUBY") && !matches!(k, "RUBYOPT" | "RUBYLIB"))
    });
    hex::encode(h.finalize())
}

fn sqlite_gem_search_roots(
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    env: &ChildEnv,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let push_unique = |vec: &mut Vec<PathBuf>, p: PathBuf| {
        if !vec.contains(&p) {
            vec.push(p);
        }
    };
    if let Some(bp) = bundle_cfg.path.as_ref()
        && !api_ver.is_empty()
    {
        push_unique(&mut roots, bp.join("ruby").join(api_ver));
    }
    if !(bundle_cfg.isolated && bundle_cfg.path.is_some()) {
        if let Some(gh) = env_var_pub(env, "GEM_HOME")
            && !gh.is_empty()
        {
            push_unique(&mut roots, PathBuf::from(gh));
        }
        if let Some(gp) = env_var_pub(env, "GEM_PATH")
            && !gp.is_empty()
        {
            for entry in std::env::split_paths(&gp) {
                if !entry.as_os_str().is_empty() {
                    push_unique(&mut roots, entry);
                }
            }
        }
        if !default_gem_dir.is_empty() {
            push_unique(&mut roots, PathBuf::from(default_gem_dir));
        }
        if let Some(xdg) = env_var_pub(env, "XDG_DATA_HOME")
            && !xdg.is_empty()
            && !api_ver.is_empty()
        {
            push_unique(
                &mut roots,
                PathBuf::from(xdg).join("gem").join("ruby").join(api_ver),
            );
        } else if let Some(home) = env_var_pub(env, "HOME")
            && !home.is_empty()
            && !api_ver.is_empty()
        {
            let h = PathBuf::from(home);
            push_unique(
                &mut roots,
                h.join(".local")
                    .join("share")
                    .join("gem")
                    .join("ruby")
                    .join(api_ver),
            );
            push_unique(&mut roots, h.join(".gem").join("ruby").join(api_ver));
        }
    }
    roots
}

fn locate_sqlite_gem_root(
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    sqlite_candidates: &str,
    env: &ChildEnv,
) -> Option<(PathBuf, String)> {
    let roots = sqlite_gem_search_roots(bundle_cfg, api_ver, default_gem_dir, env);
    for fn_name in sqlite_candidates.split(',').filter(|s| !s.is_empty()) {
        for r in &roots {
            let spec = r.join("specifications").join(format!("{fn_name}.gemspec"));
            let rb = r.join("gems").join(fn_name).join("lib").join("sqlite3.rb");
            if spec.is_file() && rb.is_file() {
                return Some((r.clone(), fn_name.to_owned()));
            }
        }
    }
    None
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct LocatedSqliteGem {
    root: PathBuf,
    full_name: String,
    spec_path: PathBuf,
    spec_stat: StatFingerprint,
    spec_non_symlink: bool,
    rb_path: PathBuf,
    rb_stat: StatFingerprint,
    rb_non_symlink: bool,
    rb_src: String,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn locate_sqlite_gem_with_stats(
    bundle_cfg: &BundleConfig,
    api_ver: &str,
    default_gem_dir: &str,
    sqlite_candidates: &str,
    env: &ChildEnv,
) -> Option<LocatedSqliteGem> {
    let roots = sqlite_gem_search_roots(bundle_cfg, api_ver, default_gem_dir, env);
    for fn_name in sqlite_candidates.split(',').filter(|s| !s.is_empty()) {
        for r in &roots {
            let spec_path = r.join("specifications").join(format!("{fn_name}.gemspec"));
            let Some((spec_stat, spec_non_symlink)) = stat_fingerprint_with_nonsymlink(&spec_path)
            else {
                continue;
            };
            if !stat_is_regular_file(&spec_stat, &spec_path) {
                continue;
            }
            let rb_path = r.join("gems").join(fn_name).join("lib").join("sqlite3.rb");
            let Some((rb_stat, rb_bytes, rb_non_symlink)) =
                read_regular_file_with_stat_nonsymlink(&rb_path)
            else {
                continue;
            };
            let Ok(rb_src) = String::from_utf8(rb_bytes) else {
                continue;
            };
            return Some(LocatedSqliteGem {
                root: r.clone(),
                full_name: fn_name.to_owned(),
                spec_path,
                spec_stat,
                spec_non_symlink,
                rb_path,
                rb_stat,
                rb_non_symlink,
                rb_src,
            });
        }
    }
    None
}

pub(crate) fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn verify_direct_ruby_cache_entry(
    entry: &DirectRubyCacheEntry,
    digest_dirs: &[Utf8PathBuf],
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    env: &ChildEnv,
) -> Option<DirectRubyOutput> {
    let mut output = entry.output.clone();
    for f in &entry.abs_ext_files {
        if !verify_tracked_file(f, entry.written_at_sec, false) {
            return None;
        }
        output
            .precomputed_stats
            .insert(f.path.clone(), f.stat.clone());
        if let Some(sha) = f.sha256.as_ref() {
            output
                .precomputed_sha256s
                .insert(f.path.clone(), sha.clone());
        }
    }
    if sqlite_autoreq {
        let sg = entry.sqlite_gem.as_ref()?;
        let (root, found_fn) = locate_sqlite_gem_root(
            bundle_cfg,
            &output.ruby_api_version,
            &output.default_gem_dir,
            sqlite_candidates,
            env,
        )?;
        if found_fn != sg.full_name
            || output.sqlite_loaded_full_name.as_deref() != Some(sg.full_name.as_str())
        {
            return None;
        }
        let spec_path = root
            .join("specifications")
            .join(format!("{}.gemspec", sg.full_name));
        let rb_path = root
            .join("gems")
            .join(&sg.full_name)
            .join("lib")
            .join("sqlite3.rb");
        let (spec_st, spec_sha) = sha256_file_hex_inproc(&spec_path)?;
        if spec_sha != sg.gemspec_sha256 {
            return None;
        }
        let spec_s = spec_path.to_string_lossy().into_owned();
        output.precomputed_stats.insert(spec_s.clone(), spec_st);
        output
            .precomputed_sha256s
            .insert(spec_s, sg.gemspec_sha256.clone());
        let (rb_st, rb_sha) = sha256_file_hex_inproc(&rb_path)?;
        if rb_sha != sg.sqlite3_rb_sha256 {
            return None;
        }
        let rb_s = rb_path.to_string_lossy().into_owned();
        output.precomputed_stats.insert(rb_s.clone(), rb_st);
        output
            .precomputed_sha256s
            .insert(rb_s, sg.sqlite3_rb_sha256.clone());
        let mut ext_set: BTreeSet<String> =
            entry.abs_ext_files.iter().map(|f| f.path.clone()).collect();
        for rel_ext in &sg.rel_ext_files {
            let p = root.join(&rel_ext.rel_path);
            if !p.is_file() {
                return None;
            }
            let canon = canonicalize_path_cached(&p).unwrap_or(p);
            let canon_str = canon.to_string_lossy();
            let same_file =
                !rel_ext.origin_path.is_empty() && canon_str.as_ref() == rel_ext.origin_path;
            let st = stat_fingerprint(&canon)?;
            let stat_verified = (same_file || is_same_inode(&st, &rel_ext.stat))
                && st == rel_ext.stat
                && !is_stat_racy(&st, entry.written_at_sec);
            if !stat_verified {
                if st.size != rel_ext.stat.size {
                    return None;
                }
                if sha256_file_hex_cached(&canon, &st, digest_dirs).as_deref()
                    != Some(rel_ext.sha256.as_str())
                {
                    return None;
                }
            }
            let canon_owned = canon_str.into_owned();
            output.precomputed_stats.insert(canon_owned.clone(), st);
            output
                .precomputed_sha256s
                .insert(canon_owned.clone(), rel_ext.sha256.clone());
            ext_set.insert(canon_owned);
        }
        output.ext_files = ext_set.into_iter().collect();
    } else if entry.sqlite_gem.is_some() {
        return None;
    }
    Some(output)
}

#[cfg(test)]
fn read_direct_ruby_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    env: &ChildEnv,
) -> Option<DirectRubyOutput> {
    let entry: DirectRubyCacheEntry = read_checked_cache(dirs, key)?;
    let digest_dirs = inode_sha256_cache_dirs(dirs);
    verify_direct_ruby_cache_entry(
        &entry,
        &digest_dirs,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        env,
    )
}

struct BuiltDirectRubyCache {
    entry: DirectRubyCacheEntry,
    precomputed_sha256s: BTreeMap<String, String>,
    precomputed_stats: BTreeMap<String, StatFingerprint>,
}

#[allow(clippy::too_many_arguments)]
fn build_direct_ruby_cache_entry(
    digest_dirs: &[Utf8PathBuf],
    output: &DirectRubyOutput,
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    written_at_sec: i64,
) -> Option<BuiltDirectRubyCache> {
    let mut precomputed = BTreeMap::new();
    let mut precomputed_stats = BTreeMap::new();
    let sqlite_root_and_fn = if sqlite_autoreq {
        let (root, found_fn) = locate_sqlite_gem_root(
            bundle_cfg,
            &output.ruby_api_version,
            &output.default_gem_dir,
            sqlite_candidates,
            input.env,
        )?;
        if output.sqlite_loaded_full_name.as_deref() != Some(found_fn.as_str()) {
            return None;
        }
        let canon_root = canonicalize_path_cached(&root).ok();
        Some((root, canon_root, found_fn))
    } else {
        None
    };

    let project_roots = [
        input.project_dir.as_std_path(),
        input.raw_project_dir.as_std_path(),
        input.repo_root.as_std_path(),
    ];
    let mut canon_project_roots: Vec<PathBuf> = Vec::with_capacity(3);
    for r in &project_roots {
        if let Ok(cr) = canonicalize_path_cached(r)
            && !canon_project_roots.contains(&cr)
        {
            canon_project_roots.push(cr);
        }
    }

    let mut abs_ext_files = Vec::new();
    let mut sqlite_rel_ext_files = Vec::new();
    for ext in &output.ext_files {
        let p = Path::new(ext);
        let mut canon_opt: Option<Option<PathBuf>> = None;
        let sqlite_rel =
            if let Some((sqlite_root, canon_sqlite_root, _)) = sqlite_root_and_fn.as_ref() {
                if let Ok(rel) = p.strip_prefix(sqlite_root) {
                    Some(rel.to_path_buf())
                } else if let Some(cr) = canon_sqlite_root.as_deref()
                    && let Some(cp) = canon_opt
                        .get_or_insert_with(|| canonicalize_path_cached(p).ok())
                        .as_deref()
                {
                    cp.strip_prefix(cr).ok().map(Path::to_path_buf)
                } else {
                    None
                }
            } else {
                None
            };

        if let Some(rel) = sqlite_rel {
            let canon_ref = canon_opt
                .get_or_insert_with(|| canonicalize_path_cached(p).ok())
                .as_deref()
                .unwrap_or(p);
            let origin_path = canon_ref.to_string_lossy().into_owned();
            let stat = match output
                .precomputed_stats
                .get(ext)
                .or_else(|| output.precomputed_stats.get(&origin_path))
                .cloned()
            {
                Some(s) => s,
                None => stat_fingerprint(canon_ref)?,
            };
            let sha = match output
                .precomputed_sha256s
                .get(ext)
                .or_else(|| output.precomputed_sha256s.get(&origin_path))
                .cloned()
            {
                Some(s) => s,
                None => sha256_file_hex_cached(canon_ref, &stat, digest_dirs)?,
            };
            precomputed.insert(ext.clone(), sha.clone());
            precomputed.insert(origin_path.clone(), sha.clone());
            precomputed_stats.insert(ext.clone(), stat.clone());
            precomputed_stats.insert(origin_path.clone(), stat.clone());
            sqlite_rel_ext_files.push(CachedRelExtFile {
                rel_path: rel.to_string_lossy().into_owned(),
                sha256: sha,
                stat,
                origin_path,
            });
            continue;
        }
        // Refuse to cache if an external shared library lives inside the repo
        // outside the sqlite3 gem root (would not be portable across clones).
        let in_project = project_roots.iter().any(|r| p.starts_with(r))
            || canon_opt
                .get_or_insert_with(|| canonicalize_path_cached(p).ok())
                .as_deref()
                .is_some_and(|cp| canon_project_roots.iter().any(|cr| cp.starts_with(cr)));
        if in_project {
            return None;
        }
        let tracked = collect_tracked_file_at(p, false, written_at_sec)?;
        precomputed_stats.insert(ext.clone(), tracked.stat.clone());
        if let Some(sha) = tracked.sha256.as_ref() {
            precomputed.insert(ext.clone(), sha.clone());
        }
        abs_ext_files.push(tracked);
    }

    let sqlite_gem = if let Some((sqlite_root, _, found_fn)) = sqlite_root_and_fn {
        let spec_path = sqlite_root
            .join("specifications")
            .join(format!("{found_fn}.gemspec"));
        let rb_path = sqlite_root
            .join("gems")
            .join(&found_fn)
            .join("lib")
            .join("sqlite3.rb");
        let (Some((spec_st, gemspec_sha256)), Some((rb_st, sqlite3_rb_sha256))) = (
            sha256_file_hex_inproc(&spec_path),
            sha256_file_hex_inproc(&rb_path),
        ) else {
            return None;
        };
        let spec_s = spec_path.to_string_lossy().into_owned();
        precomputed_stats.insert(spec_s.clone(), spec_st);
        precomputed.insert(spec_s, gemspec_sha256.clone());
        let rb_s = rb_path.to_string_lossy().into_owned();
        precomputed_stats.insert(rb_s.clone(), rb_st);
        precomputed.insert(rb_s, sqlite3_rb_sha256.clone());
        sqlite_rel_ext_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        sqlite_rel_ext_files.dedup_by(|a, b| a.rel_path == b.rel_path);
        Some(CachedSqliteGem {
            full_name: found_fn,
            gemspec_sha256,
            sqlite3_rb_sha256,
            rel_ext_files: sqlite_rel_ext_files,
        })
    } else {
        None
    };

    let entry = DirectRubyCacheEntry {
        written_at_sec,
        output: output.clone(),
        abs_ext_files,
        sqlite_gem,
    };
    Some(BuiltDirectRubyCache {
        entry,
        precomputed_sha256s: precomputed,
        precomputed_stats,
    })
}

#[cfg(test)]
fn write_direct_ruby_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    output: &DirectRubyOutput,
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
) -> BTreeMap<String, String> {
    write_direct_ruby_cache_at(
        dirs,
        key,
        output,
        input,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        current_unix_secs(),
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn write_direct_ruby_cache_at(
    dirs: &[Utf8PathBuf],
    key: &str,
    output: &DirectRubyOutput,
    input: &DirectProbeInput<'_>,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    written_at_sec: i64,
) -> BTreeMap<String, String> {
    let digest_dirs = inode_sha256_cache_dirs(dirs);
    let Some(built) = build_direct_ruby_cache_entry(
        &digest_dirs,
        output,
        input,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        written_at_sec,
    ) else {
        return BTreeMap::new();
    };
    write_checked_cache(dirs, key, &built.entry);
    built.precomputed_sha256s
}

enum DirectRubyFlightState {
    InFlight,
    RawReady(Arc<DirectRubyOutput>),
    Ready(Arc<DirectRubyCacheEntry>),
    Failed,
}

type DirectRubyFlightSlot = Arc<(Mutex<DirectRubyFlightState>, Condvar)>;
type DirectRubyFlightMap = Mutex<HashMap<(String, Option<Utf8PathBuf>), DirectRubyFlightSlot>>;

fn direct_ruby_flight_map() -> &'static DirectRubyFlightMap {
    static MAP: OnceLock<DirectRubyFlightMap> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct DirectRubyFlightGuard {
    slot: DirectRubyFlightSlot,
    completed: bool,
}

impl DirectRubyFlightGuard {
    fn publish_raw(&self, out: &DirectRubyOutput) {
        let (lock, cv) = &*self.slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*st, DirectRubyFlightState::InFlight) {
            *st = DirectRubyFlightState::RawReady(Arc::new(out.clone()));
            cv.notify_all();
        }
    }

    fn complete(mut self, entry: Option<Arc<DirectRubyCacheEntry>>) {
        let (lock, cv) = &*self.slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        *st = match entry {
            Some(e) => DirectRubyFlightState::Ready(e),
            None => DirectRubyFlightState::Failed,
        };
        cv.notify_all();
        self.completed = true;
    }
}

impl Drop for DirectRubyFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                *st,
                DirectRubyFlightState::InFlight | DirectRubyFlightState::RawReady(_)
            ) {
                *st = DirectRubyFlightState::Failed;
                cv.notify_all();
            }
        }
    }
}

/// Pre-hash a waiting co-located project's `sqlite3` `.so`/`.rb`/`.gemspec`
/// files into the fail-closed in-process (and XDG) inode SHA-256 cache while
/// the singleflight owner hashes its own `sqlite3` files in parallel.
fn prewarm_sqlite_inproc_digests(
    raw_out: &DirectRubyOutput,
    bundle_cfg: &BundleConfig,
    sqlite_candidates: &str,
    digest_dirs: &[Utf8PathBuf],
    env: &ChildEnv,
) {
    let Some(loaded_fn) = raw_out.sqlite_loaded_full_name.as_deref() else {
        return;
    };
    let Some((root, found_fn)) = locate_sqlite_gem_root(
        bundle_cfg,
        &raw_out.ruby_api_version,
        &raw_out.default_gem_dir,
        sqlite_candidates,
        env,
    ) else {
        return;
    };
    if found_fn != loaded_fn {
        return;
    }
    let spec_path = root
        .join("specifications")
        .join(format!("{found_fn}.gemspec"));
    let rb_path = root
        .join("gems")
        .join(&found_fn)
        .join("lib")
        .join("sqlite3.rb");
    let _ = sha256_file_hex_inproc(&spec_path);
    let _ = sha256_file_hex_inproc(&rb_path);
    let gem_lib_dir = root.join("gems").join(&found_fn).join("lib");
    let ext_base_dir = root.join("extensions");
    for ext in &raw_out.ext_files {
        let p = Path::new(ext);
        let Some(fname) = p.file_name() else {
            continue;
        };
        let fname_s = fname.to_string_lossy();
        if !fname_s.contains("sqlite") {
            continue;
        }
        // Check common relative paths under this project's sqlite3 gem root.
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(pos) = ext.find(&format!("/gems/{found_fn}/")) {
            let rel = &ext[pos + 1..];
            candidates.push(root.join(rel));
        } else if let Some(pos) = ext.find("/extensions/") {
            let rel = &ext[pos + 1..];
            candidates.push(root.join(rel));
        }
        if candidates.is_empty() && gem_lib_dir.is_dir() {
            candidates.push(gem_lib_dir.join(fname));
        }
        if candidates.is_empty() && ext_base_dir.is_dir() {
            continue;
        }
        for cand in candidates {
            if cand.is_file()
                && let Ok(canon) = canonicalize_path_cached(&cand)
                && let Some(st) = stat_fingerprint(&canon)
            {
                let _ = sha256_file_hex_cached(&canon, &st, digest_dirs);
            }
        }
    }
}

/// Base-Ruby ELF + RbConfig + psych/libyaml metadata that depends only on the
/// Ruby binary, `rbconfig.rb`, `/etc/ld.so.cache`, and base-Ruby shared
/// libraries (independent of any project's `Gemfile`, `vendor/bundle`, or
/// `sqlite3` gem). Shared across co-located `rails`/`rspec` projects and fresh
/// clones via `rails-base-ruby-v1` + in-process singleflight.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaseRubyProbeData {
    ruby_version: String,
    ruby_patchlevel: i64,
    ruby_engine: String,
    ruby_engine_version: String,
    platform: String,
    arch: String,
    host_cpu: String,
    host_os: String,
    ruby_api_version: String,
    minor_ver: String,
    default_gem_dir: String,
    yaml_version: String,
    base_ext_files: Vec<String>,
    base_loaded_sonames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaseRubyCacheEntry {
    written_at_sec: i64,
    ruby_canonical_path: String,
    ruby_stat: StatFingerprint,
    ld_so_cache_stat: StatFingerprint,
    rbconfig: TrackedFileEntry,
    base_ext_tracked: Vec<TrackedFileEntry>,
    data: BaseRubyProbeData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct LdSoCacheXdgEntry {
    written_at_sec: i64,
    ld_so_cache_path: String,
    ld_so_cache_stat: StatFingerprint,
    entries: BTreeMap<String, Option<String>>,
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct PendingLdSoCache {
    cache_dirs: Vec<Utf8PathBuf>,
    cache_key: String,
    ld_so_cache_path: PathBuf,
    ld_so_cache_stat: StatFingerprint,
    entries: BTreeMap<String, Option<String>>,
    had_existing_xdg: bool,
}

impl PendingLdSoCache {
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    fn write(self) {
        write_ld_so_cache_xdg(
            &self.cache_dirs,
            &self.cache_key,
            &self.ld_so_cache_path,
            &self.ld_so_cache_stat,
            &self.entries,
            self.had_existing_xdg,
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct RbConfigExtracted {
    major: String,
    minor: String,
    teeny: String,
    patchlevel: String,
    arch: String,
    host_cpu: String,
    host_os: String,
    ruby_version: String,
    rubylibprefix: String,
    rubyarchdir: String,
    libdir: String,
    libruby: String,
    enable_shared: String,
    ruby_search_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct RbConfigXdgEntry {
    written_at_sec: i64,
    canonical_path: String,
    stat: StatFingerprint,
    extracted: RbConfigExtracted,
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct PendingRbConfigCache {
    cache_dirs: Vec<Utf8PathBuf>,
    cache_key: String,
    rbconfig_path: PathBuf,
    rbconfig_stat: StatFingerprint,
    extracted: RbConfigExtracted,
}

impl PendingRbConfigCache {
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    fn write(self) {
        write_rbconfig_xdg(
            &self.cache_dirs,
            &self.cache_key,
            &self.rbconfig_path,
            &self.rbconfig_stat,
            &self.extracted,
        );
    }
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct PendingBaseRubyPayload {
    cache_dirs: Vec<Utf8PathBuf>,
    cache_key: String,
    ruby_canonical_path: String,
    ruby_stat: StatFingerprint,
    ld_so_cache_stat: StatFingerprint,
    rbconfig_path: PathBuf,
    rbconfig_stat: StatFingerprint,
    base_ext_stats: BTreeMap<String, StatFingerprint>,
    data: BaseRubyProbeData,
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) struct PendingBaseRubyCache {
    base: Option<PendingBaseRubyPayload>,
    ld_cache: Option<PendingLdSoCache>,
    rbconfig_cache: Option<PendingRbConfigCache>,
}

impl PendingBaseRubyCache {
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    fn from_parts(
        base: Option<PendingBaseRubyPayload>,
        ld_cache: Option<PendingLdSoCache>,
        rbconfig_cache: Option<PendingRbConfigCache>,
    ) -> Option<Self> {
        if base.is_none() && ld_cache.is_none() && rbconfig_cache.is_none() {
            return None;
        }
        Some(Self {
            base,
            ld_cache,
            rbconfig_cache,
        })
    }

    pub(crate) fn write(self) {
        if let Some(base) = self.base {
            write_base_ruby_cache_with_stats(
                &base.cache_dirs,
                &base.cache_key,
                &base.ruby_canonical_path,
                &base.ruby_stat,
                &base.ld_so_cache_stat,
                &base.rbconfig_path,
                Some(&base.rbconfig_stat),
                Some(&base.base_ext_stats),
                &base.data,
            );
        }
        if let Some(ld) = self.ld_cache {
            ld.write();
        }
        if let Some(rbcfg) = self.rbconfig_cache {
            rbcfg.write();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct InspectedSqliteMeta {
    interp: Option<String>,
    soname: Option<String>,
    needed: Vec<String>,
    rpaths: Vec<String>,
    runpaths: Vec<String>,
    static_ver: Option<String>,
    libsqlite_soname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct CachedSysElfMeta {
    canonical_path: String,
    stat: StatFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    soname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    needed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rpaths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    runpaths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct SqliteDsoCacheEntry {
    written_at_sec: i64,
    canonical_path: String,
    stat: StatFingerprint,
    meta: InspectedSqliteMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    witness: Option<SqliteTrackedWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dep_metas: Vec<CachedSysElfMeta>,
}

#[derive(Debug, Clone)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) struct PendingSqliteDsoCache {
    cache_dirs: Vec<Utf8PathBuf>,
    canonical_path: String,
    stat: StatFingerprint,
    meta: InspectedSqliteMeta,
    witness: Option<SqliteTrackedWitness>,
    blake3: Option<String>,
    dep_metas: Vec<CachedSysElfMeta>,
}

impl PendingSqliteDsoCache {
    pub(crate) fn write(self) {
        write_sqlite3_dso_cache(
            &self.cache_dirs,
            &self.canonical_path,
            &self.stat,
            &self.meta,
            self.witness.as_ref(),
            self.blake3.as_deref(),
            &self.dep_metas,
        );
    }
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn sqlite3_dso_cache_key(canonical_path: &str, st: &StatFingerprint) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-sqlite3-dso-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(canonical_path.as_bytes());
    h.update(b"\0");
    h.update(st.dev.to_le_bytes());
    h.update(st.ino.to_le_bytes());
    hex::encode(&h.finalize()[..16])
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn read_sqlite3_dso_cache(
    dirs: &[Utf8PathBuf],
    canonical_path: &Path,
    cur_stat: &StatFingerprint,
    need_blake3: bool,
    now_sec: i64,
) -> Option<SqliteDsoCacheEntry> {
    if dirs.is_empty() || cur_stat.ino == 0 || is_stat_racy(cur_stat, now_sec) {
        return None;
    }
    let canon_s = canonical_path.to_string_lossy();
    let key = sqlite3_dso_cache_key(&canon_s, cur_stat);
    let mut entry = read_checked_cache::<SqliteDsoCacheEntry>(dirs, &key)?;
    if entry.canonical_path != canon_s.as_ref()
        || entry.stat != *cur_stat
        || is_stat_racy(cur_stat, entry.written_at_sec)
        || (need_blake3 && entry.blake3.is_none())
    {
        return None;
    }
    if !entry.dep_metas.is_empty() {
        entry.dep_metas.retain(|dep| {
            dep.stat.ino != 0
                && !is_stat_racy(&dep.stat, entry.written_at_sec)
                && !is_stat_racy(&dep.stat, now_sec)
                && stat_fingerprint(Path::new(&dep.canonical_path)).as_ref() == Some(&dep.stat)
        });
    }
    Some(entry)
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn write_sqlite3_dso_cache(
    dirs: &[Utf8PathBuf],
    canonical_path: &str,
    stat: &StatFingerprint,
    meta: &InspectedSqliteMeta,
    witness: Option<&SqliteTrackedWitness>,
    blake3: Option<&str>,
    dep_metas: &[CachedSysElfMeta],
) {
    let written_at_sec = current_unix_secs();
    if dirs.is_empty() || stat.ino == 0 || is_stat_racy(stat, written_at_sec) {
        return;
    }
    let key = sqlite3_dso_cache_key(canonical_path, stat);
    let filtered_deps: Vec<CachedSysElfMeta> = dep_metas
        .iter()
        .filter(|d| d.stat.ino != 0 && !is_stat_racy(&d.stat, written_at_sec))
        .cloned()
        .collect();
    let entry = SqliteDsoCacheEntry {
        written_at_sec,
        canonical_path: canonical_path.to_owned(),
        stat: stat.clone(),
        meta: meta.clone(),
        witness: witness.cloned(),
        blake3: blake3.map(str::to_owned),
        dep_metas: filtered_deps,
    };
    write_checked_cache(dirs, &key, &entry);
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct BaseRubyResolved {
    data: BaseRubyProbeData,
    rbconfig_path: PathBuf,
    rbconfig_stat: StatFingerprint,
    base_ext_stats: BTreeMap<String, StatFingerprint>,
    base_ext_sha256s: BTreeMap<String, String>,
    /// Canonicalized directory mappings discovered while probing base Ruby
    /// (e.g. `/lib/x86_64-linux-gnu -> /usr/lib/x86_64-linux-gnu`) so
    /// downstream sqlite3 dependency resolution avoids repeating `readlink`s.
    canon_dirs: Vec<(PathBuf, PathBuf)>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn stat_fingerprint_hash_key(st: &StatFingerprint) -> String {
    let mut h = Sha256::new();
    st.hash_into(&mut h);
    hex::encode(h.finalize())
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn base_ruby_cache_key(ruby_bin: &NativeBinaryIdentity) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-base-ruby-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    ruby_bin.hash_into(&mut h);
    hex::encode(h.finalize())
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn read_base_ruby_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    ruby_bin: &NativeBinaryIdentity,
    ld_so_cache_stat: &StatFingerprint,
) -> Option<BaseRubyResolved> {
    let entry = read_checked_cache::<BaseRubyCacheEntry>(dirs, key)?;
    if entry.ruby_canonical_path != ruby_bin.canonical_path || entry.ruby_stat != ruby_bin.stat {
        return None;
    }
    if entry.ld_so_cache_stat != *ld_so_cache_stat {
        return None;
    }
    if entry.base_ext_tracked.len() != entry.data.base_ext_files.len() {
        return None;
    }
    if !verify_tracked_file(&entry.rbconfig, entry.written_at_sec, false) {
        return None;
    }
    let mut base_ext_stats = BTreeMap::new();
    let mut base_ext_sha256s = BTreeMap::new();
    for tf in &entry.base_ext_tracked {
        if !verify_tracked_file(tf, entry.written_at_sec, false) {
            return None;
        }
        base_ext_stats.insert(tf.path.clone(), tf.stat.clone());
        if let Some(sha) = tf.sha256.as_ref() {
            base_ext_sha256s.insert(tf.path.clone(), sha.clone());
        }
    }
    Some(BaseRubyResolved {
        data: entry.data,
        rbconfig_path: PathBuf::from(&entry.rbconfig.path),
        rbconfig_stat: entry.rbconfig.stat,
        base_ext_stats,
        base_ext_sha256s,
        canon_dirs: Vec::new(),
    })
}

#[cfg(test)]
fn write_base_ruby_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    ruby_canonical_path: &str,
    ruby_stat: &StatFingerprint,
    ld_so_cache_stat: &StatFingerprint,
    rbconfig_path: &Path,
    data: &BaseRubyProbeData,
) {
    write_base_ruby_cache_with_stats(
        dirs,
        key,
        ruby_canonical_path,
        ruby_stat,
        ld_so_cache_stat,
        rbconfig_path,
        None,
        None,
        data,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_base_ruby_cache_with_stats(
    dirs: &[Utf8PathBuf],
    key: &str,
    ruby_canonical_path: &str,
    ruby_stat: &StatFingerprint,
    ld_so_cache_stat: &StatFingerprint,
    rbconfig_path: &Path,
    rbconfig_stat: Option<&StatFingerprint>,
    base_ext_stats: Option<&BTreeMap<String, StatFingerprint>>,
    data: &BaseRubyProbeData,
) {
    if dirs.is_empty() {
        return;
    }
    let written_at_sec = current_unix_secs();
    let Some(rbconfig) =
        collect_tracked_file_at_with_stat(rbconfig_path, false, written_at_sec, rbconfig_stat)
    else {
        return;
    };
    let mut base_ext_tracked = Vec::with_capacity(data.base_ext_files.len());
    for p in &data.base_ext_files {
        let Some(tf) = collect_tracked_file_at_with_stat(
            Path::new(p),
            false,
            written_at_sec,
            base_ext_stats.and_then(|m| m.get(p)),
        ) else {
            return;
        };
        base_ext_tracked.push(tf);
    }
    let entry = BaseRubyCacheEntry {
        written_at_sec,
        ruby_canonical_path: ruby_canonical_path.to_owned(),
        ruby_stat: ruby_stat.clone(),
        ld_so_cache_stat: ld_so_cache_stat.clone(),
        rbconfig,
        base_ext_tracked,
        data: data.clone(),
    };
    write_checked_cache(dirs, key, &entry);
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn ld_cache_xdg_key(path: &Path, st: &StatFingerprint) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-ld-cache-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(path.to_string_lossy().as_bytes());
    h.update(b"\0");
    st.hash_into(&mut h);
    hex::encode(h.finalize())
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn ld_cache_entries_valid(entries: &BTreeMap<String, Option<String>>) -> bool {
    if entries.len() > 512 {
        return false;
    }
    for (soname, target) in entries {
        if soname.is_empty()
            || soname.len() > 256
            || soname.contains('/')
            || soname.bytes().any(|b| b == 0 || b < 0x20)
        {
            return false;
        }
        if let Some(p) = target
            && (p.is_empty()
                || p.len() > 4096
                || !p.starts_with('/')
                || p.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n'))
        {
            return false;
        }
    }
    true
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn read_ld_so_cache_xdg(
    dirs: &[Utf8PathBuf],
    path: &Path,
    cur_stat: &StatFingerprint,
    now_sec: i64,
) -> Option<BTreeMap<String, Option<String>>> {
    if dirs.is_empty() || cur_stat.ino == 0 || is_stat_racy(cur_stat, now_sec) {
        return None;
    }
    let key = ld_cache_xdg_key(path, cur_stat);
    let entry = read_checked_cache::<LdSoCacheXdgEntry>(dirs, &key)?;
    if entry.ld_so_cache_path != path.to_string_lossy().as_ref()
        || entry.ld_so_cache_stat != *cur_stat
    {
        return None;
    }
    if entry.ld_so_cache_stat.mtime_sec >= entry.written_at_sec
        || entry.ld_so_cache_stat.ctime_sec >= entry.written_at_sec
    {
        return None;
    }
    if !ld_cache_entries_valid(&entry.entries) {
        return None;
    }
    Some(entry.entries)
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn write_ld_so_cache_xdg(
    dirs: &[Utf8PathBuf],
    key: &str,
    path: &Path,
    cur_stat: &StatFingerprint,
    entries: &BTreeMap<String, Option<String>>,
    had_existing_xdg: bool,
) {
    if dirs.is_empty()
        || cur_stat.ino == 0
        || entries.is_empty()
        || !ld_cache_entries_valid(entries)
    {
        return;
    }
    let written_at_sec = current_unix_secs();
    if is_stat_racy(cur_stat, written_at_sec) {
        return;
    }
    // Deduplicate identical concurrent/repeated writes (e.g. `rails` + `rspec`
    // flushing the exact same `/etc/ld.so.cache` soname map to the same XDG
    // dir) BEFORE re-statting `/etc/ld.so.cache` when no existing XDG entry
    // needs to be read, while verifying the destination file still exists on
    // disk so tests that wipe XDG directories always rewrite cleanly. Note:
    // `write_checked_cache` writes only to the first writable directory in
    // `dirs`, so once any higher-priority dir already holds the identical entry
    // on disk we must skip the whole write rather than spilling a duplicate
    // into `.git/vci/`.
    type WrittenLdKey = (Utf8PathBuf, String, u64, u64, i64, i64);
    type WrittenLdMap = HashMap<WrittenLdKey, BTreeMap<String, Option<String>>>;
    static WRITTEN_LD_CACHE: OnceLock<Mutex<WrittenLdMap>> = OnceLock::new();
    let written_map = WRITTEN_LD_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    let mut merged = if had_existing_xdg {
        if stat_fingerprint(path).as_ref() != Some(cur_stat) {
            return;
        }
        read_ld_so_cache_xdg(dirs, path, cur_stat, written_at_sec).unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(inproc) = native_ruby_elf::ld_soname_inproc_snapshot(path, cur_stat) {
        for (k, v) in inproc {
            merged.insert(k, v);
        }
    }
    for (k, v) in entries {
        merged.insert(k.clone(), v.clone());
    }
    if !ld_cache_entries_valid(&merged) {
        return;
    }
    let already_persisted = {
        let guard = written_map.lock().unwrap_or_else(|e| e.into_inner());
        dirs.iter().any(|d| {
            let k = (
                d.clone(),
                key.to_owned(),
                cur_stat.dev,
                cur_stat.ino,
                cur_stat.mtime_sec,
                cur_stat.ctime_sec,
            );
            guard.get(&k).is_some_and(|prev| prev == &merged)
                && d.join(format!("{key}.json")).as_std_path().is_file()
        })
    };
    if already_persisted {
        return;
    }
    if !had_existing_xdg && stat_fingerprint(path).as_ref() != Some(cur_stat) {
        return;
    }
    let entry = LdSoCacheXdgEntry {
        written_at_sec,
        ld_so_cache_path: path.to_string_lossy().into_owned(),
        ld_so_cache_stat: cur_stat.clone(),
        entries: merged.clone(),
    };
    write_checked_cache(dirs, key, &entry);
    let mut guard = written_map.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 32 {
        guard.clear();
    }
    for d in dirs {
        guard.insert(
            (
                d.clone(),
                key.to_owned(),
                cur_stat.dev,
                cur_stat.ino,
                cur_stat.mtime_sec,
                cur_stat.ctime_sec,
            ),
            merged.clone(),
        );
    }
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn rbconfig_xdg_key(path: &Path, st: &StatFingerprint) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-rbconfig-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(path.to_string_lossy().as_bytes());
    h.update(b"\0");
    st.hash_into(&mut h);
    hex::encode(h.finalize())
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn rbconfig_extracted_valid(ext: &RbConfigExtracted) -> bool {
    let no_ctrl = |s: &str| !s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n');
    let digits = |s: &str| !s.is_empty() && s.len() <= 8 && s.bytes().all(|b| b.is_ascii_digit());
    digits(&ext.major)
        && digits(&ext.minor)
        && digits(&ext.teeny)
        && ext.patchlevel.parse::<i32>().is_ok()
        && !ext.arch.is_empty()
        && !ext.host_cpu.is_empty()
        && !ext.host_os.is_empty()
        && !ext.ruby_version.is_empty()
        && !ext.rubylibprefix.is_empty()
        && !ext.rubyarchdir.is_empty()
        && !ext.libdir.is_empty()
        && !ext.libruby.is_empty()
        && (ext.enable_shared == "yes" || ext.enable_shared == "no")
        && no_ctrl(&ext.arch)
        && no_ctrl(&ext.host_cpu)
        && no_ctrl(&ext.host_os)
        && no_ctrl(&ext.ruby_version)
        && no_ctrl(&ext.rubylibprefix)
        && no_ctrl(&ext.rubyarchdir)
        && no_ctrl(&ext.libdir)
        && no_ctrl(&ext.libruby)
        && no_ctrl(&ext.ruby_search_path)
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn read_rbconfig_xdg(
    dirs: &[Utf8PathBuf],
    path: &Path,
    cur_stat: &StatFingerprint,
    now_sec: i64,
) -> Option<RbConfigExtracted> {
    if dirs.is_empty() || cur_stat.ino == 0 || is_stat_racy(cur_stat, now_sec) {
        return None;
    }
    let key = rbconfig_xdg_key(path, cur_stat);
    let entry = read_checked_cache::<RbConfigXdgEntry>(dirs, &key)?;
    if entry.canonical_path != path.to_string_lossy().as_ref() || entry.stat != *cur_stat {
        return None;
    }
    if entry.stat.mtime_sec >= entry.written_at_sec || entry.stat.ctime_sec >= entry.written_at_sec
    {
        return None;
    }
    if !rbconfig_extracted_valid(&entry.extracted) {
        return None;
    }
    Some(entry.extracted)
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn write_rbconfig_xdg(
    dirs: &[Utf8PathBuf],
    key: &str,
    path: &Path,
    cur_stat: &StatFingerprint,
    extracted: &RbConfigExtracted,
) {
    if dirs.is_empty() || cur_stat.ino == 0 || !rbconfig_extracted_valid(extracted) {
        return;
    }
    let written_at_sec = current_unix_secs();
    if is_stat_racy(cur_stat, written_at_sec) {
        return;
    }
    if stat_fingerprint(path).as_ref() != Some(cur_stat) {
        return;
    }
    let entry = RbConfigXdgEntry {
        written_at_sec,
        canonical_path: path.to_string_lossy().into_owned(),
        stat: cur_stat.clone(),
        extracted: extracted.clone(),
    };
    write_checked_cache(dirs, key, &entry);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verify_base_ruby_resolved_on_disk(resolved: &BaseRubyResolved) -> bool {
    if stat_fingerprint(&resolved.rbconfig_path).as_ref() != Some(&resolved.rbconfig_stat) {
        return false;
    }
    if resolved.base_ext_stats.len() != resolved.data.base_ext_files.len() {
        return false;
    }
    for (p, expected) in &resolved.base_ext_stats {
        if stat_fingerprint(Path::new(p)).as_ref() != Some(expected) {
            return false;
        }
    }
    true
}

fn native_direct_probe_disabled(env: &ChildEnv) -> bool {
    env_var_pub(env, NATIVE_DIRECT_PROBE_ENV).is_some_and(|v| {
        let s = v.to_string_lossy();
        let t = s.trim();
        t == "0"
            || t.eq_ignore_ascii_case("false")
            || t.eq_ignore_ascii_case("no")
            || t.eq_ignore_ascii_case("off")
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native_ruby_elf {
    use super::*;

    /// Hashable value key covering every field of [`StatFingerprint`] so
    /// in-process ELF singleflight caches stay strictly scoped to this module.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct StatCacheKey {
        dev: u64,
        ino: u64,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: u32,
        ctime_sec: i64,
        ctime_nsec: u32,
        mode: u32,
    }

    impl From<&StatFingerprint> for StatCacheKey {
        fn from(st: &StatFingerprint) -> Self {
            Self {
                dev: st.dev,
                ino: st.ino,
                size: st.size,
                mtime_sec: st.mtime_sec,
                mtime_nsec: st.mtime_nsec,
                ctime_sec: st.ctime_sec,
                ctime_nsec: st.ctime_nsec,
                mode: st.mode,
            }
        }
    }

    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;

    const SHT_STRTAB: u32 = 3;
    const SHT_DYNSYM: u32 = 11;

    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;
    const DT_STRTAB: u64 = 5;
    const DT_SYMTAB: u64 = 6;
    const DT_STRSZ: u64 = 10;
    const DT_SYMENT: u64 = 11;
    const DT_SONAME: u64 = 14;
    const DT_RPATH: u64 = 15;
    const DT_RUNPATH: u64 = 29;
    const DT_GNU_HASH: u64 = 0x6fff_fef5;

    const SQLITE_INMEM_MAX_BYTES: u64 = 16 * 1024 * 1024;

    const STB_GLOBAL: u8 = 1;
    const STB_WEAK: u8 = 2;
    const STT_OBJECT: u8 = 1;
    const STT_FUNC: u8 = 2;

    const LD_CACHE_NEW_MAGIC: &[u8; 20] = b"glibc-ld.so.cache1.1";
    const LD_CACHE_OLD_MAGIC: &[u8; 11] = b"ld.so-1.7.0";
    const LD_CACHE_FLAG_ELF_LIBC6: u32 = 0x0003;
    const LD_CACHE_FLAG_X8664_LIB64: u32 = 0x0300;
    const LD_CACHE_HWCAP_GLIBC_EXT: u64 = 1u64 << 62;

    const DEFAULT_LIB_DIRS: &[&str] = &[
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
    ];

    fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
        let s = bytes.get(off..off.checked_add(2)?)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
        let s = bytes.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
        let s = bytes.get(off..off.checked_add(4)?)?;
        Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
        let s = bytes.get(off..off.checked_add(8)?)?;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_cstr(bytes: &[u8], off: usize, max_len: usize) -> Option<&str> {
        if off >= bytes.len() {
            return None;
        }
        let end = bytes.len().min(off.saturating_add(max_len));
        let slice = &bytes[off..end];
        let nul = slice.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&slice[..nul]).ok()
    }

    #[derive(Clone, Copy)]
    struct LoadSeg {
        vaddr: u64,
        offset: u64,
        filesz: u64,
    }

    #[derive(Clone, Copy)]
    pub(super) struct Elf64Sym {
        pub(super) st_value: u64,
        pub(super) st_size: u64,
        pub(super) st_info: u8,
    }

    impl Elf64Sym {
        pub(super) fn sym_type(self) -> u8 {
            self.st_info & 0x0f
        }
    }

    pub(super) struct Elf64<'a> {
        bytes: &'a [u8],
        loads: Vec<LoadSeg>,
        pub(super) interp: Option<&'a str>,
        pub(super) soname: Option<&'a str>,
        pub(super) needed: Vec<&'a str>,
        pub(super) rpaths: Vec<&'a str>,
        pub(super) runpaths: Vec<&'a str>,
        dynsym_off: usize,
        dynsym_size: usize,
        dynsym_entsize: usize,
        dynstr_off: usize,
        dynstr_size: usize,
    }

    impl<'a> Elf64<'a> {
        pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
            if bytes.len() < 64 {
                return None;
            }
            if &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
                return None;
            }
            let e_machine = read_u16_le(bytes, 18)?;
            if e_machine != 62 {
                return None;
            }
            let e_phoff = usize::try_from(read_u64_le(bytes, 32)?).ok()?;
            let e_shoff = usize::try_from(read_u64_le(bytes, 40)?).ok()?;
            let e_phentsize = usize::from(read_u16_le(bytes, 54)?);
            let e_phnum = usize::from(read_u16_le(bytes, 56)?);
            let e_shentsize = usize::from(read_u16_le(bytes, 58)?);
            let e_shnum = usize::from(read_u16_le(bytes, 60)?);
            if e_phentsize < 56
                || e_phnum == 0
                || e_phnum > 512
                || e_shentsize < 64
                || e_shnum == 0
                || e_shnum > 4096
            {
                return None;
            }

            let mut loads = Vec::with_capacity(4);
            let mut interp = None;
            let mut dyn_seg: Option<(usize, usize)> = None;

            for i in 0..e_phnum {
                let off = e_phoff.checked_add(i.checked_mul(e_phentsize)?)?;
                let p_type = read_u32_le(bytes, off)?;
                let p_offset = read_u64_le(bytes, off + 8)?;
                let p_vaddr = read_u64_le(bytes, off + 16)?;
                let p_filesz = read_u64_le(bytes, off + 32)?;
                match p_type {
                    PT_LOAD => {
                        loads.push(LoadSeg {
                            vaddr: p_vaddr,
                            offset: p_offset,
                            filesz: p_filesz,
                        });
                    }
                    PT_INTERP => {
                        let ioff = usize::try_from(p_offset).ok()?;
                        let ilen = usize::try_from(p_filesz).ok()?;
                        interp = read_cstr(bytes, ioff, ilen.min(512));
                    }
                    PT_DYNAMIC => {
                        let doff = usize::try_from(p_offset).ok()?;
                        let dlen = usize::try_from(p_filesz).ok()?;
                        dyn_seg = Some((doff, dlen));
                    }
                    _ => {}
                }
            }

            let mut elf = Elf64 {
                bytes,
                loads,
                interp,
                soname: None,
                needed: Vec::new(),
                rpaths: Vec::new(),
                runpaths: Vec::new(),
                dynsym_off: 0,
                dynsym_size: 0,
                dynsym_entsize: 0,
                dynstr_off: 0,
                dynstr_size: 0,
            };

            if let Some((doff, dlen)) = dyn_seg {
                let mut strtab_vaddr: Option<u64> = None;
                let mut soname_off: Option<usize> = None;
                let mut needed_offs = Vec::new();
                let mut rpath_offs = Vec::new();
                let mut runpath_offs = Vec::new();
                let mut cur = doff;
                let end = doff.checked_add(dlen)?.min(bytes.len());
                while cur.checked_add(16)? <= end {
                    let tag = read_u64_le(bytes, cur)?;
                    let val = read_u64_le(bytes, cur + 8)?;
                    cur += 16;
                    match tag {
                        DT_NULL => break,
                        DT_STRTAB => strtab_vaddr = Some(val),
                        DT_SONAME => soname_off = Some(usize::try_from(val).ok()?),
                        DT_NEEDED => needed_offs.push(usize::try_from(val).ok()?),
                        DT_RPATH => rpath_offs.push(usize::try_from(val).ok()?),
                        DT_RUNPATH => runpath_offs.push(usize::try_from(val).ok()?),
                        _ => {}
                    }
                }
                if let Some(sv) = strtab_vaddr {
                    let soff = elf.vaddr_to_offset(sv, 1)?;
                    if let Some(so) = soname_off {
                        elf.soname = Some(read_cstr(bytes, soff.checked_add(so)?, 512)?);
                    }
                    for no in needed_offs {
                        elf.needed
                            .push(read_cstr(bytes, soff.checked_add(no)?, 512)?);
                    }
                    for ro in rpath_offs {
                        let s = read_cstr(bytes, soff.checked_add(ro)?, 4096)?;
                        for part in s.split(':').filter(|p| !p.is_empty()) {
                            elf.rpaths.push(part);
                        }
                    }
                    for ro in runpath_offs {
                        let s = read_cstr(bytes, soff.checked_add(ro)?, 4096)?;
                        for part in s.split(':').filter(|p| !p.is_empty()) {
                            elf.runpaths.push(part);
                        }
                    }
                } else if soname_off.is_some()
                    || !needed_offs.is_empty()
                    || !rpath_offs.is_empty()
                    || !runpath_offs.is_empty()
                {
                    return None;
                }
            }

            // Locate SHT_DYNSYM and its linked SHT_STRTAB.
            for i in 0..e_shnum {
                let off = e_shoff.checked_add(i.checked_mul(e_shentsize)?)?;
                let sh_type = read_u32_le(bytes, off + 4)?;
                if sh_type != SHT_DYNSYM {
                    continue;
                }
                let sh_offset = usize::try_from(read_u64_le(bytes, off + 24)?).ok()?;
                let sh_size = usize::try_from(read_u64_le(bytes, off + 32)?).ok()?;
                let sh_link = usize::try_from(read_u32_le(bytes, off + 40)?).ok()?;
                let sh_entsize = usize::try_from(read_u64_le(bytes, off + 56)?).ok()?;
                if sh_entsize < 24 || sh_link >= e_shnum {
                    return None;
                }
                let str_sh = e_shoff.checked_add(sh_link.checked_mul(e_shentsize)?)?;
                if read_u32_le(bytes, str_sh + 4)? != SHT_STRTAB {
                    return None;
                }
                let str_off = usize::try_from(read_u64_le(bytes, str_sh + 24)?).ok()?;
                let str_size = usize::try_from(read_u64_le(bytes, str_sh + 32)?).ok()?;
                if sh_offset.checked_add(sh_size)? > bytes.len()
                    || str_off.checked_add(str_size)? > bytes.len()
                {
                    return None;
                }
                elf.dynsym_off = sh_offset;
                elf.dynsym_size = sh_size;
                elf.dynsym_entsize = sh_entsize;
                elf.dynstr_off = str_off;
                elf.dynstr_size = str_size;
                break;
            }

            Some(elf)
        }

        pub(super) fn vaddr_to_offset(&self, vaddr: u64, len: usize) -> Option<usize> {
            let len_u64 = u64::try_from(len).ok()?;
            for seg in &self.loads {
                if vaddr >= seg.vaddr {
                    let delta = vaddr - seg.vaddr;
                    if delta.checked_add(len_u64)? <= seg.filesz {
                        let off = usize::try_from(seg.offset.checked_add(delta)?).ok()?;
                        if off.checked_add(len)? <= self.bytes.len() {
                            return Some(off);
                        }
                    }
                }
            }
            None
        }

        pub(super) fn find_dynsym(&self, target: &str) -> Option<Elf64Sym> {
            if self.dynsym_entsize == 0 {
                return None;
            }
            let str_slice = &self.bytes[self.dynstr_off..self.dynstr_off + self.dynstr_size];
            let mut cur = self.dynsym_off;
            let end = self.dynsym_off + self.dynsym_size;
            while cur + self.dynsym_entsize <= end {
                let st_name = usize::try_from(read_u32_le(self.bytes, cur)?).ok()?;
                let st_info = *self.bytes.get(cur + 4)?;
                let st_shndx = read_u16_le(self.bytes, cur + 6)?;
                let st_value = read_u64_le(self.bytes, cur + 8)?;
                let st_size = read_u64_le(self.bytes, cur + 16)?;
                cur += self.dynsym_entsize;
                let bind = st_info >> 4;
                if st_shndx == 0 || (bind != STB_GLOBAL && bind != STB_WEAK) {
                    continue;
                }
                if let Some(name) = read_cstr(str_slice, st_name, 256)
                    && name == target
                {
                    return Some(Elf64Sym {
                        st_value,
                        st_size,
                        st_info,
                    });
                }
            }
            None
        }

        pub(super) fn any_dynsym_name(&self, mut pred: impl FnMut(&str) -> bool) -> bool {
            if self.dynsym_entsize == 0 {
                return false;
            }
            let str_slice = &self.bytes[self.dynstr_off..self.dynstr_off + self.dynstr_size];
            let mut cur = self.dynsym_off;
            let end = self.dynsym_off + self.dynsym_size;
            while cur + self.dynsym_entsize <= end {
                if let Some(st_name) =
                    read_u32_le(self.bytes, cur).and_then(|v| usize::try_from(v).ok())
                    && let Some(name) = read_cstr(str_slice, st_name, 256)
                    && pred(name)
                {
                    return true;
                }
                cur += self.dynsym_entsize;
            }
            false
        }

        pub(super) fn read_cstr_at_vaddr(&self, vaddr: u64, max_len: usize) -> Option<&'a str> {
            let off = self.vaddr_to_offset(vaddr, 1)?;
            read_cstr(self.bytes, off, max_len)
        }

        pub(super) fn slice_at_vaddr(&self, vaddr: u64, len: usize) -> Option<&'a [u8]> {
            let off = self.vaddr_to_offset(vaddr, len)?;
            self.bytes.get(off..off + len)
        }

        /// Decode a trivial x86_64 constant-C-string getter:
        /// `[endbr64] lea disp32(%rip), %rax; ret` -> target C-string.
        pub(super) fn read_x86_64_lea_rip_ret_cstr(&self, func_vaddr: u64) -> Option<&'a str> {
            let code = self
                .slice_at_vaddr(func_vaddr, 12)
                .or_else(|| self.slice_at_vaddr(func_vaddr, 8))?;
            let mut pos = 0usize;
            if code.len() >= 4 && &code[0..4] == b"\xf3\x0f\x1e\xfa" {
                pos = 4;
            }
            if code.len() < pos + 8 {
                return None;
            }
            if &code[pos..pos + 3] != b"\x48\x8d\x05" || code[pos + 7] != 0xc3 {
                return None;
            }
            let disp = read_i32_le(code, pos + 3)?;
            let next_rip = func_vaddr.checked_add((pos + 7) as u64)?;
            let str_vaddr = next_rip.checked_add_signed(i64::from(disp))?;
            self.read_cstr_at_vaddr(str_vaddr, 64)
        }

        /// Extract `SQLITE_LOADED_VERSION` from statically-linked `sqlite3_native.so`'s
        /// `Init_sqlite3_native` body:
        /// `call <sqlite3_libversion>; mov %rax,%rdi; call <rb_str_new_cstr>; mov %rax,%rdx; lea "SQLITE_LOADED_VERSION"(%rip),%rsi`.
        pub(super) fn read_static_sqlite_loaded_version(&self) -> Option<&'a str> {
            let init = self.find_dynsym("Init_sqlite3_native")?;
            if init.sym_type() != STT_FUNC {
                return None;
            }
            let sz = usize::try_from(init.st_size).ok()?;
            if !(32..=16_384).contains(&sz) {
                return None;
            }
            let code = self.slice_at_vaddr(init.st_value, sz)?;
            let mut found: Option<&'a str> = None;
            for pos in 16..code.len().saturating_sub(7) {
                if &code[pos..pos + 3] != b"\x48\x8d\x35" {
                    continue;
                }
                let disp = read_i32_le(code, pos + 3)?;
                let next_rip = init.st_value.checked_add((pos + 7) as u64)?;
                let str_vaddr = next_rip.checked_add_signed(i64::from(disp))?;
                if self.read_cstr_at_vaddr(str_vaddr, 64) != Some("SQLITE_LOADED_VERSION") {
                    continue;
                }
                // Match immediately preceding sequence:
                // Case 1 (PLT):     e8 <rel32> 48 89 c7 e8 <rel32> 48 89 c2 (16 bytes)
                // Case 2 (-fno-plt): e8 <rel32> 48 89 c7 ff 15 <disp32> 48 89 c2 (17 bytes)
                let libver_vaddr = if pos >= 16
                    && code[pos - 16] == 0xe8
                    && &code[pos - 11..pos - 8] == b"\x48\x89\xc7"
                    && code[pos - 8] == 0xe8
                    && &code[pos - 3..pos] == b"\x48\x89\xc2"
                {
                    let rel = read_i32_le(code, pos - 15)?;
                    let call_end = init.st_value.checked_add((pos - 11) as u64)?;
                    call_end.checked_add_signed(i64::from(rel))?
                } else if pos >= 17
                    && code[pos - 17] == 0xe8
                    && &code[pos - 12..pos - 9] == b"\x48\x89\xc7"
                    && &code[pos - 9..pos - 7] == b"\xff\x15"
                    && &code[pos - 3..pos] == b"\x48\x89\xc2"
                {
                    let rel = read_i32_le(code, pos - 16)?;
                    let call_end = init.st_value.checked_add((pos - 12) as u64)?;
                    call_end.checked_add_signed(i64::from(rel))?
                } else {
                    return None;
                };
                let ver = self.read_x86_64_lea_rip_ret_cstr(libver_vaddr)?;
                if found.is_some() {
                    return None;
                }
                found = Some(ver);
            }
            found
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum DynsymMode {
        /// Only `PT_INTERP` + `PT_DYNAMIC` (`DT_NEEDED`/`DT_SONAME`/`DT_RPATH`/`DT_RUNPATH`).
        None,
        /// Exact symbol lookup (`find_dynsym`/`find_dynsyms_4`): uses `DT_GNU_HASH` +
        /// contiguous `DT_SYMTAB..DT_STRTAB` when available (avoiding the 21 MiB
        /// `e_shoff` seek on `libruby.so`), falling back to `SHT_DYNSYM`.
        Lookup,
        /// Full `.dynsym` table (needed for `any_dynsym_name` including `UND` imports).
        Full,
    }

    /// Span threshold (`.gnu.hash` through `.dynstr`) above which
    /// `DynsymMode::Lookup` reads only `.gnu.hash` + tight `DT_*` `.dynstr`
    /// upfront and performs targeted 24-byte `.dynsym` / clustered `.dynstr`
    /// `pread64`s on demand (e.g. `libruby.so.3.4.9`: `104.2 KiB -> ~15.3 KiB`),
    /// while small DSOs (`libyaml`, `sqlite3_native.so`) keep the 1-`pread`
    /// contiguous fast path.
    const SPARSE_GNU_HASH_SPAN_THRESHOLD: usize = 16 * 1024;

    pub(super) enum GnuHashStorage {
        /// Contiguous `.gnu.hash` + `.dynsym` + `.dynstr` buffer from a single
        /// `pread64`, sliced in place with zero secondary `.to_vec()` copies.
        Contiguous {
            blob: Vec<u8>,
            gh_len: usize,
            sym_start: usize,
            sym_end: usize,
            str_start: usize,
            /// Exact `.dynsym` symbol count derived from `DT_GNU_HASH` buckets and
            /// chains when opened in `DynsymMode::Full`.
            dynsym_count: Option<usize>,
        },
        /// Bounded sparse backing for large `DynsymMode::Lookup` DSOs: holds
        /// only `.gnu.hash` in memory and reads candidate 24-byte `.dynsym`
        /// entries + tight `.dynstr` name slices via `pread64` on demand.
        Sparse {
            gh_bytes: Vec<u8>,
            sym_off: usize,
            sym_end_off: usize,
            str_off: usize,
            str_sz: usize,
        },
    }

    pub(super) struct GnuHashTable {
        pub(super) storage: GnuHashStorage,
        nbuckets: usize,
        symoffset: usize,
        buckets_off: usize,
        chains_off: usize,
    }

    fn gnu_hash_dynsym_count(
        gh: &[u8],
        nbuckets: usize,
        symoffset: usize,
        buckets_off: usize,
        chains_off: usize,
    ) -> Option<usize> {
        let mut max_sym = 0usize;
        for b in 0..nbuckets {
            let sym = read_u32_le(gh, buckets_off + b * 4)? as usize;
            if sym > max_sym {
                max_sym = sym;
            }
        }
        if max_sym == 0 {
            return Some(symoffset);
        }
        if max_sym < symoffset {
            return None;
        }
        let mut sym_idx = max_sym;
        loop {
            let chain_off =
                chains_off.checked_add(sym_idx.checked_sub(symoffset)?.checked_mul(4)?)?;
            let chain = read_u32_le(gh, chain_off)?;
            if (chain & 1) != 0 {
                return sym_idx.checked_add(1);
            }
            sym_idx = sym_idx.checked_add(1)?;
        }
    }

    fn gnu_hash_name(name: &str) -> u32 {
        let mut h: u32 = 5381;
        for &b in name.as_bytes() {
            h = h.wrapping_mul(33).wrapping_add(u32::from(b));
        }
        h
    }

    /// Targeted ELF64 reader using `FileExt::read_at` (`pread`) so large
    /// libraries like `libruby.so` (20+ MiB with debug info) and system DSOs
    /// (`libc.so.6`, `libm.so.6`) only read headers, `PT_DYNAMIC`, and
    /// optionally `.dynsym`/`.dynstr` (~10–150 KiB instead of tens of MiB).
    pub(super) struct Elf64File {
        file: Arc<std::fs::File>,
        file_len: usize,
        pub(super) stat: StatFingerprint,
        edges: Option<Arc<RubyElfFileEdges>>,
        head_cache: Vec<u8>,
        loads: Vec<LoadSeg>,
        pub(super) interp: Option<String>,
        pub(super) soname: Option<String>,
        pub(super) needed: Vec<String>,
        pub(super) rpaths: Vec<String>,
        pub(super) runpaths: Vec<String>,
        pub(super) gnu_hash: Option<GnuHashTable>,
        dynsym: Vec<u8>,
        dynsym_entsize: usize,
        dynstr: Vec<u8>,
    }

    /// Collect candidate `.dynsym` file offsets for up to 4 symbols directly
    /// from an in-memory `DT_GNU_HASH` section without touching `.dynsym` or
    /// `.dynstr` on disk.
    struct RawSymCand {
        slot: usize,
        order: usize,
        need_len: usize,
        sym_file_off: usize,
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_gnu_hash_raw_cands_4(
        gh_bytes: &[u8],
        nbuckets: usize,
        symoffset: usize,
        buckets_off: usize,
        chains_off: usize,
        sym_off: usize,
        sym_end_off: usize,
        dynsym_entsize: usize,
        targets: [&str; 4],
    ) -> Vec<RawSymCand> {
        let mut raw_cands: Vec<RawSymCand> = Vec::with_capacity(8);
        if dynsym_entsize < 24 {
            return raw_cands;
        }
        for (slot, &target) in targets.iter().enumerate() {
            if target.len() >= 256 {
                continue;
            }
            let need_len = target.len() + 1;
            let h = gnu_hash_name(target);
            let bucket_idx = (h as usize) % nbuckets;
            let Some(start_idx) = buckets_off
                .checked_add(bucket_idx * 4)
                .and_then(|o| read_u32_le(gh_bytes, o))
                .map(|v| v as usize)
            else {
                continue;
            };
            if start_idx < symoffset {
                continue;
            }
            for (order, sym_idx) in (start_idx..).take(4096).enumerate() {
                let Some(chain_pos) = sym_idx
                    .checked_sub(symoffset)
                    .and_then(|d| d.checked_mul(4))
                    .and_then(|o| chains_off.checked_add(o))
                else {
                    break;
                };
                let Some(chain) = read_u32_le(gh_bytes, chain_pos) else {
                    break;
                };
                if (chain | 1) == (h | 1)
                    && let Some(sym_file_off) = sym_idx
                        .checked_mul(dynsym_entsize)
                        .and_then(|o| sym_off.checked_add(o))
                    && sym_file_off
                        .checked_add(dynsym_entsize)
                        .is_some_and(|e| e <= sym_end_off)
                {
                    raw_cands.push(RawSymCand {
                        slot,
                        order,
                        need_len,
                        sym_file_off,
                    });
                }
                if (chain & 1) != 0 {
                    break;
                }
            }
        }
        raw_cands.sort_by_key(|c| c.sym_file_off);
        raw_cands
    }

    pub(super) fn stat_fingerprint_from_meta_unix(meta: &std::fs::Metadata) -> StatFingerprint {
        use std::os::unix::fs::MetadataExt as _;
        StatFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            ctime_sec: meta.ctime(),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mode: meta.mode(),
        }
    }

    fn read_exact_at_buf(file: &std::fs::File, off: u64, buf: &mut [u8]) -> Option<()> {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file
                .read_at(&mut buf[done..], off.checked_add(done as u64)?)
                .ok()?;
            if n == 0 {
                return None;
            }
            done += n;
        }
        Some(())
    }

    fn read_exact_at(file: &std::fs::File, off: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        read_exact_at_buf(file, off, &mut buf)?;
        Some(buf)
    }

    fn read_range_from_head_or_file(
        file: &std::fs::File,
        head: &[u8],
        off: usize,
        len: usize,
    ) -> Option<Vec<u8>> {
        let end = off.checked_add(len)?;
        if end <= head.len() {
            return Some(head[off..end].to_vec());
        }
        if off < head.len() {
            let mut buf = vec![0u8; len];
            let prefix = head.len() - off;
            buf[..prefix].copy_from_slice(&head[off..head.len()]);
            read_exact_at_buf(file, head.len() as u64, &mut buf[prefix..])?;
            return Some(buf);
        }
        read_exact_at(file, off as u64, len)
    }

    /// Adaptive head-buffer cap for `Elf64File::open_with_interp` (stack-backed
    /// up to 16 KiB, zero heap allocation), tuned against Linux `mincore` on
    /// cold/evicted DSOs so zero extra 4 KiB pages are ever faulted:
    /// - `Full` (`sqlite3_native.so`): 8 KiB (ehdr + phdrs + `.gnu.hash`..`.dynstr` <= 7.6 KiB)
    /// - `Lookup` small (`<= 512 KiB`, e.g. `libyaml`): 12 KiB (covers `.gnu.hash`..`.dynstr` AND `yaml_get_version_string` at ~10.1 KiB in 1 `pread64`, avoiding sequential readahead and saving 4 evicted pages)
    /// - `Lookup` large (`> 512 KiB`, e.g. `libruby.so`): 16 KiB (covers ehdr + phdrs + `.gnu.hash` `[0x298..0x37b8]` on pages 0–3 in 1 `pread64` with 0 wasted pages; `.dynsym` and `.dynstr` are then read with page-tight sparse coalescing instead of faulting 8 unreferenced pages in `16..64 KiB`)
    /// - `None` tiny (`<= 16 KiB`, e.g. `libdl.so.2`, `libpthread.so.0`): full file (1 `pread64`, 0 extra resident pages)
    /// - `None` small/medium (`<= 256 KiB`, e.g. `psych.so`, `libz.so.1.3`, `encdb`, `transdb`, `libcrypt`, `libgcc_s`): 4 KiB (single page, paired with `POSIX_FADV_RANDOM`)
    /// - `None` large (`> 256 KiB`, e.g. `libc`, `libm`, `libgmp`): 1 KiB (covers ehdr + up to 17 phdrs; `.dynstr`/`PT_DYNAMIC` are 32 KiB–2.1 MiB away)
    const ELF_HEAD_BUF_MAX: usize = 16_384;
    const ELF_HEAD_LOOKUP_LARGE_CAP: usize = 16_384;
    const SQLITE_WITNESS_MAX_SLICE: usize = SQLITE_TRACKED_WITNESS_MAX_SLICE;
    const SQLITE_WITNESS_VERIFY_BUF: usize = SQLITE_TRACKED_WITNESS_VERIFY_BUF;
    const SPARSE_DYNSYM_COALESCE_BUF: usize = 8_192;
    const SPARSE_DYNSTR_COALESCE_BUF: usize = 8_192;

    pub(super) fn elf_head_cap(file_len: usize, mode: DynsymMode) -> usize {
        match mode {
            DynsymMode::Full => 8_192,
            DynsymMode::Lookup => {
                if file_len <= 512 * 1024 {
                    12_288
                } else {
                    ELF_HEAD_LOOKUP_LARGE_CAP
                }
            }
            DynsymMode::None => {
                if file_len <= 16_384 {
                    // glibc 2.34+ stub DSOs (`libdl.so.2`, `libpthread.so.0` at
                    // ~14.07 KiB) place ehdr + phdrs + `.dynstr` within page 0
                    // (<= 2.3 KiB) and `PT_DYNAMIC` (~544 B) in page 2.
                    file_len.min(3_072)
                } else if file_len <= 256 * 1024 {
                    // Cap small/medium `DynsymMode::None` DSOs (`encdb.so`,
                    // `transdb.so`, `psych.so`, `libz`, `libcrypt`, `libgcc_s`)
                    // to a single 4 KiB page. Paired with `POSIX_FADV_RANDOM`,
                    // this avoids 8-page kernel readahead bursts on `encdb.so`
                    // / `transdb.so` (12 -> 2 pages each) and trims 4 KiB of
                    // unused page-1 reads per DSO.
                    4_096
                } else {
                    1_024
                }
            }
        }
    }

    struct WitnessRecorder {
        eligible: bool,
        slices: Vec<(u64, Vec<u8>)>,
    }

    impl WitnessRecorder {
        fn new() -> Self {
            Self {
                eligible: true,
                slices: Vec::with_capacity(6),
            }
        }

        fn record(&mut self, off: u64, bytes: &[u8]) {
            if !self.eligible {
                return;
            }
            if bytes.len() > SQLITE_WITNESS_MAX_SLICE || self.slices.len() >= 12 {
                self.eligible = false;
                self.slices.clear();
                return;
            }
            self.slices.push((off, bytes.to_vec()));
        }

        fn disqualify(&mut self) {
            self.eligible = false;
            self.slices.clear();
        }
    }

    impl Elf64File {
        #[cfg(test)]
        pub(super) fn open(path: &Path, mode: DynsymMode) -> Option<Self> {
            Self::open_with_interp(path, mode, true)
        }

        pub(super) fn open_with_edges(
            path: &Path,
            expected_stat: &StatFingerprint,
            mode: DynsymMode,
            read_interp: bool,
        ) -> Option<Self> {
            if let Some((file, edges)) =
                lookup_ruby_native_exec_edges(&path.to_string_lossy(), expected_stat)
                && let Ok(file_len) = usize::try_from(expected_stat.size)
                && file_len >= 64
                && edges.head.len() >= 64
                && (mode == DynsymMode::None
                    || edges.head.len() >= file_len.min(elf_head_cap(file_len, mode)))
            {
                let head_slice = edges.head.clone();
                if let Some((elf, _)) = Self::from_open_file_inner(
                    file,
                    expected_stat.clone(),
                    file_len,
                    &head_slice,
                    Some(edges),
                    mode,
                    read_interp,
                    None,
                    None,
                ) {
                    return Some(elf);
                }
            }
            Self::open_with_interp(path, mode, read_interp)
        }

        pub(super) fn open_with_interp(
            path: &Path,
            mode: DynsymMode,
            read_interp: bool,
        ) -> Option<Self> {
            Self::open_with_interp_and_prefetch(path, mode, read_interp, None, None)
                .map(|(elf, _)| elf)
        }

        pub(super) fn open_with_interp_head_cap(
            path: &Path,
            mode: DynsymMode,
            read_interp: bool,
            head_cap: usize,
        ) -> Option<Self> {
            Self::open_with_interp_and_prefetch(path, mode, read_interp, None, Some(head_cap))
                .map(|(elf, _)| elf)
        }

        /// Open a `DynsymMode::Lookup` DSO and resolve up to 4 dynamic symbols
        /// during initialization, using split tight `.dynsym` + page-tight
        /// `.dynstr` coalescing (e.g. `libruby.so.3.4.9`: `98.21 -> 58.28 KiB`
        /// `pread64`, `28 -> 20` evicted `mincore` pages).
        pub(super) fn open_lookup_with_4_syms(
            path: &Path,
            read_interp: bool,
            targets: [&str; 4],
        ) -> Option<(Self, [Option<Elf64Sym>; 4])> {
            let (elf, prefetched) = Self::open_with_interp_and_prefetch(
                path,
                DynsymMode::Lookup,
                read_interp,
                Some(targets),
                None,
            )?;
            let syms = match prefetched {
                Some(s) => s,
                None => elf.find_dynsyms_4(targets),
            };
            Some((elf, syms))
        }

        fn open_with_interp_and_prefetch(
            path: &Path,
            mode: DynsymMode,
            read_interp: bool,
            prefetch_syms: Option<[&str; 4]>,
            head_cap_override: Option<usize>,
        ) -> Option<(Self, Option<[Option<Elf64Sym>; 4]>)> {
            let file = std::fs::File::open(path).ok()?;
            let meta = file.metadata().ok()?;
            let stat = stat_fingerprint_from_meta_unix(&meta);
            let file_len = usize::try_from(meta.len()).ok()?;
            if file_len < 64 {
                return None;
            }
            advise_elf_random(&file, file_len);
            let cap = head_cap_override
                .unwrap_or_else(|| elf_head_cap(file_len, mode))
                .min(ELF_HEAD_BUF_MAX);
            let head_len = file_len.min(cap);
            let file = Arc::new(file);
            // Size the stack buffer to the actual read tier so 1 KiB / 3 KiB /
            // 8 KiB DSO opens never zero-fill a 16 KiB stack array.
            if head_len <= 1_024 {
                let mut head_buf = [0u8; 1_024];
                read_exact_at_buf(&file, 0, &mut head_buf[..head_len])?;
                Self::from_open_file_inner(
                    file,
                    stat,
                    file_len,
                    &head_buf[..head_len],
                    None,
                    mode,
                    read_interp,
                    None,
                    prefetch_syms,
                )
            } else if head_len <= 4_096 {
                let mut head_buf = [0u8; 4_096];
                read_exact_at_buf(&file, 0, &mut head_buf[..head_len])?;
                Self::from_open_file_inner(
                    file,
                    stat,
                    file_len,
                    &head_buf[..head_len],
                    None,
                    mode,
                    read_interp,
                    None,
                    prefetch_syms,
                )
            } else if head_len <= 8_192 {
                let mut head_buf = [0u8; 8_192];
                read_exact_at_buf(&file, 0, &mut head_buf[..head_len])?;
                Self::from_open_file_inner(
                    file,
                    stat,
                    file_len,
                    &head_buf[..head_len],
                    None,
                    mode,
                    read_interp,
                    None,
                    prefetch_syms,
                )
            } else {
                let mut head_buf = [0u8; ELF_HEAD_BUF_MAX];
                let slice_len = head_len.min(ELF_HEAD_BUF_MAX);
                read_exact_at_buf(&file, 0, &mut head_buf[..slice_len])?;
                Self::from_open_file_inner(
                    file,
                    stat,
                    file_len,
                    &head_buf[..slice_len],
                    None,
                    mode,
                    read_interp,
                    None,
                    prefetch_syms,
                )
            }
        }

        fn from_open_file(
            file: std::fs::File,
            stat: StatFingerprint,
            file_len: usize,
            head: &[u8],
            mode: DynsymMode,
            read_interp: bool,
            witness: Option<&mut WitnessRecorder>,
        ) -> Option<Self> {
            Self::from_open_file_inner(
                Arc::new(file),
                stat,
                file_len,
                head,
                None,
                mode,
                read_interp,
                witness,
                None,
            )
            .map(|(elf, _)| elf)
        }

        #[allow(clippy::too_many_arguments)]
        fn from_open_file_inner(
            file: Arc<std::fs::File>,
            stat: StatFingerprint,
            file_len: usize,
            head: &[u8],
            edges: Option<Arc<RubyElfFileEdges>>,
            mode: DynsymMode,
            read_interp: bool,
            mut witness: Option<&mut WitnessRecorder>,
            prefetch_syms: Option<[&str; 4]>,
        ) -> Option<(Self, Option<[Option<Elf64Sym>; 4]>)> {
            let head_len = head.len();
            if file_len < 64 || head_len < 64 {
                return None;
            }
            let ehdr = &head[..64];
            if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
                return None;
            }
            if read_u16_le(ehdr, 18)? != 62 {
                return None;
            }
            let e_phoff = usize::try_from(read_u64_le(ehdr, 32)?).ok()?;
            let e_shoff = usize::try_from(read_u64_le(ehdr, 40)?).ok()?;
            let e_phentsize = usize::from(read_u16_le(ehdr, 54)?);
            let e_phnum = usize::from(read_u16_le(ehdr, 56)?);
            let e_shentsize = usize::from(read_u16_le(ehdr, 58)?);
            let e_shnum = usize::from(read_u16_le(ehdr, 60)?);
            if e_phentsize < 56 || e_phnum == 0 || e_phnum > 512 {
                return None;
            }
            let ph_bytes_len = e_phnum.checked_mul(e_phentsize)?;
            let ph_end = e_phoff.checked_add(ph_bytes_len)?;
            if ph_end > file_len {
                return None;
            }
            let phdrs_owned;
            let phdrs: &[u8] = if ph_end <= head_len {
                &head[e_phoff..ph_end]
            } else {
                if let Some(w) = witness.as_deref_mut() {
                    w.disqualify();
                }
                phdrs_owned = read_exact_at(&file, e_phoff as u64, ph_bytes_len)?;
                &phdrs_owned
            };

            let mut loads = Vec::with_capacity(4);
            let mut interp = None;
            let mut dyn_seg: Option<(usize, usize)> = None;
            for i in 0..e_phnum {
                let off = i * e_phentsize;
                let p_type = read_u32_le(phdrs, off)?;
                let p_offset = read_u64_le(phdrs, off + 8)?;
                let p_vaddr = read_u64_le(phdrs, off + 16)?;
                let p_filesz = read_u64_le(phdrs, off + 32)?;
                match p_type {
                    PT_LOAD => loads.push(LoadSeg {
                        vaddr: p_vaddr,
                        offset: p_offset,
                        filesz: p_filesz,
                    }),
                    PT_INTERP if read_interp => {
                        let ioff = usize::try_from(p_offset).ok()?;
                        let ilen = usize::try_from(p_filesz).ok()?.min(512);
                        let iend = ioff.checked_add(ilen)?;
                        if ilen > 0 && iend <= file_len {
                            if iend <= head_len {
                                interp = read_cstr(&head[ioff..iend], 0, ilen).map(str::to_owned);
                            } else {
                                let mut ibuf = [0u8; 512];
                                read_exact_at_buf(&file, ioff as u64, &mut ibuf[..ilen])?;
                                if let Some(w) = witness.as_deref_mut() {
                                    w.record(ioff as u64, &ibuf[..ilen]);
                                }
                                interp = read_cstr(&ibuf[..ilen], 0, ilen).map(str::to_owned);
                            }
                        }
                    }
                    PT_DYNAMIC => {
                        let doff = usize::try_from(p_offset).ok()?;
                        let dlen = usize::try_from(p_filesz).ok()?;
                        dyn_seg = Some((doff, dlen));
                    }
                    _ => {}
                }
            }

            let head_cache = if mode == DynsymMode::Lookup
                && edges.is_none()
                && file_len <= 512 * 1024
                && head_len <= ELF_HEAD_BUF_MAX
            {
                head.to_vec()
            } else {
                Vec::new()
            };

            let mut elf = Elf64File {
                file,
                file_len,
                stat,
                edges,
                head_cache,
                loads,
                interp,
                soname: None,
                needed: Vec::new(),
                rpaths: Vec::new(),
                runpaths: Vec::new(),
                gnu_hash: None,
                dynsym: Vec::new(),
                dynsym_entsize: 0,
                dynstr: Vec::new(),
            };
            let mut prefetched_syms: Option<[Option<Elf64Sym>; 4]> = None;

            let mut dynstr_buf: Option<(usize, usize, Vec<u8>)> = None;
            let mut dynsym_loaded = false;
            if let Some((doff, dlen)) = dyn_seg {
                let capped = dlen.min(file_len.saturating_sub(doff));
                if capped > 256 * 1024 {
                    return None;
                }
                let mut dbuf_stack = [0u8; 1024];
                let dbuf_owned;
                let dbuf: &[u8] = if doff.checked_add(capped)? <= head_len {
                    &head[doff..doff + capped]
                } else if let Some(slice) = elf.edges.as_ref().and_then(|e| e.slice(doff, capped)) {
                    slice
                } else if capped <= dbuf_stack.len() {
                    read_exact_at_buf(&elf.file, doff as u64, &mut dbuf_stack[..capped])?;
                    if let Some(w) = witness.as_deref_mut() {
                        w.record(doff as u64, &dbuf_stack[..capped]);
                    }
                    &dbuf_stack[..capped]
                } else {
                    dbuf_owned = read_exact_at(&elf.file, doff as u64, capped)?;
                    if let Some(w) = witness.as_deref_mut() {
                        w.record(doff as u64, &dbuf_owned);
                    }
                    &dbuf_owned
                };
                let mut strtab_vaddr: Option<u64> = None;
                let mut strtab_sz: Option<usize> = None;
                let mut symtab_vaddr: Option<u64> = None;
                let mut syment: Option<usize> = None;
                let mut gnu_hash_vaddr: Option<u64> = None;
                let mut soname_off: Option<usize> = None;
                let mut needed_offs = Vec::new();
                let mut rpath_offs = Vec::new();
                let mut runpath_offs = Vec::new();
                let mut cur = 0usize;
                while cur + 16 <= dbuf.len() {
                    let tag = read_u64_le(dbuf, cur)?;
                    let val = read_u64_le(dbuf, cur + 8)?;
                    cur += 16;
                    match tag {
                        DT_NULL => break,
                        DT_STRTAB => strtab_vaddr = Some(val),
                        DT_STRSZ => strtab_sz = usize::try_from(val).ok(),
                        DT_SYMTAB => symtab_vaddr = Some(val),
                        DT_SYMENT => syment = usize::try_from(val).ok(),
                        DT_GNU_HASH => gnu_hash_vaddr = Some(val),
                        DT_SONAME => soname_off = Some(usize::try_from(val).ok()?),
                        DT_NEEDED => needed_offs.push(usize::try_from(val).ok()?),
                        DT_RPATH => rpath_offs.push(usize::try_from(val).ok()?),
                        DT_RUNPATH => runpath_offs.push(usize::try_from(val).ok()?),
                        _ => {}
                    }
                }
                let any_str = soname_off.is_some()
                    || !needed_offs.is_empty()
                    || !rpath_offs.is_empty()
                    || !runpath_offs.is_empty();

                let populate_dyn_strings =
                    |elf: &mut Elf64File, sbuf: &[u8], base_off: usize| -> Option<()> {
                        if let Some(so) = soname_off {
                            let rel = so.checked_sub(base_off)?;
                            elf.soname = Some(read_cstr(sbuf, rel, 512)?.to_owned());
                        }
                        for &no in &needed_offs {
                            let rel = no.checked_sub(base_off)?;
                            elf.needed.push(read_cstr(sbuf, rel, 512)?.to_owned());
                        }
                        for &ro in &rpath_offs {
                            let rel = ro.checked_sub(base_off)?;
                            let s = read_cstr(sbuf, rel, 4096)?;
                            for part in s.split(':').filter(|p| !p.is_empty()) {
                                elf.rpaths.push(part.to_owned());
                            }
                        }
                        for &ro in &runpath_offs {
                            let rel = ro.checked_sub(base_off)?;
                            let s = read_cstr(sbuf, rel, 4096)?;
                            for part in s.split(':').filter(|p| !p.is_empty()) {
                                elf.runpaths.push(part.to_owned());
                            }
                        }
                        Some(())
                    };

                let read_tight_dyn_strings = |elf: &mut Elf64File, soff: usize| -> Option<()> {
                    let min_off = soname_off
                        .into_iter()
                        .chain(needed_offs.iter().copied())
                        .chain(rpath_offs.iter().copied())
                        .chain(runpath_offs.iter().copied())
                        .min()
                        .unwrap_or(0);
                    let max_off = soname_off
                        .into_iter()
                        .chain(needed_offs.iter().copied())
                        .chain(rpath_offs.iter().copied())
                        .chain(runpath_offs.iter().copied())
                        .max()
                        .unwrap_or(0);
                    let tail_pad = if rpath_offs.is_empty() && runpath_offs.is_empty() {
                        512
                    } else {
                        4096
                    };
                    let max_bound = match strtab_sz {
                        Some(sz) if sz > max_off => sz,
                        _ => max_off.checked_add(tail_pad)?,
                    };
                    let win_end_rel = max_off.checked_add(tail_pad)?.min(max_bound);
                    let win_start = soff.checked_add(min_off)?;
                    let win_len = win_end_rel
                        .checked_sub(min_off)?
                        .min(file_len.saturating_sub(win_start));
                    if win_len > 4 * 1024 * 1024 {
                        return None;
                    }
                    let mut sbuf_stack = [0u8; 1024];
                    let sbuf_owned;
                    let sbuf: &[u8] = if win_start.checked_add(win_len)? <= head_len {
                        &head[win_start..win_start + win_len]
                    } else if win_start >= head_len && win_len <= sbuf_stack.len() {
                        read_exact_at_buf(&elf.file, win_start as u64, &mut sbuf_stack[..win_len])?;
                        &sbuf_stack[..win_len]
                    } else {
                        sbuf_owned =
                            read_range_from_head_or_file(&elf.file, head, win_start, win_len)?;
                        &sbuf_owned
                    };
                    populate_dyn_strings(elf, sbuf, min_off)
                };

                // Fast path for `DynsymMode::Lookup` and `DynsymMode::Full`:
                // - For large `DynsymMode::Lookup` DSOs (`> 16 KiB` span, e.g.
                //   `libruby.so` at `104 KiB`), read only `.gnu.hash` + a tight
                //   `DT_*` `.dynstr` window upfront and read only the candidate
                //   24-byte `.dynsym` entries and symbol names on demand.
                // - For small DSOs (`<= 16 KiB`, e.g. `libyaml`) and
                //   `DynsymMode::Full` (`sqlite3_native.so`), load contiguous
                //   `.gnu.hash` + `.dynsym` + `.dynstr` in at most 1 `pread`.
                if matches!(mode, DynsymMode::Lookup | DynsymMode::Full)
                    && let (Some(gh_v), Some(sym_v), Some(ent_sz), Some(str_v), Some(str_sz)) = (
                        gnu_hash_vaddr,
                        symtab_vaddr,
                        syment,
                        strtab_vaddr,
                        strtab_sz,
                    )
                    && ent_sz >= 24
                    && str_sz > 0
                    && str_sz <= 4 * 1024 * 1024
                    && let (Some(gh_off), Some(sym_off), Some(str_off)) = (
                        elf.vaddr_to_offset(gh_v, 16),
                        elf.vaddr_to_offset(sym_v, ent_sz),
                        elf.vaddr_to_offset(str_v, str_sz),
                    )
                    && gh_off < sym_off
                    && sym_off < str_off
                    && let Some(span_end) = str_off.checked_add(str_sz)
                    && span_end <= file_len
                    && span_end - gh_off <= 4 * 1024 * 1024
                {
                    let gh_len = sym_off - gh_off;
                    if mode == DynsymMode::Lookup
                        && span_end - gh_off > SPARSE_GNU_HASH_SPAN_THRESHOLD
                    {
                        if let Some(gh_bytes) =
                            read_range_from_head_or_file(&elf.file, head, gh_off, gh_len)
                            && let (Some(nb), Some(symoff), Some(bsz)) = (
                                read_u32_le(&gh_bytes, 0).map(|v| v as usize),
                                read_u32_le(&gh_bytes, 4).map(|v| v as usize),
                                read_u32_le(&gh_bytes, 8).map(|v| v as usize),
                            )
                            && nb > 0
                            && nb <= 262_144
                            && bsz > 0
                            && bsz <= 262_144
                            && let Some(buckets_off) = 16usize.checked_add(bsz.checked_mul(8)?)
                            && let Some(chains_off) = buckets_off.checked_add(nb.checked_mul(4)?)
                            && chains_off <= gh_len
                        {
                            let mut coalesced_done = false;
                            if let Some(targets) = prefetch_syms {
                                let raw_cands = collect_gnu_hash_raw_cands_4(
                                    &gh_bytes,
                                    nb,
                                    symoff,
                                    buckets_off,
                                    chains_off,
                                    sym_off,
                                    str_off,
                                    ent_sz,
                                    targets,
                                );
                                // Page-tight `.dynsym` + `.dynstr` coalescing (paired with
                                // `POSIX_FADV_RANDOM` so sparse `pread64` seeks never trigger
                                // Linux context readahead):
                                // 1) Group sorted `.dynsym` candidates that share the same
                                //    4 KiB page into a stack-buffered `pread64` (<= 4 KiB),
                                //    avoiding unreferenced intermediate pages (e.g. on
                                //    `libruby.so.3.4.9`, four 24 B entries across pages
                                //    5, 8, 9, 15 read 96 B instead of 39,048 B across 11 pages).
                                // 2) Coalesce the exact needed `.dynstr` symbol names and
                                //    tight `DT_*` string window within same/adjacent 4 KiB
                                //    pages (`page_gap <= 1`, stack buffer <= 8 KiB).
                                if let Some(last_cand) = raw_cands.last()
                                    && let Some(dynsym_end) =
                                        last_cand.sym_file_off.checked_add(ent_sz)
                                    && dynsym_end <= str_off
                                {
                                    struct ParsedSymCand {
                                        slot: usize,
                                        order: usize,
                                        st_name: usize,
                                        need_len: usize,
                                        sym: Elf64Sym,
                                    }

                                    let mut parsed_cands: Vec<ParsedSymCand> =
                                        Vec::with_capacity(raw_cands.len());
                                    let mut dynstr_ranges: Vec<(usize, usize)> =
                                        Vec::with_capacity(raw_cands.len() + 1);
                                    let mut dynsym_stack = [0u8; SPARSE_DYNSYM_COALESCE_BUF];

                                    let mut dynsym_groups: Vec<(usize, usize, usize, usize)> =
                                        Vec::with_capacity(raw_cands.len());
                                    let mut c_idx = 0usize;
                                    while c_idx < raw_cands.len() {
                                        let group_start = raw_cands[c_idx].sym_file_off;
                                        let mut group_end = group_start.checked_add(24)?;
                                        let mut c_next = c_idx + 1;
                                        while c_next < raw_cands.len() {
                                            let ns = raw_cands[c_next].sym_file_off;
                                            let ne = ns.checked_add(24)?;
                                            let merged_end = group_end.max(ne);
                                            let cur_end_page = (group_end - 1) >> 12;
                                            let next_start_page = ns >> 12;
                                            if ns >= group_start
                                                && merged_end > group_start
                                                && next_start_page.saturating_sub(cur_end_page) <= 1
                                                && merged_end - group_start
                                                    <= SPARSE_DYNSYM_COALESCE_BUF
                                            {
                                                group_end = merged_end;
                                                c_next += 1;
                                            } else {
                                                break;
                                            }
                                        }
                                        dynsym_groups.push((group_start, group_end, c_idx, c_next));
                                        c_idx = c_next;
                                    }

                                    // Pipeline non-head evicted `.dynsym` groups with exact-range
                                    // `POSIX_FADV_WILLNEED` so Linux issues async bio reads for
                                    // groups 1.. while group 0 faults, with 0 extra resident pages.
                                    #[cfg(target_os = "linux")]
                                    if dynsym_groups.len() >= 2 {
                                        use std::os::unix::io::AsRawFd as _;
                                        let fd = elf.file.as_raw_fd();
                                        let mut seen_non_head = false;
                                        for &(gs, ge, _, _) in &dynsym_groups {
                                            if ge <= head_len {
                                                continue;
                                            }
                                            if seen_non_head {
                                                let len = ge - gs;
                                                unsafe {
                                                    libc::posix_fadvise(
                                                        fd,
                                                        gs as libc::off_t,
                                                        len as libc::off_t,
                                                        libc::POSIX_FADV_WILLNEED,
                                                    );
                                                }
                                            } else {
                                                seen_non_head = true;
                                            }
                                        }
                                    }

                                    for (group_start, group_end, c_idx, c_next) in dynsym_groups {
                                        let group_len = group_end - group_start;
                                        let group_owned;
                                        let group_slice: &[u8] = if group_end <= head_len {
                                            &head[group_start..group_end]
                                        } else if group_start >= head_len
                                            && group_len <= dynsym_stack.len()
                                        {
                                            read_exact_at_buf(
                                                &elf.file,
                                                group_start as u64,
                                                &mut dynsym_stack[..group_len],
                                            )?;
                                            &dynsym_stack[..group_len]
                                        } else {
                                            group_owned = read_range_from_head_or_file(
                                                &elf.file,
                                                head,
                                                group_start,
                                                group_len,
                                            )?;
                                            &group_owned
                                        };

                                        for rc in &raw_cands[c_idx..c_next] {
                                            let rel = rc.sym_file_off - group_start;
                                            let Some(sym_buf) = group_slice.get(rel..rel + 24)
                                            else {
                                                continue;
                                            };
                                            if let (
                                                Some(st_name),
                                                Some(st_shndx),
                                                Some(st_value),
                                                Some(st_size),
                                            ) = (
                                                read_u32_le(sym_buf, 0)
                                                    .and_then(|v| usize::try_from(v).ok()),
                                                read_u16_le(sym_buf, 6),
                                                read_u64_le(sym_buf, 8),
                                                read_u64_le(sym_buf, 16),
                                            ) {
                                                let st_info = sym_buf[4];
                                                let bind = st_info >> 4;
                                                if st_shndx != 0
                                                    && (bind == STB_GLOBAL || bind == STB_WEAK)
                                                    && let Some(name_end_rel) =
                                                        st_name.checked_add(rc.need_len)
                                                    && name_end_rel <= str_sz
                                                    && let (Some(f_start), Some(f_end)) = (
                                                        str_off.checked_add(st_name),
                                                        str_off.checked_add(name_end_rel),
                                                    )
                                                {
                                                    parsed_cands.push(ParsedSymCand {
                                                        slot: rc.slot,
                                                        order: rc.order,
                                                        st_name,
                                                        need_len: rc.need_len,
                                                        sym: Elf64Sym {
                                                            st_value,
                                                            st_size,
                                                            st_info,
                                                        },
                                                    });
                                                    dynstr_ranges.push((f_start, f_end));
                                                }
                                            }
                                        }
                                    }

                                    let dt_win = if any_str {
                                        let min_off = soname_off
                                            .into_iter()
                                            .chain(needed_offs.iter().copied())
                                            .chain(rpath_offs.iter().copied())
                                            .chain(runpath_offs.iter().copied())
                                            .min()
                                            .unwrap_or(0);
                                        let max_off = soname_off
                                            .into_iter()
                                            .chain(needed_offs.iter().copied())
                                            .chain(rpath_offs.iter().copied())
                                            .chain(runpath_offs.iter().copied())
                                            .max()
                                            .unwrap_or(0);
                                        let tail_pad =
                                            if rpath_offs.is_empty() && runpath_offs.is_empty() {
                                                512
                                            } else {
                                                4096
                                            };
                                        let max_bound = if str_sz > max_off {
                                            str_sz
                                        } else {
                                            max_off.checked_add(tail_pad)?
                                        };
                                        let win_end_rel =
                                            max_off.checked_add(tail_pad)?.min(max_bound);
                                        let f_start = str_off.checked_add(min_off)?;
                                        let f_len = win_end_rel
                                            .checked_sub(min_off)?
                                            .min(file_len.saturating_sub(f_start));
                                        if f_len > 4 * 1024 * 1024 {
                                            return None;
                                        }
                                        let f_end = f_start.checked_add(f_len)?;
                                        if f_len > 0 {
                                            dynstr_ranges.push((f_start, f_end));
                                        }
                                        Some((min_off, f_start, f_end))
                                    } else {
                                        None
                                    };

                                    dynstr_ranges.sort_unstable();
                                    let mut out: [Option<Elf64Sym>; 4] = [None, None, None, None];
                                    let mut best_order = [usize::MAX; 4];
                                    let mut dt_populated = dt_win.is_none();
                                    let mut dynstr_stack = [0u8; SPARSE_DYNSTR_COALESCE_BUF];

                                    // Coalesce `.dynstr` ranges across consecutive resident
                                    // pages freely (0 extra pages) and allow at most 1 bridged
                                    // intermediate page per batch within `SPARSE_DYNSTR_COALESCE_BUF`.
                                    let mut r_idx = 0usize;
                                    while r_idx < dynstr_ranges.len() {
                                        let batch_start = dynstr_ranges[r_idx].0;
                                        let mut batch_end = dynstr_ranges[r_idx].1;
                                        let mut bridged_gap_pages = 0usize;
                                        let mut r_next = r_idx + 1;
                                        while r_next < dynstr_ranges.len() {
                                            let (ns, ne) = dynstr_ranges[r_next];
                                            let merged_end = batch_end.max(ne);
                                            let cur_end_page = (batch_end - 1) >> 12;
                                            let next_start_page = ns >> 12;
                                            let gap_pages = next_start_page
                                                .saturating_sub(cur_end_page)
                                                .saturating_sub(1);
                                            if ns >= batch_start
                                                && merged_end > batch_start
                                                && bridged_gap_pages + gap_pages <= 1
                                                && merged_end - batch_start
                                                    <= SPARSE_DYNSTR_COALESCE_BUF
                                            {
                                                bridged_gap_pages += gap_pages;
                                                batch_end = merged_end;
                                                r_next += 1;
                                            } else {
                                                break;
                                            }
                                        }
                                        let batch_len = batch_end - batch_start;
                                        let batch_owned;
                                        let batch_slice: &[u8] = if batch_end <= head_len {
                                            &head[batch_start..batch_end]
                                        } else if batch_start >= head_len
                                            && batch_len <= dynstr_stack.len()
                                        {
                                            read_exact_at_buf(
                                                &elf.file,
                                                batch_start as u64,
                                                &mut dynstr_stack[..batch_len],
                                            )?;
                                            &dynstr_stack[..batch_len]
                                        } else {
                                            batch_owned = read_range_from_head_or_file(
                                                &elf.file,
                                                head,
                                                batch_start,
                                                batch_len,
                                            )?;
                                            &batch_owned
                                        };

                                        if !dt_populated
                                            && let Some((dt_min_off, dt_f_start, dt_f_end)) = dt_win
                                            && dt_f_start >= batch_start
                                            && dt_f_end <= batch_end
                                        {
                                            let rel_s = dt_f_start - batch_start;
                                            let rel_e = dt_f_end - batch_start;
                                            populate_dyn_strings(
                                                &mut elf,
                                                &batch_slice[rel_s..rel_e],
                                                dt_min_off,
                                            )?;
                                            dt_populated = true;
                                        }

                                        for pc in &parsed_cands {
                                            let f_start = str_off + pc.st_name;
                                            let f_end = f_start + pc.need_len;
                                            if f_start >= batch_start && f_end <= batch_end {
                                                let rel = f_start - batch_start;
                                                let target = targets[pc.slot];
                                                if &batch_slice[rel..rel + target.len()]
                                                    == target.as_bytes()
                                                    && batch_slice[rel + target.len()] == 0
                                                    && pc.order < best_order[pc.slot]
                                                {
                                                    best_order[pc.slot] = pc.order;
                                                    out[pc.slot] = Some(pc.sym);
                                                }
                                            }
                                        }

                                        r_idx = r_next;
                                    }

                                    if !dt_populated {
                                        read_tight_dyn_strings(&mut elf, str_off)?;
                                    }
                                    prefetched_syms = Some(out);
                                    coalesced_done = true;
                                }
                            }
                            if !coalesced_done && any_str {
                                read_tight_dyn_strings(&mut elf, str_off)?;
                            }
                            elf.gnu_hash = Some(GnuHashTable {
                                storage: GnuHashStorage::Sparse {
                                    gh_bytes,
                                    sym_off,
                                    sym_end_off: str_off,
                                    str_off,
                                    str_sz,
                                },
                                nbuckets: nb,
                                symoffset: symoff,
                                buckets_off,
                                chains_off,
                            });
                            elf.dynsym_entsize = ent_sz;
                            dynsym_loaded = true;
                        }
                    } else if let Some(blob) =
                        read_range_from_head_or_file(&elf.file, head, gh_off, span_end - gh_off)
                    {
                        if span_end > head_len
                            && let Some(w) = witness.as_deref_mut()
                        {
                            w.disqualify();
                        }
                        let sym_rel = gh_len;
                        let str_rel = str_off - gh_off;
                        if let (Some(nb), Some(symoff), Some(bsz)) = (
                            read_u32_le(&blob, 0).map(|v| v as usize),
                            read_u32_le(&blob, 4).map(|v| v as usize),
                            read_u32_le(&blob, 8).map(|v| v as usize),
                        ) && nb > 0
                            && nb <= 262_144
                            && bsz > 0
                            && bsz <= 262_144
                            && let Some(buckets_off) = 16usize.checked_add(bsz.checked_mul(8)?)
                            && let Some(chains_off) = buckets_off.checked_add(nb.checked_mul(4)?)
                            && chains_off <= gh_len
                        {
                            let dynsym_count = if mode == DynsymMode::Full {
                                gnu_hash_dynsym_count(
                                    &blob[..gh_len],
                                    nb,
                                    symoff,
                                    buckets_off,
                                    chains_off,
                                )
                                .filter(|&count| {
                                    count
                                        .checked_mul(ent_sz)
                                        .is_some_and(|bytes| bytes <= str_rel - sym_rel)
                                })
                            } else {
                                None
                            };
                            if mode == DynsymMode::Lookup || dynsym_count.is_some() {
                                if any_str {
                                    populate_dyn_strings(&mut elf, &blob[str_rel..], 0)?;
                                }
                                elf.gnu_hash = Some(GnuHashTable {
                                    storage: GnuHashStorage::Contiguous {
                                        blob,
                                        gh_len,
                                        sym_start: sym_rel,
                                        sym_end: str_rel,
                                        str_start: str_rel,
                                        dynsym_count,
                                    },
                                    nbuckets: nb,
                                    symoffset: symoff,
                                    buckets_off,
                                    chains_off,
                                });
                                elf.dynsym_entsize = ent_sz;
                                dynsym_loaded = true;
                            }
                        }
                    }
                }

                if !dynsym_loaded {
                    if let Some(w) = witness.as_deref_mut() {
                        w.disqualify();
                    }
                    if let Some(sv) = strtab_vaddr {
                        if any_str {
                            let soff = elf.vaddr_to_offset(sv, 1)?;
                            if mode == DynsymMode::None {
                                // Only read the tight window covering the referenced
                                // DT_SONAME / DT_NEEDED / DT_RPATH / DT_RUNPATH strings
                                // (cuts libc.so.6 / libgmp / libm `.dynstr` reads 10-100x).
                                read_tight_dyn_strings(&mut elf, soff)?;
                            } else {
                                let max_off = soname_off
                                    .into_iter()
                                    .chain(needed_offs.iter().copied())
                                    .chain(rpath_offs.iter().copied())
                                    .chain(runpath_offs.iter().copied())
                                    .max()
                                    .unwrap_or(0);
                                let want = match strtab_sz {
                                    Some(sz) if sz > max_off => sz,
                                    _ => max_off.checked_add(4096)?,
                                }
                                .min(file_len.saturating_sub(soff));
                                if want > 4 * 1024 * 1024 {
                                    return None;
                                }
                                let sbuf =
                                    read_range_from_head_or_file(&elf.file, head, soff, want)?;
                                populate_dyn_strings(&mut elf, &sbuf, 0)?;
                                dynstr_buf = Some((soff, want, sbuf));
                            }
                        }
                    } else if any_str {
                        return None;
                    }
                }
            }

            if mode != DynsymMode::None && !dynsym_loaded {
                if let Some(w) = witness {
                    w.disqualify();
                }
                if e_shentsize < 64 || e_shnum == 0 || e_shnum > 4096 {
                    return None;
                }
                let sh_bytes_len = e_shnum.checked_mul(e_shentsize)?;
                if e_shoff.checked_add(sh_bytes_len)? > file_len || sh_bytes_len > 512 * 1024 {
                    return None;
                }
                let shdrs = read_range_from_head_or_file(&elf.file, head, e_shoff, sh_bytes_len)?;
                for i in 0..e_shnum {
                    let off = i * e_shentsize;
                    if read_u32_le(&shdrs, off + 4)? != SHT_DYNSYM {
                        continue;
                    }
                    let sh_offset = usize::try_from(read_u64_le(&shdrs, off + 24)?).ok()?;
                    let sh_size = usize::try_from(read_u64_le(&shdrs, off + 32)?).ok()?;
                    let sh_link = usize::try_from(read_u32_le(&shdrs, off + 40)?).ok()?;
                    let sh_entsize = usize::try_from(read_u64_le(&shdrs, off + 56)?).ok()?;
                    if sh_entsize < 24 || sh_link >= e_shnum {
                        return None;
                    }
                    let str_sh = sh_link * e_shentsize;
                    if read_u32_le(&shdrs, str_sh + 4)? != SHT_STRTAB {
                        return None;
                    }
                    let str_off = usize::try_from(read_u64_le(&shdrs, str_sh + 24)?).ok()?;
                    let str_size = usize::try_from(read_u64_le(&shdrs, str_sh + 32)?).ok()?;
                    if sh_offset.checked_add(sh_size)? > file_len
                        || str_off.checked_add(str_size)? > file_len
                        || sh_size > 4 * 1024 * 1024
                        || str_size > 4 * 1024 * 1024
                    {
                        return None;
                    }
                    elf.dynsym = read_range_from_head_or_file(&elf.file, head, sh_offset, sh_size)?;
                    elf.dynsym_entsize = sh_entsize;
                    elf.dynstr = match dynstr_buf.take() {
                        Some((soff, swant, sbuf)) if soff == str_off && swant == str_size => sbuf,
                        _ => read_range_from_head_or_file(&elf.file, head, str_off, str_size)?,
                    };
                    break;
                }
            }

            Some((elf, prefetched_syms))
        }

        fn read_cached_slice(&self, off: usize, len: usize) -> Option<&[u8]> {
            if let Some(ref edges) = self.edges
                && let Some(slice) = edges.slice(off, len)
            {
                return Some(slice);
            }
            let end = off.checked_add(len)?;
            if end <= self.head_cache.len() {
                return Some(&self.head_cache[off..end]);
            }
            None
        }

        fn vaddr_to_offset(&self, vaddr: u64, len: usize) -> Option<usize> {
            let len_u64 = u64::try_from(len).ok()?;
            for seg in &self.loads {
                if vaddr >= seg.vaddr {
                    let delta = vaddr - seg.vaddr;
                    if delta.checked_add(len_u64)? <= seg.filesz {
                        let off = usize::try_from(seg.offset.checked_add(delta)?).ok()?;
                        if off.checked_add(len)? <= self.file_len {
                            return Some(off);
                        }
                    }
                }
            }
            None
        }

        fn rpaths_refs(&self) -> Vec<&str> {
            self.rpaths.iter().map(String::as_str).collect()
        }

        fn runpaths_refs(&self) -> Vec<&str> {
            self.runpaths.iter().map(String::as_str).collect()
        }

        fn find_dynsym_gnu_hash(&self, target: &str) -> Option<Elf64Sym> {
            let gh = self.gnu_hash.as_ref()?;
            if self.dynsym_entsize == 0 || target.len() >= 256 {
                return None;
            }
            let h = gnu_hash_name(target);
            let bucket_idx = (h as usize) % gh.nbuckets;
            match &gh.storage {
                GnuHashStorage::Contiguous {
                    blob,
                    gh_len,
                    sym_start,
                    sym_end,
                    str_start,
                    ..
                } => {
                    let gh_bytes = &blob[..*gh_len];
                    let dynsym = &blob[*sym_start..*sym_end];
                    let dynstr = &blob[*str_start..];
                    let start_idx =
                        read_u32_le(gh_bytes, gh.buckets_off.checked_add(bucket_idx * 4)?)?
                            as usize;
                    if start_idx < gh.symoffset {
                        return None;
                    }
                    for sym_idx in (start_idx..).take(4096) {
                        let chain_pos = gh
                            .chains_off
                            .checked_add(sym_idx.checked_sub(gh.symoffset)?.checked_mul(4)?)?;
                        let chain = read_u32_le(gh_bytes, chain_pos)?;
                        if (chain | 1) == (h | 1) {
                            let cur = sym_idx.checked_mul(self.dynsym_entsize)?;
                            if cur.checked_add(self.dynsym_entsize)? <= dynsym.len() {
                                let st_name = usize::try_from(read_u32_le(dynsym, cur)?).ok()?;
                                let st_info = *dynsym.get(cur + 4)?;
                                let st_shndx = read_u16_le(dynsym, cur + 6)?;
                                let st_value = read_u64_le(dynsym, cur + 8)?;
                                let st_size = read_u64_le(dynsym, cur + 16)?;
                                let bind = st_info >> 4;
                                if st_shndx != 0
                                    && (bind == STB_GLOBAL || bind == STB_WEAK)
                                    && read_cstr(dynstr, st_name, 256) == Some(target)
                                {
                                    return Some(Elf64Sym {
                                        st_value,
                                        st_size,
                                        st_info,
                                    });
                                }
                            }
                        }
                        if (chain & 1) != 0 {
                            break;
                        }
                    }
                    None
                }
                GnuHashStorage::Sparse {
                    gh_bytes,
                    sym_off,
                    sym_end_off,
                    str_off,
                    str_sz,
                } => {
                    let start_idx =
                        read_u32_le(gh_bytes, gh.buckets_off.checked_add(bucket_idx * 4)?)?
                            as usize;
                    if start_idx < gh.symoffset {
                        return None;
                    }
                    let need_name = target.len() + 1;
                    let mut sym_buf = [0u8; 24];
                    let mut name_buf = [0u8; 256];
                    for sym_idx in (start_idx..).take(4096) {
                        let chain_pos = gh
                            .chains_off
                            .checked_add(sym_idx.checked_sub(gh.symoffset)?.checked_mul(4)?)?;
                        let chain = read_u32_le(gh_bytes, chain_pos)?;
                        if (chain | 1) == (h | 1) {
                            let sym_file_off =
                                sym_off.checked_add(sym_idx.checked_mul(self.dynsym_entsize)?)?;
                            if sym_file_off.checked_add(self.dynsym_entsize)? <= *sym_end_off {
                                read_exact_at_buf(&self.file, sym_file_off as u64, &mut sym_buf)?;
                                let st_name = usize::try_from(read_u32_le(&sym_buf, 0)?).ok()?;
                                let st_info = sym_buf[4];
                                let st_shndx = read_u16_le(&sym_buf, 6)?;
                                let st_value = read_u64_le(&sym_buf, 8)?;
                                let st_size = read_u64_le(&sym_buf, 16)?;
                                let bind = st_info >> 4;
                                if st_shndx != 0
                                    && (bind == STB_GLOBAL || bind == STB_WEAK)
                                    && st_name.checked_add(need_name).is_some_and(|e| e <= *str_sz)
                                {
                                    let name_off = str_off.checked_add(st_name)?;
                                    read_exact_at_buf(
                                        &self.file,
                                        name_off as u64,
                                        &mut name_buf[..need_name],
                                    )?;
                                    if &name_buf[..target.len()] == target.as_bytes()
                                        && name_buf[target.len()] == 0
                                    {
                                        return Some(Elf64Sym {
                                            st_value,
                                            st_size,
                                            st_info,
                                        });
                                    }
                                }
                            }
                        }
                        if (chain & 1) != 0 {
                            break;
                        }
                    }
                    None
                }
            }
        }

        pub(super) fn find_dynsym(&self, target: &str) -> Option<Elf64Sym> {
            if self.gnu_hash.is_some() {
                return self.find_dynsym_gnu_hash(target);
            }
            if self.dynsym_entsize == 0 {
                return None;
            }
            let mut cur = 0usize;
            while cur + self.dynsym_entsize <= self.dynsym.len() {
                let st_name = usize::try_from(read_u32_le(&self.dynsym, cur)?).ok()?;
                let st_info = *self.dynsym.get(cur + 4)?;
                let st_shndx = read_u16_le(&self.dynsym, cur + 6)?;
                let st_value = read_u64_le(&self.dynsym, cur + 8)?;
                let st_size = read_u64_le(&self.dynsym, cur + 16)?;
                cur += self.dynsym_entsize;
                let bind = st_info >> 4;
                if st_shndx == 0 || (bind != STB_GLOBAL && bind != STB_WEAK) {
                    continue;
                }
                if let Some(name) = read_cstr(&self.dynstr, st_name, 256)
                    && name == target
                {
                    return Some(Elf64Sym {
                        st_value,
                        st_size,
                        st_info,
                    });
                }
            }
            None
        }

        /// Resolve up to 4 dynamic symbols using O(1) `DT_GNU_HASH` when loaded
        /// (batching same-or-adjacent 4 KiB page `.dynsym` entries and `.dynstr`
        /// name checks in `Sparse` mode into stack-buffered `pread64`s with zero
        /// intermediate pages), else a single `.dynsym` pass.
        pub(super) fn find_dynsyms_4(&self, targets: [&str; 4]) -> [Option<Elf64Sym>; 4] {
            if let Some(gh) = self.gnu_hash.as_ref() {
                if let GnuHashStorage::Sparse {
                    gh_bytes,
                    sym_off,
                    sym_end_off,
                    str_off,
                    str_sz,
                } = &gh.storage
                    && self.dynsym_entsize >= 24
                {
                    let raw_cands = collect_gnu_hash_raw_cands_4(
                        gh_bytes,
                        gh.nbuckets,
                        gh.symoffset,
                        gh.buckets_off,
                        gh.chains_off,
                        *sym_off,
                        *sym_end_off,
                        self.dynsym_entsize,
                        targets,
                    );

                    let mut out: [Option<Elf64Sym>; 4] = [None, None, None, None];
                    if raw_cands.is_empty() {
                        return out;
                    }

                    struct SparseCand {
                        slot: usize,
                        order: usize,
                        st_name: usize,
                        need_len: usize,
                        sym: Elf64Sym,
                    }
                    let mut cands: Vec<SparseCand> = Vec::with_capacity(raw_cands.len());
                    let mut sym_win = [0u8; 8192];
                    let mut ri = 0usize;
                    while ri < raw_cands.len() {
                        let start = raw_cands[ri].sym_file_off;
                        let mut end = start + 24;
                        let mut rj = ri + 1;
                        while rj < raw_cands.len() {
                            let next_end = end.max(raw_cands[rj].sym_file_off + 24);
                            let page_gap = ((next_end - 1) >> 12).saturating_sub(start >> 12);
                            if page_gap <= 1 && next_end - start <= sym_win.len() {
                                end = next_end;
                                rj += 1;
                            } else {
                                break;
                            }
                        }
                        let len = end - start;
                        let slice_opt: Option<&[u8]> = if let Some(cached) =
                            self.read_cached_slice(start, len)
                        {
                            Some(cached)
                        } else if read_exact_at_buf(&self.file, start as u64, &mut sym_win[..len])
                            .is_some()
                        {
                            Some(&sym_win[..len])
                        } else {
                            None
                        };
                        if let Some(win) = slice_opt {
                            for rc in &raw_cands[ri..rj] {
                                let rel = rc.sym_file_off - start;
                                let sym_buf = &win[rel..rel + 24];
                                if let (
                                    Some(st_name),
                                    Some(st_shndx),
                                    Some(st_value),
                                    Some(st_size),
                                ) = (
                                    read_u32_le(sym_buf, 0).and_then(|v| usize::try_from(v).ok()),
                                    read_u16_le(sym_buf, 6),
                                    read_u64_le(sym_buf, 8),
                                    read_u64_le(sym_buf, 16),
                                ) {
                                    let st_info = sym_buf[4];
                                    let bind = st_info >> 4;
                                    if st_shndx != 0
                                        && (bind == STB_GLOBAL || bind == STB_WEAK)
                                        && st_name
                                            .checked_add(rc.need_len)
                                            .is_some_and(|e| e <= *str_sz)
                                    {
                                        cands.push(SparseCand {
                                            slot: rc.slot,
                                            order: rc.order,
                                            st_name,
                                            need_len: rc.need_len,
                                            sym: Elf64Sym {
                                                st_value,
                                                st_size,
                                                st_info,
                                            },
                                        });
                                    }
                                }
                            }
                        }
                        ri = rj;
                    }

                    let mut best_order = [usize::MAX; 4];
                    if cands.is_empty() {
                        return out;
                    }
                    cands.sort_by_key(|c| c.st_name);
                    let mut win_buf = [0u8; 8192];
                    let mut i = 0usize;
                    while i < cands.len() {
                        let start = cands[i].st_name;
                        let mut end = start + cands[i].need_len;
                        let mut j = i + 1;
                        while j < cands.len() {
                            let next_end = end.max(cands[j].st_name + cands[j].need_len);
                            let page_gap = ((str_off + next_end - 1) >> 12)
                                .saturating_sub((str_off + start) >> 12);
                            if page_gap <= 1 && next_end - start <= win_buf.len() {
                                end = next_end;
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        let len = end - start;
                        if let Some(file_off) = str_off.checked_add(start) {
                            let slice_opt: Option<&[u8]> =
                                if let Some(cached) = self.read_cached_slice(file_off, len) {
                                    Some(cached)
                                } else if read_exact_at_buf(
                                    &self.file,
                                    file_off as u64,
                                    &mut win_buf[..len],
                                )
                                .is_some()
                                {
                                    Some(&win_buf[..len])
                                } else {
                                    None
                                };
                            if let Some(win) = slice_opt {
                                for cand in &cands[i..j] {
                                    let target = targets[cand.slot];
                                    let rel = cand.st_name - start;
                                    if &win[rel..rel + target.len()] == target.as_bytes()
                                        && win[rel + target.len()] == 0
                                        && cand.order < best_order[cand.slot]
                                    {
                                        best_order[cand.slot] = cand.order;
                                        out[cand.slot] = Some(cand.sym);
                                    }
                                }
                            }
                        }
                        i = j;
                    }
                    return out;
                }
                return [
                    self.find_dynsym_gnu_hash(targets[0]),
                    self.find_dynsym_gnu_hash(targets[1]),
                    self.find_dynsym_gnu_hash(targets[2]),
                    self.find_dynsym_gnu_hash(targets[3]),
                ];
            }
            let mut out: [Option<Elf64Sym>; 4] = [None, None, None, None];
            if self.dynsym_entsize == 0 {
                return out;
            }
            let mut remaining = 4usize;
            let mut cur = 0usize;
            while cur + self.dynsym_entsize <= self.dynsym.len() && remaining > 0 {
                let Some(st_name) =
                    read_u32_le(&self.dynsym, cur).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(&st_info) = self.dynsym.get(cur + 4) else {
                    break;
                };
                let Some(st_shndx) = read_u16_le(&self.dynsym, cur + 6) else {
                    break;
                };
                let Some(st_value) = read_u64_le(&self.dynsym, cur + 8) else {
                    break;
                };
                let Some(st_size) = read_u64_le(&self.dynsym, cur + 16) else {
                    break;
                };
                cur += self.dynsym_entsize;
                let bind = st_info >> 4;
                if st_shndx == 0 || (bind != STB_GLOBAL && bind != STB_WEAK) {
                    continue;
                }
                if let Some(name) = read_cstr(&self.dynstr, st_name, 256) {
                    for (slot, &target) in out.iter_mut().zip(targets.iter()) {
                        if slot.is_none() && name == target {
                            *slot = Some(Elf64Sym {
                                st_value,
                                st_size,
                                st_info,
                            });
                            remaining -= 1;
                            break;
                        }
                    }
                }
            }
            out
        }

        fn any_dynsym_name<F: Fn(&str) -> bool>(&self, pred: F) -> bool {
            if self.dynsym_entsize == 0 {
                return false;
            }
            if let Some(gh) = self.gnu_hash.as_ref()
                && let GnuHashStorage::Contiguous {
                    blob,
                    sym_start,
                    sym_end,
                    str_start,
                    dynsym_count: Some(count),
                    ..
                } = &gh.storage
            {
                let Some(byte_len) = count.checked_mul(self.dynsym_entsize) else {
                    return false;
                };
                let Some(end) = sym_start.checked_add(byte_len) else {
                    return false;
                };
                if end > *sym_end {
                    return false;
                }
                let dynsym = &blob[*sym_start..end];
                let dynstr = &blob[*str_start..];
                let mut cur = 0usize;
                while cur + self.dynsym_entsize <= dynsym.len() {
                    let Some(st_name) =
                        read_u32_le(dynsym, cur).and_then(|v| usize::try_from(v).ok())
                    else {
                        break;
                    };
                    cur += self.dynsym_entsize;
                    if let Some(name) = read_cstr(dynstr, st_name, 256)
                        && pred(name)
                    {
                        return true;
                    }
                }
                return false;
            }
            let mut cur = 0usize;
            while cur + self.dynsym_entsize <= self.dynsym.len() {
                let Some(st_name) =
                    read_u32_le(&self.dynsym, cur).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                cur += self.dynsym_entsize;
                if let Some(name) = read_cstr(&self.dynstr, st_name, 256)
                    && pred(name)
                {
                    return true;
                }
            }
            false
        }

        /// Targeted `pread` version of `Elf64::read_static_sqlite_loaded_version`:
        /// reads only `Init_sqlite3_native`'s body, a single `.rodata` window
        /// covering its RIP-relative string references, and `sqlite3_libversion`'s
        /// stub instead of issuing ~15 individual `pread`s or reading the entire
        /// 1–2 MiB `sqlite3_native.so` on the `vci plan` critical path.
        fn read_static_sqlite_loaded_version(
            &self,
            mut witness: Option<&mut WitnessRecorder>,
        ) -> Option<String> {
            let init = self.find_dynsym("Init_sqlite3_native")?;
            if init.sym_type() != STT_FUNC {
                return None;
            }
            let sz = usize::try_from(init.st_size).ok()?;
            if !(32..=16_384).contains(&sz) {
                return None;
            }
            let off = self.vaddr_to_offset(init.st_value, sz)?;
            let mut code_stack = [0u8; 1024];
            let code_owned;
            let code: &[u8] = if sz <= code_stack.len() {
                read_exact_at_buf(&self.file, off as u64, &mut code_stack[..sz])?;
                &code_stack[..sz]
            } else {
                code_owned = read_exact_at(&self.file, off as u64, sz)?;
                &code_owned
            };
            if let Some(w) = witness.as_deref_mut() {
                w.record(off as u64, code);
            }
            // Filter `lea rsi, [rip + disp]` sites by the exact x86-64
            // `sqlite3_libversion()` -> `rb_str_new2` -> `rb_define_const`
            // preamble in memory before touching `.rodata`, so we read only the
            // ~64 B target string instead of spanning ~2.4 KiB of unrelated
            // Ruby method names.
            let mut lea_cands: Vec<(u64, u64, usize)> = Vec::new();
            for pos in 16..code.len().saturating_sub(7) {
                if &code[pos..pos + 3] != b"\x48\x8d\x35" {
                    continue;
                }
                let libver_vaddr = if pos >= 16
                    && code[pos - 16] == 0xe8
                    && &code[pos - 11..pos - 8] == b"\x48\x89\xc7"
                    && code[pos - 8] == 0xe8
                    && &code[pos - 3..pos] == b"\x48\x89\xc2"
                {
                    let rel = read_i32_le(code, pos - 15)?;
                    let call_end = init.st_value.checked_add((pos - 11) as u64)?;
                    call_end.checked_add_signed(i64::from(rel))?
                } else if pos >= 17
                    && code[pos - 17] == 0xe8
                    && &code[pos - 12..pos - 9] == b"\x48\x89\xc7"
                    && &code[pos - 9..pos - 7] == b"\xff\x15"
                    && &code[pos - 3..pos] == b"\x48\x89\xc2"
                {
                    let rel = read_i32_le(code, pos - 16)?;
                    let call_end = init.st_value.checked_add((pos - 12) as u64)?;
                    call_end.checked_add_signed(i64::from(rel))?
                } else {
                    continue;
                };
                let disp = read_i32_le(code, pos + 3)?;
                let next_rip = init.st_value.checked_add((pos + 7) as u64)?;
                let str_vaddr = next_rip.checked_add_signed(i64::from(disp))?;
                if let Some(str_off) = self.vaddr_to_offset(str_vaddr, 1) {
                    lea_cands.push((libver_vaddr, str_vaddr, str_off));
                }
            }
            let rodata_win: Option<(usize, Vec<u8>)> = if lea_cands.len() >= 2 {
                let min_off = lea_cands.iter().map(|c| c.2).min()?;
                let max_off = lea_cands.iter().map(|c| c.2).max()?;
                let win_end = max_off.saturating_add(64).min(self.file_len);
                let win_len = win_end.saturating_sub(min_off);
                if win_len > 0 && win_len <= 64 * 1024 {
                    read_exact_at(&self.file, min_off as u64, win_len).map(|b| {
                        if let Some(w) = witness.as_deref_mut() {
                            w.record(min_off as u64, &b);
                        }
                        (min_off, b)
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let mut found: Option<String> = None;
            for (libver_vaddr, str_vaddr, str_off) in lea_cands {
                let is_target = if let Some((base_off, ref win)) = rodata_win {
                    let rel = str_off.saturating_sub(base_off);
                    read_cstr(win, rel, 64) == Some("SQLITE_LOADED_VERSION")
                } else {
                    self.read_cstr_at_vaddr_recorded(str_vaddr, 64, witness.as_deref_mut())
                        .as_deref()
                        == Some("SQLITE_LOADED_VERSION")
                };
                if !is_target {
                    continue;
                }
                let ver = self
                    .read_x86_64_lea_rip_ret_cstr_recorded(libver_vaddr, witness.as_deref_mut())?;
                if found.is_some() {
                    return None;
                }
                found = Some(ver);
            }
            found
        }

        pub(super) fn read_cstr_at_vaddr(&self, vaddr: u64, max_len: usize) -> Option<String> {
            self.read_cstr_at_vaddr_recorded(vaddr, max_len, None)
        }

        fn read_cstr_at_vaddr_recorded(
            &self,
            vaddr: u64,
            max_len: usize,
            witness: Option<&mut WitnessRecorder>,
        ) -> Option<String> {
            let off = self.vaddr_to_offset(vaddr, 1)?;
            let want = max_len.min(self.file_len.saturating_sub(off));
            if let Some(slice) = self.read_cached_slice(off, want) {
                let s = read_cstr(slice, 0, want)?;
                if let Some(w) = witness {
                    w.record(off as u64, &slice[..=s.len()]);
                }
                return Some(s.to_owned());
            }
            if want <= 128 {
                let mut buf = [0u8; 128];
                read_exact_at_buf(&self.file, off as u64, &mut buf[..want])?;
                let s = read_cstr(&buf[..want], 0, want)?;
                if let Some(w) = witness {
                    w.record(off as u64, &buf[..=s.len()]);
                }
                Some(s.to_owned())
            } else {
                let buf = read_exact_at(&self.file, off as u64, want)?;
                let s = read_cstr(&buf, 0, want)?;
                if let Some(w) = witness {
                    w.record(off as u64, &buf[..=s.len()]);
                }
                Some(s.to_owned())
            }
        }

        pub(super) fn read_i32_at_vaddr(&self, vaddr: u64) -> Option<i32> {
            let off = self.vaddr_to_offset(vaddr, 4)?;
            if let Some(slice) = self.read_cached_slice(off, 4) {
                return read_i32_le(slice, 0);
            }
            let mut buf = [0u8; 4];
            read_exact_at_buf(&self.file, off as u64, &mut buf)?;
            read_i32_le(&buf, 0)
        }

        /// Read `ruby_version`, `ruby_patchlevel`, `ruby_engine`, and
        /// `ruby_platform` in a single coalesced `pread64` when they sit within
        /// a 4 KiB `.rodata` window (typical MRI `libruby.so`: ~297 bytes),
        /// falling back to individual `pread64`s otherwise.
        pub(super) fn read_ruby_version_symbols(
            &self,
            ver_vaddr: u64,
            pl_vaddr: u64,
            eng_vaddr: u64,
            plat_vaddr: u64,
        ) -> Result<(String, i32, String, String), &'static str> {
            if let (Some(ver_off), Some(pl_off), Some(eng_off), Some(plat_off)) = (
                self.vaddr_to_offset(ver_vaddr, 1),
                self.vaddr_to_offset(pl_vaddr, 4),
                self.vaddr_to_offset(eng_vaddr, 1),
                self.vaddr_to_offset(plat_vaddr, 1),
            ) {
                let min_off = ver_off.min(pl_off).min(eng_off).min(plat_off);
                let max_end = ver_off
                    .saturating_add(64)
                    .max(pl_off.saturating_add(4))
                    .max(eng_off.saturating_add(64))
                    .max(plat_off.saturating_add(128))
                    .min(self.file_len);
                let win_len = max_end.saturating_sub(min_off);
                if win_len > 0 && win_len <= 4096 {
                    let mut buf = [0u8; 4096];
                    if read_exact_at_buf(&self.file, min_off as u64, &mut buf[..win_len]).is_some()
                    {
                        let win = &buf[..win_len];
                        let ver = read_cstr(win, ver_off - min_off, 64)
                            .ok_or("read_ruby_version")?
                            .to_owned();
                        let pl =
                            read_i32_le(win, pl_off - min_off).ok_or("read_ruby_patchlevel")?;
                        let eng = read_cstr(win, eng_off - min_off, 64)
                            .ok_or("read_ruby_engine")?
                            .to_owned();
                        let plat = read_cstr(win, plat_off - min_off, 128)
                            .ok_or("read_ruby_platform")?
                            .to_owned();
                        return Ok((ver, pl, eng, plat));
                    }
                }
            }
            let ver = self
                .read_cstr_at_vaddr(ver_vaddr, 64)
                .ok_or("read_ruby_version")?;
            let pl = self
                .read_i32_at_vaddr(pl_vaddr)
                .ok_or("read_ruby_patchlevel")?;
            let eng = self
                .read_cstr_at_vaddr(eng_vaddr, 64)
                .ok_or("read_ruby_engine")?;
            let plat = self
                .read_cstr_at_vaddr(plat_vaddr, 128)
                .ok_or("read_ruby_platform")?;
            Ok((ver, pl, eng, plat))
        }

        fn decode_x86_64_lea_rip_ret_target(func_vaddr: u64, code: &[u8]) -> Option<u64> {
            let mut pos = 0usize;
            if code.len() >= 4 && &code[0..4] == b"\xf3\x0f\x1e\xfa" {
                pos = 4;
            }
            if code.len() < pos + 8 {
                return None;
            }
            if &code[pos..pos + 3] != b"\x48\x8d\x05" || code[pos + 7] != 0xc3 {
                return None;
            }
            let disp = read_i32_le(code, pos + 3)?;
            let next_rip = func_vaddr.checked_add((pos + 7) as u64)?;
            next_rip.checked_add_signed(i64::from(disp))
        }

        fn decode_x86_64_yaml_get_version_code(code: &[u8]) -> Option<(i32, i32, i32)> {
            let mut pos = 0usize;
            if code.len() >= 4 && &code[0..4] == b"\xf3\x0f\x1e\xfa" {
                pos = 4;
            }
            if code.len() < pos + 19 {
                return None;
            }
            if &code[pos..pos + 2] != b"\xc7\x07"
                || &code[pos + 6..pos + 8] != b"\xc7\x06"
                || &code[pos + 12..pos + 14] != b"\xc7\x02"
                || code[pos + 18] != 0xc3
            {
                return None;
            }
            Some((
                read_i32_le(code, pos + 2)?,
                read_i32_le(code, pos + 8)?,
                read_i32_le(code, pos + 14)?,
            ))
        }

        fn read_x86_64_lea_rip_ret_cstr(&self, func_vaddr: u64) -> Option<String> {
            self.read_x86_64_lea_rip_ret_cstr_recorded(func_vaddr, None)
        }

        fn read_x86_64_lea_rip_ret_cstr_recorded(
            &self,
            func_vaddr: u64,
            mut witness: Option<&mut WitnessRecorder>,
        ) -> Option<String> {
            let off = self.vaddr_to_offset(func_vaddr, 8)?;
            let want = 12usize.min(self.file_len.saturating_sub(off));
            let mut code_stack = [0u8; 12];
            let code: &[u8] = if let Some(cached) = self.read_cached_slice(off, want) {
                cached
            } else {
                read_exact_at_buf(&self.file, off as u64, &mut code_stack[..want])?;
                &code_stack[..want]
            };
            if let Some(w) = witness.as_deref_mut() {
                w.record(off as u64, code);
            }
            let str_vaddr = Self::decode_x86_64_lea_rip_ret_target(func_vaddr, code)?;
            self.read_cstr_at_vaddr_recorded(str_vaddr, 64, witness)
        }

        fn read_x86_64_yaml_get_version(&self, func_vaddr: u64) -> Option<(i32, i32, i32)> {
            let off = self.vaddr_to_offset(func_vaddr, 19)?;
            let want = 23usize.min(self.file_len.saturating_sub(off));
            if let Some(cached) = self.read_cached_slice(off, want) {
                return Self::decode_x86_64_yaml_get_version_code(cached);
            }
            let mut code = [0u8; 23];
            read_exact_at_buf(&self.file, off as u64, &mut code[..want])?;
            Self::decode_x86_64_yaml_get_version_code(&code[..want])
        }

        /// Decode `yaml_get_version_string` and optional `yaml_get_version`
        /// cross-check from the retained head buffer when covered (0 syscalls
        /// on `libyaml-0.so.2.0.9`), else in a single coalesced code `pread64`
        /// when adjacent.
        #[allow(clippy::type_complexity)]
        pub(super) fn read_x86_64_yaml_versions(
            &self,
            str_fn_vaddr: u64,
            ver_fn_vaddr: Option<u64>,
        ) -> Option<(String, Option<(i32, i32, i32)>)> {
            if let Some(vf_vaddr) = ver_fn_vaddr
                && let (Some(so), Some(vo)) = (
                    self.vaddr_to_offset(str_fn_vaddr, 8),
                    self.vaddr_to_offset(vf_vaddr, 19),
                )
            {
                let min_off = so.min(vo);
                let max_end = so
                    .saturating_add(12)
                    .max(vo.saturating_add(23))
                    .min(self.file_len);
                let win_len = max_end.saturating_sub(min_off);
                if win_len > 0 && win_len <= 256 {
                    let mut buf = [0u8; 256];
                    let win_opt: Option<&[u8]> =
                        if let Some(cached) = self.read_cached_slice(min_off, win_len) {
                            Some(cached)
                        } else if read_exact_at_buf(&self.file, min_off as u64, &mut buf[..win_len])
                            .is_some()
                        {
                            Some(&buf[..win_len])
                        } else {
                            None
                        };
                    if let Some(win) = win_opt {
                        let s_rel = so - min_off;
                        let s_len = 12usize.min(win_len - s_rel);
                        let str_vaddr = Self::decode_x86_64_lea_rip_ret_target(
                            str_fn_vaddr,
                            &win[s_rel..s_rel + s_len],
                        )?;
                        let v_rel = vo - min_off;
                        let v_len = 23usize.min(win_len - v_rel);
                        let tuple =
                            Self::decode_x86_64_yaml_get_version_code(&win[v_rel..v_rel + v_len]);
                        let ver = self.read_cstr_at_vaddr(str_vaddr, 64)?;
                        return Some((ver, tuple));
                    }
                }
            }
            let ver = self.read_x86_64_lea_rip_ret_cstr(str_fn_vaddr)?;
            let tuple = ver_fn_vaddr.and_then(|v| self.read_x86_64_yaml_get_version(v));
            Some((ver, tuple))
        }
    }

    #[cfg(test)]
    fn ld_so_cache_disk_read_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    pub(super) fn ld_so_cache_disk_read_count(path: &Path) -> usize {
        ld_so_cache_disk_read_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn record_ld_so_cache_disk_read(path: &Path) {
        *ld_so_cache_disk_read_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    type LdSonameCacheMap =
        Mutex<HashMap<(PathBuf, StatCacheKey), BTreeMap<String, Option<String>>>>;

    fn ld_soname_cache_map() -> &'static LdSonameCacheMap {
        static MAP: OnceLock<LdSonameCacheMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn ld_soname_inproc_snapshot(
        path: &Path,
        cur_stat: &StatFingerprint,
    ) -> Option<BTreeMap<String, Option<String>>> {
        let key = (path.to_path_buf(), StatCacheKey::from(cur_stat));
        ld_soname_cache_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }

    #[cfg(test)]
    pub(super) fn clear_ld_soname_inproc_cache_for(path: &Path) {
        ld_soname_cache_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(p, _), _| p != path);
    }

    #[cfg(test)]
    fn rbconfig_disk_read_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    pub(super) fn rbconfig_disk_read_count(path: &Path) -> usize {
        rbconfig_disk_read_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn record_rbconfig_disk_read(path: &Path) {
        *rbconfig_disk_read_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    fn rbconfig_inproc_cache_map()
    -> &'static Mutex<HashMap<(PathBuf, StatCacheKey), RbConfigExtracted>> {
        static MAP: OnceLock<Mutex<HashMap<(PathBuf, StatCacheKey), RbConfigExtracted>>> =
            OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    pub(super) fn clear_rbconfig_inproc_cache_for(path: &Path) {
        rbconfig_inproc_cache_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(p, _), _| p != path);
    }

    pub(super) struct LdSoCache {
        /// Raw `/etc/ld.so.cache` bytes kept intact so `parse` is O(1) with
        /// zero per-entry heap allocations (CI runners often have 2,000-4,000
        /// entries while `rails_probe` only queries ~8-10 sonames).
        bytes: Vec<u8>,
        new_off: usize,
        entries_off: usize,
        nlibs: usize,
    }

    enum LdFlight {
        Empty,
        InFlight(PathBuf, StatFingerprint),
        Ready(PathBuf, StatFingerprint, std::sync::Arc<LdSoCache>),
    }

    fn ld_so_cache_cell() -> &'static (Mutex<LdFlight>, Condvar) {
        static CACHE: OnceLock<(Mutex<LdFlight>, Condvar)> = OnceLock::new();
        CACHE.get_or_init(|| (Mutex::new(LdFlight::Empty), Condvar::new()))
    }

    impl LdSoCache {
        #[cfg(test)]
        pub(super) fn load_with_stat(st: &StatFingerprint) -> Option<std::sync::Arc<Self>> {
            Self::load_with_stat_at(Path::new("/etc/ld.so.cache"), st)
        }

        pub(super) fn loaded_in_memory(
            path: &Path,
            st: &StatFingerprint,
        ) -> Option<std::sync::Arc<Self>> {
            let cell = ld_so_cache_cell();
            let g = cell.0.lock().unwrap_or_else(|e| e.into_inner());
            match &*g {
                LdFlight::Ready(prev_p, prev_st, arc) if prev_p == path && prev_st == st => {
                    Some(std::sync::Arc::clone(arc))
                }
                _ => None,
            }
        }

        pub(super) fn load_with_stat_at(
            path: &Path,
            st: &StatFingerprint,
        ) -> Option<std::sync::Arc<Self>> {
            struct LdFlightGuard<'a> {
                cell: &'a (Mutex<LdFlight>, Condvar),
                done: bool,
            }
            impl Drop for LdFlightGuard<'_> {
                fn drop(&mut self) {
                    if !self.done {
                        let mut g = self.cell.0.lock().unwrap_or_else(|e| e.into_inner());
                        if matches!(*g, LdFlight::InFlight(_, _)) {
                            *g = LdFlight::Empty;
                            self.cell.1.notify_all();
                        }
                    }
                }
            }

            let cell = ld_so_cache_cell();
            let is_owner = {
                let mut g = cell.0.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    match &*g {
                        LdFlight::Ready(prev_p, prev_st, arc)
                            if prev_p == path && prev_st == st =>
                        {
                            return Some(std::sync::Arc::clone(arc));
                        }
                        LdFlight::InFlight(inflight_p, inflight_st)
                            if inflight_p == path && inflight_st == st =>
                        {
                            g = cell.1.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                        LdFlight::InFlight(_, _) => {
                            // Different path/stat in flight; read directly without blocking.
                            break false;
                        }
                        LdFlight::Empty | LdFlight::Ready(_, _, _) => {
                            *g = LdFlight::InFlight(path.to_path_buf(), st.clone());
                            break true;
                        }
                    }
                }
            };
            let read_and_verify = || -> Option<std::sync::Arc<Self>> {
                #[cfg(test)]
                record_ld_so_cache_disk_read(path);
                let (read_st, bytes) = read_regular_file_with_stat(path)?;
                if &read_st != st {
                    return None;
                }
                Some(std::sync::Arc::new(Self::from_bytes(bytes)?))
            };
            if !is_owner {
                return read_and_verify();
            }
            let mut guard = LdFlightGuard { cell, done: false };
            let parsed = read_and_verify()?;
            {
                let mut g = cell.0.lock().unwrap_or_else(|e| e.into_inner());
                *g = LdFlight::Ready(
                    path.to_path_buf(),
                    st.clone(),
                    std::sync::Arc::clone(&parsed),
                );
                cell.1.notify_all();
                guard.done = true;
            }
            Some(parsed)
        }

        #[cfg(test)]
        pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
            Self::from_bytes(bytes.to_vec())
        }

        fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
            let new_off = if bytes.starts_with(LD_CACHE_NEW_MAGIC) {
                0usize
            } else if bytes.starts_with(LD_CACHE_OLD_MAGIC) {
                let nlibs = usize::try_from(read_u32_le(&bytes, 12)?).ok()?;
                let raw_off = 16usize.checked_add(nlibs.checked_mul(12)?)?;
                let aligned = (raw_off.checked_add(7)?) & !7usize;
                if bytes.get(aligned..aligned.checked_add(20)?)? != LD_CACHE_NEW_MAGIC {
                    return None;
                }
                aligned
            } else {
                return None;
            };

            let nlibs = usize::try_from(read_u32_le(&bytes, new_off.checked_add(20)?)?).ok()?;
            let entries_off = new_off.checked_add(48)?;
            let table_end = entries_off.checked_add(nlibs.checked_mul(24)?)?;
            if table_end > bytes.len() {
                return None;
            }
            Some(LdSoCache {
                bytes,
                new_off,
                entries_off,
                nlibs,
            })
        }

        /// Returns `None` if `soname` is absent, `Some(None)` if ambiguous
        /// (e.g. a glibc-hwcaps override entry exists or a matching entry is
        /// malformed, so resolution fails closed), or `Some(Some(path))` for
        /// the first plain x86_64/libc6 entry.
        pub(super) fn lookup(&self, soname: &str) -> Option<Option<&Path>> {
            let want = soname.as_bytes();
            let first_byte = *want.first()?;
            let want_len = want.len();
            let bytes = self.bytes.as_slice();
            let mut first_plain: Option<&Path> = None;

            for i in 0..self.nlibs {
                let eoff = self.entries_off + i * 24;
                let flags = read_u32_le(bytes, eoff)?;
                if (flags & 0x0f00) != LD_CACHE_FLAG_X8664_LIB64
                    || (flags & 0x00ff) != LD_CACHE_FLAG_ELF_LIBC6
                {
                    continue;
                }
                let key_off = match read_u32_le(bytes, eoff + 4)
                    .and_then(|v| usize::try_from(v).ok())
                    .and_then(|v| self.new_off.checked_add(v))
                {
                    Some(o) if o < bytes.len() => o,
                    _ => return Some(None),
                };
                if bytes[key_off] != first_byte {
                    continue;
                }
                let key_end = match key_off.checked_add(want_len) {
                    Some(end) if end < bytes.len() => end,
                    _ => continue,
                };
                if bytes[key_end] != 0 || &bytes[key_off..key_end] != want {
                    continue;
                }
                let hwcap = match read_u64_le(bytes, eoff + 16) {
                    Some(h) => h,
                    None => return Some(None),
                };
                if (hwcap & LD_CACHE_HWCAP_GLIBC_EXT) != 0 {
                    // CPU-ISA-specific hwcaps entry: mark ambiguous so resolution fails closed.
                    return Some(None);
                }
                if first_plain.is_none() {
                    let val_off = match read_u32_le(bytes, eoff + 8)
                        .and_then(|v| usize::try_from(v).ok())
                        .and_then(|v| self.new_off.checked_add(v))
                    {
                        Some(o) => o,
                        None => return Some(None),
                    };
                    let Some(val) = read_cstr(bytes, val_off, 1024) else {
                        return Some(None);
                    };
                    first_plain = Some(Path::new(val));
                }
            }
            first_plain.map(Some)
        }

        /// Resolve multiple sonames in a single linear pass over the raw
        /// `/etc/ld.so.cache` table, preserving exact `lookup` semantics
        /// (including glibc-hwcaps ambiguity fail-closed behavior).
        pub(super) fn lookup_many(&self, sonames: &[&str]) -> Vec<Option<Option<&Path>>> {
            let mut out: Vec<Option<Option<&Path>>> = vec![None; sonames.len()];
            if sonames.is_empty() {
                return out;
            }
            if sonames.len() == 1 {
                out[0] = self.lookup(sonames[0]);
                return out;
            }
            let mut first_byte_mask = [0u64; 4];
            let mut any_nonempty = false;
            for &s in sonames {
                if let Some(&b) = s.as_bytes().first() {
                    first_byte_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
                    any_nonempty = true;
                }
            }
            if !any_nonempty {
                return out;
            }
            let bytes = self.bytes.as_slice();
            for i in 0..self.nlibs {
                let eoff = self.entries_off + i * 24;
                let Some(flags) = read_u32_le(bytes, eoff) else {
                    break;
                };
                if (flags & 0x0f00) != LD_CACHE_FLAG_X8664_LIB64
                    || (flags & 0x00ff) != LD_CACHE_FLAG_ELF_LIBC6
                {
                    continue;
                }
                let key_off = match read_u32_le(bytes, eoff + 4)
                    .and_then(|v| usize::try_from(v).ok())
                    .and_then(|v| self.new_off.checked_add(v))
                {
                    Some(o) if o < bytes.len() => o,
                    _ => {
                        for (slot, &s) in out.iter_mut().zip(sonames.iter()) {
                            if !s.is_empty() {
                                *slot = Some(None);
                            }
                        }
                        return out;
                    }
                };
                let b0 = bytes[key_off];
                if (first_byte_mask[(b0 >> 6) as usize] & (1u64 << (b0 & 63))) == 0 {
                    continue;
                }
                for (idx, &soname) in sonames.iter().enumerate() {
                    if matches!(out[idx], Some(None)) {
                        continue;
                    }
                    let want = soname.as_bytes();
                    if want.is_empty() || want[0] != b0 {
                        continue;
                    }
                    let Some(key_end) = key_off.checked_add(want.len()) else {
                        continue;
                    };
                    if key_end >= bytes.len()
                        || bytes[key_end] != 0
                        || &bytes[key_off..key_end] != want
                    {
                        continue;
                    }
                    let Some(hwcap) = read_u64_le(bytes, eoff + 16) else {
                        out[idx] = Some(None);
                        continue;
                    };
                    if (hwcap & LD_CACHE_HWCAP_GLIBC_EXT) != 0 {
                        out[idx] = Some(None);
                        continue;
                    }
                    if out[idx].is_none() {
                        let val_off = match read_u32_le(bytes, eoff + 8)
                            .and_then(|v| usize::try_from(v).ok())
                            .and_then(|v| self.new_off.checked_add(v))
                        {
                            Some(o) => o,
                            None => {
                                out[idx] = Some(None);
                                continue;
                            }
                        };
                        let Some(val) = read_cstr(bytes, val_off, 1024) else {
                            out[idx] = Some(None);
                            continue;
                        };
                        out[idx] = Some(Some(Path::new(val)));
                    }
                }
            }
            out
        }
    }

    fn expand_origin(dir_spec: &str, origin_dir: &Path) -> Option<PathBuf> {
        if !dir_spec.contains('$') {
            return Some(PathBuf::from(dir_spec));
        }
        let origin_s = origin_dir.to_str()?;
        let replaced = dir_spec
            .replace("${ORIGIN}", origin_s)
            .replace("$ORIGIN", origin_s);
        if replaced.contains('$') {
            return None;
        }
        Some(PathBuf::from(replaced))
    }

    /// Recursive ancestor-caching path canonicalizer used during native ELF
    /// dependency resolution. Pre-seeding canonical roots (Ruby prefix,
    /// `project_dir`, `repo_root`) avoids repeated `readlink` syscalls on
    /// shared prefix components and eliminates separate `is_file()` +
    /// `canonicalize()` double-`statx` pairs.
    pub(super) struct CanonCache {
        /// path -> (canonical_path, is_regular_file, stat_of_canonical_target)
        entries: HashMap<PathBuf, (PathBuf, bool, Option<StatFingerprint>)>,
        /// Cached directory filenames for `RPATH`/`RUNPATH` dirs so repeated
        /// `DT_NEEDED` probes avoid per-soname `ENOENT` `statx` calls.
        rpath_dir_names: HashMap<PathBuf, Option<std::collections::HashSet<OsString>>>,
    }

    impl CanonCache {
        pub(super) fn new() -> Self {
            let mut entries = HashMap::new();
            entries.insert(PathBuf::from("/"), (PathBuf::from("/"), false, None));
            Self {
                entries,
                rpath_dir_names: HashMap::new(),
            }
        }

        pub(super) fn rpath_dir_contains(&mut self, dir: &Path, name: &str) -> bool {
            let entry = self
                .rpath_dir_names
                .entry(dir.to_path_buf())
                .or_insert_with(|| {
                    let rd = std::fs::read_dir(dir).ok()?;
                    let mut set = std::collections::HashSet::new();
                    for item in rd {
                        let Ok(de) = item else {
                            return None;
                        };
                        set.insert(de.file_name());
                    }
                    Some(set)
                });
            match entry {
                Some(set) => set.contains(OsStr::new(name)),
                // Fail open to direct `statx` when `read_dir` cannot list `dir`.
                None => true,
            }
        }

        pub(super) fn seed_canonical_dir(&mut self, dir: &Path) {
            for anc in dir.ancestors() {
                if !anc.as_os_str().is_empty() {
                    self.entries
                        .insert(anc.to_path_buf(), (anc.to_path_buf(), false, None));
                }
            }
        }

        pub(super) fn seed_dir_mappings(&mut self, mappings: &[(PathBuf, PathBuf)]) {
            for (raw, canon) in mappings {
                self.entries
                    .insert(raw.clone(), (canon.clone(), false, None));
                self.entries
                    .insert(canon.clone(), (canon.clone(), false, None));
            }
        }

        pub(super) fn export_dir_mappings(&self) -> Vec<(PathBuf, PathBuf)> {
            self.entries
                .iter()
                .filter(|(_, (_, is_file, _))| !*is_file)
                .map(|(k, (v, _, _))| (k.clone(), v.clone()))
                .collect()
        }

        pub(super) fn canonicalize(&mut self, path: &Path) -> Option<PathBuf> {
            self.canonicalize_inner(path, 0).map(|(p, _, _)| p)
        }

        pub(super) fn canonicalize_with_stat(
            &mut self,
            path: &Path,
        ) -> Option<(PathBuf, Option<StatFingerprint>)> {
            self.canonicalize_inner(path, 0).map(|(p, _, st)| (p, st))
        }

        /// Return the cached [`StatFingerprint`] of an already-canonicalized
        /// regular file from this cache without issuing a redundant `statx`.
        pub(super) fn cached_stat(&self, path: &Path) -> Option<StatFingerprint> {
            self.entries.get(path).and_then(|(_, _, st)| st.clone())
        }

        /// Canonicalize `path` and verify the resolved target is a regular file
        /// in a single `lstat` pass (no separate `Path::is_file()` `statx`).
        pub(super) fn canonicalize_file(&mut self, path: &Path) -> Option<PathBuf> {
            let (canon, is_file, _) = self.canonicalize_inner(path, 0)?;
            is_file.then_some(canon)
        }

        fn canonicalize_fallback(
            &mut self,
            path: &Path,
        ) -> Option<(PathBuf, bool, Option<StatFingerprint>)> {
            let canon = std::fs::canonicalize(path).ok()?;
            let meta = std::fs::metadata(&canon).ok()?;
            let is_file = meta.is_file();
            let st = is_file.then(|| stat_fingerprint_from_meta_unix(&meta));
            let res = (canon.clone(), is_file, st);
            self.entries.insert(path.to_path_buf(), res.clone());
            self.entries.insert(canon, res.clone());
            Some(res)
        }

        fn canonicalize_inner(
            &mut self,
            path: &Path,
            depth: u8,
        ) -> Option<(PathBuf, bool, Option<StatFingerprint>)> {
            if let Some(hit) = self.entries.get(path) {
                return Some(hit.clone());
            }
            if depth > 32
                || !path.is_absolute()
                || (path != Path::new("/") && path.as_os_str().as_encoded_bytes().ends_with(b"/"))
            {
                return self.canonicalize_fallback(path);
            }
            use std::path::Component;
            let last = path.components().next_back()?;
            match last {
                Component::RootDir => Some((PathBuf::from("/"), false, None)),
                Component::CurDir => {
                    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
                    let res = self.canonicalize_inner(parent, depth + 1)?;
                    if res.1 {
                        return None;
                    }
                    self.entries.insert(path.to_path_buf(), res.clone());
                    Some(res)
                }
                Component::ParentDir => {
                    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
                    let (canon_parent, parent_is_file, _) =
                        self.canonicalize_inner(parent, depth + 1)?;
                    if parent_is_file {
                        return None;
                    }
                    let popped = canon_parent
                        .parent()
                        .unwrap_or_else(|| Path::new("/"))
                        .to_path_buf();
                    let res = (popped, false, None);
                    self.entries.insert(path.to_path_buf(), res.clone());
                    Some(res)
                }
                Component::Normal(name) => {
                    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
                    let (canon_parent, parent_is_file, _) =
                        self.canonicalize_inner(parent, depth + 1)?;
                    if parent_is_file {
                        return None;
                    }
                    let probe = canon_parent.join(name);
                    if let Some(hit) = self.entries.get(&probe) {
                        let res = hit.clone();
                        self.entries.insert(path.to_path_buf(), res.clone());
                        return Some(res);
                    }
                    let lmeta = std::fs::symlink_metadata(&probe).ok()?;
                    let ft = lmeta.file_type();
                    if !ft.is_symlink() {
                        let is_file = ft.is_file();
                        let st = is_file.then(|| stat_fingerprint_from_meta_unix(&lmeta));
                        let res = (probe.clone(), is_file, st);
                        self.entries.insert(probe, res.clone());
                        self.entries.insert(path.to_path_buf(), res.clone());
                        return Some(res);
                    }
                    let target = std::fs::read_link(&probe).ok()?;
                    let next = if target.is_absolute() {
                        target
                    } else {
                        canon_parent.join(target)
                    };
                    let res = self.canonicalize_inner(&next, depth + 1)?;
                    self.entries.insert(probe, res.clone());
                    self.entries.insert(path.to_path_buf(), res.clone());
                    Some(res)
                }
                Component::Prefix(_) => self.canonicalize_fallback(path),
            }
        }
    }

    /// Lazy stat-validated resolver for `/etc/ld.so.cache` soname lookups:
    /// checks the process-wide soname map and `rails-ld-cache-v1` XDG cache
    /// before opening/reading `/etc/ld.so.cache` (at most once via singleflight
    /// on any soname miss). Ambiguous / glibc-hwcaps entries (`Some(None)`) are
    /// NEVER cached and always fail closed.
    pub(super) struct LdCacheResolver<'a> {
        ld_path: &'a Path,
        ld_stat: &'a StatFingerprint,
        existing_xdg_dirs: &'a [Utf8PathBuf],
        write_xdg_dirs: &'a [Utf8PathBuf],
        cache_disabled: bool,
        in_mem_loaded: bool,
        entries: BTreeMap<String, Option<String>>,
        dirty: bool,
        raw_cache: Option<Arc<LdSoCache>>,
        pub(super) parse_failed: bool,
    }

    impl<'a> LdCacheResolver<'a> {
        pub(super) fn new(
            ld_path: &'a Path,
            ld_stat: &'a StatFingerprint,
            existing_xdg_dirs: &'a [Utf8PathBuf],
            write_xdg_dirs: &'a [Utf8PathBuf],
            cache_disabled: bool,
        ) -> Self {
            Self {
                ld_path,
                ld_stat,
                existing_xdg_dirs,
                write_xdg_dirs,
                cache_disabled,
                in_mem_loaded: false,
                entries: BTreeMap::new(),
                dirty: false,
                raw_cache: None,
                parse_failed: false,
            }
        }

        fn ensure_cached_entries_loaded(&mut self) {
            if self.in_mem_loaded || self.cache_disabled {
                return;
            }
            self.in_mem_loaded = true;
            let now_sec = current_unix_secs();
            if self.ld_stat.ino == 0 || is_stat_racy(self.ld_stat, now_sec) {
                return;
            }
            let key = (self.ld_path.to_path_buf(), StatCacheKey::from(self.ld_stat));
            if let Some(hit) = ld_soname_cache_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .cloned()
            {
                self.entries = hit;
                return;
            }
            if !self.existing_xdg_dirs.is_empty()
                && let Some(hit) = read_ld_so_cache_xdg(
                    self.existing_xdg_dirs,
                    self.ld_path,
                    self.ld_stat,
                    now_sec,
                )
            {
                let mut map = ld_soname_cache_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.len() >= 16 && !map.contains_key(&key) {
                    map.clear();
                }
                map.insert(key, hit.clone());
                self.entries = hit;
            }
        }

        fn ensure_raw_cache(&mut self) -> Option<Arc<LdSoCache>> {
            if let Some(ref c) = self.raw_cache {
                return Some(Arc::clone(c));
            }
            match LdSoCache::load_with_stat_at(self.ld_path, self.ld_stat) {
                Some(c) => {
                    self.raw_cache = Some(Arc::clone(&c));
                    Some(c)
                }
                None => {
                    self.parse_failed = true;
                    None
                }
            }
        }

        pub(super) fn lookup(&mut self, soname: &str) -> Option<Option<Option<PathBuf>>> {
            let mut res = self.lookup_many(&[soname])?;
            Some(res.pop().unwrap_or(None))
        }

        pub(super) fn lookup_many(
            &mut self,
            sonames: &[&str],
        ) -> Option<Vec<Option<Option<PathBuf>>>> {
            self.ensure_cached_entries_loaded();
            let mut out: Vec<Option<Option<PathBuf>>> = vec![None; sonames.len()];
            let mut miss_indices: Vec<usize> = Vec::new();
            let mut miss_names: Vec<&str> = Vec::new();

            for (i, &soname) in sonames.iter().enumerate() {
                if let Some(cached) = self.entries.get(soname) {
                    out[i] = cached.as_ref().map(|p| Some(PathBuf::from(p)));
                } else {
                    miss_indices.push(i);
                    miss_names.push(soname);
                }
            }

            if !miss_names.is_empty() {
                let raw = self.ensure_raw_cache()?;
                let raw_hits = raw.lookup_many(&miss_names);
                for (&idx, (&soname, hit)) in
                    miss_indices.iter().zip(miss_names.iter().zip(raw_hits))
                {
                    match hit {
                        Some(Some(p)) => {
                            let p_str = p.to_string_lossy().into_owned();
                            if !self.cache_disabled {
                                self.entries.insert(soname.to_owned(), Some(p_str.clone()));
                                self.dirty = true;
                            }
                            out[idx] = Some(Some(PathBuf::from(p_str)));
                        }
                        Some(None) => {
                            // Ambiguous / glibc-hwcaps override: NEVER cache, fail closed.
                            out[idx] = Some(None);
                        }
                        None => {
                            if !self.cache_disabled {
                                self.entries.insert(soname.to_owned(), None);
                                self.dirty = true;
                            }
                            out[idx] = None;
                        }
                    }
                }
                // Publish newly resolved sonames immediately to the in-process
                // map so concurrent `rails` + `rspec` probes in the same process
                // (e.g., `base_ruby` + `sqlite3`) share them without a second
                // `/etc/ld.so.cache` lookup or missing keys on cold XDG write.
                if self.dirty
                    && !self.cache_disabled
                    && self.ld_stat.ino != 0
                    && !is_stat_racy(self.ld_stat, current_unix_secs())
                {
                    let key = (self.ld_path.to_path_buf(), StatCacheKey::from(self.ld_stat));
                    let mut map = ld_soname_cache_map()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if map.len() >= 16 && !map.contains_key(&key) {
                        map.clear();
                    }
                    let entry = map.entry(key).or_default();
                    for (k, v) in &self.entries {
                        entry.insert(k.clone(), v.clone());
                    }
                }
            }

            Some(out)
        }

        pub(super) fn into_pending(self) -> Option<PendingLdSoCache> {
            if !self.dirty || self.cache_disabled || self.entries.is_empty() {
                return None;
            }
            let now_sec = current_unix_secs();
            if self.ld_stat.ino == 0 || is_stat_racy(self.ld_stat, now_sec) {
                return None;
            }
            let key = (self.ld_path.to_path_buf(), StatCacheKey::from(self.ld_stat));
            let merged = {
                let mut map = ld_soname_cache_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.len() >= 16 && !map.contains_key(&key) {
                    map.clear();
                }
                let entry = map.entry(key).or_default();
                for (k, v) in self.entries {
                    entry.insert(k, v);
                }
                entry.clone()
            };
            if self.write_xdg_dirs.is_empty() {
                return None;
            }
            Some(PendingLdSoCache {
                cache_dirs: self.write_xdg_dirs.to_vec(),
                cache_key: ld_cache_xdg_key(self.ld_path, self.ld_stat),
                ld_so_cache_path: self.ld_path.to_path_buf(),
                ld_so_cache_stat: self.ld_stat.clone(),
                entries: merged,
                had_existing_xdg: !self.existing_xdg_dirs.is_empty(),
            })
        }
    }

    fn ld_soname_cache_contains_all(
        ld_path: &Path,
        ld_stat: &StatFingerprint,
        sonames: &[&str],
    ) -> bool {
        if ld_stat.ino == 0 || sonames.is_empty() {
            return false;
        }
        let key = (ld_path.to_path_buf(), StatCacheKey::from(ld_stat));
        let map = ld_soname_cache_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&key)
            .is_some_and(|entries| sonames.iter().all(|s| entries.contains_key(*s)))
    }

    pub(super) fn resolve_soname_with_resolver(
        soname: &str,
        origin_dir: &Path,
        rpaths: &[&str],
        runpaths: &[&str],
        ld_resolver: &mut LdCacheResolver<'_>,
        canon_cache: &mut CanonCache,
    ) -> Option<PathBuf> {
        if soname.contains('/') {
            return canon_cache.canonicalize_file(Path::new(soname));
        }
        if runpaths.is_empty() {
            for rp in rpaths {
                let dir = expand_origin(rp, origin_dir)?;
                if canon_cache.rpath_dir_contains(&dir, soname) {
                    let cand = dir.join(soname);
                    if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                        return Some(canon);
                    }
                }
            }
        }
        for rp in runpaths {
            let dir = expand_origin(rp, origin_dir)?;
            if canon_cache.rpath_dir_contains(&dir, soname) {
                let cand = dir.join(soname);
                if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                    return Some(canon);
                }
            }
        }
        if let Some(entry) = ld_resolver.lookup(soname)? {
            // Fail closed if ld.so.cache had a glibc-hwcaps override for this soname.
            let cached = entry?;
            if let Some(canon) = canon_cache.canonicalize_file(&cached) {
                return Some(canon);
            }
        }
        for d in DEFAULT_LIB_DIRS {
            let cand = Path::new(d).join(soname);
            if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                return Some(canon);
            }
        }
        None
    }

    pub(super) fn resolve_sonames_batch_with_resolver(
        sonames: &[&str],
        origin_dir: &Path,
        rpaths: &[&str],
        runpaths: &[&str],
        ld_resolver: &mut LdCacheResolver<'_>,
        canon_cache: &mut CanonCache,
    ) -> Option<Vec<PathBuf>> {
        if sonames.is_empty() {
            return Some(Vec::new());
        }
        if sonames.len() == 1 {
            return Some(vec![resolve_soname_with_resolver(
                sonames[0],
                origin_dir,
                rpaths,
                runpaths,
                ld_resolver,
                canon_cache,
            )?]);
        }
        let mut expanded_rpaths: Vec<PathBuf> = Vec::new();
        if runpaths.is_empty() {
            expanded_rpaths.reserve(rpaths.len());
            for rp in rpaths {
                expanded_rpaths.push(expand_origin(rp, origin_dir)?);
            }
        }
        let mut expanded_runpaths: Vec<PathBuf> = Vec::with_capacity(runpaths.len());
        for rp in runpaths {
            expanded_runpaths.push(expand_origin(rp, origin_dir)?);
        }

        let mut resolved: Vec<Option<PathBuf>> = vec![None; sonames.len()];
        let mut ld_indices: Vec<usize> = Vec::new();
        let mut ld_names: Vec<&str> = Vec::new();

        for (idx, &soname) in sonames.iter().enumerate() {
            if soname.contains('/') {
                resolved[idx] = Some(canon_cache.canonicalize_file(Path::new(soname))?);
                continue;
            }
            let mut found = None;
            if expanded_runpaths.is_empty() {
                for dir in &expanded_rpaths {
                    if canon_cache.rpath_dir_contains(dir, soname)
                        && let Some(canon) = canon_cache.canonicalize_file(&dir.join(soname))
                    {
                        found = Some(canon);
                        break;
                    }
                }
            }
            if found.is_none() {
                for dir in &expanded_runpaths {
                    if canon_cache.rpath_dir_contains(dir, soname)
                        && let Some(canon) = canon_cache.canonicalize_file(&dir.join(soname))
                    {
                        found = Some(canon);
                        break;
                    }
                }
            }
            if let Some(canon) = found {
                resolved[idx] = Some(canon);
            } else {
                ld_indices.push(idx);
                ld_names.push(soname);
            }
        }

        if !ld_names.is_empty() {
            let ld_hits = ld_resolver.lookup_many(&ld_names)?;
            for (&idx, (&soname, hit)) in ld_indices.iter().zip(ld_names.iter().zip(ld_hits)) {
                let mut found = None;
                if let Some(entry) = hit {
                    // Fail closed if ld.so.cache had a glibc-hwcaps override.
                    let cached = entry?;
                    if let Some(canon) = canon_cache.canonicalize_file(&cached) {
                        found = Some(canon);
                    }
                }
                if found.is_none() {
                    for d in DEFAULT_LIB_DIRS {
                        if let Some(canon) =
                            canon_cache.canonicalize_file(&Path::new(d).join(soname))
                        {
                            found = Some(canon);
                            break;
                        }
                    }
                }
                resolved[idx] = Some(found?);
            }
        }

        resolved.into_iter().collect()
    }

    pub(super) fn load_rbconfig_extracted_with_xdg(
        rbconfig_path: &Path,
        existing_xdg_dirs: &[Utf8PathBuf],
        write_xdg_dirs: &[Utf8PathBuf],
        cache_disabled: bool,
    ) -> Result<
        (
            StatFingerprint,
            RbConfigExtracted,
            Option<PendingRbConfigCache>,
        ),
        &'static str,
    > {
        let now_sec = current_unix_secs();
        let has_inproc = !cache_disabled
            && !rbconfig_inproc_cache_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
        if !cache_disabled
            && (has_inproc || !existing_xdg_dirs.is_empty())
            && let Ok(meta) = std::fs::metadata(rbconfig_path)
            && meta.is_file()
        {
            let cur_stat = stat_fingerprint_from_meta_unix(&meta);
            if cur_stat.ino != 0 && !is_stat_racy(&cur_stat, now_sec) {
                let key = (rbconfig_path.to_path_buf(), StatCacheKey::from(&cur_stat));
                if let Some(hit) = rbconfig_inproc_cache_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&key)
                    .cloned()
                {
                    return Ok((cur_stat, hit, None));
                }
                if !existing_xdg_dirs.is_empty()
                    && let Some(hit) =
                        read_rbconfig_xdg(existing_xdg_dirs, rbconfig_path, &cur_stat, now_sec)
                {
                    let mut map = rbconfig_inproc_cache_map()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if map.len() >= 16 && !map.contains_key(&key) {
                        map.clear();
                    }
                    map.insert(key, hit.clone());
                    return Ok((cur_stat, hit, None));
                }
            }
        }

        #[cfg(test)]
        record_rbconfig_disk_read(rbconfig_path);
        let Some((rbconfig_stat, rbconfig_bytes)) = read_regular_file_with_stat(rbconfig_path)
        else {
            return Err("rbconfig_missing");
        };
        let Some(rbcfg) = ParsedRbConfig::parse_bytes(rbconfig_path, &rbconfig_bytes) else {
            return Err("rbconfig_parse");
        };
        let extracted = RbConfigExtracted {
            major: rbcfg.get_expanded("MAJOR").ok_or("rbconfig_major")?,
            minor: rbcfg.get_expanded("MINOR").ok_or("rbconfig_minor")?,
            teeny: rbcfg.get_expanded("TEENY").ok_or("rbconfig_teeny")?,
            patchlevel: rbcfg
                .get_expanded("PATCHLEVEL")
                .ok_or("rbconfig_patchlevel")?,
            arch: rbcfg.get_expanded("arch").ok_or("rbconfig_arch")?,
            host_cpu: rbcfg.get_expanded("host_cpu").ok_or("rbconfig_host_cpu")?,
            host_os: rbcfg.get_expanded("host_os").ok_or("rbconfig_host_os")?,
            ruby_version: rbcfg
                .get_expanded("ruby_version")
                .ok_or("rbconfig_api_ver")?,
            rubylibprefix: rbcfg
                .get_expanded("rubylibprefix")
                .ok_or("rbconfig_rubylibprefix")?,
            rubyarchdir: rbcfg
                .get_expanded("rubyarchdir")
                .ok_or("rbconfig_rubyarchdir")?,
            libdir: rbcfg.get_expanded("libdir").ok_or("rbconfig_libdir")?,
            libruby: rbcfg.get_expanded("LIBRUBY").ok_or("rbconfig_libruby")?,
            enable_shared: rbcfg
                .get_expanded("ENABLE_SHARED")
                .ok_or("rbconfig_enable_shared")?,
            ruby_search_path: rbcfg
                .get_expanded("RUBY_SEARCH_PATH")
                .ok_or("rbconfig_search_path")?,
        };

        let pending = if !cache_disabled
            && rbconfig_stat.ino != 0
            && !is_stat_racy(&rbconfig_stat, now_sec)
            && rbconfig_extracted_valid(&extracted)
        {
            let key = (
                rbconfig_path.to_path_buf(),
                StatCacheKey::from(&rbconfig_stat),
            );
            {
                let mut map = rbconfig_inproc_cache_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.len() >= 16 && !map.contains_key(&key) {
                    map.clear();
                }
                map.insert(key, extracted.clone());
            }
            (!write_xdg_dirs.is_empty()).then(|| PendingRbConfigCache {
                cache_dirs: write_xdg_dirs.to_vec(),
                cache_key: rbconfig_xdg_key(rbconfig_path, &rbconfig_stat),
                rbconfig_path: rbconfig_path.to_path_buf(),
                rbconfig_stat: rbconfig_stat.clone(),
                extracted: extracted.clone(),
            })
        } else {
            None
        };

        Ok((rbconfig_stat, extracted, pending))
    }

    #[cfg(test)]
    pub(super) fn resolve_soname_cached(
        soname: &str,
        origin_dir: &Path,
        rpaths: &[&str],
        runpaths: &[&str],
        ld_cache: &LdSoCache,
        canon_cache: &mut CanonCache,
    ) -> Option<PathBuf> {
        if soname.contains('/') {
            return canon_cache.canonicalize_file(Path::new(soname));
        }
        if runpaths.is_empty() {
            for rp in rpaths {
                let dir = expand_origin(rp, origin_dir)?;
                if canon_cache.rpath_dir_contains(&dir, soname) {
                    let cand = dir.join(soname);
                    if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                        return Some(canon);
                    }
                }
            }
        }
        for rp in runpaths {
            let dir = expand_origin(rp, origin_dir)?;
            if canon_cache.rpath_dir_contains(&dir, soname) {
                let cand = dir.join(soname);
                if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                    return Some(canon);
                }
            }
        }
        if let Some(entry) = ld_cache.lookup(soname) {
            // Fail closed if ld.so.cache had a glibc-hwcaps override for this soname.
            let cached = entry?;
            if let Some(canon) = canon_cache.canonicalize_file(cached) {
                return Some(canon);
            }
        }
        for d in DEFAULT_LIB_DIRS {
            let cand = Path::new(d).join(soname);
            if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                return Some(canon);
            }
        }
        None
    }

    /// Resolve a batch of `DT_NEEDED` sonames sharing the same `origin_dir`,
    /// `rpaths`, and `runpaths`, scanning `/etc/ld.so.cache` at most once.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn resolve_sonames_batch(
        sonames: &[&str],
        origin_dir: &Path,
        rpaths: &[&str],
        runpaths: &[&str],
        ld_cache: &LdSoCache,
        canon_cache: &mut CanonCache,
    ) -> Option<Vec<PathBuf>> {
        if sonames.is_empty() {
            return Some(Vec::new());
        }
        if sonames.len() == 1 {
            return Some(vec![resolve_soname_cached(
                sonames[0],
                origin_dir,
                rpaths,
                runpaths,
                ld_cache,
                canon_cache,
            )?]);
        }
        let mut expanded_rpaths: Vec<PathBuf> = Vec::new();
        if runpaths.is_empty() {
            expanded_rpaths.reserve(rpaths.len());
            for rp in rpaths {
                expanded_rpaths.push(expand_origin(rp, origin_dir)?);
            }
        }
        let mut expanded_runpaths: Vec<PathBuf> = Vec::with_capacity(runpaths.len());
        for rp in runpaths {
            expanded_runpaths.push(expand_origin(rp, origin_dir)?);
        }

        let mut resolved: Vec<Option<PathBuf>> = vec![None; sonames.len()];
        let mut ld_indices: Vec<usize> = Vec::new();
        let mut ld_names: Vec<&str> = Vec::new();

        for (idx, &soname) in sonames.iter().enumerate() {
            if soname.contains('/') {
                resolved[idx] = Some(canon_cache.canonicalize_file(Path::new(soname))?);
                continue;
            }
            let mut found = None;
            if expanded_runpaths.is_empty() {
                for dir in &expanded_rpaths {
                    if canon_cache.rpath_dir_contains(dir, soname)
                        && let Some(canon) = canon_cache.canonicalize_file(&dir.join(soname))
                    {
                        found = Some(canon);
                        break;
                    }
                }
            }
            if found.is_none() {
                for dir in &expanded_runpaths {
                    if canon_cache.rpath_dir_contains(dir, soname)
                        && let Some(canon) = canon_cache.canonicalize_file(&dir.join(soname))
                    {
                        found = Some(canon);
                        break;
                    }
                }
            }
            if let Some(canon) = found {
                resolved[idx] = Some(canon);
            } else {
                ld_indices.push(idx);
                ld_names.push(soname);
            }
        }

        if !ld_names.is_empty() {
            let ld_hits = ld_cache.lookup_many(&ld_names);
            for (&idx, (&soname, hit)) in ld_indices.iter().zip(ld_names.iter().zip(ld_hits)) {
                let mut found = None;
                if let Some(entry) = hit {
                    // Fail closed if ld.so.cache had a glibc-hwcaps override.
                    let cached = entry?;
                    if let Some(canon) = canon_cache.canonicalize_file(cached) {
                        found = Some(canon);
                    }
                }
                if found.is_none() {
                    for d in DEFAULT_LIB_DIRS {
                        if let Some(canon) =
                            canon_cache.canonicalize_file(&Path::new(d).join(soname))
                        {
                            found = Some(canon);
                            break;
                        }
                    }
                }
                resolved[idx] = Some(found?);
            }
        }

        resolved.into_iter().collect()
    }

    fn unquote_rbconfig_literal<'a>(s: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        use std::borrow::Cow;
        let s = s.trim();
        if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
            let inner = &s[1..s.len() - 1];
            if !inner.contains('\\') {
                return Some(Cow::Borrowed(inner));
            }
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next()? {
                        '\\' => out.push('\\'),
                        '\'' => out.push('\''),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            return Some(Cow::Owned(out));
        }
        if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
            let inner = &s[1..s.len() - 1];
            if !inner.contains('\\') && !inner.contains("#{") {
                return Some(Cow::Borrowed(inner));
            }
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '#' && chars.peek() == Some(&'{') {
                    // Fail closed on Ruby string interpolation.
                    return None;
                }
                if c == '\\' {
                    match chars.next()? {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        't' => out.push('\t'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        '#' => out.push('#'),
                        _ => return None,
                    }
                } else {
                    out.push(c);
                }
            }
            return Some(Cow::Owned(out));
        }
        None
    }

    pub(super) struct ParsedRbConfig<'a> {
        rbconfig_dir: &'a str,
        topdir: Option<&'a str>,
        entries: Vec<(std::borrow::Cow<'a, str>, &'a str)>,
    }

    impl<'a> ParsedRbConfig<'a> {
        pub(super) fn parse_bytes(path: &'a Path, raw_bytes: &'a [u8]) -> Option<Self> {
            use std::borrow::Cow;
            let rbconfig_dir = path.parent()?.to_str()?;
            let mut topdir: Option<&'a str> = None;
            let mut saw_topdir = false;
            let mut in_config = false;
            let mut saw_makefile_config = false;
            let mut entries: Vec<(Cow<'a, str>, &'a str)> = Vec::with_capacity(384);

            for line_bytes in raw_bytes.split(|&b| b == b'\n') {
                let Ok(line) = std::str::from_utf8(line_bytes) else {
                    continue;
                };
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if !in_config {
                    if let Some(rest) = t.strip_prefix("TOPDIR = File.dirname(__FILE__).chomp!(")
                        && let Some(arg) = rest.strip_suffix(')')
                    {
                        let suffix = unquote_rbconfig_literal(arg)?;
                        topdir = rbconfig_dir.strip_suffix(suffix.as_ref());
                        saw_topdir = true;
                        continue;
                    }
                    if t == "CONFIG = {}" {
                        in_config = true;
                    }
                    continue;
                }
                if t == "MAKEFILE_CONFIG = {}" {
                    saw_makefile_config = true;
                    break;
                }
                let Some(rest) = t.strip_prefix("CONFIG[") else {
                    continue;
                };
                let (key_raw, rhs_raw) = rest.split_once("] = ")?;
                // Fast path for plain double-quoted ASCII keys (almost all ~350
                // lines in MRI rbconfig.rb) without unquoting unused values.
                let key = if key_raw.len() >= 2
                    && key_raw.starts_with('"')
                    && key_raw.ends_with('"')
                    && !key_raw.contains('\\')
                    && !key_raw.contains("#{")
                {
                    Cow::Borrowed(&key_raw[1..key_raw.len() - 1])
                } else {
                    unquote_rbconfig_literal(key_raw)?
                };
                entries.push((key, rhs_raw.trim()));
            }

            if !saw_topdir || !in_config || !saw_makefile_config {
                return None;
            }
            Some(ParsedRbConfig {
                rbconfig_dir,
                topdir,
                entries,
            })
        }

        fn lookup_raw(&self, key: &str) -> Option<(&str, Option<std::borrow::Cow<'a, str>>)> {
            use std::borrow::Cow;
            let (stored_key, rhs) = self
                .entries
                .iter()
                .rev()
                .find(|(k, _)| k.len() == key.len() && k.as_ref() == key)?;
            let val = if *rhs == "DESTDIR" {
                Some(Cow::Borrowed(""))
            } else if *rhs == "File.dirname(__FILE__)" {
                Some(Cow::Borrowed(self.rbconfig_dir))
            } else if let Some(inner) = rhs
                .strip_prefix("(TOPDIR || DESTDIR + ")
                .and_then(|s| s.strip_suffix(')'))
            {
                let fallback = unquote_rbconfig_literal(inner)?;
                Some(match self.topdir {
                    Some(td) => Cow::Borrowed(td),
                    None => fallback,
                })
            } else {
                unquote_rbconfig_literal(rhs)
            };
            Some((stored_key.as_ref(), val))
        }

        pub(super) fn get_expanded(&self, key: &str) -> Option<String> {
            let mut visiting = BTreeSet::new();
            self.expand_key(key, &mut visiting)
        }

        fn expand_key<'k>(
            &'k self,
            key: &'k str,
            visiting: &mut BTreeSet<&'k str>,
        ) -> Option<String> {
            if !visiting.insert(key) {
                return None;
            }
            let (_, raw_val) = self.lookup_raw(key)?;
            let raw_val = raw_val?;
            let expanded = self.expand_str(raw_val.as_ref(), visiting)?;
            visiting.remove(key);
            Some(expanded)
        }

        fn expand_str<'k>(&'k self, val: &str, visiting: &mut BTreeSet<&'k str>) -> Option<String> {
            if !val.contains('$') {
                return Some(val.to_owned());
            }
            let bytes = val.as_bytes();
            let mut out = String::with_capacity(val.len());
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] != b'$' {
                    let ch = val[i..].chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                if i + 1 >= bytes.len() {
                    out.push('$');
                    break;
                }
                match bytes[i + 1] {
                    b'$' => {
                        out.push('$');
                        i += 2;
                    }
                    b'(' | b'{' => {
                        let close = if bytes[i + 1] == b'(' { b')' } else { b'}' };
                        let rel_end = bytes[i + 2..].iter().position(|&b| b == close)?;
                        let var_expr = &val[i + 2..i + 2 + rel_end];
                        // Fail closed on Makefile `:pat=sub` substitutions.
                        if var_expr.contains(':') {
                            return None;
                        }
                        if let Some((stored_key, _)) = self
                            .entries
                            .iter()
                            .rev()
                            .find(|(k, _)| k.len() == var_expr.len() && k.as_ref() == var_expr)
                        {
                            let rep = self.expand_key(stored_key.as_ref(), visiting)?;
                            out.push_str(&rep);
                        } else {
                            out.push_str(&val[i..i + 2 + rel_end + 1]);
                        }
                        i += 2 + rel_end + 1;
                    }
                    _ => {
                        out.push('$');
                        i += 1;
                    }
                }
            }
            Some(out)
        }
    }

    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn contains_word(haystack: &str, word: &str) -> bool {
        let hb = haystack.as_bytes();
        let wb = word.as_bytes();
        if wb.is_empty() || hb.len() < wb.len() {
            return false;
        }
        let mut start = 0usize;
        while let Some(pos) = haystack[start..].find(word) {
            let abs = start + pos;
            let left_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
            let right_ok = abs + wb.len() == hb.len() || !is_ident_byte(hb[abs + wb.len()]);
            if left_ok && right_ok {
                return true;
            }
            start = abs + 1;
        }
        false
    }

    const ALLOWED_SQLITE_REQUIRES: &[&str] = &[
        "sqlite3/sqlite3_native",
        "sqlite3/#{$1}/sqlite3_native",
        "sqlite3/database",
        "sqlite3/version",
        "sqlite3/version_info",
        "sqlite3/constants",
        "sqlite3/errors",
        "sqlite3/pragmas",
        "sqlite3/resultset",
        "sqlite3/statement",
        "sqlite3/translator",
        "sqlite3/value",
    ];

    /// Pure-Rust mirror of `DIRECT_RUBY_SCRIPT`'s `standard_sqlite_loader` check.
    pub(super) fn is_standard_sqlite_loader(rb_src: &str) -> bool {
        let mut rb_code = String::with_capacity(rb_src.len());
        for line in rb_src.lines() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with('#') {
                rb_code.push_str(line);
            }
            rb_code.push('\n');
        }
        if !rb_code.contains("sqlite3_native") {
            return false;
        }
        for forbidden in [
            "FFI",
            "Fiddle",
            "DL",
            "dlopen",
            "SQLITE_LOADED_VERSION",
            "load",
            "autoload",
        ] {
            if contains_word(&rb_code, forbidden) {
                return false;
            }
        }
        // Every `\brequire(?:_relative)?\b` must match `require(?:_relative)?\s*\(?\s*["']([^"']+)["']`
        // with an allowed argument.
        let bytes = rb_code.as_bytes();
        let mut i = 0usize;
        let mut req_count = 0usize;
        while i < bytes.len() {
            if !rb_code[i..].starts_with("require") {
                i += 1;
                continue;
            }
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            if !left_ok {
                i += 1;
                continue;
            }
            let mut j = i + "require".len();
            if rb_code[j..].starts_with("_relative") {
                j += "_relative".len();
            }
            let right_ok = j == bytes.len() || !is_ident_byte(bytes[j]);
            if !right_ok {
                i += 1;
                continue;
            }
            req_count += 1;
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b'(' {
                k += 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
            }
            if k >= bytes.len() || (bytes[k] != b'"' && bytes[k] != b'\'') {
                return false;
            }
            let quote = bytes[k];
            k += 1;
            let arg_start = k;
            while k < bytes.len() && bytes[k] != quote && bytes[k] != b'\n' {
                k += 1;
            }
            if k >= bytes.len() || bytes[k] != quote {
                return false;
            }
            let arg = &rb_code[arg_start..k];
            if !ALLOWED_SQLITE_REQUIRES.contains(&arg) {
                return false;
            }
            i = k + 1;
        }
        req_count > 0
    }

    fn is_dotted_version(s: &str, min_parts: usize, max_parts: usize) -> bool {
        let mut count = 0usize;
        for part in s.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            count += 1;
        }
        (min_parts..=max_parts).contains(&count)
    }

    #[cfg(target_os = "linux")]
    fn canonicalize_open_file_linux(file: &std::fs::File) -> Option<PathBuf> {
        use std::os::unix::io::AsRawFd;
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let resolved = std::fs::read_link(fd_path).ok()?;
        let bytes = resolved.as_os_str().as_encoded_bytes();
        if !bytes.starts_with(b"/") || bytes.ends_with(b" (deleted)") {
            return None;
        }
        Some(resolved)
    }

    type OpenedSqliteSo = (PathBuf, PathBuf, Option<(std::fs::File, StatFingerprint)>);

    fn resolve_sqlite_native_so_open(
        sqlite_root: &Path,
        found_fn: &str,
        arch: &str,
        api_ver: &str,
        minor_ver: &str,
        canon_cache: &mut CanonCache,
    ) -> Option<OpenedSqliteSo> {
        let lib_dir = sqlite_root.join("gems").join(found_fn).join("lib");
        let ext_dir = sqlite_root
            .join("extensions")
            .join(arch)
            .join(api_ver)
            .join(found_fn);
        let search_dirs: Vec<PathBuf> = if ext_dir.is_dir() {
            vec![ext_dir, lib_dir]
        } else {
            vec![lib_dir]
        };
        let try_open_cand =
            |cand: PathBuf, canon_cache: &mut CanonCache| -> Option<OpenedSqliteSo> {
                #[cfg(target_os = "linux")]
                {
                    if let Ok(file) = std::fs::File::open(&cand) {
                        if let Ok(meta) = file.metadata()
                            && meta.is_file()
                            && let Some(canon) = canonicalize_open_file_linux(&file)
                        {
                            let st = stat_fingerprint_from_meta_unix(&meta);
                            if let Some(parent) = canon.parent() {
                                canon_cache.seed_canonical_dir(parent);
                            }
                            return Some((cand, canon, Some((file, st))));
                        }
                        return None;
                    }
                }
                if let Some(canon) = canon_cache.canonicalize_file(&cand) {
                    return Some((cand, canon, None));
                }
                None
            };
        let minor_rel = PathBuf::from("sqlite3")
            .join(minor_ver)
            .join("sqlite3_native.so");
        for d in &search_dirs {
            if let Some(found) = try_open_cand(d.join(&minor_rel), canon_cache) {
                return Some(found);
            }
        }
        let plain_rel = PathBuf::from("sqlite3").join("sqlite3_native.so");
        for d in &search_dirs {
            if let Some(found) = try_open_cand(d.join(&plain_rel), canon_cache) {
                return Some(found);
            }
        }
        None
    }

    type DynMeta = (
        Option<String>,
        Option<String>,
        Vec<String>,
        Vec<String>,
        Vec<String>,
    );

    #[cfg(test)]
    pub(super) fn sys_elf_meta_parse_count(path: &Path) -> usize {
        sys_elf_meta_parse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sys_elf_meta_parse_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sys_elf_meta_parse(path: &Path) {
        *sys_elf_meta_parse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    #[derive(Clone)]
    enum SysElfMetaFlight {
        InFlight,
        Ready(DynMeta),
        Failed,
    }

    type SysElfMetaKey = (PathBuf, StatCacheKey);
    type SysElfMetaSlot = Arc<(Mutex<SysElfMetaFlight>, Condvar)>;
    type SysElfMetaMap = Mutex<HashMap<SysElfMetaKey, SysElfMetaSlot>>;

    fn sys_elf_meta_map() -> &'static SysElfMetaMap {
        static MAP: OnceLock<SysElfMetaMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct SysElfMetaGuard {
        slot: SysElfMetaSlot,
        done: bool,
    }

    impl SysElfMetaGuard {
        fn complete(mut self, meta: Option<DynMeta>) {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = match meta {
                Some(m) => SysElfMetaFlight::Ready(m),
                None => SysElfMetaFlight::Failed,
            };
            cv.notify_all();
            self.done = true;
        }
    }

    impl Drop for SysElfMetaGuard {
        fn drop(&mut self) {
            if !self.done {
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, SysElfMetaFlight::InFlight) {
                    *st = SysElfMetaFlight::Failed;
                    cv.notify_all();
                }
            }
        }
    }

    /// Seed the process-wide system-DSO metadata cache from an already-parsed
    /// `Elf64File` (e.g., `libruby.so`, `psych.so`, `libyaml-0.so`) when its
    /// stat is non-racy so concurrent or subsequent projects skip re-opening it.
    pub(super) fn sys_elf_meta_seed(
        cur_path: &Path,
        stat: &StatFingerprint,
        meta: &DynMeta,
        now_sec: i64,
    ) {
        if stat.ino == 0 || is_stat_racy(stat, now_sec) {
            return;
        }
        let key: SysElfMetaKey = (cur_path.to_path_buf(), StatCacheKey::from(stat));
        let mut map = sys_elf_meta_map().lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 256 && !map.contains_key(&key) {
            map.clear();
        }
        map.entry(key).or_insert_with(|| {
            Arc::new((
                Mutex::new(SysElfMetaFlight::Ready(meta.clone())),
                Condvar::new(),
            ))
        });
    }

    /// Look up or parse a canonical DSO's `PT_INTERP`/`DT_SONAME`/`DT_NEEDED`/
    /// `DT_RPATH`/`DT_RUNPATH` metadata via an in-process singleflight cache
    /// keyed on `(canonical_path, StatFingerprint)` with fail-closed racy-stat
    /// and mid-read mutation guards.
    pub(super) fn sys_elf_meta_lookup_or_parse(
        cur_path: &Path,
        known_stat: Option<&StatFingerprint>,
        allow_cache: bool,
        now_sec: i64,
    ) -> Option<(StatFingerprint, DynMeta)> {
        let cur_stat = if allow_cache {
            known_stat.cloned().or_else(|| stat_fingerprint(cur_path))
        } else {
            None
        };
        let cacheable_stat = cur_stat.filter(|st| st.ino != 0 && !is_stat_racy(st, now_sec));

        if let Some(key_stat) = cacheable_stat {
            let key: SysElfMetaKey = (cur_path.to_path_buf(), StatCacheKey::from(&key_stat));
            let (slot, is_owner, already_ready) = {
                let mut map = sys_elf_meta_map().lock().unwrap_or_else(|e| e.into_inner());
                if map.len() >= 256 && !map.contains_key(&key) {
                    map.clear();
                }
                match map.get(&key) {
                    Some(existing) => {
                        let (lock, _) = &**existing;
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        match &*st {
                            SysElfMetaFlight::Ready(m) => {
                                (Arc::clone(existing), false, Some(m.clone()))
                            }
                            SysElfMetaFlight::Failed => {
                                *st = SysElfMetaFlight::InFlight;
                                (Arc::clone(existing), true, None)
                            }
                            SysElfMetaFlight::InFlight => (Arc::clone(existing), false, None),
                        }
                    }
                    None => {
                        let s = Arc::new((Mutex::new(SysElfMetaFlight::InFlight), Condvar::new()));
                        map.insert(key, Arc::clone(&s));
                        (s, true, None)
                    }
                }
            };

            if let Some(m) = already_ready {
                return Some((key_stat, m));
            }

            if !is_owner {
                let (lock, cv) = &*slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                while matches!(*st, SysElfMetaFlight::InFlight) {
                    st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if let SysElfMetaFlight::Ready(m) = &*st {
                    return Some((key_stat, m.clone()));
                }
                return None;
            }

            let guard = SysElfMetaGuard { slot, done: false };
            #[cfg(test)]
            record_sys_elf_meta_parse(cur_path);
            let Some(e) = Elf64File::open_with_interp(cur_path, DynsymMode::None, false) else {
                guard.complete(None);
                return None;
            };
            let m: DynMeta = (e.interp, e.soname, e.needed, e.rpaths, e.runpaths);
            if e.stat == key_stat && !is_stat_racy(&e.stat, now_sec) {
                guard.complete(Some(m.clone()));
            } else {
                // File mutated mid-read or became racy: fail closed on caching.
                guard.complete(None);
            }
            return Some((e.stat, m));
        }

        #[cfg(test)]
        record_sys_elf_meta_parse(cur_path);
        let e = Elf64File::open_with_interp(cur_path, DynsymMode::None, false)?;
        let m: DynMeta = (e.interp, e.soname, e.needed, e.rpaths, e.runpaths);
        Some((e.stat, m))
    }

    struct PsychYamlProbed {
        psych_canon: PathBuf,
        psych_elf: Elf64File,
        yaml_soname: String,
        yaml_path: PathBuf,
        yaml_elf: Elf64File,
        yaml_ver: String,
    }

    fn probe_psych_and_libyaml(
        rubyarchdir: &Path,
        ld_resolver: &mut LdCacheResolver<'_>,
        canon_cache: &mut CanonCache,
    ) -> Result<PsychYamlProbed, &'static str> {
        let psych_path = rubyarchdir.join("psych.so");
        let Some(psych_canon) = canon_cache.canonicalize(&psych_path) else {
            return Err("psych_canon");
        };
        // `psych.so` places `.dynstr` on page 1 (`~5.3 KiB`), so an 8 KiB head
        // read covers both the ELF header (page 0) and `.dynstr` (page 1) in a
        // single `pread64` (`3 -> 2` `pread64`s, `0` extra evicted pages).
        let Some(psych_elf) =
            Elf64File::open_with_interp_head_cap(&psych_canon, DynsymMode::None, false, 8_192)
        else {
            return Err("psych_elf_parse");
        };
        let psych_rpaths = psych_elf.rpaths_refs();
        let psych_runpaths = psych_elf.runpaths_refs();
        let Some(yaml_soname) = psych_elf
            .needed
            .iter()
            .find(|s| s.starts_with("libyaml-") || s.starts_with("libyaml.so"))
            .cloned()
        else {
            return Err("psych_no_libyaml");
        };
        let Some(yaml_path) = resolve_soname_with_resolver(
            &yaml_soname,
            psych_canon.parent().unwrap_or_else(|| Path::new("/")),
            &psych_rpaths,
            &psych_runpaths,
            ld_resolver,
            canon_cache,
        ) else {
            return Err(if ld_resolver.parse_failed {
                "ld_cache_parse"
            } else {
                "libyaml_resolve"
            });
        };
        let Some(yaml_elf) = Elf64File::open_with_interp(&yaml_path, DynsymMode::Lookup, false)
        else {
            return Err("libyaml_elf_parse");
        };
        let Some(yvs_sym) = yaml_elf
            .find_dynsym("yaml_get_version_string")
            .filter(|s| s.sym_type() == STT_FUNC)
        else {
            return Err("libyaml_sym");
        };
        let yv_sym = yaml_elf
            .find_dynsym("yaml_get_version")
            .filter(|s| s.sym_type() == STT_FUNC);
        let Some((yaml_ver, yv_tuple)) =
            yaml_elf.read_x86_64_yaml_versions(yvs_sym.st_value, yv_sym.map(|s| s.st_value))
        else {
            return Err("libyaml_decode");
        };
        if !is_dotted_version(&yaml_ver, 3, 3) {
            return Err("libyaml_bad_ver");
        }
        if let Some((maj, min, pat)) = yv_tuple
            && format!("{maj}.{min}.{pat}") != yaml_ver
        {
            return Err("libyaml_ver_mismatch");
        }
        Ok(PsychYamlProbed {
            psych_canon,
            psych_elf,
            yaml_soname,
            yaml_path,
            yaml_elf,
            yaml_ver,
        })
    }

    fn probe_base_ruby(
        ruby_bin: &NativeBinaryIdentity,
        ld_resolver: &mut LdCacheResolver<'_>,
        existing_rbconfig_dirs: &[Utf8PathBuf],
        write_rbconfig_dirs: &[Utf8PathBuf],
        cache_disabled: bool,
    ) -> Result<(BaseRubyResolved, Option<PendingRbConfigCache>), &'static str> {
        let mut canon_cache = CanonCache::new();
        let ruby_path = Path::new(&ruby_bin.canonical_path);
        let Some(ruby_bin_dir) = ruby_path.parent() else {
            return Err("ruby_path_parent");
        };
        if ruby_bin_dir.file_name() != Some(OsStr::new("bin")) {
            return Err("ruby_not_in_bin");
        }
        let Some(ruby_prefix) = ruby_bin_dir.parent() else {
            return Err("ruby_prefix");
        };
        // `ruby_bin.canonical_path` is already canonicalized, so `ruby_bin_dir`
        // and all of its ancestors (`ruby_prefix`, `/opt/hostedtoolcache/...`)
        // are canonical directories — seeding them eliminates repeated `readlink`s
        // on the Ruby prefix during libruby/psych/encdb resolution.
        canon_cache.seed_canonical_dir(ruby_bin_dir);
        let Some(ruby_elf) =
            Elf64File::open_with_edges(ruby_path, &ruby_bin.stat, DynsymMode::None, true)
        else {
            return Err("ruby_elf_parse");
        };
        let ruby_rpaths = ruby_elf.rpaths_refs();
        let ruby_runpaths = ruby_elf.runpaths_refs();

        const RUBY_VER_SYMS: [&str; 4] = [
            "ruby_version",
            "ruby_patchlevel",
            "ruby_engine",
            "ruby_platform",
        ];

        // Resolve libruby.so if dynamically linked; otherwise read symbols from ruby itself.
        let libruby_soname = ruby_elf
            .needed
            .iter()
            .map(String::as_str)
            .find(|s| s.starts_with("libruby.so") || s.starts_with("libruby-"));
        let mut prefetched_ruby_syms: Option<[Option<Elf64Sym>; 4]> = None;
        let libruby_owned: Option<(String, PathBuf, Elf64File)> =
            if let Some(soname) = libruby_soname {
                let Some(p) = resolve_soname_with_resolver(
                    soname,
                    ruby_bin_dir,
                    &ruby_rpaths,
                    &ruby_runpaths,
                    ld_resolver,
                    &mut canon_cache,
                ) else {
                    return Err(if ld_resolver.parse_failed {
                        "ld_cache_parse"
                    } else {
                        "libruby_resolve"
                    });
                };
                let Some((e, syms)) = Elf64File::open_lookup_with_4_syms(&p, false, RUBY_VER_SYMS)
                else {
                    return Err("libruby_elf_parse");
                };
                prefetched_ruby_syms = Some(syms);
                Some((soname.to_owned(), p, e))
            } else {
                None
            };
        let ruby_sym_elf = if libruby_owned.is_none() {
            match Elf64File::open_lookup_with_4_syms(ruby_path, true, RUBY_VER_SYMS) {
                Some((e, syms)) => {
                    prefetched_ruby_syms = Some(syms);
                    Some(e)
                }
                None => return Err("ruby_sym_elf_parse"),
            }
        } else {
            None
        };
        let sym_elf = libruby_owned
            .as_ref()
            .map(|(_, _, e)| e)
            .or(ruby_sym_elf.as_ref())
            .unwrap();

        let [ver_sym_opt, pl_sym_opt, eng_sym_opt, plat_sym_opt] =
            prefetched_ruby_syms.unwrap_or_else(|| sym_elf.find_dynsyms_4(RUBY_VER_SYMS));
        let Some(ver_sym) = ver_sym_opt.filter(|s| s.sym_type() == STT_OBJECT) else {
            return Err("sym_ruby_version");
        };
        let Some(pl_sym) = pl_sym_opt.filter(|s| s.sym_type() == STT_OBJECT) else {
            return Err("sym_ruby_patchlevel");
        };
        let Some(eng_sym) = eng_sym_opt.filter(|s| s.sym_type() == STT_OBJECT) else {
            return Err("sym_ruby_engine");
        };
        let Some(plat_sym) = plat_sym_opt.filter(|s| s.sym_type() == STT_OBJECT) else {
            return Err("sym_ruby_platform");
        };
        let (ruby_version, ruby_patchlevel, ruby_engine, ruby_platform) = sym_elf
            .read_ruby_version_symbols(
                ver_sym.st_value,
                pl_sym.st_value,
                eng_sym.st_value,
                plat_sym.st_value,
            )?;
        if !is_dotted_version(&ruby_version, 3, 3) {
            return Err("bad_ruby_version");
        }
        if ruby_engine != "ruby" {
            return Err("non_mri_engine");
        }

        let mut ver_parts = ruby_version.split('.');
        let Some(major) = ver_parts.next() else {
            return Err("bad_ruby_version");
        };
        let Some(minor) = ver_parts.next() else {
            return Err("bad_ruby_version");
        };
        let Some(teeny) = ver_parts.next() else {
            return Err("bad_ruby_version");
        };
        let api_ver = format!("{major}.{minor}.0");
        let minor_ver = format!("{major}.{minor}");

        let rbconfig_path = ruby_prefix
            .join("lib")
            .join("ruby")
            .join(&api_ver)
            .join(&ruby_platform)
            .join("rbconfig.rb");
        let (rbconfig_stat, rbcfg_ext, pending_rbconfig_cache) = load_rbconfig_extracted_with_xdg(
            &rbconfig_path,
            existing_rbconfig_dirs,
            write_rbconfig_dirs,
            cache_disabled,
        )?;
        let RbConfigExtracted {
            major: cfg_major,
            minor: cfg_minor,
            teeny: cfg_teeny,
            patchlevel: cfg_patchlevel,
            arch,
            host_cpu,
            host_os,
            ruby_version: cfg_api_ver,
            rubylibprefix,
            rubyarchdir,
            libdir,
            libruby: libruby_cfg_name,
            enable_shared,
            ruby_search_path,
        } = rbcfg_ext;

        // Cross-check ELF symbols against rbconfig.rb.
        if cfg_major != major
            || cfg_minor != minor
            || cfg_teeny != teeny
            || cfg_patchlevel.parse::<i32>().ok() != Some(ruby_patchlevel)
            || arch != ruby_platform
            || cfg_api_ver != api_ver
            || !ruby_search_path.is_empty()
            || rubylibprefix.is_empty()
            || rubyarchdir.is_empty()
        {
            return Err("rbconfig_mismatch");
        }
        let shared_yes = enable_shared == "yes";
        if shared_yes != libruby_owned.is_some() {
            return Err("enable_shared_mismatch");
        }
        if let Some((_, ref lr_canon, _)) = libruby_owned {
            let cfg_lr = Path::new(&libdir).join(&libruby_cfg_name);
            let Some(cfg_lr_canon) = canon_cache.canonicalize(&cfg_lr) else {
                return Err("cfg_libruby_canon");
            };
            if &cfg_lr_canon != lr_canon {
                return Err("cfg_libruby_mismatch");
            }
        }

        let default_gem_dir = Path::new(&rubylibprefix)
            .join("gems")
            .join(&api_ver)
            .to_string_lossy()
            .into_owned();

        // Inspect psych.so -> libyaml for yamlVersion.
        let PsychYamlProbed {
            psych_canon,
            psych_elf,
            yaml_soname,
            yaml_path,
            yaml_elf,
            yaml_ver,
        } = probe_psych_and_libyaml(Path::new(&rubyarchdir), ld_resolver, &mut canon_cache)?;
        let now_sec = current_unix_secs();

        // Collect complete transitive DT_NEEDED + PT_INTERP + boot extensions for base Ruby.
        let mut ext_set: BTreeSet<PathBuf> = BTreeSet::new();
        let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
        let mut loaded_sonames: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<PathBuf> = VecDeque::new();
        let mut base_ext_stats: BTreeMap<String, StatFingerprint> = BTreeMap::new();

        let enqueue_lib = |p: PathBuf,
                           ext_set: &mut BTreeSet<PathBuf>,
                           visited: &mut BTreeSet<PathBuf>,
                           queue: &mut VecDeque<PathBuf>| {
            ext_set.insert(p.clone());
            if visited.insert(p.clone()) {
                queue.push_back(p);
            }
        };

        // Seed from ruby executable (do not include ruby binary itself in ext_files).
        if let Some(ref interp) = ruby_elf.interp {
            let ip = Path::new(interp);
            if let Some(name) = ip.file_name().and_then(|s| s.to_str()) {
                loaded_sonames.insert(name.to_owned());
            }
            if let Some((ic, maybe_st)) = canon_cache.canonicalize_with_stat(ip) {
                if let Some(st) = maybe_st.or_else(|| stat_fingerprint(&ic)) {
                    base_ext_stats.insert(ic.to_string_lossy().into_owned(), st);
                }
                ext_set.insert(ic);
            }
        }
        // Reuse already-resolved libruby and libyaml instead of resolving them again,
        // and seed the process-wide system-DSO metadata cache so concurrent or
        // subsequent Ruby/Rails/RSpec probes reuse them without re-opening.
        let mut mem_meta: HashMap<PathBuf, DynMeta> = HashMap::new();
        if let Some((lr_needed, lr_path, le)) = libruby_owned {
            loaded_sonames.insert(lr_needed);
            if let Some(ref sn) = le.soname {
                loaded_sonames.insert(sn.clone());
            }
            let lr_meta: DynMeta = (le.interp, le.soname, le.needed, le.rpaths, le.runpaths);
            sys_elf_meta_seed(&lr_path, &le.stat, &lr_meta, now_sec);
            base_ext_stats.insert(lr_path.to_string_lossy().into_owned(), le.stat);
            mem_meta.insert(lr_path.clone(), lr_meta);
            enqueue_lib(lr_path, &mut ext_set, &mut visited, &mut queue);
        }
        let ruby_need_list: Vec<&str> = ruby_elf
            .needed
            .iter()
            .map(String::as_str)
            .filter(|s| !s.starts_with("linux-vdso.so") && !loaded_sonames.contains(*s))
            .collect();
        if !ruby_need_list.is_empty() {
            let Some(resolved_list) = resolve_sonames_batch_with_resolver(
                &ruby_need_list,
                ruby_bin_dir,
                &ruby_rpaths,
                &ruby_runpaths,
                ld_resolver,
                &mut canon_cache,
            ) else {
                return Err(if ld_resolver.parse_failed {
                    "ld_cache_parse"
                } else {
                    "ruby_needed_resolve"
                });
            };
            for (soname, resolved) in ruby_need_list.into_iter().zip(resolved_list) {
                loaded_sonames.insert(soname.to_owned());
                enqueue_lib(resolved, &mut ext_set, &mut visited, &mut queue);
            }
        }

        // Boot encoding extensions + psych.so + libyaml.
        for boot_ext in [
            Path::new(&rubyarchdir).join("enc").join("encdb.so"),
            Path::new(&rubyarchdir)
                .join("enc")
                .join("trans")
                .join("transdb.so"),
        ] {
            if let Some(canon) = canon_cache.canonicalize(&boot_ext) {
                enqueue_lib(canon, &mut ext_set, &mut visited, &mut queue);
            }
        }
        let psych_meta: DynMeta = (
            psych_elf.interp,
            psych_elf.soname,
            psych_elf.needed,
            psych_elf.rpaths,
            psych_elf.runpaths,
        );
        sys_elf_meta_seed(&psych_canon, &psych_elf.stat, &psych_meta, now_sec);
        base_ext_stats.insert(psych_canon.to_string_lossy().into_owned(), psych_elf.stat);
        enqueue_lib(psych_canon.clone(), &mut ext_set, &mut visited, &mut queue);
        mem_meta.insert(psych_canon, psych_meta);
        loaded_sonames.insert(yaml_soname);
        if let Some(ref sn) = yaml_elf.soname {
            loaded_sonames.insert(sn.clone());
        }
        let yaml_meta: DynMeta = (
            yaml_elf.interp,
            yaml_elf.soname,
            yaml_elf.needed,
            yaml_elf.rpaths,
            yaml_elf.runpaths,
        );
        sys_elf_meta_seed(&yaml_path, &yaml_elf.stat, &yaml_meta, now_sec);
        base_ext_stats.insert(yaml_path.to_string_lossy().into_owned(), yaml_elf.stat);
        enqueue_lib(yaml_path.clone(), &mut ext_set, &mut visited, &mut queue);
        mem_meta.insert(yaml_path, yaml_meta);

        while let Some(cur_path) = queue.pop_front() {
            let (interp, soname, needed, rpaths, runpaths) =
                if let Some(m) = mem_meta.remove(&cur_path) {
                    m
                } else {
                    let known_st = canon_cache.cached_stat(&cur_path);
                    let Some((st, m)) =
                        sys_elf_meta_lookup_or_parse(&cur_path, known_st.as_ref(), true, now_sec)
                    else {
                        return Err("dep_elf_parse");
                    };
                    base_ext_stats.insert(cur_path.to_string_lossy().into_owned(), st);
                    m
                };
            if let Some(sn) = soname {
                loaded_sonames.insert(sn);
            }
            if let Some(ref interp) = interp {
                let ip = Path::new(interp);
                if let Some(name) = ip.file_name().and_then(|s| s.to_str()) {
                    loaded_sonames.insert(name.to_owned());
                }
                if let Some((ic, maybe_st)) = canon_cache.canonicalize_with_stat(ip) {
                    let ic_s = ic.to_string_lossy().into_owned();
                    if !base_ext_stats.contains_key(&ic_s)
                        && let Some(st) = maybe_st.or_else(|| stat_fingerprint(&ic))
                    {
                        base_ext_stats.insert(ic_s, st);
                    }
                    ext_set.insert(ic);
                }
            }
            let origin = cur_path.parent().unwrap_or_else(|| Path::new("/"));
            let rpaths_refs: Vec<&str> = rpaths.iter().map(String::as_str).collect();
            let runpaths_refs: Vec<&str> = runpaths.iter().map(String::as_str).collect();
            let pending_needed: Vec<&str> = needed
                .iter()
                .map(String::as_str)
                .filter(|s| !s.starts_with("linux-vdso.so") && !loaded_sonames.contains(*s))
                .collect();
            if !pending_needed.is_empty() {
                let Some(resolved_list) = resolve_sonames_batch_with_resolver(
                    &pending_needed,
                    origin,
                    &rpaths_refs,
                    &runpaths_refs,
                    ld_resolver,
                    &mut canon_cache,
                ) else {
                    return Err(if ld_resolver.parse_failed {
                        "ld_cache_parse"
                    } else {
                        "dep_needed_resolve"
                    });
                };
                for (dep_soname, resolved) in pending_needed.into_iter().zip(resolved_list) {
                    loaded_sonames.insert(dep_soname.to_owned());
                    enqueue_lib(resolved, &mut ext_set, &mut visited, &mut queue);
                }
            }
        }

        // Pre-canonicalize `default_gem_dir/{gems,specifications}` ONCE via
        // `canon_cache` (already holding `lib/ruby`) so `RelocatableRoots` in
        // both `rails` and `rspec` light-cache writers avoids repeating 12
        // ancestor `statx` calls for `bundler` and other default-root gems.
        let default_gem_path = Path::new(&default_gem_dir);
        let _ = canon_cache.canonicalize(&default_gem_path.join("gems"));
        let _ = canon_cache.canonicalize(&default_gem_path.join("specifications"));

        let base_ext_files: Vec<String> = ext_set
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let base_loaded_sonames: Vec<String> = loaded_sonames.into_iter().collect();
        let canon_dirs = canon_cache.export_dir_mappings();

        Ok((
            BaseRubyResolved {
                data: BaseRubyProbeData {
                    ruby_version: ruby_version.clone(),
                    ruby_patchlevel: i64::from(ruby_patchlevel),
                    ruby_engine,
                    ruby_engine_version: ruby_version,
                    platform: ruby_platform,
                    arch,
                    host_cpu,
                    host_os,
                    ruby_api_version: api_ver,
                    minor_ver,
                    default_gem_dir,
                    yaml_version: yaml_ver,
                    base_ext_files,
                    base_loaded_sonames,
                },
                rbconfig_path,
                rbconfig_stat,
                base_ext_stats,
                base_ext_sha256s: BTreeMap::new(),
                canon_dirs,
            },
            pending_rbconfig_cache,
        ))
    }

    #[derive(Clone)]
    pub(super) struct InspectedSqliteSo {
        pub(super) stat: StatFingerprint,
        pub(super) blake3: Option<String>,
        pub(super) witness: Option<SqliteTrackedWitness>,
        pub(super) from_xdg_cache: bool,
        pub(super) interp: Option<String>,
        pub(super) soname: Option<String>,
        pub(super) needed: Vec<String>,
        pub(super) rpaths: Vec<String>,
        pub(super) runpaths: Vec<String>,
        pub(super) static_ver: Option<String>,
        pub(super) libsqlite_soname: Option<String>,
    }

    impl InspectedSqliteSo {
        fn to_meta(&self) -> InspectedSqliteMeta {
            InspectedSqliteMeta {
                interp: self.interp.clone(),
                soname: self.soname.clone(),
                needed: self.needed.clone(),
                rpaths: self.rpaths.clone(),
                runpaths: self.runpaths.clone(),
                static_ver: self.static_ver.clone(),
                libsqlite_soname: self.libsqlite_soname.clone(),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn sqlite_so_elf_parse_count(path: &Path) -> usize {
        sqlite_so_elf_parse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sqlite_so_elf_parse_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sqlite_so_elf_parse(path: &Path) {
        *sqlite_so_elf_parse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    enum SqliteElfFlight {
        InFlight,
        Ready(Box<InspectedSqliteSo>),
        Failed(Option<&'static str>),
    }

    type SqliteElfSlot = Arc<(Mutex<SqliteElfFlight>, Condvar)>;
    type SqliteElfMap = Mutex<HashMap<StatCacheKey, SqliteElfSlot>>;

    fn sqlite_elf_cache_map() -> &'static SqliteElfMap {
        static MAP: OnceLock<SqliteElfMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct SqliteElfGuard {
        slot: SqliteElfSlot,
        done: bool,
    }

    impl SqliteElfGuard {
        fn complete_ok(mut self, val: InspectedSqliteSo) {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = SqliteElfFlight::Ready(Box::new(val));
            cv.notify_all();
            self.done = true;
        }

        fn complete_err(mut self, reason: Option<&'static str>) {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = SqliteElfFlight::Failed(reason);
            cv.notify_all();
            self.done = true;
        }
    }

    impl Drop for SqliteElfGuard {
        fn drop(&mut self) {
            if !self.done {
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, SqliteElfFlight::InFlight) {
                    *st = SqliteElfFlight::Failed(None);
                    cv.notify_all();
                }
            }
        }
    }

    fn meta_into_inspected(
        meta: InspectedSqliteMeta,
        stat: StatFingerprint,
        blake3: Option<String>,
        witness: Option<SqliteTrackedWitness>,
        from_xdg_cache: bool,
    ) -> InspectedSqliteSo {
        InspectedSqliteSo {
            stat,
            blake3,
            witness,
            from_xdg_cache,
            interp: meta.interp,
            soname: meta.soname,
            needed: meta.needed,
            rpaths: meta.rpaths,
            runpaths: meta.runpaths,
            static_ver: meta.static_ver,
            libsqlite_soname: meta.libsqlite_soname,
        }
    }

    static SQLITE_BLAKE3_NONEMPTY: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    fn sqlite_elf_by_blake3_map() -> &'static Mutex<HashMap<String, InspectedSqliteMeta>> {
        static MAP: OnceLock<Mutex<HashMap<String, InspectedSqliteMeta>>> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct SqliteExactWitness {
        file_len: usize,
        head_len: usize,
        head_blake3: String,
        extra_slices: Vec<(u64, Vec<u8>)>,
        tracked: SqliteTrackedWitness,
        meta: InspectedSqliteMeta,
    }

    static SQLITE_WITNESS_NONEMPTY: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    fn sqlite_exact_witness_list() -> &'static Mutex<Vec<Arc<SqliteExactWitness>>> {
        static LIST: OnceLock<Mutex<Vec<Arc<SqliteExactWitness>>>> = OnceLock::new();
        LIST.get_or_init(|| Mutex::new(Vec::new()))
    }

    #[cfg(test)]
    pub(super) fn sqlite_so_witness_hit_count(path: &Path) -> usize {
        sqlite_so_witness_hit_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sqlite_so_witness_hit_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sqlite_so_witness_hit(path: &Path) {
        *sqlite_so_witness_hit_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    #[cfg(test)]
    pub(super) fn sqlite_so_blake3_reuse_count(path: &Path) -> usize {
        sqlite_so_blake3_reuse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sqlite_so_blake3_reuse_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sqlite_so_blake3_reuse(path: &Path) {
        *sqlite_so_blake3_reuse_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    enum SqliteContentFlightState {
        InFlight,
        Done,
    }

    type SqliteContentFlightKey = (usize, String);
    type SqliteContentFlightSlot = Arc<(Mutex<SqliteContentFlightState>, Condvar)>;
    type SqliteContentFlightMap = Mutex<HashMap<SqliteContentFlightKey, SqliteContentFlightSlot>>;

    fn sqlite_content_flight_map() -> &'static SqliteContentFlightMap {
        static MAP: OnceLock<SqliteContentFlightMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct SqliteContentFlightGuard {
        key: SqliteContentFlightKey,
        slot: SqliteContentFlightSlot,
        done: bool,
    }

    impl SqliteContentFlightGuard {
        fn finish(mut self) {
            self.release();
        }

        fn release(&mut self) {
            if self.done {
                return;
            }
            {
                let mut map = sqlite_content_flight_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map
                    .get(&self.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
                {
                    map.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = SqliteContentFlightState::Done;
            cv.notify_all();
            self.done = true;
        }
    }

    impl Drop for SqliteContentFlightGuard {
        fn drop(&mut self) {
            self.release();
        }
    }

    type SqliteBlake3FlightSlot = Arc<(Mutex<SqliteContentFlightState>, Condvar)>;
    type SqliteBlake3FlightMap = Mutex<HashMap<String, SqliteBlake3FlightSlot>>;

    fn sqlite_blake3_flight_map() -> &'static SqliteBlake3FlightMap {
        static MAP: OnceLock<SqliteBlake3FlightMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct SqliteBlake3FlightGuard {
        key: String,
        slot: SqliteBlake3FlightSlot,
        done: bool,
    }

    impl SqliteBlake3FlightGuard {
        fn finish(mut self) {
            self.release();
        }

        fn release(&mut self) {
            if self.done {
                return;
            }
            {
                let mut map = sqlite_blake3_flight_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map
                    .get(&self.key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
                {
                    map.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = SqliteContentFlightState::Done;
            cv.notify_all();
            self.done = true;
        }
    }

    impl Drop for SqliteBlake3FlightGuard {
        fn drop(&mut self) {
            self.release();
        }
    }

    #[cfg(test)]
    pub(super) fn sqlite_so_content_flight_wait_count(path: &Path) -> usize {
        sqlite_so_content_flight_wait_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sqlite_so_content_flight_wait_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sqlite_so_content_flight_wait(path: &Path) {
        *sqlite_so_content_flight_wait_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    #[cfg(test)]
    type SqliteContentFlightHook = Box<dyn Fn(&Path) + Send + Sync>;

    #[cfg(test)]
    fn sqlite_content_flight_hook() -> &'static Mutex<Option<SqliteContentFlightHook>> {
        static HOOK: OnceLock<Mutex<Option<SqliteContentFlightHook>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    #[cfg(test)]
    pub(super) fn set_sqlite_content_flight_hook(hook: Option<SqliteContentFlightHook>) {
        *sqlite_content_flight_hook()
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = hook;
    }

    #[cfg(test)]
    pub(super) fn sqlite_so_xdg_hit_count(path: &Path) -> usize {
        sqlite_so_xdg_hit_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn sqlite_so_xdg_hit_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(test)]
    fn record_sqlite_so_xdg_hit(path: &Path) {
        *sqlite_so_xdg_hit_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(path.to_path_buf())
            .or_insert(0) += 1;
    }

    fn verify_sqlite_exact_witness(
        file: &std::fs::File,
        file_len: usize,
        head_len: usize,
        head_blake3: &str,
    ) -> Option<(InspectedSqliteMeta, SqliteTrackedWitness)> {
        if !SQLITE_WITNESS_NONEMPTY.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let candidates: Vec<Arc<SqliteExactWitness>> = {
            let list = sqlite_exact_witness_list()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            list.iter()
                .filter(|w| {
                    w.file_len == file_len && w.head_len == head_len && w.head_blake3 == head_blake3
                })
                .cloned()
                .collect()
        };
        if candidates.is_empty() {
            return None;
        }
        let mut verify_buf = [0u8; SQLITE_WITNESS_VERIFY_BUF];
        'cand: for w in candidates {
            let slices = &w.extra_slices;
            let mut i = 0usize;
            while i < slices.len() {
                let batch_start = slices[i].0;
                let mut batch_end = batch_start.saturating_add(slices[i].1.len() as u64);
                let mut j = i + 1;
                // Coalesce consecutive slices that lie within the same or
                // immediately adjacent 4 KiB page (0 intermediate pages, 0
                // extra cold page faults) while checking EVERY recorded slice
                // byte-for-byte.
                while j < slices.len() {
                    let next_start = slices[j].0;
                    let next_end = next_start.saturating_add(slices[j].1.len() as u64);
                    let merged_end = batch_end.max(next_end);
                    let cur_end_page = (batch_end.saturating_sub(1)) >> 12;
                    let next_start_page = next_start >> 12;
                    let page_tight = next_start >= batch_start
                        && merged_end > batch_start
                        && next_start_page.saturating_sub(cur_end_page) <= 1
                        && (merged_end - batch_start) <= verify_buf.len() as u64;
                    if page_tight {
                        batch_end = merged_end;
                        j += 1;
                    } else {
                        break;
                    }
                }
                let batch_len = usize::try_from(batch_end.saturating_sub(batch_start)).ok()?;
                if batch_len > verify_buf.len() {
                    continue 'cand;
                }
                if read_exact_at_buf(file, batch_start, &mut verify_buf[..batch_len]).is_none() {
                    continue 'cand;
                }
                for (off, expected) in &slices[i..j] {
                    let rel = usize::try_from(off.saturating_sub(batch_start)).ok()?;
                    let end = rel.checked_add(expected.len())?;
                    if end > batch_len || &verify_buf[rel..end] != expected.as_slice() {
                        continue 'cand;
                    }
                }
                i = j;
            }
            return Some((w.meta.clone(), w.tracked.clone()));
        }
        None
    }

    fn store_sqlite_exact_witness(
        file_len: usize,
        head_len: usize,
        head_blake3: String,
        mut extra_slices: Vec<(u64, Vec<u8>)>,
        meta: InspectedSqliteMeta,
    ) -> SqliteTrackedWitness {
        extra_slices.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.len().cmp(&b.1.len())));
        extra_slices.dedup();
        let tracked = SqliteTrackedWitness {
            file_len: file_len as u64,
            head_len,
            head_blake3: head_blake3.clone(),
            extra_slices: extra_slices
                .iter()
                .map(|(off, bytes)| (*off, hex::encode(bytes)))
                .collect(),
        };
        let mut list = sqlite_exact_witness_list()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if list.iter().any(|w| {
            w.file_len == file_len
                && w.head_len == head_len
                && w.head_blake3 == head_blake3
                && w.extra_slices == extra_slices
        }) {
            return tracked;
        }
        if list.len() >= 8 {
            list.remove(0);
        }
        list.push(Arc::new(SqliteExactWitness {
            file_len,
            head_len,
            head_blake3,
            extra_slices,
            tracked: tracked.clone(),
            meta,
        }));
        SQLITE_WITNESS_NONEMPTY.store(true, std::sync::atomic::Ordering::Release);
        tracked
    }

    fn store_sqlite_exact_witness_from_tracked(
        tracked: &SqliteTrackedWitness,
        meta: &InspectedSqliteMeta,
    ) {
        let Ok(file_len) = usize::try_from(tracked.file_len) else {
            return;
        };
        if tracked.head_len < 64
            || tracked.head_len > SQLITE_WITNESS_VERIFY_BUF
            || tracked.head_blake3.len() != 64
            || tracked.extra_slices.len() > SQLITE_TRACKED_WITNESS_MAX_SLICES
        {
            return;
        }
        let mut extra_slices: Vec<(u64, Vec<u8>)> = Vec::with_capacity(tracked.extra_slices.len());
        for (off, hex_str) in &tracked.extra_slices {
            let Ok(bytes) = hex::decode(hex_str) else {
                return;
            };
            if bytes.is_empty() || bytes.len() > SQLITE_WITNESS_MAX_SLICE {
                return;
            }
            extra_slices.push((*off, bytes));
        }
        let _ = store_sqlite_exact_witness(
            file_len,
            tracked.head_len,
            tracked.head_blake3.clone(),
            extra_slices,
            meta.clone(),
        );
    }

    fn inspect_sqlite_native_so_uncached(
        so_canon: &Path,
        need_blake3: bool,
        preopened: Option<(std::fs::File, StatFingerprint)>,
    ) -> Result<InspectedSqliteSo, &'static str> {
        if need_blake3 {
            if let Some((stat, bytes)) =
                read_regular_file_with_stat_max(so_canon, Some(SQLITE_INMEM_MAX_BYTES))
            {
                if bytes.len() as u64 != stat.size {
                    return Err("sqlite_so_size_changed");
                }
                let now_sec = current_unix_secs();
                let mut blake3_got: Option<String> = None;
                #[cfg(unix)]
                if stat.ino != 0
                    && !is_stat_racy(&stat, now_sec)
                    && let Ok(m) = inproc_inode_blake3_map().lock()
                    && let Some((cached_st, digest)) = m.get(&(stat.dev, stat.ino))
                    && cached_st == &stat
                {
                    blake3_got = Some(digest.clone());
                }
                let b3 = match blake3_got {
                    Some(d) => d,
                    None => {
                        let d = vci_core::blake3_hex(&bytes);
                        insert_inproc_inode_blake3(&stat, &d);
                        d
                    }
                };
                if let Some(meta) = sqlite_elf_by_blake3_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&b3)
                    .cloned()
                {
                    #[cfg(test)]
                    record_sqlite_so_blake3_reuse(so_canon);
                    return Ok(meta_into_inspected(meta, stat, Some(b3), None, false));
                }

                // Cross-inode concurrent singleflight keyed on full 256-bit
                // BLAKE3 so concurrent distinct inodes with identical bytes
                // parse ELF once. Re-check `sqlite_elf_by_blake3_map` while
                // holding the flight-map lock so a sibling that raced past the
                // fast-path lookup right as the owner finished and removed the
                // flight slot still reuses the cached metadata instead of
                // reparsing the ELF.
                let b3_flight_guard = {
                    let (slot, is_owner, raced_meta) = {
                        let mut map = sqlite_blake3_flight_map()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        match map.get(&b3) {
                            Some(existing) => (Some(Arc::clone(existing)), false, None),
                            None => {
                                if let Some(meta) = sqlite_elf_by_blake3_map()
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .get(&b3)
                                    .cloned()
                                {
                                    (None, false, Some(meta))
                                } else {
                                    let fresh = Arc::new((
                                        Mutex::new(SqliteContentFlightState::InFlight),
                                        Condvar::new(),
                                    ));
                                    map.insert(b3.clone(), Arc::clone(&fresh));
                                    (Some(fresh), true, None)
                                }
                            }
                        }
                    };
                    if let Some(meta) = raced_meta {
                        #[cfg(test)]
                        record_sqlite_so_blake3_reuse(so_canon);
                        return Ok(meta_into_inspected(meta, stat, Some(b3), None, false));
                    }
                    let slot = slot.expect("flight slot present when not already cached");
                    if !is_owner {
                        #[cfg(test)]
                        record_sqlite_so_content_flight_wait(so_canon);
                        let (lock, cv) = &*slot;
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while matches!(*st, SqliteContentFlightState::InFlight) {
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        drop(st);
                        if let Some(meta) = sqlite_elf_by_blake3_map()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&b3)
                            .cloned()
                        {
                            #[cfg(test)]
                            record_sqlite_so_blake3_reuse(so_canon);
                            return Ok(meta_into_inspected(meta, stat, Some(b3), None, false));
                        }
                        None
                    } else {
                        Some(SqliteBlake3FlightGuard {
                            key: b3.clone(),
                            slot,
                            done: false,
                        })
                    }
                };

                #[cfg(test)]
                record_sqlite_so_elf_parse(so_canon);
                let elf = Elf64::parse(&bytes).ok_or("sqlite_so_elf_parse")?;
                if elf.any_dynsym_name(|n| n.contains("ffi_call") || n.contains("FFI")) {
                    return Err("sqlite_ffi_symbol");
                }
                let libsqlite_soname = elf
                    .needed
                    .iter()
                    .copied()
                    .find(|s| s.starts_with("libsqlite3.so"))
                    .map(str::to_owned);
                let static_ver = if libsqlite_soname.is_none() {
                    Some(
                        elf.read_static_sqlite_loaded_version()
                            .ok_or("sqlite_static_ver_decode")?
                            .to_owned(),
                    )
                } else {
                    None
                };
                let meta = InspectedSqliteMeta {
                    interp: elf.interp.map(str::to_owned),
                    soname: elf.soname.map(str::to_owned),
                    needed: elf.needed.into_iter().map(str::to_owned).collect(),
                    rpaths: elf.rpaths.into_iter().map(str::to_owned).collect(),
                    runpaths: elf.runpaths.into_iter().map(str::to_owned).collect(),
                    static_ver,
                    libsqlite_soname,
                };
                {
                    let mut m = sqlite_elf_by_blake3_map()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if m.len() >= 64 && !m.contains_key(&b3) {
                        m.clear();
                    }
                    m.insert(b3.clone(), meta.clone());
                    SQLITE_BLAKE3_NONEMPTY.store(true, std::sync::atomic::Ordering::Release);
                }
                if let Some(g) = b3_flight_guard {
                    g.finish();
                }
                return Ok(meta_into_inspected(meta, stat, Some(b3), None, false));
            }
            // Fall through to targeted `Elf64File` only when the file exceeded
            // `SQLITE_INMEM_MAX_BYTES`; otherwise fail closed immediately.
            let meta = std::fs::metadata(so_canon).map_err(|_| "sqlite_so_elf_parse")?;
            if !meta.is_file() || meta.len() <= SQLITE_INMEM_MAX_BYTES {
                return Err("sqlite_so_elf_parse");
            }
        }

        let (file, stat, file_len) = match preopened {
            Some((f, st)) => {
                let len = usize::try_from(st.size).map_err(|_| "sqlite_so_elf_parse")?;
                (f, st, len)
            }
            None => {
                let f = std::fs::File::open(so_canon).map_err(|_| "sqlite_so_elf_parse")?;
                let fmeta = f.metadata().map_err(|_| "sqlite_so_elf_parse")?;
                let st = stat_fingerprint_from_meta_unix(&fmeta);
                let len = usize::try_from(fmeta.len()).map_err(|_| "sqlite_so_elf_parse")?;
                (f, st, len)
            }
        };
        if file_len < 64 {
            #[cfg(test)]
            record_sqlite_so_elf_parse(so_canon);
            return Err("sqlite_so_elf_parse");
        }

        // Fast path: if this exact inode was already full-file BLAKE3-hashed
        // in-process (and is non-racy), reuse ELF metadata keyed strictly on
        // the 256-bit BLAKE3 digest with zero `pread64` calls.
        #[cfg(unix)]
        if SQLITE_BLAKE3_NONEMPTY.load(std::sync::atomic::Ordering::Acquire)
            && stat.ino != 0
            && !is_stat_racy(&stat, current_unix_secs())
            && let Ok(im) = inproc_inode_blake3_map().lock()
            && let Some((cached_st, digest)) = im.get(&(stat.dev, stat.ino))
            && cached_st == &stat
            && let Some(meta) = sqlite_elf_by_blake3_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(digest)
                .cloned()
        {
            let b3 = digest.clone();
            #[cfg(test)]
            record_sqlite_so_blake3_reuse(so_canon);
            return Ok(meta_into_inspected(meta, stat, Some(b3), None, false));
        }

        advise_elf_random(&file, file_len);
        let mut head_buf = [0u8; 8_192];
        let head_len = file_len.min(head_buf.len());
        read_exact_at_buf(&file, 0, &mut head_buf[..head_len]).ok_or("sqlite_so_elf_parse")?;
        let head = &head_buf[..head_len];
        let head_blake3 = vci_core::blake3_hex(head);

        // Cryptographically fail-closed cross-inode witness path: verifies
        // byte-for-byte EVERY slice (`[0..head_len)` via 256-bit BLAKE3 plus
        // `PT_DYNAMIC` and static version slices) that the deterministic ELF
        // parser + FFI scanner + x86-64 disassembler inspected. Any single-bit
        // mismatch falls through seamlessly to full parsing on the already-open file.
        if let Some((meta, tracked_witness)) =
            verify_sqlite_exact_witness(&file, file_len, head_len, &head_blake3)
        {
            #[cfg(test)]
            record_sqlite_so_witness_hit(so_canon);
            return Ok(meta_into_inspected(
                meta,
                stat,
                None,
                Some(tracked_witness),
                false,
            ));
        }

        // Concurrent cross-inode singleflight keyed on `(file_len, BLAKE3(head))`:
        // when sibling threads (e.g. co-located `rails` and `rspec`) inspect
        // identical `sqlite3_native.so` copies on distinct inodes before the
        // witness list is populated, waiters join the active owner and then
        // fail-closed verify EVERY recorded witness slice against their OWN
        // open fd. Differing same-size binaries with an identical 8 KiB head
        // miss witness verification and fall through to independent ELF parse.
        let head_key: SqliteContentFlightKey = (file_len, head_blake3.clone());
        enum ContentFlightAction {
            Wait(Arc<(Mutex<SqliteContentFlightState>, Condvar)>),
            Owner(SqliteContentFlightGuard),
            RecheckWitness,
        }
        let content_flight_guard = {
            let action = {
                let mut map = sqlite_content_flight_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match map.get(&head_key) {
                    Some(existing) => ContentFlightAction::Wait(Arc::clone(existing)),
                    None => {
                        // Double-checked under `sqlite_content_flight_map` lock
                        // (strict lock order: flight_map -> exact_witness_list)
                        // so a waiter racing an owner that just stored its witness
                        // and dropped its flight slot never redundantly re-parses.
                        let has_witness = sqlite_exact_witness_list()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .iter()
                            .any(|w| {
                                w.file_len == file_len
                                    && w.head_len == head_len
                                    && w.head_blake3 == head_blake3
                            });
                        if has_witness {
                            ContentFlightAction::RecheckWitness
                        } else {
                            let fresh = Arc::new((
                                Mutex::new(SqliteContentFlightState::InFlight),
                                Condvar::new(),
                            ));
                            map.insert(head_key.clone(), Arc::clone(&fresh));
                            ContentFlightAction::Owner(SqliteContentFlightGuard {
                                key: head_key,
                                slot: fresh,
                                done: false,
                            })
                        }
                    }
                }
            };
            match action {
                ContentFlightAction::Wait(slot) => {
                    #[cfg(test)]
                    record_sqlite_so_content_flight_wait(so_canon);
                    let (lock, cv) = &*slot;
                    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                    while matches!(*st, SqliteContentFlightState::InFlight) {
                        st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                    drop(st);
                    if let Some((meta, tracked_witness)) =
                        verify_sqlite_exact_witness(&file, file_len, head_len, &head_blake3)
                    {
                        #[cfg(test)]
                        record_sqlite_so_witness_hit(so_canon);
                        return Ok(meta_into_inspected(
                            meta,
                            stat,
                            None,
                            Some(tracked_witness),
                            false,
                        ));
                    }
                    None
                }
                ContentFlightAction::RecheckWitness => {
                    if let Some((meta, tracked_witness)) =
                        verify_sqlite_exact_witness(&file, file_len, head_len, &head_blake3)
                    {
                        #[cfg(test)]
                        record_sqlite_so_witness_hit(so_canon);
                        return Ok(meta_into_inspected(
                            meta,
                            stat,
                            None,
                            Some(tracked_witness),
                            false,
                        ));
                    }
                    None
                }
                ContentFlightAction::Owner(guard) => Some(guard),
            }
        };

        #[cfg(test)]
        {
            if let Ok(hook) = sqlite_content_flight_hook().lock()
                && let Some(ref f) = *hook
            {
                f(so_canon);
            }
        }

        #[cfg(test)]
        record_sqlite_so_elf_parse(so_canon);
        let mut witness = WitnessRecorder::new();
        let so_elf = Elf64File::from_open_file(
            file,
            stat,
            file_len,
            head,
            DynsymMode::Full,
            false,
            Some(&mut witness),
        )
        .ok_or("sqlite_so_elf_parse")?;
        if so_elf.any_dynsym_name(|n| n.contains("ffi_call") || n.contains("FFI")) {
            return Err("sqlite_ffi_symbol");
        }
        let libsqlite_soname = so_elf
            .needed
            .iter()
            .find(|s| s.starts_with("libsqlite3.so"))
            .cloned();
        let static_ver = if libsqlite_soname.is_none() {
            Some(
                so_elf
                    .read_static_sqlite_loaded_version(Some(&mut witness))
                    .ok_or("sqlite_static_ver_decode")?,
            )
        } else {
            None
        };
        let meta = InspectedSqliteMeta {
            interp: so_elf.interp,
            soname: so_elf.soname,
            needed: so_elf.needed,
            rpaths: so_elf.rpaths,
            runpaths: so_elf.runpaths,
            static_ver,
            libsqlite_soname,
        };
        let tracked_witness = if witness.eligible {
            Some(store_sqlite_exact_witness(
                file_len,
                head_len,
                head_blake3,
                witness.slices,
                meta.clone(),
            ))
        } else {
            None
        };
        if let Some(g) = content_flight_guard {
            g.finish();
        }
        Ok(meta_into_inspected(
            meta,
            so_elf.stat,
            None,
            tracked_witness,
            false,
        ))
    }

    /// Inspect `sqlite3_native.so` via a fail-closed in-process singleflight
    /// cache keyed on `StatFingerprint` (`dev, ino, size, mtime, ctime, mode`).
    ///
    /// Callers must pass a canonicalized regular-file path (`so_canon`), and
    /// may pass `known_stat` already gathered during canonicalization to avoid
    /// a duplicate `statx`. Racy stats (modified within the current second)
    /// and mid-read mutations bypass the cache fail-closed.
    #[cfg(test)]
    pub(super) fn inspect_sqlite_native_so_with_stat(
        so_canon: &Path,
        known_stat: Option<&StatFingerprint>,
        need_blake3: bool,
    ) -> Result<InspectedSqliteSo, &'static str> {
        inspect_sqlite_native_so_at(so_canon, known_stat, need_blake3, current_unix_secs())
    }

    pub(super) fn inspect_sqlite_native_so_open_cached(
        so_canon: &Path,
        known_stat: Option<&StatFingerprint>,
        preopened: Option<(std::fs::File, StatFingerprint)>,
        need_blake3: bool,
        existing_xdg_dirs: &[Utf8PathBuf],
    ) -> Result<InspectedSqliteSo, &'static str> {
        inspect_sqlite_native_so_at_inner(
            so_canon,
            known_stat,
            preopened,
            need_blake3,
            current_unix_secs(),
            existing_xdg_dirs,
        )
    }

    #[cfg(test)]
    pub(super) fn inspect_sqlite_native_so_at(
        so_canon: &Path,
        known_stat: Option<&StatFingerprint>,
        need_blake3: bool,
        now_sec: i64,
    ) -> Result<InspectedSqliteSo, &'static str> {
        inspect_sqlite_native_so_at_inner(so_canon, known_stat, None, need_blake3, now_sec, &[])
    }

    #[cfg(test)]
    pub(super) fn inspect_sqlite_native_so_at_with_xdg(
        so_canon: &Path,
        known_stat: Option<&StatFingerprint>,
        need_blake3: bool,
        now_sec: i64,
        existing_xdg_dirs: &[Utf8PathBuf],
    ) -> Result<InspectedSqliteSo, &'static str> {
        inspect_sqlite_native_so_at_inner(
            so_canon,
            known_stat,
            None,
            need_blake3,
            now_sec,
            existing_xdg_dirs,
        )
    }

    fn inspect_sqlite_native_so_at_inner(
        so_canon: &Path,
        known_stat: Option<&StatFingerprint>,
        preopened: Option<(std::fs::File, StatFingerprint)>,
        need_blake3: bool,
        now_sec: i64,
        existing_xdg_dirs: &[Utf8PathBuf],
    ) -> Result<InspectedSqliteSo, &'static str> {
        let cur_stat = preopened
            .as_ref()
            .map(|(_, st)| st.clone())
            .or_else(|| known_stat.cloned())
            .or_else(|| stat_fingerprint(so_canon));
        let Some(key_stat) = cur_stat.filter(|st| st.ino != 0 && !is_stat_racy(st, now_sec)) else {
            return inspect_sqlite_native_so_uncached(so_canon, need_blake3, preopened);
        };

        let cache_key = StatCacheKey::from(&key_stat);
        let (slot, is_owner, already_ready) = {
            let mut map = sqlite_elf_cache_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.len() >= 64 && !map.contains_key(&cache_key) {
                map.clear();
            }
            match map.get(&cache_key) {
                Some(existing) => {
                    let (lock, _) = &**existing;
                    let st = lock.lock().unwrap_or_else(|e| e.into_inner());
                    match &*st {
                        SqliteElfFlight::Ready(val) => {
                            (Arc::clone(existing), false, Some(Ok((**val).clone())))
                        }
                        SqliteElfFlight::Failed(Some(reason)) => {
                            (Arc::clone(existing), false, Some(Err(*reason)))
                        }
                        SqliteElfFlight::Failed(None) => {
                            drop(st);
                            let fresh =
                                Arc::new((Mutex::new(SqliteElfFlight::InFlight), Condvar::new()));
                            map.insert(cache_key.clone(), Arc::clone(&fresh));
                            (fresh, true, None)
                        }
                        SqliteElfFlight::InFlight => (Arc::clone(existing), false, None),
                    }
                }
                None => {
                    let fresh = Arc::new((Mutex::new(SqliteElfFlight::InFlight), Condvar::new()));
                    map.insert(cache_key.clone(), Arc::clone(&fresh));
                    (fresh, true, None)
                }
            }
        };

        if let Some(hit) = already_ready {
            match hit {
                Ok(val) if !need_blake3 || val.blake3.is_some() => return Ok(val),
                Ok(_) => {
                    // Upgrade targeted-only entry with BLAKE3 digest when requested.
                    let upgraded = inspect_sqlite_native_so_uncached(so_canon, true, preopened)?;
                    if upgraded.stat == key_stat && !is_stat_racy(&upgraded.stat, now_sec) {
                        let (lock, cv) = &*slot;
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *st = SqliteElfFlight::Ready(Box::new(upgraded.clone()));
                        cv.notify_all();
                    }
                    return Ok(upgraded);
                }
                Err(reason) => return Err(reason),
            }
        }

        if !is_owner {
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*st, SqliteElfFlight::InFlight) {
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            match &*st {
                SqliteElfFlight::Ready(val) if !need_blake3 || val.blake3.is_some() => {
                    return Ok((**val).clone());
                }
                SqliteElfFlight::Ready(_) => {
                    drop(st);
                    let upgraded = inspect_sqlite_native_so_uncached(so_canon, true, preopened)?;
                    if upgraded.stat == key_stat && !is_stat_racy(&upgraded.stat, now_sec) {
                        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *st = SqliteElfFlight::Ready(Box::new(upgraded.clone()));
                        cv.notify_all();
                    }
                    return Ok(upgraded);
                }
                SqliteElfFlight::Failed(Some(reason)) => return Err(*reason),
                SqliteElfFlight::Failed(None) | SqliteElfFlight::InFlight => {
                    drop(st);
                    return inspect_sqlite_native_so_uncached(so_canon, need_blake3, preopened);
                }
            }
        }

        let guard = SqliteElfGuard { slot, done: false };
        if !existing_xdg_dirs.is_empty()
            && let Some(cached) =
                read_sqlite3_dso_cache(existing_xdg_dirs, so_canon, &key_stat, need_blake3, now_sec)
        {
            for dep in &cached.dep_metas {
                let dep_path = Path::new(&dep.canonical_path);
                let meta: DynMeta = (
                    dep.interp.clone(),
                    dep.soname.clone(),
                    dep.needed.clone(),
                    dep.rpaths.clone(),
                    dep.runpaths.clone(),
                );
                sys_elf_meta_seed(dep_path, &dep.stat, &meta, now_sec);
            }
            if let Some(ref tracked_w) = cached.witness {
                store_sqlite_exact_witness_from_tracked(tracked_w, &cached.meta);
            }
            if let Some(ref b3) = cached.blake3 {
                insert_inproc_inode_blake3(&key_stat, b3);
                let mut m = sqlite_elf_by_blake3_map()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if m.len() >= 64 && !m.contains_key(b3) {
                    m.clear();
                }
                m.insert(b3.clone(), cached.meta.clone());
                SQLITE_BLAKE3_NONEMPTY.store(true, std::sync::atomic::Ordering::Release);
            }
            #[cfg(test)]
            record_sqlite_so_xdg_hit(so_canon);
            let res =
                meta_into_inspected(cached.meta, key_stat, cached.blake3, cached.witness, true);
            guard.complete_ok(res.clone());
            return Ok(res);
        }
        match inspect_sqlite_native_so_uncached(so_canon, need_blake3, preopened) {
            Ok(res) => {
                if res.stat == key_stat && !is_stat_racy(&res.stat, now_sec) {
                    guard.complete_ok(res.clone());
                } else {
                    guard.complete_err(None);
                }
                Ok(res)
            }
            Err(reason) => {
                let stable = stat_fingerprint(so_canon).as_ref() == Some(&key_stat)
                    && !is_stat_racy(&key_stat, now_sec);
                guard.complete_err(stable.then_some(reason));
                Err(reason)
            }
        }
    }

    /// Inspect `sqlite3_native.so` in a single pass (with in-process
    /// singleflight caching keyed on `StatFingerprint`).
    #[cfg(test)]
    pub(super) fn inspect_sqlite_native_so(
        so_canon: &Path,
        need_blake3: bool,
    ) -> Result<InspectedSqliteSo, &'static str> {
        inspect_sqlite_native_so_with_stat(so_canon, None, need_blake3)
    }

    struct SpeculativeWorkArgs<'a> {
        project_dir: &'a Utf8Path,
        repo_root: &'a Utf8Path,
        project_dir_canonical: bool,
        rails_app: bool,
        bundle_cfg: &'a BundleConfig,
        sqlite_autoreq: bool,
        sqlite_candidates: &'a str,
        env: &'a ChildEnv,
        hint_api_ver: &'a str,
        hint_minor_ver: &'a str,
        spec_inputs: Option<(&'a StaticGemfile, &'a ParsedLockfile)>,
        existing_sqlite_cache_dirs: &'a [Utf8PathBuf],
    }

    struct SpeculativeSqliteResult {
        located: LocatedSqliteGem,
        so_raw: PathBuf,
        so_canon: PathBuf,
        so_elf: InspectedSqliteSo,
        canon_dirs: Vec<(PathBuf, PathBuf)>,
    }

    pub(super) struct SpeculativeWorkResult {
        hint_api_ver: String,
        hint_minor_ver: String,
        hint_arch: &'static str,
        sqlite: Option<SpeculativeSqliteResult>,
        bundle_work: Option<SpeculativeBundleWork>,
        precomputed_stats: BTreeMap<String, StatFingerprint>,
    }

    type SpecSqliteOutcome = (SpeculativeSqliteResult, BTreeMap<String, StatFingerprint>);

    #[allow(clippy::too_many_arguments)]
    fn run_speculative_sqlite(
        project_dir: &Path,
        repo_root: &Path,
        project_dir_canonical: bool,
        bundle_cfg: &BundleConfig,
        sqlite_candidates: &str,
        env: &ChildEnv,
        hint_api_ver: &str,
        hint_minor_ver: &str,
        existing_sqlite_cache_dirs: &[Utf8PathBuf],
    ) -> Option<SpecSqliteOutcome> {
        const HINT_ARCH: &str = "x86_64-linux";
        let located =
            locate_sqlite_gem_with_stats(bundle_cfg, hint_api_ver, "", sqlite_candidates, env)?;
        let mut precomputed_stats = BTreeMap::new();
        precomputed_stats.insert(
            located.spec_path.to_string_lossy().into_owned(),
            located.spec_stat.clone(),
        );
        if !is_standard_sqlite_loader(&located.rb_src) {
            return None;
        }
        let mut canon_cache = CanonCache::new();
        if project_dir_canonical {
            canon_cache.seed_canonical_dir(project_dir);
            if repo_root != project_dir && project_dir.starts_with(repo_root) {
                canon_cache.seed_canonical_dir(repo_root);
            }
        }
        let (so_raw, so_canon, preopened) = resolve_sqlite_native_so_open(
            &located.root,
            &located.full_name,
            HINT_ARCH,
            hint_api_ver,
            hint_minor_ver,
            &mut canon_cache,
        )?;
        let known_stat = canon_cache.cached_stat(&so_canon);
        let so_elf = inspect_sqlite_native_so_open_cached(
            &so_canon,
            known_stat.as_ref(),
            preopened,
            false,
            existing_sqlite_cache_dirs,
        )
        .ok()?;
        let canon_dirs = canon_cache.export_dir_mappings();
        Some((
            SpeculativeSqliteResult {
                located,
                so_raw,
                so_canon,
                so_elf,
                canon_dirs,
            },
            precomputed_stats,
        ))
    }

    fn run_speculative_bundle(
        bundle_path: &Path,
        rails_app: bool,
        hint_api_ver: &str,
        gf: &StaticGemfile,
        lock: &ParsedLockfile,
        precomputed_stats: &BTreeMap<String, StatFingerprint>,
    ) -> Option<SpeculativeBundleWork> {
        let hint_pref_platforms = vec![
            "x86_64-linux-gnu".to_owned(),
            "x86_64-linux".to_owned(),
            "ruby".to_owned(),
        ];
        if !lock
            .platforms
            .iter()
            .any(|p| hint_pref_platforms.iter().any(|cand| cand == p))
        {
            return None;
        }
        let mut selected = resolve_reachable_specs(gf, lock, &hint_pref_platforms)?;
        selected.insert(
            "bundler".to_owned(),
            LockSpec {
                name: "bundler".to_owned(),
                version: lock.bundled_with.clone(),
                platform: "ruby".to_owned(),
                deps: Vec::new(),
            },
        );
        let vendor_root = bundle_path.join("ruby").join(hint_api_ver);
        let preverified = preverify_vendor_root_specs(&selected, &vendor_root, precomputed_stats)?;
        let mut tz_stats = BTreeMap::new();
        let mut tz_non_symlink_paths = HashSet::new();
        let tz_result = if !rails_app || !selected.contains_key("tzinfo") {
            Some((String::new(), Vec::new()))
        } else if !selected.contains_key("tzinfo-data")
            || preverified.gem_dirs_by_name.contains_key("tzinfo-data")
        {
            compute_tz_source(
                &selected,
                &preverified.gem_dirs_by_name,
                &mut tz_stats,
                &mut tz_non_symlink_paths,
            )
        } else {
            None
        };
        Some(SpeculativeBundleWork {
            hint_api_ver: hint_api_ver.to_owned(),
            hint_pref_platforms,
            selected,
            vendor_gem_paths: preverified.gem_paths,
            vendor_spec_files: preverified.spec_files,
            vendor_gem_dirs_by_name: preverified.gem_dirs_by_name,
            vendor_spec_files_by_name: preverified.spec_files_by_name,
            vendor_gem_path_stats: preverified.gem_path_stats,
            vendor_spec_file_stats: preverified.spec_file_stats,
            vendor_non_symlink_paths: preverified.non_symlink_paths,
            remaining_spec_names: preverified.remaining_spec_names,
            tz_result,
            tz_stats,
            tz_non_symlink_paths,
        })
    }

    fn run_speculative_work(args: &SpeculativeWorkArgs<'_>) -> Option<SpeculativeWorkResult> {
        // Speculative probing only runs for vendored/path bundles where the
        // gem root does not depend on Ruby's `default_gem_dir`.
        let bundle_path = args.bundle_cfg.path.as_ref()?;
        let hint_arch = "x86_64-linux";
        let mut precomputed_stats: BTreeMap<String, StatFingerprint> = BTreeMap::new();

        let sqlite = if args.sqlite_autoreq {
            run_speculative_sqlite(
                args.project_dir.as_std_path(),
                args.repo_root.as_std_path(),
                args.project_dir_canonical,
                args.bundle_cfg,
                args.sqlite_candidates,
                args.env,
                args.hint_api_ver,
                args.hint_minor_ver,
                args.existing_sqlite_cache_dirs,
            )
            .map(|(res, stats)| {
                precomputed_stats.extend(stats);
                res
            })
        } else {
            None
        };

        // Overlap independent `Gemfile.lock` transitive closure, vendored
        // `vendor/bundle/ruby/<api_ver>` verification, and `tzinfo` resolution
        // while a waiting sibling probe (`rspec`) blocks on `BASE_RUBY_INFLIGHT`.
        // Consumed fail-closed only when `ruby_api_version` and the full
        // `preferred_platforms` list match verbatim.
        let bundle_work = args.spec_inputs.and_then(|(gf, lock)| {
            run_speculative_bundle(
                bundle_path,
                args.rails_app,
                args.hint_api_ver,
                gf,
                lock,
                &precomputed_stats,
            )
        });

        if sqlite.is_none() && bundle_work.is_none() && precomputed_stats.is_empty() {
            return None;
        }
        Some(SpeculativeWorkResult {
            hint_api_ver: args.hint_api_ver.to_owned(),
            hint_minor_ver: args.hint_minor_ver.to_owned(),
            hint_arch,
            sqlite,
            bundle_work,
            precomputed_stats,
        })
    }

    pub(super) enum BaseRubyFlightState {
        InFlight,
        Ready(Arc<BaseRubyResolved>),
        Failed,
    }

    type BaseRubyFlightKey = (String, String);
    type BaseRubyFlightSlot = Arc<(Mutex<BaseRubyFlightState>, Condvar)>;
    type BaseRubyFlightMap = Mutex<HashMap<BaseRubyFlightKey, BaseRubyFlightSlot>>;

    pub(super) fn base_ruby_flight_map() -> &'static BaseRubyFlightMap {
        static MAP: OnceLock<BaseRubyFlightMap> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    static BASE_RUBY_INFLIGHT_COUNT: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn any_base_ruby_flight_in_flight() -> bool {
        BASE_RUBY_INFLIGHT_COUNT.load(Ordering::Acquire) > 0
    }

    #[cfg(test)]
    pub(super) fn base_ruby_flight_is_in_flight(
        ruby_bin: &NativeBinaryIdentity,
        ld_so_cache_stat: &StatFingerprint,
    ) -> bool {
        let flight_key = (
            base_ruby_cache_key(ruby_bin),
            stat_fingerprint_hash_key(ld_so_cache_stat),
        );
        let map = base_ruby_flight_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&flight_key).is_some_and(|slot| {
            let (lock, _) = &**slot;
            let st = lock.lock().unwrap_or_else(|e| e.into_inner());
            matches!(*st, BaseRubyFlightState::InFlight)
        })
    }

    pub(super) struct BaseRubyFlightGuard {
        slot: BaseRubyFlightSlot,
        completed: bool,
    }

    impl BaseRubyFlightGuard {
        pub(super) fn new(slot: BaseRubyFlightSlot) -> Self {
            BASE_RUBY_INFLIGHT_COUNT.fetch_add(1, Ordering::Release);
            Self {
                slot,
                completed: false,
            }
        }

        pub(super) fn complete(mut self, resolved: Option<Arc<BaseRubyResolved>>) {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = match resolved {
                Some(r) => BaseRubyFlightState::Ready(r),
                None => BaseRubyFlightState::Failed,
            };
            cv.notify_all();
            self.completed = true;
            BASE_RUBY_INFLIGHT_COUNT.fetch_sub(1, Ordering::Release);
        }
    }

    impl Drop for BaseRubyFlightGuard {
        fn drop(&mut self) {
            if !self.completed {
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, BaseRubyFlightState::InFlight) {
                    *st = BaseRubyFlightState::Failed;
                    cv.notify_all();
                }
                BASE_RUBY_INFLIGHT_COUNT.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Run project-local speculative work (`sqlite3_native.so` resolution/ELF,
    /// `Gemfile.lock` reachable specs, `vendor/bundle` verification, and
    /// `tzinfo` resolution) BEFORE entering `try_probe` / blocking on the
    /// shared base-Ruby singleflight condvar when another thread (`rails`) is
    /// already probing the shared base Ruby.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) fn run_pre_singleflight_speculative_work(
        input: &DirectProbeInput<'_>,
        bundle_cfg: &BundleConfig,
        sqlite_autoreq: bool,
        sqlite_candidates: &str,
        skip_db: bool,
        ruby_version_hint: Option<(&str, &str)>,
        spec_inputs: Option<(&StaticGemfile, &ParsedLockfile)>,
        project_dir_canonical: bool,
        light_cache_dirs: Option<&[Utf8PathBuf]>,
        light_cache_parent_exists: Option<&[bool]>,
        light_cache_roots: Option<&RailsExternalCacheRoots>,
    ) -> (
        Option<SpeculativeWorkResult>,
        Option<(Vec<Utf8PathBuf>, Vec<Utf8PathBuf>)>,
    ) {
        if !any_base_ruby_flight_in_flight()
            || !input.rails_app
            || !skip_db
            || native_direct_probe_disabled(input.env)
        {
            return (None, None);
        }
        if bundle_cfg.path.is_none() || (!sqlite_autoreq && spec_inputs.is_none()) {
            return (None, None);
        }
        let Some((hint_api_ver, hint_minor_ver)) = ruby_version_hint else {
            return (None, None);
        };
        let sqlite_cache_disabled = probe_cache_disabled(input.env, "VCI_RAILS_PROBE_CACHE");
        let sqlite_dirs = if sqlite_autoreq && !sqlite_cache_disabled {
            let pair = if let Some(roots) = light_cache_roots {
                roots.lazy_dirs_for_bucket(RAILS_SQLITE3_DSO_CACHE_BUCKET)
            } else {
                sibling_rails_cache_dirs_with_existing(
                    light_cache_dirs,
                    light_cache_parent_exists,
                    input.project_dir,
                    input.raw_project_dir,
                    input.env,
                    RAILS_SQLITE3_DSO_CACHE_BUCKET,
                )
            };
            Some(pair)
        } else {
            None
        };
        let empty_dirs: &[Utf8PathBuf] = &[];
        let existing_sqlite_cache_dirs = sqlite_dirs
            .as_ref()
            .map(|(_, e)| e.as_slice())
            .unwrap_or(empty_dirs);
        let args = SpeculativeWorkArgs {
            project_dir: input.project_dir,
            repo_root: input.repo_root,
            project_dir_canonical,
            rails_app: input.rails_app,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            env: input.env,
            hint_api_ver,
            hint_minor_ver,
            spec_inputs,
            existing_sqlite_cache_dirs,
        };
        (run_speculative_work(&args), sqlite_dirs)
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn resolve_base_ruby_cached(
        input: &DirectProbeInput<'_>,
        ruby_bin: &NativeBinaryIdentity,
        ld_so_cache_stat: &StatFingerprint,
        light_cache_dirs: Option<&[Utf8PathBuf]>,
        light_cache_parent_exists: Option<&[bool]>,
        light_cache_roots: Option<&RailsExternalCacheRoots>,
        spec_args: Option<&SpeculativeWorkArgs<'_>>,
        pre_spec: Option<SpeculativeWorkResult>,
    ) -> Result<
        (
            Arc<BaseRubyResolved>,
            Option<PendingBaseRubyCache>,
            &'static str,
            Option<SpeculativeWorkResult>,
        ),
        &'static str,
    > {
        let cache_disabled = probe_cache_disabled(input.env, "VCI_RAILS_PROBE_CACHE");
        let ld_cache_path = Path::new("/etc/ld.so.cache");
        let resolve_bucket_dirs = |bucket: &str| -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
            if let Some(roots) = light_cache_roots {
                roots.lazy_dirs_for_bucket(bucket)
            } else {
                sibling_rails_cache_dirs_with_existing(
                    light_cache_dirs,
                    light_cache_parent_exists,
                    input.project_dir,
                    input.raw_project_dir,
                    input.env,
                    bucket,
                )
            }
        };
        if cache_disabled {
            let mut ld_resolver =
                LdCacheResolver::new(ld_cache_path, ld_so_cache_stat, &[], &[], true);
            let (resolved, _) = probe_base_ruby(ruby_bin, &mut ld_resolver, &[], &[], true)?;
            return Ok((Arc::new(resolved), None, "hit_elf", pre_spec));
        }

        let cache_key = base_ruby_cache_key(ruby_bin);
        let ld_key = stat_fingerprint_hash_key(ld_so_cache_stat);
        let flight_key = (cache_key.clone(), ld_key);

        let (slot, is_owner, already_ready) = {
            let mut map = base_ruby_flight_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match map.get(&flight_key) {
                Some(existing) => {
                    let (lock, _) = &**existing;
                    let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                    match &*st {
                        BaseRubyFlightState::Ready(r) => {
                            (Arc::clone(existing), false, Some(Arc::clone(r)))
                        }
                        BaseRubyFlightState::Failed => {
                            *st = BaseRubyFlightState::InFlight;
                            (Arc::clone(existing), true, None)
                        }
                        BaseRubyFlightState::InFlight => (Arc::clone(existing), false, None),
                    }
                }
                None => {
                    let new_slot =
                        Arc::new((Mutex::new(BaseRubyFlightState::InFlight), Condvar::new()));
                    map.insert(flight_key.clone(), Arc::clone(&new_slot));
                    (new_slot, true, None)
                }
            }
        };

        if let Some(ready) = already_ready {
            if verify_base_ruby_resolved_on_disk(&ready) {
                return Ok((ready, None, "hit_inproc", pre_spec));
            }
            // Underlying rbconfig.rb or base .so changed in-process: fail closed and re-probe.
            let (ld_write_dirs, ld_existing_dirs) = resolve_bucket_dirs(RAILS_LD_CACHE_BUCKET);
            let (rbcfg_write_dirs, rbcfg_existing_dirs) =
                resolve_bucket_dirs(RAILS_RBCONFIG_CACHE_BUCKET);
            let mut ld_resolver = LdCacheResolver::new(
                ld_cache_path,
                ld_so_cache_stat,
                &ld_existing_dirs,
                &ld_write_dirs,
                false,
            );
            let (resolved_raw, pending_rbconfig) = probe_base_ruby(
                ruby_bin,
                &mut ld_resolver,
                &rbcfg_existing_dirs,
                &rbcfg_write_dirs,
                false,
            )?;
            let pending_ld = ld_resolver.into_pending();
            let resolved = Arc::new(resolved_raw);
            let cache_dirs = sibling_rails_cache_dirs(
                light_cache_dirs,
                input.project_dir,
                input.raw_project_dir,
                input.env,
                RAILS_BASE_RUBY_CACHE_BUCKET,
            );
            let base_payload = (!cache_dirs.is_empty()).then(|| PendingBaseRubyPayload {
                cache_dirs,
                cache_key,
                ruby_canonical_path: ruby_bin.canonical_path.clone(),
                ruby_stat: ruby_bin.stat.clone(),
                ld_so_cache_stat: ld_so_cache_stat.clone(),
                rbconfig_path: resolved.rbconfig_path.clone(),
                rbconfig_stat: resolved.rbconfig_stat.clone(),
                base_ext_stats: resolved.base_ext_stats.clone(),
                data: resolved.data.clone(),
            });
            let pending =
                PendingBaseRubyCache::from_parts(base_payload, pending_ld, pending_rbconfig);
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = BaseRubyFlightState::Ready(Arc::clone(&resolved));
            cv.notify_all();
            return Ok((resolved, pending, "hit_elf", pre_spec));
        }

        if !is_owner {
            // Overlap our own sqlite3 ELF probe + vendored gemspec verification
            // with the owner thread's `probe_base_ruby` instead of blocking idle
            // on the condvar (if not already completed pre-singleflight).
            let spec = pre_spec.or_else(|| spec_args.and_then(run_speculative_work));
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*st, BaseRubyFlightState::InFlight) {
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            if let BaseRubyFlightState::Ready(r) = &*st {
                return Ok((Arc::clone(r), None, "hit_inproc", spec));
            }
            return Err("base_ruby_flight_failed");
        }

        let guard = BaseRubyFlightGuard::new(slot);
        let base_hit = if let Some(roots) = light_cache_roots {
            roots.read_bucket_with_lazy_fallback(RAILS_BASE_RUBY_CACHE_BUCKET, |dirs| {
                read_base_ruby_cache(dirs, &cache_key, ruby_bin, ld_so_cache_stat)
            })
        } else {
            let (_, existing_cache_dirs) = resolve_bucket_dirs(RAILS_BASE_RUBY_CACHE_BUCKET);
            if !existing_cache_dirs.is_empty() {
                read_base_ruby_cache(&existing_cache_dirs, &cache_key, ruby_bin, ld_so_cache_stat)
            } else {
                None
            }
        };
        if let Some(hit) = base_hit {
            let arc = Arc::new(hit);
            guard.complete(Some(Arc::clone(&arc)));
            return Ok((arc, None, "hit_cache", pre_spec));
        }
        let cache_dirs = if let Some(roots) = light_cache_roots {
            roots.write_dirs(RAILS_BASE_RUBY_CACHE_BUCKET)
        } else {
            resolve_bucket_dirs(RAILS_BASE_RUBY_CACHE_BUCKET).0
        };

        let (ld_write_dirs, ld_existing_dirs) = resolve_bucket_dirs(RAILS_LD_CACHE_BUCKET);
        let (rbcfg_write_dirs, rbcfg_existing_dirs) =
            resolve_bucket_dirs(RAILS_RBCONFIG_CACHE_BUCKET);
        let mut ld_resolver = LdCacheResolver::new(
            ld_cache_path,
            ld_so_cache_stat,
            &ld_existing_dirs,
            &ld_write_dirs,
            false,
        );
        let (resolved_raw, pending_rbconfig) = match probe_base_ruby(
            ruby_bin,
            &mut ld_resolver,
            &rbcfg_existing_dirs,
            &rbcfg_write_dirs,
            false,
        ) {
            Ok(r) => r,
            Err(reason) => {
                guard.complete(None);
                return Err(reason);
            }
        };
        let resolved = Arc::new(resolved_raw);
        let pending_ld = ld_resolver.into_pending();
        guard.complete(Some(Arc::clone(&resolved)));
        let base_payload = (!cache_dirs.is_empty()).then(|| PendingBaseRubyPayload {
            cache_dirs,
            cache_key,
            ruby_canonical_path: ruby_bin.canonical_path.clone(),
            ruby_stat: ruby_bin.stat.clone(),
            ld_so_cache_stat: ld_so_cache_stat.clone(),
            rbconfig_path: resolved.rbconfig_path.clone(),
            rbconfig_stat: resolved.rbconfig_stat.clone(),
            base_ext_stats: resolved.base_ext_stats.clone(),
            data: resolved.data.clone(),
        });
        let pending = PendingBaseRubyCache::from_parts(base_payload, pending_ld, pending_rbconfig);
        Ok((resolved, pending, "hit_elf", pre_spec))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_probe(
        input: &DirectProbeInput<'_>,
        ruby_bin: &NativeBinaryIdentity,
        bundle_cfg: &BundleConfig,
        sqlite_autoreq: bool,
        sqlite_candidates: &str,
        skip_db: bool,
        ruby_version_hint: Option<(&str, &str)>,
        spec_inputs: Option<(&StaticGemfile, &ParsedLockfile)>,
        project_dir_canonical: bool,
        light_cache_dirs: Option<&[Utf8PathBuf]>,
        light_cache_parent_exists: Option<&[bool]>,
        light_cache_roots: Option<&RailsExternalCacheRoots>,
        pre_spec: Option<SpeculativeWorkResult>,
        pre_sqlite_dirs: Option<(Vec<Utf8PathBuf>, Vec<Utf8PathBuf>)>,
    ) -> Option<(DirectRubyOutput, Option<PendingBaseRubyCache>)> {
        let _s = vci_core::span!(
            info,
            "vci.adapter.rails.native_probe",
            outcome = vci_core::trace::Empty
        );
        macro_rules! fallback {
            ($reason:expr) => {{
                vci_core::record!(_s, "outcome", $reason);
                return None;
            }};
        }

        if native_direct_probe_disabled(input.env) {
            fallback!("disabled");
        }
        if !input.rails_app {
            fallback!("not_rails_app");
        }
        if !skip_db {
            fallback!("complex_database_yml");
        }

        // Fail closed when dynamic-linker override env vars are present.
        for key in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "LD_DYNAMIC_WEAK",
            "LD_ORIGIN_PATH",
            "LD_USE_LOAD_BIAS",
        ] {
            if env_var_pub(input.env, key).is_some_and(|v| !v.is_empty()) {
                fallback!("ld_env_dirty");
            }
        }

        let Some(ld_so_cache_stat) = stat_fingerprint(Path::new("/etc/ld.so.cache")) else {
            fallback!("ld_cache_stat");
        };

        let sqlite_cache_disabled = probe_cache_disabled(input.env, "VCI_RAILS_PROBE_CACHE");
        let (sqlite_cache_dirs, existing_sqlite_cache_dirs) = if let Some(dirs) = pre_sqlite_dirs {
            dirs
        } else if sqlite_autoreq && !sqlite_cache_disabled {
            if let Some(roots) = light_cache_roots {
                roots.lazy_dirs_for_bucket(RAILS_SQLITE3_DSO_CACHE_BUCKET)
            } else {
                sibling_rails_cache_dirs_with_existing(
                    light_cache_dirs,
                    light_cache_parent_exists,
                    input.project_dir,
                    input.raw_project_dir,
                    input.env,
                    RAILS_SQLITE3_DSO_CACHE_BUCKET,
                )
            }
        } else {
            (Vec::new(), Vec::new())
        };

        let spec_args = if (sqlite_autoreq || spec_inputs.is_some())
            && bundle_cfg.path.is_some()
            && let Some((hint_api_ver, hint_minor_ver)) = ruby_version_hint
        {
            Some(SpeculativeWorkArgs {
                project_dir: input.project_dir,
                repo_root: input.repo_root,
                project_dir_canonical,
                rails_app: input.rails_app,
                bundle_cfg,
                sqlite_autoreq,
                sqlite_candidates,
                env: input.env,
                hint_api_ver,
                hint_minor_ver,
                spec_inputs,
                existing_sqlite_cache_dirs: &existing_sqlite_cache_dirs,
            })
        } else {
            None
        };

        let (base_resolved, mut pending_base_cache, base_outcome, speculative_work) =
            match resolve_base_ruby_cached(
                input,
                ruby_bin,
                &ld_so_cache_stat,
                light_cache_dirs,
                light_cache_parent_exists,
                light_cache_roots,
                spec_args.as_ref(),
                pre_spec,
            ) {
                Ok(ok) => ok,
                Err(_reason) => fallback!(_reason),
            };
        let _ = base_outcome;
        let base = &base_resolved.data;

        let mut precomputed_sha256s = base_resolved.base_ext_sha256s.clone();
        let mut precomputed_blake3s: BTreeMap<String, String> = BTreeMap::new();
        let mut precomputed_elf_witnesses: BTreeMap<String, SqliteTrackedWitness> = BTreeMap::new();
        let mut precomputed_stats = base_resolved.base_ext_stats.clone();
        let mut pending_sqlite_cache: Option<Box<PendingSqliteDsoCache>> = None;

        // Fail-closed check: only consume speculative work when actual base
        // Ruby api_version, minor_ver, and arch match the hint verbatim.
        let matched_work = speculative_work.filter(|s| {
            s.hint_api_ver == base.ruby_api_version
                && s.hint_minor_ver == base.minor_ver
                && s.hint_arch == base.arch
        });
        let (matched_sqlite, matched_bundle_work) = if let Some(work) = matched_work {
            for (k, v) in work.precomputed_stats {
                precomputed_stats.entry(k).or_insert(v);
            }
            (work.sqlite, work.bundle_work)
        } else {
            (None, None)
        };

        // Inspect sqlite3_native.so when sqlite3 is autorequired using targeted `pread`
        // (avoids reading and hashing the 1–2 MiB native extension on the critical path).
        let mut sqlite_version: Option<String> = None;
        let mut sqlite_loaded_full_name: Option<String> = None;
        let mut extra_ext_paths: Vec<PathBuf> = Vec::new();
        let mut ext_files_canonical = true;
        let mut non_symlink_paths: HashSet<String> = HashSet::new();
        let mut sqlite_canon_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();

        if sqlite_autoreq {
            let mut canon_cache = CanonCache::new();
            if project_dir_canonical {
                canon_cache.seed_canonical_dir(input.project_dir.as_std_path());
                if input.repo_root != input.project_dir
                    && input
                        .project_dir
                        .as_std_path()
                        .starts_with(input.repo_root.as_std_path())
                {
                    canon_cache.seed_canonical_dir(input.repo_root.as_std_path());
                }
            }
            if let Some(ruby_bin_dir) = Path::new(&ruby_bin.canonical_path).parent() {
                canon_cache.seed_canonical_dir(ruby_bin_dir);
            }
            canon_cache.seed_dir_mappings(&base_resolved.canon_dirs);

            let (located, so_raw, so_canon, so_elf) = if let Some(spec) = matched_sqlite {
                canon_cache.seed_dir_mappings(&spec.canon_dirs);
                (spec.located, spec.so_raw, spec.so_canon, spec.so_elf)
            } else {
                let Some(located) = locate_sqlite_gem_with_stats(
                    bundle_cfg,
                    &base.ruby_api_version,
                    &base.default_gem_dir,
                    sqlite_candidates,
                    input.env,
                ) else {
                    fallback!("sqlite_gem_missing");
                };
                if !is_standard_sqlite_loader(&located.rb_src) {
                    fallback!("sqlite_nonstandard_loader");
                }
                let Some((so_raw, so_canon, preopened)) = resolve_sqlite_native_so_open(
                    &located.root,
                    &located.full_name,
                    &base.arch,
                    &base.ruby_api_version,
                    &base.minor_ver,
                    &mut canon_cache,
                ) else {
                    fallback!("sqlite_so_missing");
                };
                let known_stat = canon_cache.cached_stat(&so_canon);
                let so_elf = match inspect_sqlite_native_so_open_cached(
                    &so_canon,
                    known_stat.as_ref(),
                    preopened,
                    false,
                    &existing_sqlite_cache_dirs,
                ) {
                    Ok(e) => e,
                    Err(_reason) => fallback!(_reason),
                };
                (located, so_raw, so_canon, so_elf)
            };

            let found_fn = located.full_name;
            let spec_path_s = located.spec_path.to_string_lossy().into_owned();
            if located.spec_non_symlink {
                non_symlink_paths.insert(spec_path_s.clone());
            }
            precomputed_stats
                .entry(spec_path_s)
                .or_insert(located.spec_stat);
            let rb_path_s = located.rb_path.to_string_lossy().into_owned();
            if located.rb_non_symlink {
                non_symlink_paths.insert(rb_path_s.clone());
            }
            precomputed_stats
                .entry(rb_path_s.clone())
                .or_insert(located.rb_stat);
            precomputed_blake3s
                .entry(rb_path_s.clone())
                .or_insert_with(|| vci_core::blake3_hex(located.rb_src.as_bytes()));
            precomputed_sha256s
                .entry(rb_path_s)
                .or_insert_with(|| hex::encode(Sha256::digest(located.rb_src.as_bytes())));

            let mut sqlite_ld_dirs: Option<(Vec<Utf8PathBuf>, Vec<Utf8PathBuf>)> = None;
            let mut sqlite_ld_resolver: Option<LdCacheResolver<'_>> = None;
            let init_sqlite_ld_dirs = || -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
                if !sqlite_cache_disabled {
                    if let Some(roots) = light_cache_roots {
                        if LdSoCache::loaded_in_memory(
                            Path::new("/etc/ld.so.cache"),
                            &ld_so_cache_stat,
                        )
                        .is_some()
                        {
                            // `/etc/ld.so.cache` is already parsed in RAM; only
                            // resolve write destinations without probing disk.
                            (roots.write_dirs(RAILS_LD_CACHE_BUCKET), Vec::new())
                        } else {
                            roots.lazy_dirs_for_bucket(RAILS_LD_CACHE_BUCKET)
                        }
                    } else {
                        sibling_rails_cache_dirs_with_existing(
                            light_cache_dirs,
                            light_cache_parent_exists,
                            input.project_dir,
                            input.raw_project_dir,
                            input.env,
                            RAILS_LD_CACHE_BUCKET,
                        )
                    }
                } else {
                    (Vec::new(), Vec::new())
                }
            };

            let so_rpaths: Vec<&str> = so_elf.rpaths.iter().map(String::as_str).collect();
            let so_runpaths: Vec<&str> = so_elf.runpaths.iter().map(String::as_str).collect();
            let ver_str = if let Some(ls_soname) = so_elf.libsqlite_soname.as_deref() {
                if sqlite_ld_resolver.is_none() {
                    let (w, e) = sqlite_ld_dirs.get_or_insert_with(init_sqlite_ld_dirs);
                    sqlite_ld_resolver = Some(LdCacheResolver::new(
                        Path::new("/etc/ld.so.cache"),
                        &ld_so_cache_stat,
                        e.as_slice(),
                        w.as_slice(),
                        sqlite_cache_disabled,
                    ));
                }
                let resolver = sqlite_ld_resolver.as_mut().unwrap();
                let Some(ls_path) = resolve_soname_with_resolver(
                    ls_soname,
                    so_canon.parent().unwrap_or_else(|| Path::new("/")),
                    &so_rpaths,
                    &so_runpaths,
                    resolver,
                    &mut canon_cache,
                ) else {
                    if resolver.parse_failed {
                        fallback!("ld_cache_parse");
                    }
                    fallback!("libsqlite3_resolve");
                };
                let Some(ls_elf) = Elf64File::open_with_interp(&ls_path, DynsymMode::Lookup, false)
                else {
                    fallback!("libsqlite3_elf_parse");
                };
                let v = ls_elf
                    .find_dynsym("sqlite3_version")
                    .and_then(|s| ls_elf.read_cstr_at_vaddr(s.st_value, 64))
                    .or_else(|| {
                        ls_elf
                            .find_dynsym("sqlite3_libversion")
                            .and_then(|s| ls_elf.read_x86_64_lea_rip_ret_cstr(s.st_value))
                    });
                let Some(v) = v else {
                    fallback!("libsqlite3_ver_decode");
                };
                v
            } else if let Some(ref v) = so_elf.static_ver {
                v.clone()
            } else {
                fallback!("sqlite_static_ver_decode");
            };
            if !is_dotted_version(&ver_str, 3, 4) {
                fallback!("sqlite_bad_ver");
            }

            let canon_s = so_canon.to_string_lossy().into_owned();
            let now_sec_sqlite = current_unix_secs();
            let should_write_sqlite_cache = !so_elf.from_xdg_cache
                && !sqlite_cache_dirs.is_empty()
                && so_elf.stat.ino != 0
                && !is_stat_racy(&so_elf.stat, now_sec_sqlite);
            let pending_sqlite_meta = should_write_sqlite_cache.then(|| {
                (
                    canon_s.clone(),
                    so_elf.stat.clone(),
                    so_elf.to_meta(),
                    so_elf.witness.clone(),
                    so_elf.blake3.clone(),
                )
            });
            if let Some(ref b3) = so_elf.blake3 {
                precomputed_blake3s.insert(canon_s.clone(), b3.clone());
            }
            if let Some(ref w) = so_elf.witness {
                precomputed_elf_witnesses.insert(canon_s.clone(), w.clone());
            }
            precomputed_stats.insert(canon_s, so_elf.stat.clone());
            extra_ext_paths.push(so_canon.clone());
            if so_raw != so_canon {
                ext_files_canonical = false;
                let raw_s = so_raw.to_string_lossy().into_owned();
                if let Some(b3) = so_elf.blake3 {
                    precomputed_blake3s.insert(raw_s.clone(), b3);
                }
                if let Some(w) = so_elf.witness {
                    precomputed_elf_witnesses.insert(raw_s.clone(), w);
                }
                precomputed_stats.insert(raw_s, so_elf.stat);
                extra_ext_paths.push(so_raw);
            }

            // Walk any transitive DT_NEEDED of sqlite3_native.so not already in base Ruby.
            let mut loaded_sonames: BTreeSet<String> =
                base.base_loaded_sonames.iter().cloned().collect();
            let mut visited: BTreeSet<PathBuf> =
                base.base_ext_files.iter().map(PathBuf::from).collect();
            let mut queue: VecDeque<PathBuf> = VecDeque::new();
            let mut mem_meta: HashMap<PathBuf, DynMeta> = HashMap::new();
            let mut cached_dep_metas: Vec<CachedSysElfMeta> = Vec::new();
            if visited.insert(so_canon.clone()) {
                mem_meta.insert(
                    so_canon.clone(),
                    (
                        so_elf.interp,
                        so_elf.soname,
                        so_elf.needed,
                        so_elf.rpaths,
                        so_elf.runpaths,
                    ),
                );
                queue.push_back(so_canon);
            }
            let now_sec = current_unix_secs();

            while let Some(cur_path) = queue.pop_front() {
                let (interp, soname, needed, rpaths, runpaths) =
                    if let Some(m) = mem_meta.remove(&cur_path) {
                        m
                    } else {
                        let known_st = canon_cache.cached_stat(&cur_path);
                        let allow_cache = !cur_path.starts_with(input.repo_root.as_std_path());
                        let Some((st, m)) = sys_elf_meta_lookup_or_parse(
                            &cur_path,
                            known_st.as_ref(),
                            allow_cache,
                            now_sec,
                        ) else {
                            fallback!("dep_elf_parse");
                        };
                        let cur_s = cur_path.to_string_lossy().into_owned();
                        if should_write_sqlite_cache
                            && allow_cache
                            && st.ino != 0
                            && !is_stat_racy(&st, now_sec)
                        {
                            cached_dep_metas.push(CachedSysElfMeta {
                                canonical_path: cur_s.clone(),
                                stat: st.clone(),
                                interp: m.0.clone(),
                                soname: m.1.clone(),
                                needed: m.2.clone(),
                                rpaths: m.3.clone(),
                                runpaths: m.4.clone(),
                            });
                        }
                        precomputed_stats.insert(cur_s, st);
                        m
                    };
                if let Some(sn) = soname {
                    loaded_sonames.insert(sn);
                }
                if let Some(ref interp) = interp {
                    let ip = Path::new(interp);
                    if let Some(name) = ip.file_name().and_then(|s| s.to_str()) {
                        loaded_sonames.insert(name.to_owned());
                    }
                    if let Some(ic) = canon_cache.canonicalize(ip) {
                        extra_ext_paths.push(ic);
                    }
                }
                let origin = cur_path.parent().unwrap_or_else(|| Path::new("/"));
                let rpaths_refs: Vec<&str> = rpaths.iter().map(String::as_str).collect();
                let runpaths_refs: Vec<&str> = runpaths.iter().map(String::as_str).collect();
                let pending_needed: Vec<&str> = needed
                    .iter()
                    .map(String::as_str)
                    .filter(|s| !s.starts_with("linux-vdso.so") && !loaded_sonames.contains(*s))
                    .collect();
                if !pending_needed.is_empty() {
                    let ld_path = Path::new("/etc/ld.so.cache");
                    let resolved_list = if sqlite_ld_resolver.is_none()
                        && !sqlite_cache_disabled
                        && ld_soname_cache_contains_all(ld_path, &ld_so_cache_stat, &pending_needed)
                    {
                        let mut fast_resolver =
                            LdCacheResolver::new(ld_path, &ld_so_cache_stat, &[], &[], false);
                        let Some(list) = resolve_sonames_batch_with_resolver(
                            &pending_needed,
                            origin,
                            &rpaths_refs,
                            &runpaths_refs,
                            &mut fast_resolver,
                            &mut canon_cache,
                        ) else {
                            if fast_resolver.parse_failed {
                                fallback!("ld_cache_parse");
                            }
                            fallback!("dep_needed_resolve");
                        };
                        list
                    } else {
                        if sqlite_ld_resolver.is_none() {
                            let (w, e) = sqlite_ld_dirs.get_or_insert_with(init_sqlite_ld_dirs);
                            sqlite_ld_resolver = Some(LdCacheResolver::new(
                                ld_path,
                                &ld_so_cache_stat,
                                e.as_slice(),
                                w.as_slice(),
                                sqlite_cache_disabled,
                            ));
                        }
                        let resolver = sqlite_ld_resolver.as_mut().unwrap();
                        let Some(list) = resolve_sonames_batch_with_resolver(
                            &pending_needed,
                            origin,
                            &rpaths_refs,
                            &runpaths_refs,
                            resolver,
                            &mut canon_cache,
                        ) else {
                            if resolver.parse_failed {
                                fallback!("ld_cache_parse");
                            }
                            fallback!("dep_needed_resolve");
                        };
                        list
                    };
                    for (dep_soname, resolved) in pending_needed.into_iter().zip(resolved_list) {
                        loaded_sonames.insert(dep_soname.to_owned());
                        extra_ext_paths.push(resolved.clone());
                        if visited.insert(resolved.clone()) {
                            queue.push_back(resolved);
                        }
                    }
                }
            }

            if let Some(pending_sqlite_ld) =
                sqlite_ld_resolver.and_then(LdCacheResolver::into_pending)
            {
                match pending_base_cache.as_mut() {
                    Some(existing) => existing.ld_cache = Some(pending_sqlite_ld),
                    None => {
                        pending_base_cache =
                            PendingBaseRubyCache::from_parts(None, Some(pending_sqlite_ld), None);
                    }
                }
            }

            if let Some((canonical_path, stat, meta, witness, blake3)) = pending_sqlite_meta {
                pending_sqlite_cache = Some(Box::new(PendingSqliteDsoCache {
                    cache_dirs: sqlite_cache_dirs,
                    canonical_path,
                    stat,
                    meta,
                    witness,
                    blake3,
                    dep_metas: cached_dep_metas,
                }));
            }

            sqlite_version = Some(ver_str);
            sqlite_loaded_full_name = Some(found_fn);
            sqlite_canon_dirs = canon_cache.export_dir_mappings();
        }

        let ext_files: Vec<String> = if extra_ext_paths.is_empty() {
            base.base_ext_files.clone()
        } else {
            let mut ext_set: BTreeSet<String> = base.base_ext_files.iter().cloned().collect();
            for p in extra_ext_paths {
                ext_set.insert(p.to_string_lossy().into_owned());
            }
            ext_set.into_iter().collect()
        };

        let mut extra_canonical_dirs = Vec::new();
        if let Some(rb_dir) = Path::new(&base_resolved.rbconfig_path).parent() {
            extra_canonical_dirs.push(rb_dir.to_path_buf());
        }
        for (raw, canon) in base_resolved
            .canon_dirs
            .iter()
            .chain(sqlite_canon_dirs.iter())
        {
            if raw == canon && !extra_canonical_dirs.contains(canon) {
                extra_canonical_dirs.push(canon.clone());
            }
        }

        vci_core::record!(_s, "outcome", base_outcome);
        Some((
            DirectRubyOutput {
                ruby_version: base.ruby_version.clone(),
                ruby_patchlevel: base.ruby_patchlevel,
                ruby_engine: base.ruby_engine.clone(),
                ruby_engine_version: base.ruby_engine_version.clone(),
                platform: base.platform.clone(),
                arch: base.arch.clone(),
                host_cpu: base.host_cpu.clone(),
                host_os: base.host_os.clone(),
                ruby_api_version: base.ruby_api_version.clone(),
                default_gem_dir: base.default_gem_dir.clone(),
                encoding: "UTF-8/UTF-8".to_owned(),
                yaml_version: Some(base.yaml_version.clone()),
                sqlite_version,
                sqlite_loaded_full_name,
                db_adapters: String::new(),
                ext_files,
                precomputed_sha256s,
                precomputed_blake3s,
                precomputed_elf_witnesses,
                precomputed_stats,
                non_symlink_paths,
                ext_files_canonical,
                extra_canonical_dirs,
                speculative_bundle: matched_bundle_work,
                pending_sqlite_cache,
            },
            pending_base_cache,
        ))
    }
}

pub(crate) fn any_base_ruby_flight_in_flight() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        native_ruby_elf::any_base_ruby_flight_in_flight()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn try_native_direct_ruby(
    input: &DirectProbeInput<'_>,
    ruby_bin: &NativeBinaryIdentity,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    skip_db: bool,
    ruby_version_hint: Option<(&str, &str)>,
    spec_inputs: Option<(&StaticGemfile, &ParsedLockfile)>,
    project_dir_canonical: bool,
    light_cache_dirs: Option<&[Utf8PathBuf]>,
    light_cache_parent_exists: Option<&[bool]>,
    light_cache_roots: Option<&RailsExternalCacheRoots>,
) -> Option<(DirectRubyOutput, Option<PendingBaseRubyCache>)> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let (pre_spec, pre_sqlite_dirs) = native_ruby_elf::run_pre_singleflight_speculative_work(
            input,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
        );
        native_ruby_elf::try_probe(
            input,
            ruby_bin,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
            pre_spec,
            pre_sqlite_dirs,
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            input,
            ruby_bin,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
        );
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn obtain_direct_ruby_output(
    input: &DirectProbeInput<'_>,
    ruby_bin: &NativeBinaryIdentity,
    bundle_cfg: &BundleConfig,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
    skip_db: bool,
    ruby_version_hint: Option<(&str, &str)>,
    spec_inputs: Option<(&StaticGemfile, &ParsedLockfile)>,
    project_dir_canonical: bool,
    light_cache_dirs: Option<&[Utf8PathBuf]>,
    light_cache_parent_exists: Option<&[bool]>,
    light_cache_roots: Option<&RailsExternalCacheRoots>,
) -> Option<(DirectRubyOutput, Option<PendingBaseRubyCache>)> {
    if let Some(native) = try_native_direct_ruby(
        input,
        ruby_bin,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        skip_db,
        ruby_version_hint,
        spec_inputs,
        project_dir_canonical,
        light_cache_dirs,
        light_cache_parent_exists,
        light_cache_roots,
    ) {
        return Some(native);
    }
    let out = run_direct_ruby_inner(
        input,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        ar_ver,
        skip_db,
    )?;
    Some((out, None))
}

#[cfg(test)]
fn run_direct_ruby_cached(
    input: &DirectProbeInput<'_>,
    ruby_bin: &NativeBinaryIdentity,
    bundle_cfg: &BundleConfig,
    db_yml_bytes: Option<&[u8]>,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
) -> Option<DirectRubyOutput> {
    let (out, pending_base) = run_direct_ruby_cached_with_pending(
        input,
        ruby_bin,
        bundle_cfg,
        db_yml_bytes,
        sqlite_autoreq,
        sqlite_candidates,
        ar_ver,
        None,
        None,
        false,
        None,
        None,
        None,
    )?;
    if let Some(p) = pending_base {
        p.write();
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn run_direct_ruby_cached_with_pending(
    input: &DirectProbeInput<'_>,
    ruby_bin: &NativeBinaryIdentity,
    bundle_cfg: &BundleConfig,
    db_yml_bytes: Option<&[u8]>,
    sqlite_autoreq: bool,
    sqlite_candidates: &str,
    ar_ver: &str,
    ruby_version_hint: Option<(&str, &str)>,
    spec_inputs: Option<(&StaticGemfile, &ParsedLockfile)>,
    project_dir_canonical: bool,
    light_cache_dirs: Option<&[Utf8PathBuf]>,
    light_cache_parent_exists: Option<&[bool]>,
    light_cache_roots: Option<&RailsExternalCacheRoots>,
) -> Option<(DirectRubyOutput, Option<PendingBaseRubyCache>)> {
    let parsed_db_adapters =
        parse_simple_database_yml(input.rails_app, db_yml_bytes, ar_ver, input.env);
    let skip_db = parsed_db_adapters.is_some();
    let apply_db = |mut out: DirectRubyOutput| {
        if let Some(db) = parsed_db_adapters.as_ref() {
            out.db_adapters = db.clone();
        }
        out
    };

    // Fast path: pure-Rust ELF/RbConfig probe with shared base-Ruby cache &
    // in-process singleflight. Runs before `direct_ruby_flight_map` so
    // co-located projects never block on synchronous `rails-direct-probe-v2`
    // SHA-256 hashing or disk writes.
    if skip_db
        && let Some((native, pending_base)) = try_native_direct_ruby(
            input,
            ruby_bin,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
        )
    {
        return Some((apply_db(native), pending_base));
    }

    if probe_cache_disabled(input.env, "VCI_RAILS_PROBE_CACHE") {
        let (out, pending_base) = obtain_direct_ruby_output(
            input,
            ruby_bin,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            ar_ver,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
        )?;
        return Some((apply_db(out), pending_base));
    }

    let key = direct_ruby_cache_key(
        input,
        ruby_bin,
        db_yml_bytes,
        sqlite_autoreq,
        sqlite_candidates,
        ar_ver,
        skip_db,
    );
    let cache_dirs = sibling_rails_cache_dirs(
        light_cache_dirs,
        input.project_dir,
        input.raw_project_dir,
        input.env,
        RAILS_DIRECT_PROBE_CACHE_BUCKET,
    );
    let digest_dirs = inode_sha256_cache_dirs(&cache_dirs);
    let flight_key = (key.clone(), cache_dirs.first().cloned());

    // Cross-project singleflight: when multiple Ruby/Rails/RSpec projects run
    // `vci plan` concurrently on a cold cache, only the first thread probes
    // the Ruby interpreter while siblings wait and then verify the shared
    // entry fail-closed against their own bundle/sqlite3/ext files.
    let (slot, is_owner) = {
        let mut map = direct_ruby_flight_map()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(&flight_key) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, DirectRubyFlightState::Failed) {
                    *st = DirectRubyFlightState::InFlight;
                    (Arc::clone(existing), true)
                } else {
                    (Arc::clone(existing), false)
                }
            }
            None => {
                let new_slot =
                    Arc::new((Mutex::new(DirectRubyFlightState::InFlight), Condvar::new()));
                map.insert(flight_key, Arc::clone(&new_slot));
                (new_slot, true)
            }
        }
    };

    if !is_owner {
        let maybe_raw = {
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(*st, DirectRubyFlightState::InFlight) {
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            match &*st {
                DirectRubyFlightState::RawReady(raw) => Some(Arc::clone(raw)),
                _ => None,
            }
        };
        if let Some(raw_out) = maybe_raw
            && sqlite_autoreq
        {
            prewarm_sqlite_inproc_digests(
                &raw_out,
                bundle_cfg,
                sqlite_candidates,
                &digest_dirs,
                input.env,
            );
        }
        let maybe_entry = {
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while matches!(
                *st,
                DirectRubyFlightState::InFlight | DirectRubyFlightState::RawReady(_)
            ) {
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            match &*st {
                DirectRubyFlightState::Ready(entry) => Some(Arc::clone(entry)),
                DirectRubyFlightState::InFlight
                | DirectRubyFlightState::RawReady(_)
                | DirectRubyFlightState::Failed => None,
            }
        };
        if let Some(entry) = maybe_entry
            && let Some(hit) = verify_direct_ruby_cache_entry(
                &entry,
                &digest_dirs,
                bundle_cfg,
                sqlite_autoreq,
                sqlite_candidates,
                input.env,
            )
        {
            return Some((apply_db(hit), None));
        }
        // Fail-closed: if the shared entry did not verify for this project's
        // bundle/files (or the owner failed), probe this project independently.
        let (out, pending_base) = obtain_direct_ruby_output(
            input,
            ruby_bin,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            ar_ver,
            skip_db,
            ruby_version_hint,
            spec_inputs,
            project_dir_canonical,
            light_cache_dirs,
            light_cache_parent_exists,
            light_cache_roots,
        )?;
        return Some((apply_db(out), pending_base));
    }

    let guard = DirectRubyFlightGuard {
        slot,
        completed: false,
    };

    if let Some(entry) = read_checked_cache::<DirectRubyCacheEntry>(&cache_dirs, &key)
        && let Some(hit) = verify_direct_ruby_cache_entry(
            &entry,
            &digest_dirs,
            bundle_cfg,
            sqlite_autoreq,
            sqlite_candidates,
            input.env,
        )
    {
        guard.complete(Some(Arc::new(entry)));
        return Some((apply_db(hit), None));
    }

    let Some((mut out, pending_base)) = obtain_direct_ruby_output(
        input,
        ruby_bin,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        ar_ver,
        skip_db,
        ruby_version_hint,
        spec_inputs,
        project_dir_canonical,
        light_cache_dirs,
        light_cache_parent_exists,
        light_cache_roots,
    ) else {
        guard.complete(None);
        return None;
    };

    // Broadcast raw Ruby output immediately so co-located sibling projects can
    // hash their own sqlite3 `.so` concurrently with our `build_direct_ruby_cache_entry`.
    guard.publish_raw(&out);

    let built = build_direct_ruby_cache_entry(
        &digest_dirs,
        &out,
        input,
        bundle_cfg,
        sqlite_autoreq,
        sqlite_candidates,
        current_unix_secs(),
    );
    if let Some(built) = built {
        out.precomputed_sha256s = built.precomputed_sha256s;
        out.precomputed_stats = built.precomputed_stats;
        let entry = Arc::new(built.entry);
        // Wake co-located sibling probes before flushing the cache file to disk
        // so they verify their own bundle/sqlite3 in parallel with our write.
        guard.complete(Some(Arc::clone(&entry)));
        if !cache_dirs.is_empty() {
            write_checked_cache(&cache_dirs, &key, &*entry);
        }
    } else {
        guard.complete(None);
    }
    Some((apply_db(out), pending_base))
}

pub(crate) struct FastBundleInput<'a> {
    pub ruby: &'a OsStr,
    pub project_dir: &'a Utf8Path,
    pub raw_project_dir: &'a Utf8Path,
    pub repo_root: &'a Utf8Path,
    pub gemfile: &'a Utf8Path,
    pub collector: &'a Utf8Path,
    pub tmpdir: &'a Utf8Path,
    pub outdir: &'a Utf8Path,
    pub env: &'a ChildEnv,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FastBundleConfig {
    pub cache_path: Utf8PathBuf,
    pub hit: bool,
}

fn fast_bundle_disabled(env: &ChildEnv) -> bool {
    env_var_pub(env, FAST_BUNDLE_ENV).is_some_and(|v| {
        let s = v.to_string_lossy();
        let t = s.trim();
        t == "0"
            || t.eq_ignore_ascii_case("false")
            || t.eq_ignore_ascii_case("no")
            || t.eq_ignore_ascii_case("off")
    })
}

fn hash_optional_bytes(h: &mut Sha256, label: &str, path: &Path) -> Option<()> {
    h.update(label.as_bytes());
    h.update(b"\0");
    match std::fs::read(path) {
        Ok(bytes) => {
            h.update(b"F");
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            h.update(b"\0");
            Some(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            h.update(b"A\0");
            Some(())
        }
        Err(_) => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FastBundleMeta {
    written_at_sec: i64,
    files: Vec<RelocatableTrackedFile>,
}

fn hash_spec_dir_shape_portable(
    h: &mut Sha256,
    dir: &Path,
    roots: &RelocatableRoots<'_>,
    tracked_paths: &mut Vec<PathBuf>,
) -> Option<()> {
    let rpath = RelocatablePath::from_path_with_roots(dir, roots)?;
    let meta = std::fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    h.update(b"specdir\0");
    rpath.hash_into(h);
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if classify_dir_entry(&entry) == EntryFastKind::Dir {
            // `specifications/` must contain only regular files; reject dirs
            // from `d_type` immediately without `symlink_metadata`.
            return None;
        }
        let name = entry.file_name().into_string().ok()?;
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    h.update((entries.len() as u64).to_le_bytes());
    for (name, path) in entries {
        let lmeta = std::fs::symlink_metadata(&path).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update(b"\0");
        h.update(lmeta.len().to_le_bytes());
        h.update(b"\0");
        tracked_paths.push(path);
    }
    Some(())
}

fn is_ext_build_log(name: &str) -> bool {
    matches!(name, "mkmf.log" | "gem_make.out")
}

fn hash_ext_dir_shape_entries(
    h: &mut Sha256,
    entries: &[(String, PathBuf, EntryFastKind)],
    tracked_paths: &mut Vec<PathBuf>,
) -> Option<()> {
    h.update((entries.len() as u64).to_le_bytes());
    for (name, path, fast_kind) in entries {
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update(b"\0");
        if *fast_kind == EntryFastKind::Dir {
            h.update(b"D\0");
            hash_ext_dir_shape_recursive(h, path, tracked_paths)?;
            continue;
        }
        let lmeta = std::fs::symlink_metadata(path).ok()?;
        let ft = lmeta.file_type();
        if ft.is_dir() {
            h.update(b"D\0");
            hash_ext_dir_shape_recursive(h, path, tracked_paths)?;
        } else if ft.is_file() {
            if name == "gem.build_complete" {
                h.update(b"C");
                h.update(lmeta.len().to_le_bytes());
                h.update(b"\0");
                tracked_paths.push(path.clone());
            } else {
                h.update(b"F");
                h.update(lmeta.len().to_le_bytes());
                h.update(b"\0");
            }
        } else {
            return None;
        }
    }
    Some(())
}

fn hash_ext_dir_shape_recursive(
    h: &mut Sha256,
    dir: &Path,
    tracked_paths: &mut Vec<PathBuf>,
) -> Option<()> {
    let mut entries: Vec<(String, PathBuf, EntryFastKind)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        if is_ext_build_log(&name) {
            continue;
        }
        let kind = classify_dir_entry(&entry);
        entries.push((name, entry.path(), kind));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    hash_ext_dir_shape_entries(h, &entries, tracked_paths)
}

fn hash_ext_dir_shape_portable(
    h: &mut Sha256,
    dir: &Path,
    roots: &RelocatableRoots<'_>,
    tracked_paths: &mut Vec<PathBuf>,
) -> Option<()> {
    let rpath = RelocatablePath::from_path_with_roots(dir, roots)?;
    let meta = std::fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    h.update(b"extdir\0");
    rpath.hash_into(h);
    hash_ext_dir_shape_recursive(h, dir, tracked_paths)
}

fn build_fast_bundle_meta(
    tracked_paths: &[PathBuf],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    digest_dirs: &[Utf8PathBuf],
) -> Option<FastBundleMeta> {
    let written_at_sec = current_unix_secs();
    let items: Vec<(&Path, bool, Option<&str>)> = tracked_paths
        .iter()
        .map(|p| (p.as_path(), true, None))
        .collect();
    let files = collect_relocatable_tracked_files_parallel(
        &items,
        project_dir,
        repo_root,
        written_at_sec,
        digest_dirs,
    )?;
    Some(FastBundleMeta {
        written_at_sec,
        files,
    })
}

fn refresh_fast_bundle_meta(
    meta: &FastBundleMeta,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> Option<FastBundleMeta> {
    let written_at_sec = current_unix_secs();
    let mut files = Vec::with_capacity(meta.files.len());
    for entry in &meta.files {
        let resolved = entry.path.resolve(project_dir, repo_root);
        let lmeta = std::fs::symlink_metadata(&resolved).ok()?;
        if !lmeta.file_type().is_file() {
            return None;
        }
        let st = stat_fingerprint(&resolved)?;
        if st.size != entry.stat.size {
            return None;
        }
        let mut updated = entry.clone();
        updated.origin_path = resolved.to_string_lossy().into_owned();
        updated.stat = st;
        files.push(updated);
    }
    Some(FastBundleMeta {
        written_at_sec,
        files,
    })
}

fn verify_fast_bundle_meta(
    meta: &FastBundleMeta,
    tracked_paths: &[PathBuf],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    digest_dirs: &[Utf8PathBuf],
) -> Option<bool> {
    if meta.files.len() != tracked_paths.len() {
        return None;
    }
    for (tracked, expected_path) in meta.files.iter().zip(tracked_paths.iter()) {
        if tracked.path.resolve(project_dir, repo_root) != *expected_path {
            return None;
        }
    }
    let entries: Vec<(&RelocatableTrackedFile, bool)> =
        meta.files.iter().map(|f| (f, true)).collect();
    verify_relocatable_tracked_files_parallel(
        &entries,
        project_dir,
        repo_root,
        meta.written_at_sec,
        digest_dirs,
    )
}

fn collect_bundle_spec_and_ext_dirs(
    bundle_cfg: &BundleConfig,
    env: &ChildEnv,
) -> Option<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut spec_dirs = Vec::new();
    let mut ext_dirs = Vec::new();

    if let Some(bp) = bundle_cfg.path.as_deref() {
        let ruby_dir = bp.join("ruby");
        let rd = std::fs::read_dir(&ruby_dir).ok()?;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry = entry.ok()?;
            let p = entry.path();
            if p.is_dir() {
                subdirs.push(p);
            }
        }
        subdirs.sort();
        for sub in subdirs {
            let sd = sub.join("specifications");
            if sd.is_dir() {
                spec_dirs.push(sd);
            }
            let ed = sub.join("extensions");
            if ed.is_dir() {
                ext_dirs.push(ed);
            }
        }
        if spec_dirs.is_empty() {
            return None;
        }
        if !bundle_cfg.isolated {
            return None;
        }
    } else {
        let gem_home = env_var_pub(env, "GEM_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)?;
        let sd = gem_home.join("specifications");
        if !sd.is_dir() {
            return None;
        }
        spec_dirs.push(sd);
        let ed = gem_home.join("extensions");
        if ed.is_dir() {
            ext_dirs.push(ed);
        }
        if let Some(gp) = env_var_pub(env, "GEM_PATH").filter(|v| !v.is_empty()) {
            for part in std::env::split_paths(&gp) {
                let sd = part.join("specifications");
                if sd.is_dir() && !spec_dirs.contains(&sd) {
                    spec_dirs.push(sd);
                }
                let ed = part.join("extensions");
                if ed.is_dir() && !ext_dirs.contains(&ed) {
                    ext_dirs.push(ed);
                }
            }
        }
    }

    Some((spec_dirs, ext_dirs))
}

/// Fail-closed Bundler setup fast-path resolver for collect-mode test runs.
///
/// When the project has a static `Gemfile` matching a registry-only
/// `Gemfile.lock` (no `GIT`/`PATH`/`PLUGIN` sources), benign Bundler env and
/// `.bundle/config`, no `.bundle/plugin` directory, and verified installed
/// `specifications` directories on disk, returns a content-addressed cache path
/// for the collector's `FastBundle` snapshot (`hit == true` when ready to
/// replay, `hit == false` when the run should run real `bundler/setup` and
/// write the snapshot). Returning `None` falls back transparently to normal
/// `require "bundler/setup"`.
pub(crate) fn resolve_fast_bundle(input: &FastBundleInput<'_>) -> Option<FastBundleConfig> {
    if fast_bundle_disabled(input.env) || probe_cache_disabled(input.env, "VCI_RAILS_PROBE_CACHE") {
        return None;
    }
    if input.gemfile.file_name() != Some("Gemfile") {
        return None;
    }
    if input.project_dir.join(".bundle/plugin").exists()
        || input.repo_root.join(".bundle/plugin").exists()
    {
        return None;
    }

    let ruby_bin = resolve_ruby_native_executable(input.ruby, input.env)?;
    let bundle_cfg = parse_bundle_env_and_configs(input.project_dir, input.repo_root, input.env)?;
    let (spec_dirs, ext_dirs) = collect_bundle_spec_and_ext_dirs(&bundle_cfg, input.env)?;

    let lockfile = input.project_dir.join("Gemfile.lock");
    let (_, gemfile_bytes) = read_regular_file_with_stat(input.gemfile.as_std_path())?;
    let gemfile_text = std::str::from_utf8(&gemfile_bytes).ok()?;
    if gemfile_is_dynamic(gemfile_text) {
        return None;
    }
    let static_gemfile = parse_static_gemfile(gemfile_text, input.project_dir)?;

    let (_, lock_bytes) = read_regular_file_with_stat(lockfile.as_std_path())?;
    let lock_text = std::str::from_utf8(&lock_bytes).ok()?;
    let lock = parse_gemfile_lock(lock_text)?;
    if !gemfile_matches_lockfile(&static_gemfile, &lock) {
        return None;
    }

    let collector_bytes = std::fs::read(input.collector).ok()?;

    let roots = RelocatableRoots::new(input.project_dir, input.repo_root);
    let rel_project = RelocatablePath::from_path(
        input.project_dir.as_std_path(),
        input.repo_root,
        input.repo_root,
    )?;
    let rel_gemfile = RelocatablePath::from_path_with_roots(input.gemfile.as_std_path(), &roots)?;

    let mut h = Sha256::new();
    h.update(b"vci-rails-fast-bundle-v2\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    rel_project.hash_into(&mut h);
    rel_gemfile.hash_into(&mut h);
    h.update(if bundle_cfg.isolated {
        b"I1\0"
    } else {
        b"I0\0"
    });
    if let Some(bp) = bundle_cfg.path.as_deref() {
        h.update(b"B1\0");
        RelocatablePath::from_path_with_roots(bp, &roots)?.hash_into(&mut h);
    } else {
        h.update(b"B0\0");
    }
    ruby_bin.hash_into(&mut h);

    h.update(b"collector\0");
    h.update((collector_bytes.len() as u64).to_le_bytes());
    h.update(&collector_bytes);
    h.update(b"\0");

    h.update(b"gemfile\0");
    h.update((gemfile_bytes.len() as u64).to_le_bytes());
    h.update(&gemfile_bytes);
    h.update(b"\0");

    h.update(b"lockfile\0");
    h.update((lock_bytes.len() as u64).to_le_bytes());
    h.update(&lock_bytes);
    h.update(b"\0");

    for rel in [
        "gems.rb",
        "gems.locked",
        ".ruby-version",
        ".tool-versions",
        "mise.toml",
        ".mise.toml",
        ".bundle/config",
    ] {
        hash_optional_bytes(&mut h, rel, input.project_dir.join(rel).as_std_path())?;
    }
    if input.repo_root != input.project_dir {
        hash_optional_bytes(
            &mut h,
            "repo/.bundle/config",
            input.repo_root.join(".bundle/config").as_std_path(),
        )?;
    }
    if let Some(home) = env_var_pub(input.env, "HOME")
        && !home.is_empty()
    {
        let home_p = PathBuf::from(&home);
        hash_optional_bytes(
            &mut h,
            "HOME/.bundle/config",
            &home_p.join(".bundle").join("config"),
        )?;
        hash_optional_bytes(&mut h, "HOME/.gemrc", &home_p.join(".gemrc"))?;
    }

    let mut tracked_paths = Vec::new();
    for sd in &spec_dirs {
        hash_spec_dir_shape_portable(&mut h, sd, &roots, &mut tracked_paths)?;
    }
    for ed in &ext_dirs {
        hash_ext_dir_shape_portable(&mut h, ed, &roots, &mut tracked_paths)?;
    }

    hash_env_matching(&mut h, input.env, |k| {
        matches!(
            k,
            "PATH"
                | "HOME"
                | "LANG"
                | "LC_ALL"
                | "LC_CTYPE"
                | "TZ"
                | "TZDIR"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "LD_LIBRARY_PATH"
                | "LD_PRELOAD"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
        ) || (k.starts_with("BUNDLE_") && k != "BUNDLE_GEMFILE")
            || k.starts_with("BUNDLER_")
            || k.starts_with("GEM_")
            || k.starts_with("RUBYGEMS_")
            || (k.starts_with("RUBY") && !matches!(k, "RUBYOPT" | "RUBYLIB"))
            || k.starts_with("MISE_")
            || k.starts_with("RBENV_")
            || k.starts_with("ASDF_")
            || k.starts_with("CHRUBY_")
    });

    let key = hex::encode(h.finalize());
    let forbidden = [
        input.repo_root.as_std_path(),
        input.project_dir.as_std_path(),
        input.raw_project_dir.as_std_path(),
        input.tmpdir.as_std_path(),
        input.outdir.as_std_path(),
    ];
    let dir = rails_xdg_cache_dirs(
        input.project_dir,
        input.raw_project_dir,
        input.env,
        RAILS_FAST_BUNDLE_CACHE_BUCKET,
    )
    .into_iter()
    .find(|d| {
        let p = d.as_std_path();
        p.is_absolute() && !forbidden.iter().any(|root| p.starts_with(root))
    })?;

    let cache_path = dir.join(format!("{key}.bin"));
    let meta_dirs = [dir];
    let digest_dirs = inode_sha256_cache_dirs(&meta_dirs);
    let meta_key = format!("{key}.meta");
    let mut hit = false;
    let mut meta_valid = false;
    if cache_path.is_file()
        && verify_fast_bundle_envelope(cache_path.as_std_path())
        && let Some(meta) = read_checked_cache::<FastBundleMeta>(&meta_dirs, &meta_key)
        && let Some(relocated) = verify_fast_bundle_meta(
            &meta,
            &tracked_paths,
            input.project_dir,
            input.repo_root,
            &digest_dirs,
        )
    {
        hit = true;
        meta_valid = true;
        if relocated
            && let Some(refreshed) =
                refresh_fast_bundle_meta(&meta, input.project_dir, input.repo_root)
        {
            write_checked_cache(&meta_dirs, &meta_key, &refreshed);
        }
    }
    if !hit {
        // Check if existing meta still matches current tracked_paths (e.g. only
        // the .bin file is missing or tampered); otherwise remove stale .bin
        // before updating the sidecar so a stale snapshot can never pair with
        // newer metadata.
        if !meta_valid
            && read_checked_cache::<FastBundleMeta>(&meta_dirs, &meta_key)
                .and_then(|meta| {
                    verify_fast_bundle_meta(
                        &meta,
                        &tracked_paths,
                        input.project_dir,
                        input.repo_root,
                        &digest_dirs,
                    )
                })
                .is_none()
        {
            let _ = std::fs::remove_file(cache_path.as_std_path());
            if let Some(fresh_meta) = build_fast_bundle_meta(
                &tracked_paths,
                input.project_dir,
                input.repo_root,
                &digest_dirs,
            ) {
                write_checked_cache(&meta_dirs, &meta_key, &fresh_meta);
            }
        }
    }
    Some(FastBundleConfig { cache_path, hit })
}

fn verify_fast_bundle_envelope(path: &Path) -> bool {
    const MAGIC: &[u8] = b"VCI-FAST-BUNDLE-V2\n";
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let header_len = MAGIC.len() + 65;
    if bytes.len() <= header_len || !bytes.starts_with(MAGIC) || bytes[MAGIC.len() + 64] != b'\n' {
        return false;
    }
    let Ok(want_hex) = std::str::from_utf8(&bytes[MAGIC.len()..MAGIC.len() + 64]) else {
        return false;
    };
    let actual_hex = hex::encode(Sha256::digest(&bytes[header_len..]));
    actual_hex == want_hex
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
                raw_project_dir: &proj,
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
                    raw_project_dir: &proj,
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

    #[test]
    fn rails_xdg_cache_dirs_prefers_xdg_and_home_over_git_common_dir() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let home = base.join("home");
        let xdg = base.join("custom-xdg");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(status.success());

        // Without XDG_CACHE_HOME: $HOME/.cache/vci/<bucket> comes BEFORE .git/vci/<bucket>.
        let env_home: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let dirs_home = rails_xdg_cache_dirs(&repo, &repo, &env_home, "rails-direct-probe-v1");
        assert_eq!(
            dirs_home.first().unwrap(),
            &home.join(".cache/vci/rails-direct-probe-v1")
        );
        assert!(
            dirs_home.len() >= 2 && dirs_home[1] == repo.join(".git/vci/rails-direct-probe-v1"),
            "expected git-common-dir fallback after user cache: {dirs_home:?}"
        );

        // With explicit XDG_CACHE_HOME: XDG comes first, git-common-dir second,
        // and $HOME/.cache is omitted per XDG spec.
        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ]);
        let dirs_xdg = rails_xdg_cache_dirs(&repo, &repo, &env_xdg, "rails-direct-probe-v1");
        assert_eq!(
            dirs_xdg.first().unwrap(),
            &xdg.join("vci/rails-direct-probe-v1")
        );
        assert_eq!(
            dirs_xdg.get(1).unwrap(),
            &repo.join(".git/vci/rails-direct-probe-v1")
        );
        assert!(
            !dirs_xdg.contains(&home.join(".cache/vci/rails-direct-probe-v1")),
            "explicit XDG_CACHE_HOME must supersede $HOME/.cache: {dirs_xdg:?}"
        );

        // XDG_CACHE_HOME inside working tree is rejected and falls back to $HOME/.cache first.
        let env_inside: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                repo.join("inside-xdg").as_str().into(),
            ),
        ]);
        let dirs_inside = rails_xdg_cache_dirs(&repo, &repo, &env_inside, "rails-direct-probe-v1");
        assert_eq!(
            dirs_inside.first().unwrap(),
            &home.join(".cache/vci/rails-direct-probe-v1")
        );
    }

    #[test]
    fn direct_ruby_cache_hits_across_fresh_clone_and_invalidates_on_tamper() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("xdg/vci/rails-direct-probe-v1");
        let dirs = vec![cache_dir.clone()];

        let ext_sys = base.join("syslib/libpsych.so");
        std::fs::create_dir_all(ext_sys.parent().unwrap()).unwrap();
        std::fs::write(&ext_sys, b"psych-so-v1").unwrap();

        let make_clone = |name: &str| {
            let root = base.join(name);
            let gem_root = root.join("vendor/bundle/ruby/3.4.0");
            let spec_dir = gem_root.join("specifications");
            let lib_dir = gem_root.join("gems/sqlite3-2.9.0-x86_64-linux-gnu/lib");
            let so_dir = lib_dir.join("sqlite3/3.4");
            std::fs::create_dir_all(&spec_dir).unwrap();
            std::fs::create_dir_all(&so_dir).unwrap();
            std::fs::write(
                spec_dir.join("sqlite3-2.9.0-x86_64-linux-gnu.gemspec"),
                "spec v1",
            )
            .unwrap();
            std::fs::write(
                lib_dir.join("sqlite3.rb"),
                "require 'sqlite3/sqlite3_native'\n",
            )
            .unwrap();
            let sqlite_so = so_dir.join("sqlite3_native.so");
            std::fs::write(&sqlite_so, b"sqlite3-native-bytes").unwrap();
            let bundle_cfg = BundleConfig {
                path: Some(root.join("vendor/bundle").into_std_path_buf()),
                isolated: true,
            };
            (root, bundle_cfg, sqlite_so)
        };

        let (clone_a, cfg_a, so_a) = make_clone("clone-a");
        let (_clone_b, cfg_b, so_b) = make_clone("clone-b");
        let env: ChildEnv = Some(vec![("HOME".into(), base.as_str().into())]);

        let out_a = DirectRubyOutput {
            ruby_version: "3.4.9".into(),
            ruby_patchlevel: 82,
            ruby_engine: "ruby".into(),
            ruby_engine_version: "3.4.9".into(),
            platform: "x86_64-linux".into(),
            arch: "x86_64-linux".into(),
            host_cpu: "x86_64".into(),
            host_os: "linux".into(),
            ruby_api_version: "3.4.0".into(),
            default_gem_dir: "/opt/ruby/lib/ruby/gems/3.4.0".into(),
            encoding: "UTF-8/UTF-8".into(),
            yaml_version: Some("0.2.5".into()),
            sqlite_version: Some("3.51.0".into()),
            sqlite_loaded_full_name: Some("sqlite3-2.9.0-x86_64-linux-gnu".into()),
            db_adapters: "sqlite3".into(),
            ext_files: vec![ext_sys.to_string(), so_a.to_string()],
            precomputed_sha256s: BTreeMap::new(),
            precomputed_blake3s: BTreeMap::new(),
            precomputed_elf_witnesses: BTreeMap::new(),
            precomputed_stats: BTreeMap::new(),
            non_symlink_paths: HashSet::new(),
            ext_files_canonical: false,
            extra_canonical_dirs: Vec::new(),
            speculative_bundle: None,
            pending_sqlite_cache: None,
        };

        let gemfile_a = clone_a.join("Gemfile");
        let loaded = base.join("vci_probe.rb");
        let input_a = DirectProbeInput {
            ruby: OsStr::new("ruby"),
            project_dir: &clone_a,
            raw_project_dir: &clone_a,
            repo_root: &clone_a,
            gemfile: &gemfile_a,
            loaded: &loaded,
            rails_app: true,
            env: &env,
        };

        let cands = "sqlite3-2.9.0-x86_64-linux-gnu,sqlite3-2.9.0";
        write_direct_ruby_cache(&dirs, "dp-key-1", &out_a, &input_a, &cfg_a, true, cands);

        // Fresh clone B hits the same cache entry and remaps sqlite3_native.so to clone B!
        let hit_b = read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env)
            .expect("fresh clone B should hit XDG direct ruby cache");
        assert_eq!(hit_b.sqlite_version.as_deref(), Some("3.51.0"));
        assert!(
            hit_b.ext_files.contains(&so_b.to_string()),
            "expected remapped clone-b sqlite3_native.so in {:?}",
            hit_b.ext_files
        );
        assert!(
            !hit_b.ext_files.contains(&so_a.to_string()),
            "clone-a path must not leak into clone-b: {:?}",
            hit_b.ext_files
        );

        // Modifying sqlite3_native.so in clone B invalidates cache fail-closed.
        std::fs::write(&so_b, b"tampered-native-byte").unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env).is_none());
        std::fs::write(&so_b, b"sqlite3-native-bytes").unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env).is_some());

        // Same-size / same-second racy-clean edit to abs_ext_files invalidates cache.
        std::fs::write(&ext_sys, b"psych-so-v2").unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env).is_none());
        std::fs::write(&ext_sys, b"psych-so-v1").unwrap();
        write_direct_ruby_cache(&dirs, "dp-key-1", &out_a, &input_a, &cfg_a, true, cands);
        assert!(read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env).is_some());

        // Tampering with cache JSON envelope fails closed.
        let cache_file = cache_dir.join("dp-key-1.json");
        let raw = std::fs::read_to_string(&cache_file).unwrap();
        std::fs::write(&cache_file, raw.replace("3.51.0", "3.99.0")).unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-key-1", &cfg_b, true, cands, &env).is_none());

        // An ext_file inside repo_root outside the sqlite3 gem root is never cached.
        let repo_local_so = clone_a.join("lib/local_ext.so");
        std::fs::create_dir_all(repo_local_so.parent().unwrap()).unwrap();
        std::fs::write(&repo_local_so, b"local").unwrap();
        let mut out_local = out_a.clone();
        out_local.ext_files.push(repo_local_so.to_string());
        write_direct_ruby_cache(&dirs, "dp-local", &out_local, &input_a, &cfg_a, true, cands);
        assert!(read_direct_ruby_cache(&dirs, "dp-local", &cfg_a, true, cands, &env).is_none());
    }

    #[test]
    fn tracked_file_non_racy_skips_sha256_and_verifies_via_stat() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("libruby.so");
        std::fs::write(&p, b"elf-payload-v1").unwrap();
        let st = stat_fingerprint(&p).unwrap();
        let future_sec = st.mtime_sec.max(st.ctime_sec).saturating_add(10);

        let entry = collect_tracked_file_at(&p, false, future_sec).expect("collect non-racy");
        assert!(
            entry.sha256.is_none(),
            "non-racy file must skip SHA-256 on write, got {:?}",
            entry.sha256
        );
        assert!(verify_tracked_file(&entry, future_sec, false));

        // Any content/stat change invalidates via stat mismatch.
        std::fs::write(&p, b"elf-payload-v2-longer").unwrap();
        assert!(!verify_tracked_file(&entry, future_sec, false));

        // Serde compatibility: legacy string sha256 and omitted sha256 both deserialize.
        let legacy_json = serde_json::json!({
            "path": entry.path,
            "stat": entry.stat,
            "sha256": "deadbeef",
        });
        let legacy: TrackedFileEntry = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.sha256.as_deref(), Some("deadbeef"));

        let omitted_json = serde_json::json!({
            "path": entry.path,
            "stat": entry.stat,
        });
        let omitted: TrackedFileEntry = serde_json::from_value(omitted_json).unwrap();
        assert_eq!(omitted.sha256, None);
    }

    #[test]
    fn tracked_file_racy_hashes_on_write_and_invalidates_same_size_overwrite() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("racy.so");
        std::fs::write(&p, b"payload-v1").unwrap();
        let st = stat_fingerprint(&p).unwrap();
        let racy_sec = st.mtime_sec.min(st.ctime_sec);

        let mut entry = collect_tracked_file_at(&p, false, racy_sec).expect("collect racy");
        assert_eq!(entry.sha256, sha256_file_hex(&p));
        assert!(verify_tracked_file(&entry, racy_sec, false));

        // Same-size overwrite in the same second invalidates even if stat matches identically.
        std::fs::write(&p, b"payload-v2").unwrap();
        assert!(!verify_tracked_file(&entry, racy_sec, false));
        entry.stat = stat_fingerprint(&p).unwrap();
        assert!(
            !verify_tracked_file(&entry, racy_sec, false),
            "racy same-size overwrite with identical stat must fail SHA-256 verification"
        );

        // Coarse-timestamp (nsec == 0) boundary: sec + 1 >= written_at_sec is racy.
        let coarse_mtime = StatFingerprint {
            dev: 1,
            ino: 2,
            size: 10,
            mtime_sec: 100,
            mtime_nsec: 0,
            ctime_sec: 50,
            ctime_nsec: 123,
            mode: 0o100644,
        };
        assert!(is_stat_racy(&coarse_mtime, 101));
        assert!(!is_stat_racy(&coarse_mtime, 102));

        let coarse_ctime = StatFingerprint {
            mtime_sec: 50,
            mtime_nsec: 123,
            ctime_sec: 100,
            ctime_nsec: 0,
            ..coarse_mtime
        };
        assert!(is_stat_racy(&coarse_ctime, 101));
        assert!(!is_stat_racy(&coarse_ctime, 102));
    }

    #[test]
    fn tracked_file_fail_closed_when_racy_with_missing_sha256() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("fail_closed.so");
        std::fs::write(&p, b"content").unwrap();
        let st = stat_fingerprint(&p).unwrap();
        let future_sec = st.mtime_sec.max(st.ctime_sec).saturating_add(10);
        let racy_sec = st.mtime_sec.min(st.ctime_sec);

        let entry = collect_tracked_file_at(&p, false, future_sec).expect("collect non-racy");
        assert!(entry.sha256.is_none());
        assert!(verify_tracked_file(&entry, future_sec, false));

        // If the file is racy at verify time and sha256 is None, verification MUST fail closed.
        assert!(
            !verify_tracked_file(&entry, racy_sec, false),
            "racy file with sha256=None must fail closed"
        );
    }

    #[test]
    fn direct_ruby_cache_skips_sha256_on_same_clone_non_racy_and_verifies_cross_clone() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("xdg/vci").join(RAILS_DIRECT_PROBE_CACHE_BUCKET);
        let dirs = vec![cache_dir];

        let ext_sys = base.join("syslib/libruby.so");
        std::fs::create_dir_all(ext_sys.parent().unwrap()).unwrap();
        std::fs::write(&ext_sys, b"libruby-bytes").unwrap();

        let make_clone = |name: &str| {
            let root = base.join(name);
            let gem_root = root.join("vendor/bundle/ruby/3.4.0");
            let spec_dir = gem_root.join("specifications");
            let lib_dir = gem_root.join("gems/sqlite3-2.9.0-x86_64-linux-gnu/lib");
            let so_dir = lib_dir.join("sqlite3/3.4");
            std::fs::create_dir_all(&spec_dir).unwrap();
            std::fs::create_dir_all(&so_dir).unwrap();
            std::fs::write(
                spec_dir.join("sqlite3-2.9.0-x86_64-linux-gnu.gemspec"),
                "spec v1",
            )
            .unwrap();
            std::fs::write(
                lib_dir.join("sqlite3.rb"),
                "require 'sqlite3/sqlite3_native'\n",
            )
            .unwrap();
            let sqlite_so = so_dir.join("sqlite3_native.so");
            std::fs::write(&sqlite_so, b"sqlite3-native-bytes").unwrap();
            let bundle_cfg = BundleConfig {
                path: Some(root.join("vendor/bundle").into_std_path_buf()),
                isolated: true,
            };
            (root, bundle_cfg, sqlite_so)
        };

        let (clone_a, cfg_a, so_a) = make_clone("clone-a");
        let (_clone_b, cfg_b, so_b) = make_clone("clone-b");
        let env: ChildEnv = Some(vec![("HOME".into(), base.as_str().into())]);

        let out_a = DirectRubyOutput {
            ruby_version: "3.4.9".into(),
            ruby_patchlevel: 82,
            ruby_engine: "ruby".into(),
            ruby_engine_version: "3.4.9".into(),
            platform: "x86_64-linux".into(),
            arch: "x86_64-linux".into(),
            host_cpu: "x86_64".into(),
            host_os: "linux".into(),
            ruby_api_version: "3.4.0".into(),
            default_gem_dir: "/opt/ruby/lib/ruby/gems/3.4.0".into(),
            encoding: "UTF-8/UTF-8".into(),
            yaml_version: Some("0.2.5".into()),
            sqlite_version: Some("3.51.0".into()),
            sqlite_loaded_full_name: Some("sqlite3-2.9.0-x86_64-linux-gnu".into()),
            db_adapters: "sqlite3".into(),
            ext_files: vec![ext_sys.to_string(), so_a.to_string()],
            precomputed_sha256s: BTreeMap::new(),
            precomputed_blake3s: BTreeMap::new(),
            precomputed_elf_witnesses: BTreeMap::new(),
            precomputed_stats: BTreeMap::new(),
            non_symlink_paths: HashSet::new(),
            ext_files_canonical: false,
            extra_canonical_dirs: Vec::new(),
            speculative_bundle: None,
            pending_sqlite_cache: None,
        };

        let gemfile_a = clone_a.join("Gemfile");
        let loaded = base.join("vci_probe.rb");
        let input_a = DirectProbeInput {
            ruby: OsStr::new("ruby"),
            project_dir: &clone_a,
            raw_project_dir: &clone_a,
            repo_root: &clone_a,
            gemfile: &gemfile_a,
            loaded: &loaded,
            rails_app: true,
            env: &env,
        };

        let st_sys = stat_fingerprint(ext_sys.as_std_path()).unwrap();
        let st_so = stat_fingerprint(so_a.as_std_path()).unwrap();
        let future_sec = st_sys
            .mtime_sec
            .max(st_sys.ctime_sec)
            .max(st_so.mtime_sec)
            .max(st_so.ctime_sec)
            .saturating_add(10);

        let cands = "sqlite3-2.9.0-x86_64-linux-gnu,sqlite3-2.9.0";
        write_direct_ruby_cache_at(
            &dirs,
            "dp-non-racy",
            &out_a,
            &input_a,
            &cfg_a,
            true,
            cands,
            future_sec,
        );

        // Non-racy abs_ext_files skipped SHA-256 on write; rel_ext_files stored both stat and sha256.
        let mut entry: DirectRubyCacheEntry =
            read_checked_cache(&dirs, "dp-non-racy").expect("entry written");
        assert_eq!(entry.abs_ext_files.len(), 1);
        assert!(
            entry.abs_ext_files[0].sha256.is_none(),
            "non-racy abs_ext_files must not hash on write"
        );
        let sg = entry.sqlite_gem.as_ref().expect("sqlite_gem cached");
        assert_eq!(sg.rel_ext_files.len(), 1);
        assert_eq!(sg.rel_ext_files[0].stat, st_so);
        assert_eq!(
            Some(sg.rel_ext_files[0].sha256.as_str()),
            sha256_file_hex(so_a.as_std_path()).as_deref()
        );

        // Cross-clone hit works and invalidates when clone-b's sqlite3_native.so content changes.
        let hit_b = read_direct_ruby_cache(&dirs, "dp-non-racy", &cfg_b, true, cands, &env)
            .expect("cross-clone hit");
        assert!(hit_b.ext_files.contains(&so_b.to_string()));
        std::fs::write(&so_b, b"tampered-native-byte").unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-non-racy", &cfg_b, true, cands, &env).is_none());
        std::fs::write(&so_b, b"sqlite3-native-bytes").unwrap();
        assert!(read_direct_ruby_cache(&dirs, "dp-non-racy", &cfg_b, true, cands, &env).is_some());

        // Prove same-clone non-racy hit uses stat fast-path (skips SHA-256 on sqlite3_native.so),
        // while cross-clone and same-clone racy still verify SHA-256.
        entry.sqlite_gem.as_mut().unwrap().rel_ext_files[0].sha256 = "0".repeat(64);
        write_checked_cache(&dirs, "dp-stat-proof", &entry);
        assert!(
            read_direct_ruby_cache(&dirs, "dp-stat-proof", &cfg_a, true, cands, &env).is_some(),
            "same-clone non-racy hit should succeed via stat without re-hashing sqlite3_native.so"
        );
        assert!(
            read_direct_ruby_cache(&dirs, "dp-stat-proof", &cfg_b, true, cands, &env).is_none(),
            "cross-clone must fall back to SHA-256 verification"
        );

        // Same-clone racy must also fall back to SHA-256 verification (not trust stat).
        entry.written_at_sec = st_so.mtime_sec.min(st_so.ctime_sec);
        entry.abs_ext_files[0].sha256 = sha256_file_hex(ext_sys.as_std_path());
        write_checked_cache(&dirs, "dp-racy-proof", &entry);
        assert!(
            read_direct_ruby_cache(&dirs, "dp-racy-proof", &cfg_a, true, cands, &env).is_none(),
            "same-clone racy entry must fall back to SHA-256 verification"
        );
    }

    #[test]
    fn fast_bundle_fails_closed_on_disable_dynamic_git_path_plugin_and_bad_config() {
        use std::ffi::OsString;
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let repo = base.join("repo");
        let cache = base.join("xdg-cache");
        let outdir = base.join("out");
        let tmpdir = base.join("tmp");
        std::fs::create_dir_all(repo.join("vendor/bundle/ruby/3.4.0/specifications")).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outdir).unwrap();
        std::fs::create_dir_all(&tmpdir).unwrap();

        let collector = base.join("vci_collector.rb");
        std::fs::write(&collector, "# collector\n").unwrap();
        let gemfile = repo.join("Gemfile");
        let lockfile = repo.join("Gemfile.lock");
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\ngem 'rake', '13.2.1'\n",
        )
        .unwrap();
        std::fs::write(
            &lockfile,
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake (= 13.2.1)\n\nBUNDLED WITH\n   4.0.9\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("vendor/bundle/ruby/3.4.0/specifications/rake-13.2.1.gemspec"),
            "Gem::Specification.new { |s| s.name = 'rake' }\n",
        )
        .unwrap();
        std::fs::create_dir_all(repo.join(".bundle")).unwrap();
        std::fs::write(
            repo.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_DEPLOYMENT: \"true\"\n",
        )
        .unwrap();

        let env = Some(vec![
            (
                OsString::from("XDG_CACHE_HOME"),
                OsString::from(cache.as_str()),
            ),
            (
                OsString::from("PATH"),
                OsString::from(std::env::var("PATH").unwrap_or_default()),
            ),
        ]);

        let ruby_exe = std::env::current_exe().unwrap();
        let resolve_with = |e: &Option<Vec<(OsString, OsString)>>| {
            resolve_fast_bundle(&FastBundleInput {
                ruby: ruby_exe.as_os_str(),
                project_dir: &repo,
                raw_project_dir: &repo,
                repo_root: &repo,
                gemfile: &gemfile,
                collector: &collector,
                tmpdir: &tmpdir,
                outdir: &outdir,
                env: e,
            })
        };

        let ok = resolve_with(&env).expect("static bundle eligible");
        assert!(!ok.hit);

        let mut env_off = env.clone();
        env_off
            .as_mut()
            .unwrap()
            .push((OsString::from("VCI_RAILS_FAST_BUNDLE"), OsString::from("0")));
        assert!(resolve_with(&env_off).is_none());

        let mut env_no_cache = env.clone();
        env_no_cache
            .as_mut()
            .unwrap()
            .push((OsString::from("VCI_RAILS_PROBE_CACHE"), OsString::from("0")));
        assert!(resolve_with(&env_no_cache).is_none());

        // Dynamic Gemfile must fail closed.
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\neval('gem :rake')\n",
        )
        .unwrap();
        assert!(resolve_with(&env).is_none());
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\ngem 'rake', '13.2.1'\n",
        )
        .unwrap();

        // PATH/GIT lockfile must fail closed.
        std::fs::write(
            &lockfile,
            "PATH\n  remote: ../local\n  specs:\n    foo (1.0)\n\nGEM\n  specs:\n    rake (13.2.1)\n",
        )
        .unwrap();
        assert!(resolve_with(&env).is_none());
        std::fs::write(
            &lockfile,
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake (= 13.2.1)\n\nBUNDLED WITH\n   4.0.9\n",
        )
        .unwrap();

        // Non-benign .bundle/config must fail closed.
        std::fs::write(
            repo.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_WITHOUT: \"production\"\n",
        )
        .unwrap();
        assert!(resolve_with(&env).is_none());
        std::fs::write(
            repo.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_DEPLOYMENT: \"true\"\n",
        )
        .unwrap();

        // .bundle/plugin must fail closed.
        std::fs::create_dir_all(repo.join(".bundle/plugin")).unwrap();
        assert!(resolve_with(&env).is_none());
    }

    #[test]
    fn fast_bundle_verifies_sha256_envelope_and_invalidates_on_tamper_and_gemspec_change() {
        use std::ffi::OsString;
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let repo = base.join("repo");
        let cache = base.join("xdg-cache");
        let outdir = base.join("out");
        let tmpdir = base.join("tmp");
        let specs_dir = repo.join("vendor/bundle/ruby/3.4.0/specifications");
        std::fs::create_dir_all(&specs_dir).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outdir).unwrap();
        std::fs::create_dir_all(&tmpdir).unwrap();

        let collector = base.join("vci_collector.rb");
        std::fs::write(&collector, "# collector\n").unwrap();
        let gemfile = repo.join("Gemfile");
        let lockfile = repo.join("Gemfile.lock");
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\ngem 'rake', '13.2.1'\n",
        )
        .unwrap();
        std::fs::write(
            &lockfile,
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake (= 13.2.1)\n\nBUNDLED WITH\n   4.0.9\n",
        )
        .unwrap();
        std::fs::write(
            specs_dir.join("rake-13.2.1.gemspec"),
            "Gem::Specification.new { |s| s.name = 'rake' }\n",
        )
        .unwrap();
        std::fs::create_dir_all(repo.join(".bundle")).unwrap();
        std::fs::write(
            repo.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_DEPLOYMENT: \"true\"\n",
        )
        .unwrap();

        let env = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(cache.as_str()),
        )]);
        let ruby_exe = std::env::current_exe().unwrap();
        let input = FastBundleInput {
            ruby: ruby_exe.as_os_str(),
            project_dir: &repo,
            raw_project_dir: &repo,
            repo_root: &repo,
            gemfile: &gemfile,
            collector: &collector,
            tmpdir: &tmpdir,
            outdir: &outdir,
            env: &env,
        };

        let first = resolve_fast_bundle(&input).expect("eligible");
        assert!(!first.hit);

        // Write valid SHA-256 enveloped snapshot -> hit == true.
        let body = b"fake-marshal-payload";
        let sha = hex::encode(Sha256::digest(body));
        let mut raw = format!("VCI-FAST-BUNDLE-V2\n{sha}\n").into_bytes();
        raw.extend_from_slice(body);
        std::fs::create_dir_all(first.cache_path.parent().unwrap()).unwrap();
        std::fs::write(&first.cache_path, &raw).unwrap();
        assert!(resolve_fast_bundle(&input).expect("eligible").hit);

        // Flip 1 byte in body -> SHA-256 verification fails closed (hit == false).
        let mut tampered = raw.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        std::fs::write(&first.cache_path, &tampered).unwrap();
        assert!(!resolve_fast_bundle(&input).expect("eligible").hit);

        // Bad magic header -> fails closed (hit == false).
        std::fs::write(&first.cache_path, b"BAD-MAGIC\n0000\nbody").unwrap();
        assert!(!resolve_fast_bundle(&input).expect("eligible").hit);

        // Restore valid file -> hit == true; adding a new gemspec rotates the cache key -> miss.
        std::fs::write(&first.cache_path, &raw).unwrap();
        assert!(resolve_fast_bundle(&input).expect("eligible").hit);
        std::fs::write(
            specs_dir.join("extra-0.1.0.gemspec"),
            "Gem::Specification.new { |s| s.name = 'extra' }\n",
        )
        .unwrap();
        let after_spec = resolve_fast_bundle(&input).expect("eligible");
        assert_ne!(after_spec.cache_path, first.cache_path);
        assert!(!after_spec.hit);
    }

    #[test]
    fn fast_bundle_key_and_hit_are_relocatable_across_clones_and_fail_closed() {
        use std::ffi::OsString;
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let cache = base.join("xdg-cache");
        let outdir = base.join("out");
        let tmpdir = base.join("tmp");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outdir).unwrap();
        std::fs::create_dir_all(&tmpdir).unwrap();
        let collector = base.join("vci_collector.rb");
        std::fs::write(&collector, "# collector v2\n").unwrap();

        let make_clone = |name: &str, mkmf_log_body: &str| -> (Utf8PathBuf, Utf8PathBuf) {
            let repo = base.join(name);
            let proj = repo.join("demo/rails-app");
            let specs_dir = proj.join("vendor/bundle/ruby/3.4.0/specifications");
            let ext_dir =
                proj.join("vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/json-3.0.2");
            std::fs::create_dir_all(&specs_dir).unwrap();
            std::fs::create_dir_all(&ext_dir).unwrap();
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join("Gemfile"),
                "source 'https://rubygems.org'\ngem 'rake', '13.2.1'\n",
            )
            .unwrap();
            std::fs::write(
                proj.join("Gemfile.lock"),
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake (= 13.2.1)\n\nBUNDLED WITH\n   4.0.9\n",
            )
            .unwrap();
            std::fs::write(
                specs_dir.join("rake-13.2.1.gemspec"),
                "Gem::Specification.new { |s| s.name = 'rake' }\n",
            )
            .unwrap();
            std::fs::write(ext_dir.join("gem.build_complete"), "").unwrap();
            std::fs::write(ext_dir.join("parser.so"), b"fake-so-bytes").unwrap();
            std::fs::write(ext_dir.join("mkmf.log"), mkmf_log_body).unwrap();
            std::fs::write(
                proj.join(".bundle/config"),
                "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_DEPLOYMENT: \"true\"\n",
            )
            .unwrap();
            (repo, proj)
        };

        let (repo_a, proj_a) = make_clone("clone-alpha", "build log for /tmp/clone-alpha\n");
        let (repo_b, proj_b) = make_clone(
            "clone-beta-longer-name",
            "build log for /tmp/clone-beta-longer-name extra\n",
        );

        let env = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(cache.as_str()),
        )]);
        let ruby_exe = std::env::current_exe().unwrap();

        let fb_a = resolve_fast_bundle(&FastBundleInput {
            ruby: ruby_exe.as_os_str(),
            project_dir: &proj_a,
            raw_project_dir: &proj_a,
            repo_root: &repo_a,
            gemfile: &proj_a.join("Gemfile"),
            collector: &collector,
            tmpdir: &tmpdir,
            outdir: &outdir,
            env: &env,
        })
        .expect("clone A eligible");
        assert!(!fb_a.hit);

        let body = b"relocatable-payload";
        let sha = hex::encode(Sha256::digest(body));
        let mut raw = format!("VCI-FAST-BUNDLE-V2\n{sha}\n").into_bytes();
        raw.extend_from_slice(body);
        std::fs::create_dir_all(fb_a.cache_path.parent().unwrap()).unwrap();
        std::fs::write(&fb_a.cache_path, &raw).unwrap();

        // Fresh clone B with different path, inodes, mtimes, and mkmf.log hits the exact same cache key.
        let fb_b = resolve_fast_bundle(&FastBundleInput {
            ruby: ruby_exe.as_os_str(),
            project_dir: &proj_b,
            raw_project_dir: &proj_b,
            repo_root: &repo_b,
            gemfile: &proj_b.join("Gemfile"),
            collector: &collector,
            tmpdir: &tmpdir,
            outdir: &outdir,
            env: &env,
        })
        .expect("clone B eligible");
        assert_eq!(
            fb_b.cache_path, fb_a.cache_path,
            "key must be relocatable across clones"
        );
        assert!(
            fb_b.hit,
            "clone B must hit warm XDG FastBundle cache written by clone A"
        );

        // Changing a single byte of a gemspec (same length!) in clone B fails
        // closed via FastBundleMeta SHA-256 verification and removes stale .bin.
        std::fs::write(
            proj_b.join("vendor/bundle/ruby/3.4.0/specifications/rake-13.2.1.gemspec"),
            "Gem::Specification.new { |s| s.name = 'rakE' }\n",
        )
        .unwrap();
        let fb_b_edited = resolve_fast_bundle(&FastBundleInput {
            ruby: ruby_exe.as_os_str(),
            project_dir: &proj_b,
            raw_project_dir: &proj_b,
            repo_root: &repo_b,
            gemfile: &proj_b.join("Gemfile"),
            collector: &collector,
            tmpdir: &tmpdir,
            outdir: &outdir,
            env: &env,
        })
        .expect("clone B edited eligible");
        assert!(
            !fb_b_edited.hit,
            "same-size gemspec tamper must fail closed"
        );
        assert!(
            !fb_b_edited.cache_path.exists(),
            "stale .bin must be removed when gemspec content changes"
        );

        // Restoring gemspec and removing gem.build_complete rotates the key -> miss.
        std::fs::write(
            proj_b.join("vendor/bundle/ruby/3.4.0/specifications/rake-13.2.1.gemspec"),
            "Gem::Specification.new { |s| s.name = 'rake' }\n",
        )
        .unwrap();
        std::fs::remove_file(proj_b.join(
            "vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/json-3.0.2/gem.build_complete",
        ))
        .unwrap();
        let fb_b_no_ext = resolve_fast_bundle(&FastBundleInput {
            ruby: ruby_exe.as_os_str(),
            project_dir: &proj_b,
            raw_project_dir: &proj_b,
            repo_root: &repo_b,
            gemfile: &proj_b.join("Gemfile"),
            collector: &collector,
            tmpdir: &tmpdir,
            outdir: &outdir,
            env: &env,
        })
        .expect("clone B no ext eligible");
        assert_ne!(fb_b_no_ext.cache_path, fb_a.cache_path);
        assert!(!fb_b_no_ext.hit);
    }

    #[test]
    fn parallel_so_verification_inode_cache_and_tamper_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let repo_a = base.join("clone-a");
        let repo_b = base.join("clone-b");
        let proj_a = repo_a.join("demo/rspec-app");
        let proj_b = repo_b.join("demo/rspec-app");
        let ext_a = proj_a.join("vendor/bundle/ruby/3.4.0/extensions");
        let ext_b = proj_b.join("vendor/bundle/ruby/3.4.0/extensions");
        std::fs::create_dir_all(&ext_a).unwrap();
        std::fs::create_dir_all(&ext_b).unwrap();

        let bucket_dir = base.join("xdg/vci/rails-light-v3");
        let digest_dirs = inode_sha256_cache_dirs(std::slice::from_ref(&bucket_dir));
        assert_eq!(digest_dirs.len(), 1);
        assert!(digest_dirs[0].ends_with(RAILS_INODE_SHA256_CACHE_BUCKET));

        // Create 24 >=256 KiB synthetic .so files in both clones (distinct inodes).
        let mut paths_a = Vec::new();
        let mut paths_b = Vec::new();
        for i in 0..24u8 {
            let mut payload = vec![i.wrapping_mul(17).wrapping_add(3); 270_336];
            payload[0] = i;
            let pa = ext_a.join(format!("ext_{i:02}.so"));
            let pb = ext_b.join(format!("ext_{i:02}.so"));
            std::fs::write(&pa, &payload).unwrap();
            std::fs::write(&pb, &payload).unwrap();
            paths_a.push(pa.into_std_path_buf());
            paths_b.push(pb.into_std_path_buf());
        }

        let written_at_sec = current_unix_secs();
        let items: Vec<(&Path, bool, Option<&str>)> =
            paths_a.iter().map(|p| (p.as_path(), false, None)).collect();
        let tracked = collect_relocatable_tracked_files_parallel(
            &items,
            &proj_a,
            &repo_a,
            written_at_sec,
            &digest_dirs,
        )
        .expect("collect 24 .so entries");
        assert_eq!(tracked.len(), 24);
        assert!(tracked.iter().all(|t| t.sha256.is_some()));

        let refs: Vec<(&RelocatableTrackedFile, bool)> =
            tracked.iter().map(|t| (t, false)).collect();
        // Cross-clone parallel verification must succeed and report relocated=true.
        assert_eq!(
            verify_relocatable_tracked_files_parallel(
                &refs,
                &proj_b,
                &repo_b,
                written_at_sec,
                &digest_dirs,
            ),
            Some(true)
        );

        // Same-size 1-byte tamper of any .so must fail closed.
        let target = &paths_b[17];
        let mut tampered = std::fs::read(target).unwrap();
        let orig_len = tampered.len();
        tampered[4096] ^= 0xff;
        assert_eq!(tampered.len(), orig_len);
        std::fs::write(target, &tampered).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(
                &refs,
                &proj_b,
                &repo_b,
                written_at_sec,
                &digest_dirs,
            ),
            None,
            "same-size 1-byte .so tamper must fail closed"
        );

        // Restore original bytes -> passes again.
        tampered[4096] ^= 0xff;
        std::fs::write(target, &tampered).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(
                &refs,
                &proj_b,
                &repo_b,
                written_at_sec,
                &digest_dirs,
            ),
            Some(true)
        );

        // Exercise the non-racy inode->SHA-256 fast-path cache + tamper resistance.
        #[cfg(unix)]
        {
            let st_b0 = stat_fingerprint(&paths_b[0]).unwrap();
            let key_b0 = inode_sha256_key(&st_b0);
            let future_written = st_b0.mtime_sec.max(st_b0.ctime_sec) + 10;
            let good_sha = tracked[0].sha256.clone().unwrap();
            write_checked_cache(
                &digest_dirs,
                &key_b0,
                &CachedInodeSha256 {
                    written_at_sec: future_written,
                    stat: st_b0.clone(),
                    sha256: good_sha.clone(),
                },
            );
            assert_eq!(
                lookup_cached_inode_sha256(&digest_dirs, &st_b0).as_deref(),
                Some(good_sha.as_str())
            );

            // Corrupting the cached envelope must fail closed and fall back to real SHA-256.
            let cache_file = digest_dirs[0].join(format!("{key_b0}.json"));
            std::fs::write(&cache_file, b"{corrupted json").unwrap();
            assert!(lookup_cached_inode_sha256(&digest_dirs, &st_b0).is_none());
            assert_eq!(
                sha256_file_hex_cached(&paths_b[0], &st_b0, &digest_dirs).as_deref(),
                Some(good_sha.as_str())
            );

            // Hardlink (same inode) into clone-c before collecting stat so both
            // paths share the exact (dev, ino, ctime, mtime, size, mode) inode.
            // With non-racy written_at_sec, clone-c verifies via the same-inode
            // fast path even when sha256 is absent, and fails closed if replaced
            // with different same-size content.
            let repo_c = base.join("clone-c");
            let proj_c = repo_c.join("demo/rspec-app");
            let ext_c = proj_c.join("vendor/bundle/ruby/3.4.0/extensions");
            std::fs::create_dir_all(&ext_c).unwrap();
            let hardlinked = ext_c.join("ext_00.so");
            std::fs::hard_link(&paths_a[0], &hardlinked).unwrap();
            let mut no_sha_entry = collect_relocatable_tracked_file_at(
                &paths_a[0],
                &proj_a,
                &repo_a,
                false,
                written_at_sec,
            )
            .unwrap();
            no_sha_entry.sha256 = None;
            let non_racy_written =
                no_sha_entry.stat.mtime_sec.max(no_sha_entry.stat.ctime_sec) + 10;
            assert_eq!(
                verify_relocatable_tracked_files_parallel(
                    &[(&no_sha_entry, false)],
                    &proj_c,
                    &repo_c,
                    non_racy_written,
                    &digest_dirs,
                ),
                Some(true),
                "hardlinked same-inode non-racy file must hit fast path"
            );
            // Replacing hardlink with a new same-size tampered inode must fail closed.
            std::fs::remove_file(&hardlinked).unwrap();
            let mut bad = std::fs::read(&paths_a[0]).unwrap();
            bad[0] ^= 0xff;
            std::fs::write(&hardlinked, &bad).unwrap();
            assert_eq!(
                verify_relocatable_tracked_files_parallel(
                    &[(&no_sha_entry, false)],
                    &proj_c,
                    &repo_c,
                    non_racy_written,
                    &digest_dirs,
                ),
                None,
                "replaced hardlink must fail closed"
            );
        }
    }

    #[test]
    fn direct_probe_fast_yaml_and_sqlite_native_parity_and_fallbacks() {
        let ruby = OsStr::new("ruby");
        if Command::new(ruby).arg("-v").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();

        // 1. Standard Rails database.yml (anchors, aliases, <<: *default, replica,
        //    database_tasks: false) via fast Psych::Parser must match full YAML.
        let proj_fast = base.join("fast-yaml");
        std::fs::create_dir_all(proj_fast.join("config")).unwrap();
        std::fs::write(
            proj_fast.join("config/database.yml"),
            r#"
default: &default
  adapter: sqlite3
  pool: 5

test:
  primary:
    <<: *default
    database: storage/test.sqlite3
  replica:
    adapter: postgresql
    database: app_replica
    replica: true
  queue:
    adapter: mysql2
    database_tasks: false
"#,
        )
        .unwrap();

        // 2. Non-standard YAML (explicit YAML tag + YAML 1.1 boolean `yes` +
        //    symbol key `:adapter`) must cleanly fall back to full Psych/YAML.
        let proj_fallback = base.join("fallback-yaml");
        std::fs::create_dir_all(proj_fallback.join("config")).unwrap();
        std::fs::write(
            proj_fallback.join("config/database.yml"),
            r#"
test:
  primary:
    :adapter: !str sqlite3
  secondary:
    adapter: postgresql
    replica: yes
"#,
        )
        .unwrap();

        let bundle_cfg = BundleConfig {
            path: None,
            isolated: false,
        };
        let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
        vars.push(("RAILS_ENV".into(), "test".into()));
        let env: ChildEnv = Some(vars);
        let run_yaml_case = |proj: &Utf8Path| {
            let gemfile = proj.join("Gemfile");
            run_direct_ruby(
                &DirectProbeInput {
                    ruby,
                    project_dir: proj,
                    raw_project_dir: proj,
                    repo_root: &base,
                    gemfile: &gemfile,
                    loaded: &gemfile,
                    rails_app: true,
                    env: &env,
                },
                &bundle_cfg,
                false,
                "",
                "8.1.3",
            )
        };

        let out_fast = run_yaml_case(&proj_fast).expect("fast YAML direct probe");
        assert!(!out_fast.yaml_version.as_deref().unwrap_or("").is_empty());
        assert_eq!(out_fast.db_adapters, "mysql2;postgresql;sqlite3");

        let out_fallback = run_yaml_case(&proj_fallback).expect("fallback YAML direct probe");
        assert_eq!(out_fallback.yaml_version, out_fast.yaml_version);
        assert_eq!(out_fallback.db_adapters, "postgresql;sqlite3");

        // 3. Non-standard sqlite3.rb referencing FFI must NOT use the direct
        //    sqlite3_native shortcut and must fail closed (return None so caller
        //    falls back to full bundler probe).
        let proj_ffi = base.join("ffi-sqlite");
        let gem_root = proj_ffi.join("vendor/bundle/ruby");
        let api_ver = out_fast.ruby_api_version.clone();
        let spec_dir = gem_root.join(&api_ver).join("specifications");
        let lib_dir = gem_root.join(&api_ver).join("gems/sqlite3-2.9.2/lib");
        std::fs::create_dir_all(&spec_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(spec_dir.join("sqlite3-2.9.2.gemspec"), "# stub\n").unwrap();
        std::fs::write(
            lib_dir.join("sqlite3.rb"),
            "module FFI; module DynamicLibrary; end; end\nmodule SQLite3; SQLITE_LOADED_VERSION = '3.99.0'; end\n",
        )
        .unwrap();
        let ffi_bundle = BundleConfig {
            path: Some(proj_ffi.join("vendor/bundle").into_std_path_buf()),
            isolated: true,
        };
        let ffi_gemfile = proj_ffi.join("Gemfile");
        let out_ffi = run_direct_ruby(
            &DirectProbeInput {
                ruby,
                project_dir: &proj_ffi,
                raw_project_dir: &proj_ffi,
                repo_root: &base,
                gemfile: &ffi_gemfile,
                loaded: &ffi_gemfile,
                rails_app: true,
                env: &env,
            },
            &ffi_bundle,
            true,
            "sqlite3-2.9.2",
            "",
        );
        assert!(
            out_ffi.is_none(),
            "sqlite3.rb defining FFI::DynamicLibrary must fail closed to bundler fallback"
        );
    }

    #[test]
    fn parse_simple_database_yml_parity_and_fail_closed() {
        let env: ChildEnv = Some(vec![("RAILS_ENV".into(), "test".into())]);

        // Standard Rails / RSpec database.yml with anchor + merge key.
        let std_yml = br#"
default: &default
  adapter: sqlite3
  pool: 5
  timeout: 5000

development:
  <<: *default
  database: db/development.sqlite3

test:
  <<: *default
  database: db/test.sqlite3
"#;
        assert_eq!(
            parse_simple_database_yml(true, Some(std_yml), "8.1.3.1", &env).as_deref(),
            Some("sqlite3")
        );
        assert_eq!(
            parse_simple_database_yml(false, Some(std_yml), "8.1.3.1", &env).as_deref(),
            Some("")
        );
        assert_eq!(
            parse_simple_database_yml(true, None, "8.1.3.1", &env).as_deref(),
            Some("")
        );

        // Multi-DB + shared + replica/database_tasks visibility across AR 6.0 vs 6.1+.
        let multi_yml = br#"
shared:
  pool: 5

test:
  primary:
    adapter: sqlite3
  secondary:
    adapter: postgresql
    replica: true
  analytics:
    adapter: mysql2
    database_tasks: false
"#;
        assert_eq!(
            parse_simple_database_yml(true, Some(multi_yml), "8.1.3", &env).as_deref(),
            Some("mysql2;postgresql;sqlite3")
        );
        assert_eq!(
            parse_simple_database_yml(true, Some(multi_yml), "6.0.6", &env).as_deref(),
            Some("sqlite3")
        );

        // DATABASE_URL or *_DATABASE_URL fails closed to Ruby.
        let env_url: ChildEnv = Some(vec![
            ("RAILS_ENV".into(), "test".into()),
            ("DATABASE_URL".into(), "sqlite3:///tmp/a.db".into()),
        ]);
        assert!(parse_simple_database_yml(true, Some(std_yml), "8.1.3", &env_url).is_none());
        let env_named_url: ChildEnv = Some(vec![
            ("RAILS_ENV".into(), "test".into()),
            (
                "PRIMARY_DATABASE_URL".into(),
                "postgres://localhost/db".into(),
            ),
        ]);
        assert!(parse_simple_database_yml(true, Some(std_yml), "8.1.3", &env_named_url).is_none());

        // Fail-closed cases: ERB, url key, YAML tag, YAML 1.1 boolean, symbol key,
        // flow syntax, pool/max_connections conflict, unknown alias.
        for bad in [
            "test:\n  adapter: <%= ENV['DB'] %>\n",
            "test:\n  url: postgres://localhost/app\n",
            "test:\n  adapter: !str sqlite3\n",
            "test:\n  adapter: sqlite3\n  replica: yes\n",
            "test:\n  :adapter: sqlite3\n",
            "test: { adapter: sqlite3 }\n",
            "test:\n  adapter: sqlite3\n  pool: 5\n  max_connections: 10\n",
            "test:\n  <<: *missing\n  adapter: sqlite3\n",
        ] {
            assert!(
                parse_simple_database_yml(true, Some(bad.as_bytes()), "8.1.3", &env).is_none(),
                "expected None for unsupported YAML: {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn direct_ruby_cache_reuses_cross_project_and_singleflights() {
        use std::os::unix::fs::PermissionsExt;

        let ruby_real = match resolve_native_executable(OsStr::new("ruby"), &None) {
            Some(id) => id.canonical_path,
            None => return,
        };
        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::try_from(td.path().to_path_buf()).unwrap();
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let count_file = base.join("ruby_invocations.log");

        // Wrapper script that logs one line per spawn before exec'ing real ruby.
        let wrapper = base.join("ruby-wrap");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\necho x >> '{}'\nexec '{}' \"$@\"\n",
                count_file.as_str(),
                ruby_real
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let proj_a = base.join("rails-app");
        let proj_b = base.join("rspec-app");
        std::fs::create_dir_all(proj_a.join("config")).unwrap();
        std::fs::create_dir_all(proj_b.join("config")).unwrap();
        let db_a = b"default: &default\n  adapter: sqlite3\ntest:\n  <<: *default\n";
        let db_b = b"test:\n  adapter: postgresql\n";
        std::fs::write(proj_a.join("config/database.yml"), db_a).unwrap();
        std::fs::write(proj_b.join("config/database.yml"), db_b).unwrap();
        let gemfile_a = proj_a.join("Gemfile");
        let gemfile_b = proj_b.join("Gemfile");
        std::fs::write(&gemfile_a, "").unwrap();
        std::fs::write(&gemfile_b, "").unwrap();

        let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                k != "XDG_CACHE_HOME"
                    && k != "VCI_RAILS_PROBE_CACHE"
                    && k != "DATABASE_URL"
                    && !k.to_string_lossy().ends_with("_DATABASE_URL")
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);
        let ruby_id = resolve_native_executable(OsStr::new("ruby"), &env).unwrap();
        let bundle_cfg = BundleConfig {
            path: None,
            isolated: false,
        };

        // Run both distinct projects concurrently on cold XDG: singleflight
        // must spawn Ruby exactly once and return project-specific db_adapters.
        let (out_a, out_b) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                run_direct_ruby_cached(
                    &DirectProbeInput {
                        ruby: OsStr::new(wrapper.as_str()),
                        project_dir: &proj_a,
                        raw_project_dir: &proj_a,
                        repo_root: &base,
                        gemfile: &gemfile_a,
                        loaded: &gemfile_a,
                        rails_app: true,
                        env: &env,
                    },
                    &ruby_id,
                    &bundle_cfg,
                    Some(db_a),
                    false,
                    "",
                    "8.1.3.1",
                )
            });
            let h2 = s.spawn(|| {
                run_direct_ruby_cached(
                    &DirectProbeInput {
                        ruby: OsStr::new(wrapper.as_str()),
                        project_dir: &proj_b,
                        raw_project_dir: &proj_b,
                        repo_root: &base,
                        gemfile: &gemfile_b,
                        loaded: &gemfile_b,
                        rails_app: true,
                        env: &env,
                    },
                    &ruby_id,
                    &bundle_cfg,
                    Some(db_b),
                    false,
                    "",
                    "7.2.0",
                )
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });

        let out_a = out_a.expect("proj_a cached probe");
        let out_b = out_b.expect("proj_b cached probe");
        assert_eq!(out_a.db_adapters, "sqlite3");
        assert_eq!(out_b.db_adapters, "postgresql");
        assert_eq!(out_a.ruby_version, out_b.ruby_version);
        assert_eq!(out_a.yaml_version, out_b.yaml_version);
        let spawns = std::fs::read_to_string(&count_file)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            spawns, 1,
            "concurrent cross-project probes must share 1 Ruby spawn via singleflight"
        );

        // Changing a Ruby-relevant env var must fail closed (miss cache & respawn).
        let mut vars_changed = env.clone().unwrap();
        vars_changed.push(("RUBY_GC_HEAP_INIT_SLOTS".into(), "20000".into()));
        let env_changed: ChildEnv = Some(vars_changed);
        let out_c = run_direct_ruby_cached(
            &DirectProbeInput {
                ruby: OsStr::new(wrapper.as_str()),
                project_dir: &proj_b,
                raw_project_dir: &proj_b,
                repo_root: &base,
                gemfile: &gemfile_b,
                loaded: &gemfile_b,
                rails_app: true,
                env: &env_changed,
            },
            &ruby_id,
            &bundle_cfg,
            Some(db_b),
            false,
            "",
            "7.2.0",
        )
        .expect("changed env probe");
        assert_eq!(out_c.db_adapters, "postgresql");
        let spawns_after = std::fs::read_to_string(&count_file)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            spawns_after, 2,
            "RUBY_* env mismatch must fail closed and spawn Ruby again"
        );
    }

    #[test]
    fn relocatable_roots_matches_from_path_for_regular_and_symlink_files() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("app");
        let ext_dir = base.join("ext-libs");
        std::fs::create_dir_all(proj.join("lib")).unwrap();
        std::fs::create_dir_all(repo.join("shared")).unwrap();
        std::fs::create_dir_all(&ext_dir).unwrap();

        let proj_file = proj.join("lib/a.rb");
        let repo_file = repo.join("shared/b.rb");
        let ext_a = ext_dir.join("liba.so");
        let ext_b = ext_dir.join("libb.so");
        std::fs::write(&proj_file, "a").unwrap();
        std::fs::write(&repo_file, "b").unwrap();
        std::fs::write(&ext_a, "so-a").unwrap();
        std::fs::write(&ext_b, "so-b").unwrap();

        let roots = RelocatableRoots::new(&proj, &repo);
        for p in [&proj_file, &repo_file, &ext_a, &ext_b] {
            let expected = RelocatablePath::from_path(p.as_std_path(), &proj, &repo);
            let actual = RelocatablePath::from_path_with_roots(p.as_std_path(), &roots);
            assert_eq!(actual, expected, "mismatch for {p}");
        }

        #[cfg(unix)]
        {
            let link_to_proj = ext_dir.join("link_to_proj.rb");
            let link_to_ext = ext_dir.join("link_to_ext.so");
            std::os::unix::fs::symlink(proj_file.as_std_path(), link_to_proj.as_std_path())
                .unwrap();
            std::os::unix::fs::symlink(ext_a.as_std_path(), link_to_ext.as_std_path()).unwrap();
            for p in [&link_to_proj, &link_to_ext] {
                let expected = RelocatablePath::from_path(p.as_std_path(), &proj, &repo);
                let actual = RelocatablePath::from_path_with_roots(p.as_std_path(), &roots);
                assert_eq!(actual, expected, "symlink mismatch for {p}");
            }
            assert_eq!(
                RelocatablePath::from_path_with_roots(link_to_proj.as_std_path(), &roots),
                Some(RelocatablePath::Project("lib/a.rb".to_owned()))
            );
        }
    }

    #[test]
    fn inproc_inode_sha256_cache_fails_closed_on_racy_second() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("racy.so");
        std::fs::write(&file, b"version-1").unwrap();
        let (_, h1) = sha256_file_hex_inproc(&file).expect("first hash");
        assert_eq!(h1, sha256_file_hex(&file).unwrap());

        // Overwrite with same length within the same second: the racy-second
        // guard must refuse to serve the stale digest from the in-process map.
        std::fs::write(&file, b"version-2").unwrap();
        let (_, h2) = sha256_file_hex_inproc(&file).expect("second hash");
        assert_eq!(h2, sha256_file_hex(&file).unwrap());
        assert_ne!(h1, h2);
    }

    #[test]
    fn direct_probe_preloaded_inputs_match_unpreloaded() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let proj = base.join("app");
        let xdg = base.join("xdg");
        std::fs::create_dir_all(proj.join("config")).unwrap();
        let gemfile = proj.join("Gemfile");
        let lockfile = proj.join("Gemfile.lock");
        let db_yml = proj.join("config/database.yml");
        let loaded = proj.join("vci_probe.rb");
        let gemfile_bytes = b"source 'https://rubygems.org'\ngem 'rails'\n".to_vec();
        let lockfile_bytes = b"GEM\n  specs:\n    activerecord (8.1.3.1)\n".to_vec();
        let db_yml_bytes = b"test:\n  adapter: sqlite3\n".to_vec();
        let loaded_bytes = b"# probe\n".to_vec();
        std::fs::write(&gemfile, &gemfile_bytes).unwrap();
        std::fs::write(&lockfile, &lockfile_bytes).unwrap();
        std::fs::write(&db_yml, &db_yml_bytes).unwrap();
        std::fs::write(&loaded, &loaded_bytes).unwrap();

        let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                k != "XDG_CACHE_HOME"
                    && k != "VCI_RAILS_PROBE_CACHE"
                    && k != "DATABASE_URL"
                    && !k.to_string_lossy().ends_with("_DATABASE_URL")
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);
        let Some(ruby_bin) = resolve_native_executable(OsStr::new("ruby"), &env) else {
            return;
        };
        let input = DirectProbeInput {
            ruby: OsStr::new("ruby"),
            project_dir: &proj,
            raw_project_dir: &proj,
            repo_root: &base,
            gemfile: &gemfile,
            loaded: &loaded,
            rails_app: true,
            env: &env,
        };
        let unpreloaded = try_direct_ruby_light_probe(&input);
        let preloaded = try_direct_ruby_light_probe_with_preloaded(
            &input,
            Some(&PreparedDirectInputs {
                ruby_bin,
                gemfile_bytes,
                lockfile_bytes: Arc::new(lockfile_bytes),
                db_yml_bytes: Some(db_yml_bytes),
                loaded_bytes: Some(Arc::new(loaded_bytes)),
                collector_version: None,
                ruby_version_bytes: None,
                project_bundle_config_bytes: None,
                repo_bundle_config_bytes: None,
                home_bundle_config_bytes: None,
                project_dir_canonical: false,
                light_cache_dirs: Vec::new(),
                light_cache_parent_exists: Vec::new(),
                light_cache_roots: None,
            }),
        );
        assert_eq!(unpreloaded.is_some(), preloaded.is_some());
        if let (Some(a), Some(b)) = (unpreloaded, preloaded) {
            assert_eq!(a.data.to_probe_line(), b.data.to_probe_line());
            assert_eq!(a.deps.spec_files, b.deps.spec_files);
            assert_eq!(a.deps.ext_files, b.deps.ext_files);
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_direct_ruby_matches_ruby_subprocess_parity_and_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let proj = base.join("app");
        std::fs::create_dir_all(proj.join("config")).unwrap();
        let gemfile = proj.join("Gemfile");
        let loaded = proj.join("vci_probe.rb");
        std::fs::write(&gemfile, b"source 'https://rubygems.org'\ngem 'rails'\n").unwrap();
        std::fs::write(&loaded, b"# probe\n").unwrap();

        let base_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                !matches!(
                    k.to_string_lossy().as_ref(),
                    "VCI_RAILS_NATIVE_PROBE"
                        | "LD_PRELOAD"
                        | "LD_LIBRARY_PATH"
                        | "LD_AUDIT"
                        | "LD_DYNAMIC_WEAK"
                        | "LD_ORIGIN_PATH"
                        | "LD_USE_LOAD_BIAS"
                )
            })
            .collect();
        let env: ChildEnv = Some(base_vars.clone());
        let Some(ruby_bin) = resolve_native_executable(OsStr::new("ruby"), &env) else {
            return;
        };
        let input = DirectProbeInput {
            ruby: OsStr::new("ruby"),
            project_dir: &proj,
            raw_project_dir: &proj,
            repo_root: &base,
            gemfile: &gemfile,
            loaded: &loaded,
            rails_app: true,
            env: &env,
        };
        let bundle_cfg = BundleConfig {
            path: None,
            isolated: false,
        };

        let ruby_out =
            run_direct_ruby_inner(&input, &bundle_cfg, false, "", "8.1.3.1", true).unwrap();
        let standard_cruby = ruby_out.ruby_engine == "ruby"
            && Path::new(&ruby_bin.canonical_path)
                .parent()
                .filter(|p| p.file_name() == Some(OsStr::new("bin")))
                .and_then(Path::parent)
                .is_some_and(|prefix| {
                    prefix
                        .join("lib")
                        .join("ruby")
                        .join(&ruby_out.ruby_api_version)
                        .join(&ruby_out.platform)
                        .join("rbconfig.rb")
                        .is_file()
                });
        let native_opt = try_native_direct_ruby(
            &input,
            &ruby_bin,
            &bundle_cfg,
            false,
            "",
            true,
            None,
            None,
            false,
            None,
            None,
            None,
        );
        if standard_cruby {
            assert!(
                native_opt.is_some(),
                "expected native ELF probe to hit on standard CRuby at {}",
                ruby_bin.canonical_path
            );
        }
        if let Some((native_out, _pending_base)) = native_opt {
            assert_eq!(native_out.ruby_version, ruby_out.ruby_version);
            assert_eq!(native_out.ruby_patchlevel, ruby_out.ruby_patchlevel);
            assert_eq!(native_out.ruby_engine, ruby_out.ruby_engine);
            assert_eq!(native_out.ruby_engine_version, ruby_out.ruby_engine_version);
            assert_eq!(native_out.platform, ruby_out.platform);
            assert_eq!(native_out.arch, ruby_out.arch);
            assert_eq!(native_out.host_cpu, ruby_out.host_cpu);
            assert_eq!(native_out.host_os, ruby_out.host_os);
            assert_eq!(native_out.ruby_api_version, ruby_out.ruby_api_version);
            assert_eq!(native_out.default_gem_dir, ruby_out.default_gem_dir);
            assert_eq!(native_out.encoding, ruby_out.encoding);
            assert_eq!(native_out.yaml_version, ruby_out.yaml_version);
            assert_eq!(native_out.sqlite_version, ruby_out.sqlite_version);
            assert_eq!(
                native_out.sqlite_loaded_full_name,
                ruby_out.sqlite_loaded_full_name
            );
            assert_eq!(native_out.db_adapters, ruby_out.db_adapters);
            // Every .so that the Ruby subprocess loaded must also be tracked by
            // the native probe (exact set equality on standard glibc builds).
            for ext in &ruby_out.ext_files {
                assert!(
                    native_out.ext_files.contains(ext),
                    "native ext_files missing {ext}; got {:?}",
                    native_out.ext_files
                );
            }
        }

        // Fail-closed guards: disabled env, LD_PRELOAD, LD_LIBRARY_PATH, !rails_app, !skip_db.
        for (k, v) in [
            (NATIVE_DIRECT_PROBE_ENV, "0"),
            (NATIVE_DIRECT_PROBE_ENV, "false"),
            ("LD_PRELOAD", "/tmp/nonexistent.so"),
            ("LD_LIBRARY_PATH", "/tmp"),
        ] {
            let mut vars = base_vars.clone();
            vars.push((k.into(), v.into()));
            let dirty_env: ChildEnv = Some(vars);
            let dirty_input = DirectProbeInput {
                env: &dirty_env,
                ..input
            };
            assert!(
                try_native_direct_ruby(
                    &dirty_input,
                    &ruby_bin,
                    &bundle_cfg,
                    false,
                    "",
                    true,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                )
                .is_none(),
                "expected fail-closed None for {k}={v}"
            );
        }
        let plain_input = DirectProbeInput {
            rails_app: false,
            ..input
        };
        assert!(
            try_native_direct_ruby(
                &plain_input,
                &ruby_bin,
                &bundle_cfg,
                false,
                "",
                true,
                None,
                None,
                false,
                None,
                None,
                None,
            )
            .is_none()
        );
        assert!(
            try_native_direct_ruby(
                &input,
                &ruby_bin,
                &bundle_cfg,
                false,
                "",
                false,
                None,
                None,
                false,
                None,
                None,
                None,
            )
            .is_none()
        );

        // Full light-probe parity on demo/rails-app & demo/rspec-app when bundled.
        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let probe_rb = repo_root.join("ruby/vci-collector/vci_probe.rb");
        for rel in ["demo/rails-app", "demo/rspec-app"] {
            let app = repo_root.join(rel);
            if !app.join("vendor/bundle").is_dir() {
                continue;
            }
            let gf = app.join("Gemfile");
            let mut vars_native = base_vars.clone();
            vars_native.push(("VCI_RAILS_PROBE_CACHE".into(), "0".into()));
            let env_native: ChildEnv = Some(vars_native);
            let mut vars_ruby = base_vars.clone();
            vars_ruby.push(("VCI_RAILS_PROBE_CACHE".into(), "0".into()));
            vars_ruby.push((NATIVE_DIRECT_PROBE_ENV.into(), "0".into()));
            let env_ruby: ChildEnv = Some(vars_ruby);

            let inp_n = DirectProbeInput {
                ruby: OsStr::new("ruby"),
                project_dir: &app,
                raw_project_dir: &app,
                repo_root: &repo_root,
                gemfile: &gf,
                loaded: &probe_rb,
                rails_app: true,
                env: &env_native,
            };
            let inp_r = DirectProbeInput {
                env: &env_ruby,
                ..inp_n
            };
            let out_n = try_direct_ruby_light_probe(&inp_n).expect("native direct probe");
            let out_r = try_direct_ruby_light_probe(&inp_r).expect("ruby direct probe");
            assert_eq!(
                out_n.data.to_probe_line(),
                out_r.data.to_probe_line(),
                "probe_line parity on {rel}"
            );
            assert_eq!(out_n.deps.spec_files, out_r.deps.spec_files);
            assert_eq!(out_n.deps.ext_files, out_r.deps.ext_files);
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_elf_rbconfig_ld_cache_and_sqlite_loader_fail_closed() {
        use native_ruby_elf::{Elf64, LdSoCache, ParsedRbConfig, is_standard_sqlite_loader};

        // Elf64::parse rejects empty, non-ELF, wrong class/endian/machine.
        assert!(Elf64::parse(b"").is_none());
        assert!(Elf64::parse(&[0u8; 64]).is_none());
        let mut bad_arch = vec![0u8; 128];
        bad_arch[0..4].copy_from_slice(b"\x7fELF");
        bad_arch[4] = 2;
        bad_arch[5] = 1;
        bad_arch[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        assert!(Elf64::parse(&bad_arch).is_none());

        // LdSoCache::parse handles new-only format and marks glibc-hwcaps entries ambiguous.
        let mut cache_buf = Vec::new();
        cache_buf.extend_from_slice(b"glibc-ld.so.cache1.1");
        cache_buf.extend_from_slice(&2u32.to_le_bytes()); // nlibs
        cache_buf.extend_from_slice(&64u32.to_le_bytes()); // len_strings
        cache_buf.extend_from_slice(&[0u8; 20]); // flags/unused/ext_off/unused
        let str_base = 48 + 2 * 24;
        let s_key1 = b"libfoo.so.1\0";
        let s_val1 = b"/usr/lib/libfoo.so.1\0";
        let s_key2 = b"libbar.so.1\0";
        let s_val2 = b"/usr/lib/x86-64-v3/libbar.so.1\0";
        let k1 = str_base as u32;
        let v1 = k1 + s_key1.len() as u32;
        let k2 = v1 + s_val1.len() as u32;
        let v2 = k2 + s_key2.len() as u32;
        // Entry 1: plain x86_64 libc6 entry (hwcap = 0)
        cache_buf.extend_from_slice(&0x0303u32.to_le_bytes());
        cache_buf.extend_from_slice(&k1.to_le_bytes());
        cache_buf.extend_from_slice(&v1.to_le_bytes());
        cache_buf.extend_from_slice(&0u32.to_le_bytes());
        cache_buf.extend_from_slice(&0u64.to_le_bytes());
        // Entry 2: glibc-hwcaps entry (bit 62 set)
        cache_buf.extend_from_slice(&0x0303u32.to_le_bytes());
        cache_buf.extend_from_slice(&k2.to_le_bytes());
        cache_buf.extend_from_slice(&v2.to_le_bytes());
        cache_buf.extend_from_slice(&0u32.to_le_bytes());
        cache_buf.extend_from_slice(&(1u64 << 62).to_le_bytes());
        cache_buf.extend_from_slice(s_key1);
        cache_buf.extend_from_slice(s_val1);
        cache_buf.extend_from_slice(s_key2);
        cache_buf.extend_from_slice(s_val2);
        let parsed = LdSoCache::parse(&cache_buf).expect("parse synthetic ld.so.cache");
        assert_eq!(
            parsed.lookup("libfoo.so.1"),
            Some(Some(Path::new("/usr/lib/libfoo.so.1")))
        );
        assert_eq!(parsed.lookup("libbar.so.1"), Some(None));
        assert_eq!(parsed.lookup("libmissing.so.1"), None);

        // ParsedRbConfig: valid expansion and fail-closed on interpolation / missing markers.
        let tmp = tempfile::tempdir().unwrap();
        let arch_dir = tmp.path().join("lib/ruby/3.4.0/x86_64-linux");
        std::fs::create_dir_all(&arch_dir).unwrap();
        let rbcfg_path = arch_dir.join("rbconfig.rb");
        std::fs::write(
            &rbcfg_path,
            r##"module RbConfig
  TOPDIR = File.dirname(__FILE__).chomp!("/lib/ruby/3.4.0/x86_64-linux")
  CONFIG = {}
  CONFIG["DESTDIR"] = DESTDIR
  CONFIG["prefix"] = (TOPDIR || DESTDIR + "/fallback")
  CONFIG["exec_prefix"] = "$(prefix)"
  CONFIG["libdir"] = "$(exec_prefix)/lib"
  CONFIG["RUBY_BASE_NAME"] = "ruby"
  CONFIG["rubylibprefix"] = "$(libdir)/$(RUBY_BASE_NAME)"
  CONFIG["DYNAMIC"] = "#{ENV['X']}"
  CONFIG["SUB"] = "$(libdir:lib=lib64)"
  MAKEFILE_CONFIG = {}
end
"##,
        )
        .unwrap();
        let rbcfg_bytes = std::fs::read(&rbcfg_path).unwrap();
        let cfg = ParsedRbConfig::parse_bytes(&rbcfg_path, &rbcfg_bytes).expect("parse rbconfig");
        assert_eq!(
            cfg.get_expanded("rubylibprefix").as_deref(),
            Some(tmp.path().join("lib/ruby").to_string_lossy().as_ref())
        );
        assert!(cfg.get_expanded("DYNAMIC").is_none());
        assert!(cfg.get_expanded("SUB").is_none());

        // is_standard_sqlite_loader: accepts standard sqlite3.rb, rejects FFI/unknown require.
        assert!(is_standard_sqlite_loader(
            "# comment with FFI\nbegin\n  RUBY_VERSION =~ /(\\d+\\.\\d+)/\n  require \"sqlite3/#{$1}/sqlite3_native\"\nrescue LoadError\n  require 'sqlite3/sqlite3_native'\nend\nrequire 'sqlite3/database'\n"
        ));
        assert!(!is_standard_sqlite_loader(
            "require 'sqlite3/sqlite3_native'\nrequire 'ffi'\n"
        ));
        assert!(!is_standard_sqlite_loader(
            "require 'sqlite3/sqlite3_native'\nFFI::DynamicLibrary.open('x')\n"
        ));
        assert!(!is_standard_sqlite_loader(
            "require 'sqlite3/sqlite3_native'\nSQLITE_LOADED_VERSION = '9.9.9'\n"
        ));
        assert!(!is_standard_sqlite_loader(
            "require 'sqlite3/sqlite3_native'\nrequire dynamic_path\n"
        ));
    }

    #[test]
    fn base_ruby_cache_hits_validates_and_invalidates_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let cache_dirs = vec![base.join("xdg/vci").join(RAILS_BASE_RUBY_CACHE_BUCKET)];

        let fake_ruby = base.join("ruby/bin/ruby");
        let rbconfig = base.join("ruby/lib/ruby/3.4.0/x86_64-linux/rbconfig.rb");
        let libruby = base.join("ruby/lib/libruby.so.3.4");
        let libyaml = base.join("sys/libyaml.so.2");
        let ld_cache = base.join("etc/ld.so.cache");
        for p in [&fake_ruby, &rbconfig, &libruby, &libyaml, &ld_cache] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&fake_ruby, b"\x7fELFfake-ruby").unwrap();
        std::fs::write(&rbconfig, b"# rbconfig v1\n").unwrap();
        std::fs::write(&libruby, b"\x7fELFlibruby-v1").unwrap();
        std::fs::write(&libyaml, b"\x7fELFlibyaml-v1").unwrap();
        std::fs::write(&ld_cache, b"ldcache-v1").unwrap();

        let ruby_bin = NativeBinaryIdentity {
            canonical_path: fake_ruby.to_string(),
            stat: stat_fingerprint(fake_ruby.as_std_path()).unwrap(),
            edge_sha256: "deadbeef".to_owned(),
        };
        let ld_stat = stat_fingerprint(ld_cache.as_std_path()).unwrap();
        let data = BaseRubyProbeData {
            ruby_version: "3.4.9".to_owned(),
            ruby_patchlevel: 82,
            ruby_engine: "ruby".to_owned(),
            ruby_engine_version: "3.4.9".to_owned(),
            platform: "x86_64-linux".to_owned(),
            arch: "x86_64-linux".to_owned(),
            host_cpu: "x86_64".to_owned(),
            host_os: "linux".to_owned(),
            ruby_api_version: "3.4.0".to_owned(),
            minor_ver: "3.4".to_owned(),
            default_gem_dir: base.join("ruby/lib/ruby/gems/3.4.0").to_string(),
            yaml_version: "0.2.5".to_owned(),
            base_ext_files: vec![libruby.to_string(), libyaml.to_string()],
            base_loaded_sonames: vec!["libruby.so.3.4".to_owned(), "libyaml-0.so.2".to_owned()],
        };
        let key = base_ruby_cache_key(&ruby_bin);
        write_base_ruby_cache(
            &cache_dirs,
            &key,
            &ruby_bin.canonical_path,
            &ruby_bin.stat,
            &ld_stat,
            rbconfig.as_std_path(),
            &data,
        );

        // 1. Clean hit returns exact data and precomputed stats for all base .so files.
        let hit = read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat)
            .expect("base ruby cache hit");
        assert_eq!(hit.data.ruby_version, "3.4.9");
        assert_eq!(hit.data.yaml_version, "0.2.5");
        assert_eq!(hit.base_ext_stats.len(), 2);

        // 2. Changed /etc/ld.so.cache stat invalidates fail-closed.
        std::fs::write(&ld_cache, b"ldcache-v2-changed").unwrap();
        let ld_stat_v2 = stat_fingerprint(ld_cache.as_std_path()).unwrap();
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat_v2).is_none());

        // 3. Changed ruby binary stat invalidates fail-closed.
        let mut ruby_bin_v2 = ruby_bin.clone();
        ruby_bin_v2.stat.size += 1;
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin_v2, &ld_stat).is_none());

        // 4. Same-size tamper of rbconfig.rb (racy second) invalidates fail-closed.
        std::fs::write(&rbconfig, b"# rbconfig v2\n").unwrap();
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat).is_none());
        std::fs::write(&rbconfig, b"# rbconfig v1\n").unwrap();
        write_base_ruby_cache(
            &cache_dirs,
            &key,
            &ruby_bin.canonical_path,
            &ruby_bin.stat,
            &ld_stat,
            rbconfig.as_std_path(),
            &data,
        );
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat).is_some());

        // 5. Same-size tamper of a base shared library invalidates fail-closed.
        std::fs::write(&libyaml, b"\x7fELFlibyaml-v2").unwrap();
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat).is_none());

        // 6. Missing base shared library invalidates fail-closed.
        std::fs::remove_file(&libyaml).unwrap();
        assert!(read_base_ruby_cache(&cache_dirs, &key, &ruby_bin, &ld_stat).is_none());
    }

    #[test]
    fn relocatable_from_canonical_path_matches_from_path_with_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("demo/rails-app");
        let ext = base.join("sys/libyaml.so.2");
        let in_proj = proj.join("vendor/bundle/sqlite3_native.so");
        let in_repo = repo.join("shared/helper.so");
        for p in [&ext, &in_proj, &in_repo] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"data").unwrap();
        }
        let roots = RelocatableRoots::new(&proj, &repo);
        for p in [&ext, &in_proj, &in_repo] {
            assert_eq!(
                RelocatablePath::from_canonical_path_with_roots(p.as_std_path(), &roots),
                RelocatablePath::from_path_with_roots(p.as_std_path(), &roots),
                "mismatch for {p}"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_base_ruby_cache_and_singleflight_have_zero_ruby_spawns() {
        let base_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                !matches!(
                    k.to_string_lossy().as_ref(),
                    "LD_PRELOAD"
                        | "LD_LIBRARY_PATH"
                        | "LD_AUDIT"
                        | "LD_DYNAMIC_WEAK"
                        | "LD_ORIGIN_PATH"
                        | "LD_USE_LOAD_BIAS"
                        | "XDG_CACHE_HOME"
                        | "VCI_RAILS_PROBE_CACHE"
                        | "VCI_RAILS_NATIVE_PROBE"
                        | "DATABASE_URL"
                ) && !k.to_string_lossy().ends_with("_DATABASE_URL")
            })
            .collect();
        let clean_env: ChildEnv = Some(base_vars.clone());
        let Some(ruby_bin) = resolve_native_executable(OsStr::new("ruby"), &clean_env) else {
            return;
        };

        let td = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let proj_a = base.join("rails-app");
        let proj_b = base.join("rspec-app");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        let gf_a = proj_a.join("Gemfile");
        let gf_b = proj_b.join("Gemfile");
        std::fs::write(&gf_a, "").unwrap();
        std::fs::write(&gf_b, "").unwrap();

        let mut vars = base_vars;
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
        let env: ChildEnv = Some(vars);
        let bundle_cfg = BundleConfig {
            path: None,
            isolated: false,
        };

        // Use a non-existent executable name in `input.ruby` so any Ruby spawn
        // attempt would fail immediately; native ELF probe uses `ruby_bin` only.
        let fake_ruby_name = OsStr::new("/nonexistent/vci-must-not-spawn-ruby");
        let (res_a, res_b) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                run_direct_ruby_cached_with_pending(
                    &DirectProbeInput {
                        ruby: fake_ruby_name,
                        project_dir: &proj_a,
                        raw_project_dir: &proj_a,
                        repo_root: &base,
                        gemfile: &gf_a,
                        loaded: &gf_a,
                        rails_app: true,
                        env: &env,
                    },
                    &ruby_bin,
                    &bundle_cfg,
                    Some(b"test:\n  adapter: sqlite3\n"),
                    false,
                    "",
                    "8.1.3",
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                )
            });
            let h2 = s.spawn(|| {
                run_direct_ruby_cached_with_pending(
                    &DirectProbeInput {
                        ruby: fake_ruby_name,
                        project_dir: &proj_b,
                        raw_project_dir: &proj_b,
                        repo_root: &base,
                        gemfile: &gf_b,
                        loaded: &gf_b,
                        rails_app: true,
                        env: &env,
                    },
                    &ruby_bin,
                    &bundle_cfg,
                    Some(b"test:\n  adapter: postgresql\n"),
                    false,
                    "",
                    "8.1.3",
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                )
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });

        let Some((out_a, pending_a)) = res_a else {
            return;
        };
        let (out_b, pending_b) = res_b.expect("sibling probe must also succeed with 0 spawns");
        assert_eq!(out_a.ruby_version, out_b.ruby_version);
        assert_eq!(out_a.yaml_version, out_b.yaml_version);
        assert_eq!(out_a.db_adapters, "sqlite3");
        assert_eq!(out_b.db_adapters, "postgresql");
        assert!(out_a.ext_files_canonical);
        assert!(out_b.ext_files_canonical);

        // Persist any pending base cache and verify disk cache + zero temp files.
        if let Some(p) = pending_a {
            p.write();
        }
        if let Some(p) = pending_b {
            p.write();
        }
        let base_bucket = xdg.join("vci").join(RAILS_BASE_RUBY_CACHE_BUCKET);
        if base_bucket.is_dir() {
            let entries: Vec<_> = std::fs::read_dir(&base_bucket)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                entries.iter().all(|n| !n.contains(".tmp")),
                "no temp files should leak in {base_bucket}: {entries:?}"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn canon_cache_matches_std_canonicalize_across_symlinks_and_dotdot() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real_dir = root.join("real/sub");
        std::fs::create_dir_all(&real_dir).unwrap();
        let real_lib = real_dir.join("libruby.so.3.4.9");
        std::fs::write(&real_lib, b"elf").unwrap();
        // Relative symlink in same directory (like libruby.so.3.4 -> libruby.so.3.4.9).
        let rel_link = real_dir.join("libruby.so.3.4");
        symlink("libruby.so.3.4.9", &rel_link).unwrap();
        // Symlinked directory (like /lib -> /usr/lib) + bin/../sub traversal.
        let link_dir = root.join("link_sub");
        symlink(&real_dir, &link_dir).unwrap();
        let bin_dir = root.join("real/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let broken = real_dir.join("broken.so");
        symlink("does_not_exist.so", &broken).unwrap();

        let mut cache = native_ruby_elf::CanonCache::new();
        cache.seed_canonical_dir(&bin_dir);

        assert_eq!(cache.canonicalize_file(&real_lib), Some(real_lib.clone()));
        assert_eq!(cache.canonicalize_file(&rel_link), Some(real_lib.clone()));
        assert_eq!(
            cache.canonicalize_file(&link_dir.join("libruby.so.3.4")),
            Some(real_lib.clone())
        );
        assert_eq!(
            cache.canonicalize_file(&bin_dir.join("../sub/libruby.so.3.4")),
            Some(real_lib.clone())
        );
        // Directories and broken symlinks must fail closed on `canonicalize_file`.
        assert!(cache.canonicalize_file(&real_dir).is_none());
        assert!(cache.canonicalize_file(&link_dir).is_none());
        assert!(cache.canonicalize_file(&broken).is_none());
        assert!(
            cache
                .canonicalize_file(&real_dir.join("missing.so"))
                .is_none()
        );
        // Exported directory mappings carry the symlinked directory resolution.
        let exported = cache.export_dir_mappings();
        assert!(
            exported
                .iter()
                .any(|(k, v)| k == &link_dir && v == &real_dir)
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn ld_so_cache_lookup_handles_hwcaps_override_and_duplicates_fail_closed() {
        let mut buf = Vec::new();
        let s_k1 = b"libdup.so.1\0";
        let s_v1 = b"/usr/lib/first/libdup.so.1\0";
        let s_v2 = b"/usr/lib/second/libdup.so.1\0";
        let s_k2 = b"libhw.so.1\0";
        let s_v3 = b"/usr/lib/plain/libhw.so.1\0";
        let s_v4 = b"/usr/lib/glibc-hwcaps/x86-64-v3/libhw.so.1\0";
        let str_base = 48 + 4 * 24;
        let off_k1 = str_base;
        let off_v1 = off_k1 + s_k1.len();
        let off_v2 = off_v1 + s_v1.len();
        let off_k2 = off_v2 + s_v2.len();
        let off_v3 = off_k2 + s_k2.len();
        let off_v4 = off_v3 + s_v3.len();
        let str_len = (off_v4 + s_v4.len()) - str_base;

        buf.extend_from_slice(b"glibc-ld.so.cache1.1");
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&(str_len as u32).to_le_bytes());
        buf.extend_from_slice(&[0u8; 20]);
        let push_entry = |b: &mut Vec<u8>, ko: usize, vo: usize, hwcap: u64| {
            b.extend_from_slice(&0x0303u32.to_le_bytes());
            b.extend_from_slice(&(ko as u32).to_le_bytes());
            b.extend_from_slice(&(vo as u32).to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&hwcap.to_le_bytes());
        };
        // Two plain entries for libdup.so.1 -> first plain entry wins.
        push_entry(&mut buf, off_k1, off_v1, 0);
        push_entry(&mut buf, off_k1, off_v2, 0);
        // Plain entry followed by hwcaps override -> must still fail closed (Some(None)).
        push_entry(&mut buf, off_k2, off_v3, 0);
        push_entry(&mut buf, off_k2, off_v4, 1u64 << 62);
        buf.extend_from_slice(s_k1);
        buf.extend_from_slice(s_v1);
        buf.extend_from_slice(s_v2);
        buf.extend_from_slice(s_k2);
        buf.extend_from_slice(s_v3);
        buf.extend_from_slice(s_v4);

        let parsed = native_ruby_elf::LdSoCache::parse(&buf).expect("parse synthetic ld.so.cache");
        assert_eq!(
            parsed.lookup("libdup.so.1"),
            Some(Some(Path::new("/usr/lib/first/libdup.so.1")))
        );
        assert_eq!(parsed.lookup("libhw.so.1"), Some(None));
        assert_eq!(parsed.lookup("libabsent.so.1"), None);
    }

    #[test]
    fn sibling_rails_cache_dirs_reuses_valid_parent_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let xdg = root.join("xdg");
        let proj = root.join("repo/app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(root.join("repo/.git")).unwrap();
        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);

        let light_dirs = rails_xdg_cache_dirs(&proj, &proj, &env, "rails-light-v3");
        let derived = sibling_rails_cache_dirs(
            Some(&light_dirs),
            &proj,
            &proj,
            &env,
            RAILS_BASE_RUBY_CACHE_BUCKET,
        );
        let direct = rails_xdg_cache_dirs(&proj, &proj, &env, RAILS_BASE_RUBY_CACHE_BUCKET);
        assert_eq!(derived, direct);

        #[cfg(unix)]
        {
            // If the derived sibling bucket is a symlink pointing inside the working tree,
            // sibling_rails_cache_dirs falls back to rails_xdg_cache_dirs which filters it out.
            let vci_dir = xdg.join("vci");
            std::fs::create_dir_all(&vci_dir).unwrap();
            let inside = proj.join("escaped");
            std::fs::create_dir_all(&inside).unwrap();
            std::os::unix::fs::symlink(
                inside.as_std_path(),
                vci_dir.join(RAILS_BASE_RUBY_CACHE_BUCKET).as_std_path(),
            )
            .unwrap();
            let derived_after = sibling_rails_cache_dirs(
                Some(&light_dirs),
                &proj,
                &proj,
                &env,
                RAILS_BASE_RUBY_CACHE_BUCKET,
            );
            let direct_after =
                rails_xdg_cache_dirs(&proj, &proj, &env, RAILS_BASE_RUBY_CACHE_BUCKET);
            assert_eq!(derived_after, direct_after);
            assert!(!derived_after.contains(&vci_dir.join(RAILS_BASE_RUBY_CACHE_BUCKET)));
        }
    }

    #[test]
    fn derive_ruby_version_hint_extracts_api_and_minor() {
        let sg = StaticGemfile {
            ruby_constraint: Some("3.4.9".to_owned()),
            deps: BTreeMap::new(),
        };
        let empty_lock = ParsedLockfile {
            specs_by_name: BTreeMap::new(),
            platforms: Vec::new(),
            dependencies: BTreeMap::new(),
            ruby_version: None,
            bundled_with: String::new(),
        };
        assert_eq!(
            derive_ruby_version_hint(&sg, &empty_lock),
            Some(("3.4.0".to_owned(), "3.4".to_owned()))
        );
        let no_sg = StaticGemfile {
            ruby_constraint: None,
            deps: BTreeMap::new(),
        };
        let lock = ParsedLockfile {
            ruby_version: Some("ruby 3.3.6p108".to_owned()),
            ..empty_lock
        };
        assert_eq!(
            derive_ruby_version_hint(&no_sg, &lock),
            Some(("3.3.0".to_owned(), "3.3".to_owned()))
        );
    }

    #[test]
    fn verify_paths_exist_batched_handles_files_dirs_symlinks_and_mismatches() {
        let tmp = tempfile::tempdir().unwrap();
        let specs = tmp.path().join("specifications");
        let gems = tmp.path().join("gems");
        std::fs::create_dir_all(&specs).unwrap();
        std::fs::create_dir_all(&gems).unwrap();

        let s1 = specs.join("a-1.0.gemspec");
        let s2 = specs.join("b-1.0.gemspec");
        std::fs::write(&s1, "spec a").unwrap();
        std::fs::write(&s2, "spec b").unwrap();

        let g1 = gems.join("a-1.0");
        let g2 = gems.join("b-1.0");
        std::fs::create_dir_all(&g1).unwrap();
        std::fs::create_dir_all(&g2).unwrap();

        assert!(verify_paths_exist_batched(&[
            (s1.clone(), false),
            (s2.clone(), false),
            (g1.clone(), true),
            (g2.clone(), true),
        ]));

        assert!(!verify_paths_exist_batched(&[
            (s1.clone(), true),
            (s2.clone(), true),
        ]));
        assert!(!verify_paths_exist_batched(&[
            (g1.clone(), false),
            (g2.clone(), false),
        ]));

        assert!(!verify_paths_exist_batched(&[
            (s1.clone(), false),
            (specs.join("missing.gemspec"), false),
        ]));

        #[cfg(unix)]
        {
            let target_file = tmp.path().join("real.gemspec");
            let target_dir = tmp.path().join("real-dir");
            std::fs::write(&target_file, "real").unwrap();
            std::fs::create_dir_all(&target_dir).unwrap();

            let link_file = specs.join("c-1.0.gemspec");
            let link_dir = gems.join("c-1.0");
            let broken_link = specs.join("broken.gemspec");
            std::os::unix::fs::symlink(&target_file, &link_file).unwrap();
            std::os::unix::fs::symlink(&target_dir, &link_dir).unwrap();
            std::os::unix::fs::symlink(tmp.path().join("nope"), &broken_link).unwrap();

            assert!(verify_paths_exist_batched(&[
                (s1.clone(), false),
                (link_file, false),
            ]));
            assert!(verify_paths_exist_batched(&[
                (g1.clone(), true),
                (link_dir.clone(), true),
            ]));
            assert!(!verify_paths_exist_batched(&[
                (s1.clone(), false),
                (broken_link, false),
            ]));
            assert!(!verify_paths_exist_batched(&[
                (s1.clone(), false),
                (link_dir, false),
            ]));
        }
    }

    #[test]
    fn relocatable_tracked_files_blake3_cross_clone_and_tamper_fail_closed() {
        let clone_a = tempfile::tempdir().unwrap();
        let clone_b = tempfile::tempdir().unwrap();
        let root_a = Utf8PathBuf::from_path_buf(clone_a.path().to_path_buf()).unwrap();
        let root_b = Utf8PathBuf::from_path_buf(clone_b.path().to_path_buf()).unwrap();

        let file_a = clone_a.path().join("native.so");
        let file_b = clone_b.path().join("native.so");
        std::fs::write(&file_a, b"identical-payload-0123456789").unwrap();
        std::fs::write(&file_b, b"identical-payload-0123456789").unwrap();

        let roots_a = RelocatableRoots::new(&root_a, &root_a);
        let tracked = collect_relocatable_tracked_files_blake3_with_roots_hint(
            &[(file_a.as_path(), false, None)],
            &roots_a,
            current_unix_secs(),
            None,
            false,
        )
        .expect("blake3 collection should succeed");
        assert_eq!(tracked.len(), 1);
        assert!(tracked[0].blake3.is_some());
        assert!(tracked[0].sha256.is_none());

        let verified = verify_relocatable_tracked_files_parallel(
            &[(&tracked[0], false)],
            &root_b,
            &root_b,
            current_unix_secs() - 10,
            &[],
        );
        assert_eq!(verified, Some(true));

        std::fs::write(&file_b, b"identical-payload-012345678X").unwrap();
        let tampered = verify_relocatable_tracked_files_parallel(
            &[(&tracked[0], false)],
            &root_b,
            &root_b,
            current_unix_secs() - 10,
            &[],
        );
        assert_eq!(tampered, None);
    }

    #[test]
    fn rails_xdg_cache_dirs_for_rejects_in_tree_and_tracks_existing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("app");
        let xdg = root.join("xdg");
        let home = root.join("home");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("HOME".into(), home.as_str().into()),
        ]);

        let (all, existing) =
            rails_xdg_cache_dirs_for(&proj, &proj, &repo, true, &env, "rails-light-v3");
        assert!(all.contains(&xdg.join("vci").join("rails-light-v3")));
        assert!(all.contains(&repo.join(".git").join("vci").join("rails-light-v3")));
        assert!(!all.contains(&home.join(".cache").join("vci").join("rails-light-v3")));
        assert!(existing.is_empty());

        let bucket = xdg.join("vci").join("rails-light-v3");
        std::fs::create_dir_all(&bucket).unwrap();
        let (_all2, existing2) =
            rails_xdg_cache_dirs_for(&proj, &proj, &repo, true, &env, "rails-light-v3");
        assert_eq!(existing2, vec![bucket]);

        let inside_xdg = repo.join("inside-xdg");
        std::fs::create_dir_all(&inside_xdg).unwrap();
        let bad_env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), inside_xdg.as_str().into())]);
        let (all_bad, _) =
            rails_xdg_cache_dirs_for(&proj, &proj, &repo, true, &bad_env, "rails-light-v3");
        assert!(!all_bad.iter().any(|d| d.starts_with(&inside_xdg)));
    }

    #[test]
    fn resolve_ruby_native_executable_caches_and_invalidates_on_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let fake = tmp.path().join("fake-ruby");
        let self_exe = std::env::current_exe().unwrap();
        std::fs::copy(&self_exe, &fake).unwrap();
        let env: ChildEnv = Some(Vec::new());

        let id1 = resolve_ruby_native_executable(fake.as_os_str(), &env)
            .expect("first resolve should succeed");
        let id2 = resolve_ruby_native_executable(fake.as_os_str(), &env)
            .expect("cached resolve should succeed");
        assert_eq!(id1.canonical_path, id2.canonical_path);
        assert_eq!(id1.edge_sha256, id2.edge_sha256);

        // Appending trailing bytes changes size and tail edge SHA-256 -> cache invalidates.
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&fake)
                .unwrap();
            f.write_all(b"vci-tail-v2").unwrap();
        }
        let id3 = resolve_ruby_native_executable(fake.as_os_str(), &env)
            .expect("resolve after replace should succeed");
        assert_ne!(id1.edge_sha256, id3.edge_sha256);
    }

    #[test]
    fn read_probe_file_cached_deduplicates_and_invalidates_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("vci_probe.rb");
        let v1 = b"# frozen_string_literal: true\nVERSION = \"2.12.0\"\n".repeat(700);
        std::fs::write(&probe, &v1).unwrap();

        // Freshly written file is stat-racy (`ctime_sec >= now`): fail-closed
        // skips populating the cache until the clock advances past the write.
        let racy = read_probe_file_cached(&probe).expect("racy read");
        assert_eq!(racy.as_slice(), v1.as_slice());

        // Advance past the racy-stat window (`ctime_sec + 1 < now`) so the
        // file becomes cacheable.
        std::thread::sleep(std::time::Duration::from_secs(2));

        let first = read_probe_file_cached(&probe).expect("first non-racy read");
        assert_eq!(first.as_slice(), v1.as_slice());
        assert!(!Arc::ptr_eq(&racy, &first));
        let second = read_probe_file_cached(&probe).expect("cached hit");
        assert_eq!(second.as_slice(), v1.as_slice());
        // Zero-copy Arc hit on non-racy repeated read.
        assert!(Arc::ptr_eq(&first, &second));

        // Concurrent readers share the same Arc without duplicating bytes.
        let conc: Vec<Arc<Vec<u8>>> = std::thread::scope(|s| {
            (0..4)
                .map(|_| s.spawn(|| read_probe_file_cached(&probe).unwrap()))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for item in &conc {
            assert!(Arc::ptr_eq(&first, item));
        }

        // Overwriting `vci_probe.rb` invalidates the cache fail-closed immediately.
        let v2 = b"# frozen_string_literal: true\nVERSION = \"2.13.0\"\n".to_vec();
        std::fs::write(&probe, &v2).unwrap();
        let third = read_probe_file_cached(&probe).expect("read after edit");
        assert_eq!(third.as_slice(), v2.as_slice());
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(
            read_probe_collector_version(&probe).as_deref(),
            Some("2.13.0")
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn elf64_file_gnu_hash_and_targeted_dynstr_match_full_scan() {
        use native_ruby_elf::{DynsymMode, Elf64File};

        // Verify targeted `DynsymMode::None` DT_STRTAB window matches `DynsymMode::Full`
        // on real host DSOs (including large `.dynstr` like `libc.so.6`).
        let self_exe = std::env::current_exe().unwrap();
        let full_self = Elf64File::open(&self_exe, DynsymMode::Full).unwrap();
        let none_self = Elf64File::open(&self_exe, DynsymMode::None).unwrap();
        assert_eq!(full_self.interp, none_self.interp);
        assert_eq!(full_self.soname, none_self.soname);
        assert_eq!(full_self.needed, none_self.needed);
        assert_eq!(full_self.rpaths, none_self.rpaths);
        assert_eq!(full_self.runpaths, none_self.runpaths);

        for cand in [
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
        ] {
            let p = Path::new(cand);
            if !p.is_file() {
                continue;
            }
            let full = Elf64File::open(p, DynsymMode::Full).unwrap();
            let lookup = Elf64File::open(p, DynsymMode::Lookup).unwrap();
            let none = Elf64File::open(p, DynsymMode::None).unwrap();
            assert_eq!(full.soname, none.soname);
            assert_eq!(full.needed, none.needed);
            assert_eq!(full.soname, lookup.soname);
            assert_eq!(full.needed, lookup.needed);
            assert!(lookup.gnu_hash.is_some());
            assert!(
                matches!(
                    lookup.gnu_hash.as_ref().map(|g| &g.storage),
                    Some(native_ruby_elf::GnuHashStorage::Sparse { .. })
                ),
                "expected large DSO libc.so.6 to use Sparse DT_GNU_HASH storage"
            );
            for sym in ["malloc", "free", "strlen", "definitely_not_a_libc_symbol"] {
                let a = full.find_dynsym(sym);
                let b = lookup.find_dynsym(sym);
                assert_eq!(
                    a.map(|s| (s.st_value, s.st_size, s.st_info)),
                    b.map(|s| (s.st_value, s.st_size, s.st_info)),
                    "symbol mismatch for {sym}"
                );
            }
            let libc4_targets = ["malloc", "free", "definitely_not_a_libc_symbol", "strlen"];
            let libc4_full = full.find_dynsyms_4(libc4_targets);
            let libc4_lookup = lookup.find_dynsyms_4(libc4_targets);
            for i in 0..4 {
                assert_eq!(
                    libc4_full[i].map(|s| (s.st_value, s.st_size, s.st_info)),
                    libc4_lookup[i].map(|s| (s.st_value, s.st_size, s.st_info)),
                    "find_dynsyms_4 mismatch on libc.so.6 for {}",
                    libc4_targets[i]
                );
            }
            break;
        }

        // If Ruby is installed on this host, verify `libruby.so` O(1) DT_GNU_HASH
        // + coalesced 4-symbol read matches full section-header scan + individual reads.
        let env: ChildEnv = None;
        if let Some(ruby_bin) = resolve_ruby_native_executable(OsStr::new("ruby"), &env) {
            let ruby_path = Path::new(&ruby_bin.canonical_path);
            let ruby_elf = Elf64File::open(ruby_path, DynsymMode::None).unwrap();
            if let Some(lr_soname) = ruby_elf
                .needed
                .iter()
                .find(|s| s.starts_with("libruby.so") || s.starts_with("libruby-"))
            {
                let cand = ruby_path
                    .parent()
                    .and_then(Path::parent)
                    .map(|p| p.join("lib").join(lr_soname));
                if let Some(lr_path) = cand.filter(|p| p.is_file()) {
                    let full = Elf64File::open(&lr_path, DynsymMode::Full).unwrap();
                    let lookup = Elf64File::open(&lr_path, DynsymMode::Lookup).unwrap();
                    assert!(
                        matches!(
                            lookup.gnu_hash.as_ref().map(|g| &g.storage),
                            Some(native_ruby_elf::GnuHashStorage::Sparse { .. })
                        ),
                        "expected libruby.so to use Sparse DT_GNU_HASH storage"
                    );
                    assert_eq!(full.needed, lookup.needed);
                    assert_eq!(full.soname, lookup.soname);
                    let targets = [
                        "ruby_version",
                        "ruby_patchlevel",
                        "ruby_engine",
                        "ruby_platform",
                    ];
                    let f4 = full.find_dynsyms_4(targets);
                    let l4 = lookup.find_dynsyms_4(targets);
                    for i in 0..4 {
                        assert_eq!(
                            f4[i].map(|s| (s.st_value, s.st_size, s.st_info)),
                            l4[i].map(|s| (s.st_value, s.st_size, s.st_info))
                        );
                    }
                    let [Some(v), Some(pl), Some(eng), Some(plat)] = l4 else {
                        panic!("expected all 4 ruby version symbols");
                    };
                    let coalesced = lookup
                        .read_ruby_version_symbols(
                            v.st_value,
                            pl.st_value,
                            eng.st_value,
                            plat.st_value,
                        )
                        .unwrap();
                    assert_eq!(
                        coalesced.0,
                        full.read_cstr_at_vaddr(v.st_value, 64).unwrap()
                    );
                    assert_eq!(coalesced.1, full.read_i32_at_vaddr(pl.st_value).unwrap());
                    assert_eq!(
                        coalesced.2,
                        full.read_cstr_at_vaddr(eng.st_value, 64).unwrap()
                    );
                    assert_eq!(
                        coalesced.3,
                        full.read_cstr_at_vaddr(plat.st_value, 128).unwrap()
                    );
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn inspect_sqlite_native_so_single_pass_matches_targeted_and_fails_closed() {
        use native_ruby_elf::inspect_sqlite_native_so;

        // Fail-closed on corrupt / non-ELF file in both modes.
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("bad_sqlite3_native.so");
        std::fs::write(&bad, b"not an elf binary").unwrap();
        assert_eq!(
            inspect_sqlite_native_so(&bad, true).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(
            inspect_sqlite_native_so(&bad, false).err(),
            Some("sqlite_so_elf_parse")
        );

        // If the repo demo Rails bundle has `sqlite3_native.so`, assert exact parity
        // between single-pass in-memory ELF + BLAKE3 and targeted `Elf64File` reads.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let gems_dir = repo_root.join("demo/rails-app/vendor/bundle/ruby");
        if let Ok(rd) = std::fs::read_dir(&gems_dir) {
            let mut found_so = None;
            for ent in rd.flatten() {
                let gdir = ent.path().join("gems");
                if let Ok(grd) = std::fs::read_dir(gdir) {
                    for g in grd.flatten() {
                        if g.file_name().to_string_lossy().starts_with("sqlite3-") {
                            for rel in [
                                "lib/sqlite3/3.4/sqlite3_native.so",
                                "lib/sqlite3/sqlite3_native.so",
                            ] {
                                let cand = g.path().join(rel);
                                if cand.is_file() {
                                    found_so = Some(cand);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if let Some(so) = found_so {
                let targeted = inspect_sqlite_native_so(&so, false).expect("targeted inspect");
                let inmem = inspect_sqlite_native_so(&so, true).expect("in-memory inspect");
                assert_eq!(inmem.stat, targeted.stat);
                assert_eq!(inmem.interp, targeted.interp);
                assert_eq!(inmem.soname, targeted.soname);
                assert_eq!(inmem.needed, targeted.needed);
                assert_eq!(inmem.rpaths, targeted.rpaths);
                assert_eq!(inmem.runpaths, targeted.runpaths);
                assert_eq!(inmem.static_ver, targeted.static_ver);
                assert_eq!(inmem.libsqlite_soname, targeted.libsqlite_soname);
                assert!(targeted.blake3.is_none());
                let raw = std::fs::read(&so).unwrap();
                let expected_b3 = vci_core::blake3_hex(&raw);
                assert_eq!(inmem.blake3.as_deref(), Some(expected_b3.as_str()));
                if !is_stat_racy(&inmem.stat, current_unix_secs()) {
                    let cached = inspect_sqlite_native_so(&so, true).expect("cached inspect");
                    assert_eq!(cached.blake3.as_deref(), Some(expected_b3.as_str()));
                }

                // Verify `DynsymMode::Full` takes the `DT_GNU_HASH` fast path
                // and matches full in-memory `Elf64::parse` symbol scanning.
                let elf_full =
                    native_ruby_elf::Elf64File::open(&so, native_ruby_elf::DynsymMode::Full)
                        .expect("targeted Full ELF open");
                assert!(
                    elf_full.gnu_hash.is_some(),
                    "sqlite3_native.so should use DT_GNU_HASH fast path in DynsymMode::Full"
                );
                assert!(elf_full.find_dynsym("Init_sqlite3_native").is_some());
            }
        }
    }

    #[test]
    fn blake3_file_hex_cached_fails_closed_on_same_size_toctou() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("ext.so");
        std::fs::write(&p, b"aaaa1111").unwrap();
        let st1 = stat_fingerprint(&p).expect("stat 1");
        let h1 = blake3_file_hex_cached(&p, &st1).expect("hash 1");
        assert_eq!(h1, vci_core::blake3_hex(b"aaaa1111"));

        // Replace with a distinct inode of the exact same byte length (atomic rename),
        // simulating a TOCTOU swap between foreground stat and async `spawn_cache_write`.
        let p_new = tmp.path().join("ext.so.new");
        std::fs::write(&p_new, b"bbbb2222").unwrap();
        std::fs::rename(&p_new, &p).unwrap();
        let st2 = stat_fingerprint(&p).expect("stat 2");
        assert_ne!(
            st1, st2,
            "replaced file must have a distinct stat fingerprint"
        );
        assert_eq!(
            blake3_file_hex_cached(&p, &st1),
            None,
            "stale stat fingerprint must fail closed even when file size matches"
        );
        assert_eq!(
            blake3_file_hex_cached(&p, &st2).as_deref(),
            Some(vci_core::blake3_hex(b"bbbb2222").as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn speculative_vendor_preverify_matches_verify_specs_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let bundle_path = root.join("vendor/bundle");
        let vendor_root = bundle_path.join("ruby/3.4.0");
        let default_root = root.join("default_gems");
        std::fs::create_dir_all(vendor_root.join("specifications")).unwrap();
        std::fs::create_dir_all(vendor_root.join("gems")).unwrap();
        std::fs::create_dir_all(default_root.join("specifications/default")).unwrap();
        std::fs::create_dir_all(default_root.join("gems")).unwrap();

        let mut selected = BTreeMap::new();
        for (name, ver, plat) in [
            ("alpha", "1.0.0", "ruby"),
            ("beta", "2.1.0", "x86_64-linux-gnu"),
            ("gamma", "0.5.0", "ruby"),
        ] {
            let spec = LockSpec {
                name: name.to_owned(),
                version: ver.to_owned(),
                platform: plat.to_owned(),
                deps: Vec::new(),
            };
            let full = spec.full_name();
            std::fs::write(
                vendor_root
                    .join("specifications")
                    .join(format!("{full}.gemspec")),
                b"# spec\n",
            )
            .unwrap();
            std::fs::create_dir_all(vendor_root.join("gems").join(&full)).unwrap();
            selected.insert(name.to_owned(), spec);
        }
        // Tiny bundles (< DIR_SCAN_MIN_ENTRIES) skip `read_dir` and use direct `statx`.
        assert!(preverify_vendor_root_specs(&selected, &vendor_root, &BTreeMap::new()).is_none());
        for (name, ver, plat) in [("delta", "1.2.3", "ruby"), ("epsilon", "0.9.1", "ruby")] {
            let spec = LockSpec {
                name: name.to_owned(),
                version: ver.to_owned(),
                platform: plat.to_owned(),
                deps: Vec::new(),
            };
            let full = spec.full_name();
            std::fs::write(
                vendor_root
                    .join("specifications")
                    .join(format!("{full}.gemspec")),
                b"# spec\n",
            )
            .unwrap();
            std::fs::create_dir_all(vendor_root.join("gems").join(&full)).unwrap();
            selected.insert(name.to_owned(), spec);
        }
        // Bundler lives only in default_gem_dir (the exact `rspec` / `rails` layout).
        selected.insert(
            "bundler".to_owned(),
            LockSpec {
                name: "bundler".to_owned(),
                version: "4.0.9".to_owned(),
                platform: "ruby".to_owned(),
                deps: Vec::new(),
            },
        );
        std::fs::write(
            default_root.join("specifications/default/bundler-4.0.9.gemspec"),
            b"# bundler\n",
        )
        .unwrap();
        std::fs::create_dir_all(default_root.join("gems/bundler-4.0.9")).unwrap();

        let bundle_cfg = BundleConfig {
            path: Some(bundle_path),
            isolated: true,
        };
        let env: ChildEnv = Some(vec![(
            "HOME".into(),
            root.to_string_lossy().into_owned().into(),
        )]);
        let precomputed_stats = BTreeMap::new();

        let expected = verify_specs_on_disk(
            &selected,
            &bundle_cfg,
            "3.4.0",
            &default_root.to_string_lossy(),
            &env,
            &precomputed_stats,
        )
        .expect("baseline verify_specs_on_disk");

        let pre = preverify_vendor_root_specs(&selected, &vendor_root, &precomputed_stats)
            .expect("preverify vendor root");
        assert_eq!(pre.remaining_spec_names, vec!["bundler".to_owned()]);

        let actual = finish_verify_specs_on_disk(
            &selected,
            pre.gem_paths,
            pre.spec_files,
            pre.gem_dirs_by_name,
            pre.spec_files_by_name,
            pre.gem_path_stats,
            pre.spec_file_stats,
            pre.non_symlink_paths,
            &pre.remaining_spec_names,
            &bundle_cfg,
            "3.4.0",
            &default_root.to_string_lossy(),
            &env,
            &precomputed_stats,
        )
        .expect("finish_verify_specs_on_disk");

        assert_eq!(actual.gem_paths, expected.gem_paths);
        assert_eq!(actual.spec_files, expected.spec_files);
        assert_eq!(actual.gem_dirs_by_name, expected.gem_dirs_by_name);
        assert_eq!(actual.spec_files_by_name, expected.spec_files_by_name);
        assert_eq!(actual.gem_path_stats, expected.gem_path_stats);
        assert_eq!(actual.spec_file_stats, expected.spec_file_stats);
        assert_eq!(actual.non_symlink_paths, expected.non_symlink_paths);
    }

    #[test]
    fn hash_dir_immediate_entries_dtype_matches_fallback_and_handles_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::create_dir(dir.join("lib")).unwrap();
        std::fs::create_dir(dir.join("ext")).unwrap();
        std::fs::write(dir.join("README.md"), b"hello world\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("lib", dir.join("lib_link")).unwrap();
            std::os::unix::fs::symlink("missing_target", dir.join("dangling_link")).unwrap();
        }

        let fast_digest = hash_dir_immediate_entries(dir).expect("fast d_type digest");

        // Force `EntryFastKind::Fallback` (simulating `DT_UNKNOWN` on every
        // entry) and verify byte-for-byte identical SHA-256 digest.
        let mut fallback_entries: Vec<(String, PathBuf, EntryFastKind)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    e.path(),
                    EntryFastKind::Fallback,
                )
            })
            .collect();
        fallback_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let fallback_digest =
            hash_dir_immediate_entries_with_kinds(&fallback_entries).expect("fallback digest");

        assert_eq!(fast_digest, fallback_digest);

        // Changing a file's size or adding a subdirectory must change the digest.
        std::fs::create_dir(dir.join("sig")).unwrap();
        assert_ne!(hash_dir_immediate_entries(dir).unwrap(), fast_digest);
    }

    #[test]
    fn hash_ext_and_spec_dir_shape_dtype_matches_fallback_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let ext = root.join("extensions");
        let gem_ext = ext.join("x86_64-linux/3.4.0/sqlite3-2.9.6");
        std::fs::create_dir_all(&gem_ext).unwrap();
        std::fs::write(gem_ext.join("gem.build_complete"), b"").unwrap();
        std::fs::write(gem_ext.join("native.so"), b"\x7fELF1234").unwrap();
        std::fs::write(gem_ext.join("mkmf.log"), b"ignored build log").unwrap();
        std::fs::write(gem_ext.join("gem_make.out"), b"ignored make out").unwrap();

        let mut h_fast = Sha256::new();
        let mut tracked_fast = Vec::new();
        hash_ext_dir_shape_recursive(&mut h_fast, &ext, &mut tracked_fast).expect("fast ext shape");

        // Force `EntryFastKind::Fallback` (`DT_UNKNOWN`) at the top level.
        let mut top_entries: Vec<(String, PathBuf, EntryFastKind)> = std::fs::read_dir(&ext)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    e.path(),
                    EntryFastKind::Fallback,
                )
            })
            .collect();
        top_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut h_fb = Sha256::new();
        let mut tracked_fb = Vec::new();
        hash_ext_dir_shape_entries(&mut h_fb, &top_entries, &mut tracked_fb)
            .expect("fallback ext shape");

        assert_eq!(hex::encode(h_fast.finalize()), hex::encode(h_fb.finalize()));
        assert_eq!(tracked_fast, tracked_fb);
        assert_eq!(tracked_fast, vec![gem_ext.join("gem.build_complete")]);

        // Symlink inside `extensions/` must fail closed (`None`).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("native.so", gem_ext.join("alias.so")).unwrap();
            let mut h_sym = Sha256::new();
            let mut tracked_sym = Vec::new();
            assert!(hash_ext_dir_shape_recursive(&mut h_sym, &ext, &mut tracked_sym).is_none());
        }

        // `hash_spec_dir_shape_portable`: accepts regular files, rejects dirs & symlinks.
        let specs = root.join("specifications");
        std::fs::create_dir(&specs).unwrap();
        std::fs::write(specs.join("a-1.0.gemspec"), b"# spec\n").unwrap();
        let root_utf8 = Utf8PathBuf::from_path_buf(root.to_path_buf()).unwrap();
        let roots = RelocatableRoots::new(&root_utf8, &root_utf8);
        let mut h_spec = Sha256::new();
        let mut tracked_specs = Vec::new();
        hash_spec_dir_shape_portable(&mut h_spec, &specs, &roots, &mut tracked_specs)
            .expect("regular spec dir");
        assert_eq!(tracked_specs, vec![specs.join("a-1.0.gemspec")]);

        // Adding a subdirectory rejects via `d_type` fail-closed.
        std::fs::create_dir(specs.join("nested")).unwrap();
        let mut h_spec_dir = Sha256::new();
        let mut tracked_dir = Vec::new();
        assert!(
            hash_spec_dir_shape_portable(&mut h_spec_dir, &specs, &roots, &mut tracked_dir)
                .is_none()
        );
        std::fs::remove_dir(specs.join("nested")).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("a-1.0.gemspec", specs.join("b-1.0.gemspec")).unwrap();
            let mut h_spec_sym = Sha256::new();
            let mut tracked_sym = Vec::new();
            assert!(
                hash_spec_dir_shape_portable(&mut h_spec_sym, &specs, &roots, &mut tracked_sym)
                    .is_none()
            );
        }
    }

    #[test]
    fn read_regular_file_with_stat_max_large_and_bounds_check() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.rb");
        let payload: Vec<u8> = (0..32_768usize).map(|i| (i % 251) as u8).collect();
        std::fs::write(&big, &payload).unwrap();

        let (st, bytes) =
            read_regular_file_with_stat_max(&big, Some(65_536)).expect("read 32 KiB file");
        assert_eq!(bytes, payload);
        assert_eq!(st.size, payload.len() as u64);

        // Exact limit passes; limit - 1 fails closed.
        let (_, exact) = read_regular_file_with_stat_max(&big, Some(payload.len() as u64))
            .expect("exact max_bytes succeeds");
        assert_eq!(exact.len(), payload.len());
        assert!(read_regular_file_with_stat_max(&big, Some((payload.len() - 1) as u64)).is_none());

        // Empty file returns empty Vec with size 0.
        let empty = tmp.path().join("empty.rb");
        std::fs::write(&empty, b"").unwrap();
        let (empty_st, empty_bytes) =
            read_regular_file_with_stat_max(&empty, Some(64)).expect("empty file succeeds");
        assert!(empty_bytes.is_empty());
        assert_eq!(empty_st.size, 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite_so_and_sys_elf_meta_singleflight_dedup_and_invalidate_fail_closed() {
        use std::sync::{Arc, Barrier};
        use std::time::{Duration, SystemTime};

        use native_ruby_elf::{
            inspect_sqlite_native_so_at, sqlite_so_elf_parse_count, sys_elf_meta_lookup_or_parse,
            sys_elf_meta_parse_count,
        };

        let tmp = tempfile::tempdir().unwrap();
        // Copy a real system ELF DSO so we can safely mutate mtime, size, inode, and symlinks.
        let src_so = [
            "/usr/lib/x86_64-linux-gnu/libz.so.1",
            "/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
        ]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .expect("system x86_64 shared library for ELF cache tests");

        let dso = tmp.path().join("libtest.so");
        std::fs::copy(src_so, &dso).unwrap();
        let st_init = stat_fingerprint(&dso).unwrap();
        let racy_now = st_init.ctime_sec;

        // 1) Racy-second stat bypasses SYS_ELF_META cache fail-closed (2 calls => exactly 2 parses).
        let (_, meta1) = sys_elf_meta_lookup_or_parse(&dso, Some(&st_init), true, racy_now)
            .expect("racy parse 1");
        let (_, meta2) = sys_elf_meta_lookup_or_parse(&dso, Some(&st_init), true, racy_now)
            .expect("racy parse 2");
        assert_eq!(meta1, meta2);
        assert_eq!(
            sys_elf_meta_parse_count(&dso),
            2,
            "racy stat must bypass SYS_ELF_META cache"
        );

        // 2) Non-racy concurrent singleflight on SYS_ELF_META parses exactly once across 4 threads.
        let dso_conc = tmp.path().join("libconc.so");
        std::fs::copy(src_so, &dso_conc).unwrap();
        let st_conc = stat_fingerprint(&dso_conc).unwrap();
        let conc_now = st_conc.ctime_sec + 10;
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let b = Arc::clone(&barrier);
                let p = dso_conc.clone();
                let st = st_conc.clone();
                std::thread::spawn(move || {
                    b.wait();
                    sys_elf_meta_lookup_or_parse(&p, Some(&st), true, conc_now).unwrap()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for r in &results[1..] {
            assert_eq!(r.1, results[0].1);
        }
        assert_eq!(
            sys_elf_meta_parse_count(&dso_conc),
            1,
            "4 concurrent threads must deduplicate to exactly 1 ELF parse"
        );
        // Subsequent hit adds zero parses.
        let (_, meta_hit) =
            sys_elf_meta_lookup_or_parse(&dso_conc, Some(&st_conc), true, conc_now).unwrap();
        assert_eq!(meta_hit, results[0].1);
        assert_eq!(sys_elf_meta_parse_count(&dso_conc), 1);

        // 3) SYS_ELF_META invalidates on mtime and atomic-replace (inode) changes.
        let old_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dso)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        let st_m1 = stat_fingerprint(&dso).unwrap();
        let m_now = st_m1.ctime_sec + 10;
        sys_elf_meta_lookup_or_parse(&dso, Some(&st_m1), true, m_now).unwrap();
        assert_eq!(sys_elf_meta_parse_count(&dso), 3);
        // Same stat -> cache hit (0 extra parses).
        sys_elf_meta_lookup_or_parse(&dso, Some(&st_m1), true, m_now).unwrap();
        assert_eq!(sys_elf_meta_parse_count(&dso), 3);

        // Mutate mtime -> cache miss (+1 parse).
        let new_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_123);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dso)
            .unwrap()
            .set_modified(new_mtime)
            .unwrap();
        let st_m2 = stat_fingerprint(&dso).unwrap();
        assert_ne!(st_m1, st_m2);
        sys_elf_meta_lookup_or_parse(&dso, None, true, st_m2.ctime_sec + 10).unwrap();
        assert_eq!(sys_elf_meta_parse_count(&dso), 4);

        // Atomic replace with distinct inode (corrupt bytes, same path) -> fails closed!
        let dso_bad = tmp.path().join("libtest.so.bad");
        std::fs::write(&dso_bad, b"not-an-elf").unwrap();
        std::fs::rename(&dso_bad, &dso).unwrap();
        let st_bad = stat_fingerprint(&dso).unwrap();
        assert!(sys_elf_meta_lookup_or_parse(&dso, None, true, st_bad.ctime_sec + 10).is_none());
        assert_eq!(sys_elf_meta_parse_count(&dso), 5);

        // 4) `inspect_sqlite_native_so_at` singleflight, racy bypass, and invalidation on
        //    size/mtime/inode/symlink changes.
        let fake_so = tmp.path().join("sqlite3_native_a.so");
        std::fs::write(&fake_so, b"corrupt-sqlite-a").unwrap();
        let st_fa = stat_fingerprint(&fake_so).unwrap();
        // Racy call bypasses cache (2 calls => 2 parses).
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, Some(&st_fa), false, st_fa.ctime_sec).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, Some(&st_fa), false, st_fa.ctime_sec).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 2);

        // Non-racy concurrent singleflight across 4 threads deduplicates to exactly +1 parse.
        let non_racy = st_fa.ctime_sec + 10;
        let sq_barrier = Arc::new(Barrier::new(4));
        let sq_handles: Vec<_> = (0..4)
            .map(|_| {
                let b = Arc::clone(&sq_barrier);
                let p = fake_so.clone();
                let st = st_fa.clone();
                std::thread::spawn(move || {
                    b.wait();
                    inspect_sqlite_native_so_at(&p, Some(&st), false, non_racy).err()
                })
            })
            .collect();
        for h in sq_handles {
            assert_eq!(h.join().unwrap(), Some("sqlite_so_elf_parse"));
        }
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 3);
        // Subsequent sequential call hits cache (+0 parses).
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, Some(&st_fa), false, non_racy).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 3);

        // Size change invalidates cache entry -> re-parses (+1).
        std::fs::write(&fake_so, b"corrupt-sqlite-a-longer-size").unwrap();
        let st_fb = stat_fingerprint(&fake_so).unwrap();
        assert_ne!(st_fa.size, st_fb.size);
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, None, false, st_fb.ctime_sec + 10).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 4);

        // Mtime change invalidates cache entry -> re-parses (+1).
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fake_so)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_555))
            .unwrap();
        let st_fm = stat_fingerprint(&fake_so).unwrap();
        assert_ne!(st_fb, st_fm);
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, None, false, st_fm.ctime_sec + 10).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 5);

        // Atomic inode replacement (same size) invalidates cache entry -> re-parses (+1).
        let fake_so_new = tmp.path().join("sqlite3_native_a.so.new");
        std::fs::write(&fake_so_new, b"CORRUPT-SQLITE-A-LONGER-SIZE").unwrap();
        std::fs::rename(&fake_so_new, &fake_so).unwrap();
        let st_fc = stat_fingerprint(&fake_so).unwrap();
        assert_eq!(st_fb.size, st_fc.size);
        assert_ne!(st_fb.ino, st_fc.ino);
        assert_eq!(
            inspect_sqlite_native_so_at(&fake_so, None, false, st_fc.ctime_sec + 10).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&fake_so), 6);

        // Symlink retargeting resolves to distinct canonical inode -> cache miss (+1 on new target).
        let target2 = tmp.path().join("sqlite3_native_b.so");
        std::fs::write(&target2, b"corrupt-b").unwrap();
        let link = tmp.path().join("sqlite3_link.so");
        std::os::unix::fs::symlink(&fake_so, &link).unwrap();
        let canon1 = std::fs::canonicalize(&link).unwrap();
        assert_eq!(canon1, std::fs::canonicalize(&fake_so).unwrap());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&target2, &link).unwrap();
        let canon2 = std::fs::canonicalize(&link).unwrap();
        assert_ne!(canon1, canon2);
        let st_t2 = stat_fingerprint(&canon2).unwrap();
        assert_eq!(
            inspect_sqlite_native_so_at(&canon2, None, false, st_t2.ctime_sec + 10).err(),
            Some("sqlite_so_elf_parse")
        );
        assert_eq!(sqlite_so_elf_parse_count(&canon2), 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn ld_so_cache_lookup_many_matches_single_lookups() {
        use native_ruby_elf::LdSoCache;

        // Build a synthetic glibc-ld.so.cache1.1 with plain, duplicate, and hwcaps entries.
        let mut strtab = Vec::new();
        let mut push_cstr = |s: &str| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };
        let entries_spec: Vec<(u32, &str, &str, u64)> = vec![
            (
                0x0303,
                "libz.so.1",
                "/usr/lib/x86_64-linux-gnu/libz.so.1",
                0,
            ),
            (
                0x0303,
                "libm.so.6",
                "/usr/lib/x86_64-linux-gnu/libm.so.6",
                0,
            ),
            (
                0x0303,
                "libm.so.6",
                "/usr/lib/x86_64-linux-gnu/alt/libm.so.6",
                0,
            ),
            (
                0x0303,
                "libhw.so.1",
                "/usr/lib/x86_64-linux-gnu/libhw.so.1",
                0,
            ),
            (
                0x0303,
                "libhw.so.1",
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libhw.so.1",
                1u64 << 62,
            ),
        ];
        let header_len = 48usize;
        let entries_len = entries_spec.len() * 24;
        let strtab_base = (header_len + entries_len) as u32;
        let mut entry_bytes = Vec::with_capacity(entries_len);
        for (flags, key, val, hwcap) in &entries_spec {
            let ko = strtab_base + push_cstr(key);
            let vo = strtab_base + push_cstr(val);
            entry_bytes.extend_from_slice(&flags.to_le_bytes());
            entry_bytes.extend_from_slice(&ko.to_le_bytes());
            entry_bytes.extend_from_slice(&vo.to_le_bytes());
            entry_bytes.extend_from_slice(&0u32.to_le_bytes());
            entry_bytes.extend_from_slice(&hwcap.to_le_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(b"glibc-ld.so.cache1.1");
        buf.extend_from_slice(&(entries_spec.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        buf.resize(header_len, 0);
        buf.extend_from_slice(&entry_bytes);
        buf.extend_from_slice(&strtab);

        let cache = LdSoCache::parse(&buf).expect("parse synthetic ld.so.cache");
        let queries = [
            "libz.so.1",
            "libm.so.6",
            "libhw.so.1",
            "libmissing.so.0",
            "",
        ];
        let batch = cache.lookup_many(&queries);
        assert_eq!(batch.len(), queries.len());
        for (q, got) in queries.iter().zip(batch.iter()) {
            assert_eq!(
                *got,
                cache.lookup(q),
                "lookup_many mismatch for soname {q:?}"
            );
        }
        assert_eq!(
            batch[0],
            Some(Some(Path::new("/usr/lib/x86_64-linux-gnu/libz.so.1")))
        );
        assert_eq!(
            batch[1],
            Some(Some(Path::new("/usr/lib/x86_64-linux-gnu/libm.so.6")))
        );
        assert_eq!(batch[2], Some(None), "hwcaps override must fail closed");
        assert_eq!(batch[3], None);
        assert_eq!(batch[4], None);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn elf64_open_with_interp_adaptive_head_and_dso_skips_interp() {
        use native_ruby_elf::{DynsymMode, Elf64File};

        // `libc.so.6` is > 256 KiB and carries a `PT_INTERP` header; opening it
        // as a DSO (`read_interp = false`) uses the 1 KiB head tier and skips
        // `PT_INTERP` while preserving exact `DT_SONAME` and `DT_NEEDED`
        // (including `ld-linux-x86-64.so.2`).
        let libc_candidates = [
            Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6"),
            Path::new("/lib/x86_64-linux-gnu/libc.so.6"),
            Path::new("/lib64/libc.so.6"),
        ];
        if let Some(libc_path) = libc_candidates.iter().find(|p| p.is_file()) {
            let with_interp =
                Elf64File::open_with_interp(libc_path, DynsymMode::None, true).expect("libc true");
            let dso =
                Elf64File::open_with_interp(libc_path, DynsymMode::None, false).expect("libc dso");
            assert!(
                with_interp.interp.is_some(),
                "libc.so.6 normally has PT_INTERP"
            );
            assert!(dso.interp.is_none(), "DSO open must skip PT_INTERP read");
            assert_eq!(dso.soname, with_interp.soname);
            assert_eq!(dso.needed, with_interp.needed);
            assert_eq!(dso.rpaths, with_interp.rpaths);
            assert_eq!(dso.runpaths, with_interp.runpaths);
            assert!(
                dso.needed.iter().any(|n| n.contains("ld-linux")),
                "libc.so.6 must still expose ld-linux in DT_NEEDED"
            );
        }

        // Verify parity between `open` (`read_interp=true`) and `open_with_interp(..., false)`
        // on `libm.so.6` (>256 KiB -> 1 KiB head) and `libz.so.1` (<=256 KiB -> 3 KiB head).
        for cand in [
            Path::new("/usr/lib/x86_64-linux-gnu/libm.so.6"),
            Path::new("/usr/lib/x86_64-linux-gnu/libz.so.1"),
        ] {
            if !cand.is_file() {
                continue;
            }
            let a = Elf64File::open(cand, DynsymMode::None).expect("open None");
            let b = Elf64File::open_with_interp(cand, DynsymMode::None, false)
                .expect("open_with_interp false");
            assert_eq!(a.soname, b.soname);
            assert_eq!(a.needed, b.needed);
            assert_eq!(a.rpaths, b.rpaths);
            assert_eq!(a.runpaths, b.runpaths);
        }
    }

    // Synthesize a minimal, self-contained ELF64 x86-64 shared object with:
    // - `.gnu.hash` + `.dynsym` + `.dynstr` inside the first 8 KiB
    // - `PT_DYNAMIC` placed past 8 KiB (at 0x3000)
    // - `Init_sqlite3_native` + `sqlite3_libversion` + `"SQLITE_LOADED_VERSION\0"` +
    //   version string placed past 8 KiB (at 0x4000..0x5100)
    // so both the exact-byte witness path AND single-byte tamper cases run
    // deterministically in every environment without requiring vendor/bundle.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn build_synth_sqlite_so(
        version: &[u8; 6],
        needed_lib: &str,
    ) -> (Vec<u8>, usize, usize, usize) {
        let total_len = 0x6000usize;
        let mut img = vec![0u8; total_len];

        // ELF64 header
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        let sh_off = 0x5800usize;
        img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes()); // e_shoff
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        img[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum (null, .dynsym, .dynstr)

        // Phdr 0: PT_LOAD covering [0..total_len) at vaddr == file_off
        let p0 = 64;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        img[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        img[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        img[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz
        img[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_memsz

        // Phdr 1: PT_DYNAMIC at 0x3000 (len 0x100)
        let dyn_off = 0x3000usize;
        let p1 = 64 + 56;
        img[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        img[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[p1 + 32..p1 + 40].copy_from_slice(&0x100u64.to_le_bytes());

        // Contiguous `.gnu.hash` (0x200) -> `.dynsym` (0x240) -> `.dynstr` (0x280)
        let gh_off = 0x200usize;
        let sym_off = 0x240usize;
        let str_off = 0x280usize;

        // Build `.dynstr`
        let mut dynstr = vec![0u8];
        let init_name_off = dynstr.len() as u32;
        dynstr.extend_from_slice(b"Init_sqlite3_native\0");
        let needed_name_off = dynstr.len() as u32;
        dynstr.extend_from_slice(needed_lib.as_bytes());
        dynstr.push(0);
        img[str_off..str_off + dynstr.len()].copy_from_slice(&dynstr);

        // Compute DT_GNU_HASH for "Init_sqlite3_native"
        let mut h: u32 = 5381;
        for &b in b"Init_sqlite3_native" {
            h = h.wrapping_mul(33).wrapping_add(u32::from(b));
        }
        // nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=1
        img[gh_off..gh_off + 4].copy_from_slice(&1u32.to_le_bytes());
        img[gh_off + 4..gh_off + 8].copy_from_slice(&1u32.to_le_bytes());
        img[gh_off + 8..gh_off + 12].copy_from_slice(&1u32.to_le_bytes());
        img[gh_off + 12..gh_off + 16].copy_from_slice(&1u32.to_le_bytes());
        img[gh_off + 16..gh_off + 24].copy_from_slice(&u64::MAX.to_le_bytes()); // bloom
        img[gh_off + 24..gh_off + 28].copy_from_slice(&1u32.to_le_bytes()); // bucket[0] = sym 1
        img[gh_off + 28..gh_off + 32].copy_from_slice(&(h | 1).to_le_bytes()); // chain[0] end

        // `.dynsym`: entry 0 = null, entry 1 = Init_sqlite3_native (STT_FUNC, STB_GLOBAL)
        let init_vaddr = 0x4000usize;
        let init_size = 64usize;
        let s1 = sym_off + 24;
        img[s1..s1 + 4].copy_from_slice(&init_name_off.to_le_bytes());
        img[s1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        img[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx != 0
        img[s1 + 8..s1 + 16].copy_from_slice(&(init_vaddr as u64).to_le_bytes());
        img[s1 + 16..s1 + 24].copy_from_slice(&(init_size as u64).to_le_bytes());

        // `PT_DYNAMIC` entries
        let entries: [(u64, u64); 7] = [
            (1, u64::from(needed_name_off)), // DT_NEEDED
            (5, str_off as u64),             // DT_STRTAB
            (10, dynstr.len() as u64),       // DT_STRSZ
            (6, sym_off as u64),             // DT_SYMTAB
            (11, 24),                        // DT_SYMENT
            (0x6ffffef5, gh_off as u64),     // DT_GNU_HASH
            (0, 0),                          // DT_NULL
        ];
        for (idx, (tag, val)) in entries.iter().enumerate() {
            let o = dyn_off + idx * 16;
            img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }

        // `.rodata` strings
        let const_str_vaddr = 0x5000usize;
        img[const_str_vaddr..const_str_vaddr + 22].copy_from_slice(b"SQLITE_LOADED_VERSION\0");
        let ver_str_vaddr = 0x5080usize;
        img[ver_str_vaddr..ver_str_vaddr + 6].copy_from_slice(version);
        img[ver_str_vaddr + 6] = 0;

        // `sqlite3_libversion` stub at 0x4200: `lea rax, [rip + disp]; ret`
        let libver_vaddr = 0x4200usize;
        let lv_disp = (ver_str_vaddr as i64 - (libver_vaddr as i64 + 7)) as i32;
        img[libver_vaddr..libver_vaddr + 3].copy_from_slice(b"\x48\x8d\x05");
        img[libver_vaddr + 3..libver_vaddr + 7].copy_from_slice(&lv_disp.to_le_bytes());
        img[libver_vaddr + 7] = 0xc3;

        // `Init_sqlite3_native` at 0x4000:
        //   pos=16: `lea rsi, [rip + disp]` preceded by:
        //   0..5:   e8 <rel32 to libver_vaddr>  (call sqlite3_libversion)
        //   5..8:   48 89 c7                    (mov rdi, rax)
        //   8..13:  e8 00 00 00 00              (call rb_str_new2)
        //   13..16: 48 89 c2                    (mov rdx, rax)
        //   16..23: 48 8d 35 <disp32 to const_str_vaddr>
        let call_rel = (libver_vaddr as i64 - (init_vaddr as i64 + 5)) as i32;
        img[init_vaddr] = 0xe8;
        img[init_vaddr + 1..init_vaddr + 5].copy_from_slice(&call_rel.to_le_bytes());
        img[init_vaddr + 5..init_vaddr + 8].copy_from_slice(b"\x48\x89\xc7");
        img[init_vaddr + 8] = 0xe8;
        img[init_vaddr + 13..init_vaddr + 16].copy_from_slice(b"\x48\x89\xc2");
        let str_disp = (const_str_vaddr as i64 - (init_vaddr as i64 + 23)) as i32;
        img[init_vaddr + 16..init_vaddr + 19].copy_from_slice(b"\x48\x8d\x35");
        img[init_vaddr + 19..init_vaddr + 23].copy_from_slice(&str_disp.to_le_bytes());

        // Section headers at `sh_off`: [0]=null, [1]=SHT_DYNSYM (link=2), [2]=SHT_STRTAB
        let sh1 = sh_off + 64;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&11u32.to_le_bytes()); // SHT_DYNSYM
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes()); // sh_offset
        img[sh1 + 32..sh1 + 40].copy_from_slice(&48u64.to_le_bytes()); // sh_size (2 syms)
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes()); // sh_link = .dynstr
        img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes()); // sh_entsize

        let sh2 = sh_off + 128;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes()); // sh_offset
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes()); // sh_size

        (img, ver_str_vaddr, const_str_vaddr, dyn_off)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite_so_cross_inode_exact_witness_and_blake3_reuse_fail_closed() {
        use native_ruby_elf::{
            inspect_sqlite_native_so_at, sqlite_so_blake3_reuse_count, sqlite_so_elf_parse_count,
            sqlite_so_witness_hit_count,
        };

        let tmp = tempfile::tempdir().unwrap();
        let (bytes_a, ver_off, const_off, dyn_off) = build_synth_sqlite_so(b"3.99.1", "libc.so.6");
        let p_a = tmp.path().join("sqlite3_a.so");
        let p_b = tmp.path().join("sqlite3_b.so");
        let p_ver_tamper = tmp.path().join("sqlite3_ver_tamper.so");
        let p_const_tamper = tmp.path().join("sqlite3_const_tamper.so");
        let p_dyn_tamper = tmp.path().join("sqlite3_dyn_tamper.so");

        std::fs::write(&p_a, &bytes_a).unwrap();
        std::fs::write(&p_b, &bytes_a).unwrap();

        let mut bytes_ver_tamper = bytes_a.clone();
        bytes_ver_tamper[ver_off + 5] = b'9'; // "3.99.1" -> "3.99.9", identical [0..8192) & file_len
        std::fs::write(&p_ver_tamper, &bytes_ver_tamper).unwrap();

        let mut bytes_const_tamper = bytes_a.clone();
        bytes_const_tamper[const_off] = b'X'; // corrupt "SQLITE_LOADED_VERSION", identical [0..8192) & file_len
        std::fs::write(&p_const_tamper, &bytes_const_tamper).unwrap();

        let mut bytes_dyn_tamper = bytes_a.clone();
        bytes_dyn_tamper[dyn_off] = 0; // wipe DT_NEEDED to DT_NULL, identical [0..8192) & file_len
        std::fs::write(&p_dyn_tamper, &bytes_dyn_tamper).unwrap();

        let st_a = stat_fingerprint(&p_a).unwrap();
        let st_b = stat_fingerprint(&p_b).unwrap();
        assert_ne!(st_a.ino, st_b.ino, "distinct inodes required");
        let non_racy = st_a.ctime_sec.max(st_b.ctime_sec) + 10;

        // 1) First inode parses and records exact-byte witness.
        let res_a =
            inspect_sqlite_native_so_at(&p_a, Some(&st_a), false, non_racy).expect("parse inode A");
        assert_eq!(res_a.static_ver.as_deref(), Some("3.99.1"));
        assert_eq!(res_a.needed, vec!["libc.so.6"]);
        assert_eq!(sqlite_so_elf_parse_count(&p_a), 1);

        // 2) Second byte-identical distinct inode hits exact-byte witness with 0 ELF parses!
        let res_b = inspect_sqlite_native_so_at(&p_b, Some(&st_b), false, non_racy)
            .expect("witness hit inode B");
        assert_eq!(res_b.static_ver, res_a.static_ver);
        assert_eq!(res_b.needed, res_a.needed);
        assert_eq!(res_b.stat, st_b);
        assert_eq!(sqlite_so_witness_hit_count(&p_b), 1);
        assert_eq!(sqlite_so_elf_parse_count(&p_b), 0);

        // 3) Single-byte version tamper (identical file_len & head) MUST miss witness and decode "3.99.9".
        let st_vt = stat_fingerprint(&p_ver_tamper).unwrap();
        let res_vt = inspect_sqlite_native_so_at(&p_ver_tamper, Some(&st_vt), false, non_racy)
            .expect("tampered version parsed");
        assert_eq!(res_vt.static_ver.as_deref(), Some("3.99.9"));
        assert_eq!(sqlite_so_witness_hit_count(&p_ver_tamper), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_ver_tamper), 1);

        // 4) Single-byte tamper in `"SQLITE_LOADED_VERSION"` MUST miss witness and fail closed.
        let st_ct = stat_fingerprint(&p_const_tamper).unwrap();
        assert_eq!(
            inspect_sqlite_native_so_at(&p_const_tamper, Some(&st_ct), false, non_racy).err(),
            Some("sqlite_static_ver_decode")
        );
        assert_eq!(sqlite_so_witness_hit_count(&p_const_tamper), 0);

        // 5) Single-byte tamper in `PT_DYNAMIC` (wiping `DT_NEEDED` to `DT_NULL`,
        //    identical `[0..8192)` & `file_len`) MUST miss witness and reflect the
        //    tampered empty `needed` list instead of returning cached `["libc.so.6"]`.
        let st_dt = stat_fingerprint(&p_dyn_tamper).unwrap();
        let res_dt = inspect_sqlite_native_so_at(&p_dyn_tamper, Some(&st_dt), false, non_racy)
            .expect("tampered PT_DYNAMIC parsed fresh");
        assert!(res_dt.needed.is_empty(), "must not return stale DT_NEEDED");
        assert_eq!(sqlite_so_witness_hit_count(&p_dyn_tamper), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_dyn_tamper), 1);

        // 6) `need_blake3 = true`: cross-inode reuse strictly keyed on full 256-bit BLAKE3!
        let p_b3_a = tmp.path().join("sqlite3_b3_a.so");
        let p_b3_b = tmp.path().join("sqlite3_b3_b.so");
        let (bytes_b3, _, _, _) = build_synth_sqlite_so(b"3.99.2", "libc.so.6");
        std::fs::write(&p_b3_a, &bytes_b3).unwrap();
        std::fs::write(&p_b3_b, &bytes_b3).unwrap();
        let st_b3_a = stat_fingerprint(&p_b3_a).unwrap();
        let st_b3_b = stat_fingerprint(&p_b3_b).unwrap();
        let nr_b3 = st_b3_a.ctime_sec.max(st_b3_b.ctime_sec) + 10;

        let got_a =
            inspect_sqlite_native_so_at(&p_b3_a, Some(&st_b3_a), true, nr_b3).expect("b3 parse A");
        assert_eq!(got_a.static_ver.as_deref(), Some("3.99.2"));
        assert_eq!(
            got_a.blake3.as_deref(),
            Some(vci_core::blake3_hex(&bytes_b3).as_str())
        );
        assert_eq!(sqlite_so_elf_parse_count(&p_b3_a), 1);

        let got_b =
            inspect_sqlite_native_so_at(&p_b3_b, Some(&st_b3_b), true, nr_b3).expect("b3 reuse B");
        assert_eq!(got_b.static_ver, got_a.static_ver);
        assert_eq!(got_b.blake3, got_a.blake3);
        assert_eq!(got_b.stat, st_b3_b);
        assert_eq!(sqlite_so_blake3_reuse_count(&p_b3_b), 1);
        assert_eq!(sqlite_so_elf_parse_count(&p_b3_b), 0);
    }

    #[test]
    fn for_each_env_var_preserves_last_wins_and_database_url_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();

        // Duplicate keys in ChildEnv: last value wins (clearing BUNDLER_FOO allows probe).
        let env_cleared: ChildEnv = Some(vec![
            (OsString::from("BUNDLER_FOO"), OsString::from("1")),
            (OsString::from("BUNDLER_FOO"), OsString::from("")),
            (OsString::from("BUNDLE_PATH"), OsString::from("vendor/old")),
            (OsString::from("BUNDLE_PATH"), OsString::from("vendor/new")),
        ]);
        let cfg = parse_bundle_env_and_configs(&dir, &dir, &env_cleared)
            .expect("cleared BUNDLER_FOO must allow static bundle config");
        assert_eq!(
            cfg.path.as_deref(),
            Some(tmp.path().join("vendor/new").as_path())
        );

        // Duplicate keys where last value sets BUNDLER_FOO must reject fail-closed.
        let env_set: ChildEnv = Some(vec![
            (OsString::from("BUNDLER_FOO"), OsString::from("")),
            (OsString::from("BUNDLER_FOO"), OsString::from("1")),
        ]);
        assert!(parse_bundle_env_and_configs(&dir, &dir, &env_set).is_none());

        // DATABASE_URL / *_DATABASE_URL fails closed in parse_simple_database_yml.
        let env_db: ChildEnv = Some(vec![(
            OsString::from("PRIMARY_DATABASE_URL"),
            OsString::from("sqlite3:///tmp/x.db"),
        )]);
        assert!(
            parse_simple_database_yml(true, Some(b"test:\n  adapter: sqlite3\n"), "8.0.0", &env_db)
                .is_none()
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite_so_concurrent_cross_inode_singleflight_and_fail_closed_tamper() {
        use native_ruby_elf::{
            inspect_sqlite_native_so_at, set_sqlite_content_flight_hook,
            sqlite_so_blake3_reuse_count, sqlite_so_content_flight_wait_count,
            sqlite_so_elf_parse_count, sqlite_so_witness_hit_count,
        };
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };

        // Serialize hook usage across tests in case another test ever installs one.
        static HOOK_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _hook_guard = HOOK_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                set_sqlite_content_flight_hook(None);
            }
        }
        let _reset = ResetHook;

        // Distinct `total_len` (0x6200) so no prior test witness shares our key.
        // Also places `Init_sqlite3_native` (0x4000) & `sqlite3_libversion` (0x4200)
        // on the SAME 4 KiB page AND `"SQLITE_LOADED_VERSION"` (0x5000) & version
        // string (0x5080) on the SAME 4 KiB page, exercising same-page witness
        // slice coalescing alongside concurrent cross-inode singleflight.
        let build_synth = |version: &[u8; 6], needed_lib: &str| -> (Vec<u8>, usize, usize, usize) {
            let total_len = 0x6200usize;
            let mut img = vec![0u8; total_len];
            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&62u16.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[32..40].copy_from_slice(&64u64.to_le_bytes());
            let sh_off = 0x5800usize;
            img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
            img[54..56].copy_from_slice(&56u16.to_le_bytes());
            img[56..58].copy_from_slice(&2u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&3u16.to_le_bytes());

            let p0 = 64;
            img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
            img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
            img[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
            img[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

            let dyn_off = 0x3000usize;
            let p1 = 64 + 56;
            img[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
            img[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            img[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            img[p1 + 32..p1 + 40].copy_from_slice(&0x100u64.to_le_bytes());

            let gh_off = 0x200usize;
            let sym_off = 0x240usize;
            let str_off = 0x280usize;
            let mut dynstr = vec![0u8];
            let init_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(b"Init_sqlite3_native\0");
            let needed_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(needed_lib.as_bytes());
            dynstr.push(0);
            img[str_off..str_off + dynstr.len()].copy_from_slice(&dynstr);

            let mut h: u32 = 5381;
            for &b in b"Init_sqlite3_native" {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            img[gh_off..gh_off + 4].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 4..gh_off + 8].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 8..gh_off + 12].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 12..gh_off + 16].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 16..gh_off + 24].copy_from_slice(&u64::MAX.to_le_bytes());
            img[gh_off + 24..gh_off + 28].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 28..gh_off + 32].copy_from_slice(&(h | 1).to_le_bytes());

            let init_vaddr = 0x4000usize;
            let s1 = sym_off + 24;
            img[s1..s1 + 4].copy_from_slice(&init_name_off.to_le_bytes());
            img[s1 + 4] = (1 << 4) | 2;
            img[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes());
            img[s1 + 8..s1 + 16].copy_from_slice(&(init_vaddr as u64).to_le_bytes());
            img[s1 + 16..s1 + 24].copy_from_slice(&64u64.to_le_bytes());

            for (idx, (tag, val)) in [
                (1u64, u64::from(needed_name_off)),
                (5, str_off as u64),
                (10, dynstr.len() as u64),
                (6, sym_off as u64),
                (11, 24),
                (0x6ffffef5, gh_off as u64),
                (0, 0),
            ]
            .iter()
            .enumerate()
            {
                let o = dyn_off + idx * 16;
                img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
                img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
            }

            let const_str_vaddr = 0x5000usize;
            img[const_str_vaddr..const_str_vaddr + 22].copy_from_slice(b"SQLITE_LOADED_VERSION\0");
            let ver_str_vaddr = 0x5080usize;
            img[ver_str_vaddr..ver_str_vaddr + 6].copy_from_slice(version);
            img[ver_str_vaddr + 6] = 0;

            let libver_vaddr = 0x4200usize;
            let lv_disp = (ver_str_vaddr as i64 - (libver_vaddr as i64 + 7)) as i32;
            img[libver_vaddr..libver_vaddr + 3].copy_from_slice(b"\x48\x8d\x05");
            img[libver_vaddr + 3..libver_vaddr + 7].copy_from_slice(&lv_disp.to_le_bytes());
            img[libver_vaddr + 7] = 0xc3;

            let call_rel = (libver_vaddr as i64 - (init_vaddr as i64 + 5)) as i32;
            img[init_vaddr] = 0xe8;
            img[init_vaddr + 1..init_vaddr + 5].copy_from_slice(&call_rel.to_le_bytes());
            img[init_vaddr + 5..init_vaddr + 8].copy_from_slice(b"\x48\x89\xc7");
            img[init_vaddr + 8] = 0xe8;
            img[init_vaddr + 13..init_vaddr + 16].copy_from_slice(b"\x48\x89\xc2");
            let str_disp = (const_str_vaddr as i64 - (init_vaddr as i64 + 23)) as i32;
            img[init_vaddr + 16..init_vaddr + 19].copy_from_slice(b"\x48\x8d\x35");
            img[init_vaddr + 19..init_vaddr + 23].copy_from_slice(&str_disp.to_le_bytes());

            let sh1 = sh_off + 64;
            img[sh1 + 4..sh1 + 8].copy_from_slice(&11u32.to_le_bytes());
            img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
            img[sh1 + 32..sh1 + 40].copy_from_slice(&48u64.to_le_bytes());
            img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
            img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());

            let sh2 = sh_off + 128;
            img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
            img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
            img[sh2 + 32..sh2 + 40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());

            (img, ver_str_vaddr, const_str_vaddr, dyn_off)
        };

        // 1) Concurrent identical copies on distinct inodes (`need_blake3 = false`):
        //    owner enters ELF parse and holds via hook while sibling joins
        //    `SQLITE_CONTENT_FLIGHT`, then sibling verifies exact witness with 0 ELF parses.
        let tmp = tempfile::tempdir().unwrap();
        let (bytes_id, ver_off, const_off, dyn_off) = build_synth(b"3.88.1", "libc.so.6");
        let p_a = tmp.path().join("conc_a.so");
        let p_b = tmp.path().join("conc_b.so");
        std::fs::write(&p_a, &bytes_id).unwrap();
        std::fs::write(&p_b, &bytes_id).unwrap();
        let st_a = stat_fingerprint(&p_a).unwrap();
        let st_b = stat_fingerprint(&p_b).unwrap();
        assert_ne!(st_a.ino, st_b.ino);
        let non_racy = st_a.ctime_sec.max(st_b.ctime_sec) + 10;

        let owner_entered = Arc::new(AtomicBool::new(false));
        let release_owner = Arc::new(AtomicBool::new(false));
        {
            let entered = Arc::clone(&owner_entered);
            let release = Arc::clone(&release_owner);
            let expected_owner = p_a.clone();
            set_sqlite_content_flight_hook(Some(Box::new(move |p| {
                if p == expected_owner {
                    entered.store(true, Ordering::Release);
                    while !release.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                }
            })));
        }

        let (res_a, res_b) = std::thread::scope(|s| {
            let ha = s.spawn(|| inspect_sqlite_native_so_at(&p_a, Some(&st_a), false, non_racy));
            while !owner_entered.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let hb = s.spawn(|| inspect_sqlite_native_so_at(&p_b, Some(&st_b), false, non_racy));
            while sqlite_so_content_flight_wait_count(&p_b) == 0 {
                std::thread::yield_now();
            }
            release_owner.store(true, Ordering::Release);
            (ha.join().unwrap(), hb.join().unwrap())
        });
        set_sqlite_content_flight_hook(None);

        let got_a = res_a.expect("owner parse");
        let got_b = res_b.expect("waiter witness hit");
        assert_eq!(got_a.static_ver.as_deref(), Some("3.88.1"));
        assert_eq!(got_b.static_ver, got_a.static_ver);
        assert_eq!(got_b.needed, got_a.needed);
        assert_eq!(got_b.stat, st_b);
        assert_eq!(sqlite_so_content_flight_wait_count(&p_b), 1);
        assert_eq!(sqlite_so_elf_parse_count(&p_a), 1);
        assert_eq!(
            sqlite_so_elf_parse_count(&p_b),
            0,
            "concurrent identical inode must share ELF parse via singleflight + exact witness"
        );
        assert_eq!(sqlite_so_witness_hit_count(&p_b), 1);

        // 2) Concurrent DIFFERING same-size, same-head binaries MUST NEVER share!
        //    Use a fresh `needed_lib` so head hash is distinct from (1) and no witness
        //    exists yet when owner + 3 tampered siblings all overlap on the exact same
        //    `(file_len, SHA-256(head))` singleflight slot.
        let (bytes_base, _, _, _) = build_synth(b"3.87.1", "libm.so.6");
        let p_owner = tmp.path().join("diff_owner.so");
        let p_vt = tmp.path().join("diff_ver_tamper.so");
        let p_ct = tmp.path().join("diff_const_tamper.so");
        let p_dt = tmp.path().join("diff_dyn_tamper.so");
        std::fs::write(&p_owner, &bytes_base).unwrap();

        let mut b_vt = bytes_base.clone();
        b_vt[ver_off + 5] = b'9'; // "3.87.1" -> "3.87.9"
        std::fs::write(&p_vt, &b_vt).unwrap();

        let mut b_ct = bytes_base.clone();
        b_ct[const_off] = b'Z'; // corrupt "SQLITE_LOADED_VERSION"
        std::fs::write(&p_ct, &b_ct).unwrap();

        let mut b_dt = bytes_base.clone();
        b_dt[dyn_off] = 0; // wipe DT_NEEDED -> DT_NULL
        std::fs::write(&p_dt, &b_dt).unwrap();

        // Confirm all 4 share identical file_len and identical [0..8192) head!
        assert_eq!(bytes_base[..8192], b_vt[..8192]);
        assert_eq!(bytes_base[..8192], b_ct[..8192]);
        assert_eq!(bytes_base[..8192], b_dt[..8192]);

        let st_o = stat_fingerprint(&p_owner).unwrap();
        let st_vt = stat_fingerprint(&p_vt).unwrap();
        let st_ct = stat_fingerprint(&p_ct).unwrap();
        let st_dt = stat_fingerprint(&p_dt).unwrap();
        let nr2 = st_o
            .ctime_sec
            .max(st_vt.ctime_sec)
            .max(st_ct.ctime_sec)
            .max(st_dt.ctime_sec)
            + 10;

        let entered2 = Arc::new(AtomicBool::new(false));
        let release2 = Arc::new(AtomicBool::new(false));
        {
            let e = Arc::clone(&entered2);
            let r = Arc::clone(&release2);
            let own = p_owner.clone();
            set_sqlite_content_flight_hook(Some(Box::new(move |p| {
                if p == own {
                    e.store(true, Ordering::Release);
                    while !r.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                }
            })));
        }

        let (ro, rvt, rct, rdt) = std::thread::scope(|s| {
            let ho = s.spawn(|| inspect_sqlite_native_so_at(&p_owner, Some(&st_o), false, nr2));
            while !entered2.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let hvt = s.spawn(|| inspect_sqlite_native_so_at(&p_vt, Some(&st_vt), false, nr2));
            let hct = s.spawn(|| inspect_sqlite_native_so_at(&p_ct, Some(&st_ct), false, nr2));
            let hdt = s.spawn(|| inspect_sqlite_native_so_at(&p_dt, Some(&st_dt), false, nr2));
            while sqlite_so_content_flight_wait_count(&p_vt) == 0
                || sqlite_so_content_flight_wait_count(&p_ct) == 0
                || sqlite_so_content_flight_wait_count(&p_dt) == 0
            {
                std::thread::yield_now();
            }
            release2.store(true, Ordering::Release);
            (
                ho.join().unwrap(),
                hvt.join().unwrap(),
                hct.join().unwrap(),
                hdt.join().unwrap(),
            )
        });
        set_sqlite_content_flight_hook(None);

        let go = ro.expect("owner ok");
        assert_eq!(go.static_ver.as_deref(), Some("3.87.1"));
        assert_eq!(go.needed, vec!["libm.so.6"]);

        let gvt = rvt.expect("version-tampered binary must decode its own version");
        assert_eq!(gvt.static_ver.as_deref(), Some("3.87.9"));
        assert_eq!(sqlite_so_witness_hit_count(&p_vt), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_vt), 1);

        assert_eq!(
            rct.err(),
            Some("sqlite_static_ver_decode"),
            "const-tampered binary must fail closed"
        );
        assert_eq!(sqlite_so_witness_hit_count(&p_ct), 0);

        let gdt = rdt.expect("PT_DYNAMIC-tampered binary must parse its own DT_NEEDED");
        assert!(gdt.needed.is_empty());
        assert_eq!(sqlite_so_witness_hit_count(&p_dt), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_dt), 1);

        // 3) Concurrent `need_blake3 = true` cross-inode dedup on distinct identical inodes
        //    + differing same-size binary never colliding.
        let (bytes_b3, _, _, _) = build_synth(b"3.86.1", "libz.so.1");
        let p_b3a = tmp.path().join("b3_conc_a.so");
        let p_b3b = tmp.path().join("b3_conc_b.so");
        let p_b3d = tmp.path().join("b3_conc_diff.so");
        std::fs::write(&p_b3a, &bytes_b3).unwrap();
        std::fs::write(&p_b3b, &bytes_b3).unwrap();
        let mut bytes_b3d = bytes_b3.clone();
        bytes_b3d[ver_off + 5] = b'5';
        std::fs::write(&p_b3d, &bytes_b3d).unwrap();
        let st_b3a = stat_fingerprint(&p_b3a).unwrap();
        let st_b3b = stat_fingerprint(&p_b3b).unwrap();
        let st_b3d = stat_fingerprint(&p_b3d).unwrap();
        let nr3 = st_b3a.ctime_sec.max(st_b3b.ctime_sec).max(st_b3d.ctime_sec) + 10;

        let barrier = std::sync::Barrier::new(3);
        let (rb3a, rb3b, rb3d) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                barrier.wait();
                inspect_sqlite_native_so_at(&p_b3a, Some(&st_b3a), true, nr3).unwrap()
            });
            let h2 = s.spawn(|| {
                barrier.wait();
                inspect_sqlite_native_so_at(&p_b3b, Some(&st_b3b), true, nr3).unwrap()
            });
            let h3 = s.spawn(|| {
                barrier.wait();
                inspect_sqlite_native_so_at(&p_b3d, Some(&st_b3d), true, nr3).unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap())
        });
        assert_eq!(rb3a.static_ver.as_deref(), Some("3.86.1"));
        assert_eq!(rb3b.static_ver.as_deref(), Some("3.86.1"));
        assert_eq!(rb3d.static_ver.as_deref(), Some("3.86.5"));
        assert_eq!(
            sqlite_so_elf_parse_count(&p_b3a) + sqlite_so_elf_parse_count(&p_b3b),
            1,
            "identical concurrent need_blake3 inodes must parse ELF exactly once"
        );
        assert_eq!(
            sqlite_so_blake3_reuse_count(&p_b3a) + sqlite_so_blake3_reuse_count(&p_b3b),
            1
        );
        assert_eq!(sqlite_so_elf_parse_count(&p_b3d), 1);
        assert_eq!(sqlite_so_blake3_reuse_count(&p_b3d), 0);
    }

    #[test]
    fn rails_xdg_cache_dirs_parent_status_tracks_creation_and_sibling_derivation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);

        // Initially neither `<xdg>/vci` nor `<repo>/.git/vci` exists.
        let (all1, existing1, parent_exists1) = rails_xdg_cache_dirs_with_parent_status_for(
            &proj,
            &proj,
            &repo,
            true,
            &env,
            "rails-light-v3",
        );
        assert_eq!(all1.len(), 2);
        assert!(existing1.is_empty());
        assert_eq!(parent_exists1, vec![false, false]);

        let (sib_all1, sib_ex1) = sibling_rails_cache_dirs_with_existing(
            Some(&all1),
            Some(&parent_exists1),
            &proj,
            &proj,
            &env,
            RAILS_BASE_RUBY_CACHE_BUCKET,
        );
        assert_eq!(sib_all1.len(), 2);
        assert!(sib_ex1.is_empty());

        // Creating `<xdg>/vci/rails-base-ruby-v1` (even within the same fs tick)
        // must immediately invalidate `RailsExternalCacheRoots::still_valid()`.
        let base_bucket = xdg.join("vci").join(RAILS_BASE_RUBY_CACHE_BUCKET);
        std::fs::create_dir_all(&base_bucket).unwrap();

        let (all2, existing2, parent_exists2) = rails_xdg_cache_dirs_with_parent_status_for(
            &proj,
            &proj,
            &repo,
            true,
            &env,
            "rails-light-v3",
        );
        assert!(existing2.is_empty());
        assert_eq!(parent_exists2, vec![true, false]);

        let (_sib_all2, sib_ex2) = sibling_rails_cache_dirs_with_existing(
            Some(&all2),
            Some(&parent_exists2),
            &proj,
            &proj,
            &env,
            RAILS_BASE_RUBY_CACHE_BUCKET,
        );
        assert_eq!(sib_ex2, vec![base_bucket]);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn read_probe_file_and_ld_so_cache_concurrent_singleflight() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("vci_probe_conc.rb");
        std::fs::write(&probe, b"VERSION = \"9.9.9\"\nputs :ok\n").unwrap();

        let barrier = std::sync::Barrier::new(4);
        let results: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        read_probe_file_cached_with_version(&probe).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for (bytes, ver) in &results {
            assert_eq!(ver.as_deref(), Some("9.9.9"));
            assert_eq!(bytes.as_slice(), b"VERSION = \"9.9.9\"\nputs :ok\n");
        }

        // On a non-racy file (the shipped `ruby/vci_probe.rb`), concurrent threads
        // share the exact same `Arc<Vec<u8>>` via singleflight.
        let repo_probe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ruby/vci_probe.rb");
        if repo_probe.is_file() {
            let b_real = std::sync::Barrier::new(4);
            let real_res: Vec<_> = std::thread::scope(|s| {
                (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            b_real.wait();
                            read_probe_file_cached_with_version(&repo_probe).unwrap()
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect()
            });
            for (bytes, ver) in &real_res[1..] {
                assert_eq!(ver, &real_res[0].1);
                assert!(std::sync::Arc::ptr_eq(bytes, &real_res[0].0));
            }
        }

        // Verify `LdSoCache::load_with_stat` concurrent singleflight returns shared Arc.
        if let Some(st) = stat_fingerprint(Path::new("/etc/ld.so.cache")) {
            let b2 = std::sync::Barrier::new(4);
            let ld_res: Vec<_> = std::thread::scope(|s| {
                (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            b2.wait();
                            native_ruby_elf::LdSoCache::load_with_stat(&st).unwrap()
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect()
            });
            for c in &ld_res[1..] {
                assert!(std::sync::Arc::ptr_eq(c, &ld_res[0]));
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn coalesced_elf_parsing_parity_on_system_dsos_and_ruby_edges() {
        use native_ruby_elf::{DynsymMode, Elf64File};

        // 1) `bin/ruby` Edge reuse (`open_with_edges` after `resolve_ruby_native_executable`)
        //    must match a fresh `Elf64File::open` on every parsed dynamic field.
        if let Some(ruby_bin) = resolve_ruby_native_executable(OsStr::new("ruby"), &None) {
            let ruby_path = Path::new(&ruby_bin.canonical_path);
            let edges_hit = lookup_ruby_native_exec_edges(&ruby_bin.canonical_path, &ruby_bin.stat);
            assert!(
                edges_hit.is_some(),
                "resolve_ruby_native_executable must populate RubyElfFileEdges"
            );
            let via_edges =
                Elf64File::open_with_edges(ruby_path, &ruby_bin.stat, DynsymMode::None, true)
                    .expect("open_with_edges");
            let via_fresh = Elf64File::open(ruby_path, DynsymMode::None).expect("open fresh");
            assert_eq!(via_edges.interp, via_fresh.interp);
            assert_eq!(via_edges.soname, via_fresh.soname);
            assert_eq!(via_edges.needed, via_fresh.needed);
            assert_eq!(via_edges.rpaths, via_fresh.rpaths);
            assert_eq!(via_edges.runpaths, via_fresh.runpaths);

            // 2) `libruby.so` coalesced `open_lookup_with_4_syms` must match
            //    `DynsymMode::Full` + `find_dynsyms_4` bit-for-bit on symbols and DT_*.
            if let Some(lr_soname) = via_fresh
                .needed
                .iter()
                .find(|s| s.starts_with("libruby.so") || s.starts_with("libruby-"))
                && let Some(ld_st) = stat_fingerprint(Path::new("/etc/ld.so.cache"))
                && let Some(ld) = native_ruby_elf::LdSoCache::load_with_stat(&ld_st)
            {
                let mut cc = native_ruby_elf::CanonCache::new();
                let rpaths: Vec<&str> = via_fresh.rpaths.iter().map(String::as_str).collect();
                let runpaths: Vec<&str> = via_fresh.runpaths.iter().map(String::as_str).collect();
                if let Some(lr_path) = native_ruby_elf::resolve_soname_cached(
                    lr_soname,
                    ruby_path.parent().unwrap(),
                    &rpaths,
                    &runpaths,
                    &ld,
                    &mut cc,
                ) {
                    const TARGETS: [&str; 4] = [
                        "ruby_version",
                        "ruby_patchlevel",
                        "ruby_engine",
                        "ruby_platform",
                    ];
                    let (coal_elf, coal_syms) =
                        Elf64File::open_lookup_with_4_syms(&lr_path, false, TARGETS)
                            .expect("open_lookup_with_4_syms");
                    let full_elf = Elf64File::open_with_interp(&lr_path, DynsymMode::Full, false)
                        .expect("full libruby");
                    let full_syms = full_elf.find_dynsyms_4(TARGETS);
                    assert_eq!(coal_elf.soname, full_elf.soname);
                    assert_eq!(coal_elf.needed, full_elf.needed);
                    assert_eq!(coal_elf.rpaths, full_elf.rpaths);
                    assert_eq!(coal_elf.runpaths, full_elf.runpaths);
                    for (c, f) in coal_syms.iter().zip(full_syms.iter()) {
                        let (cs, fs) = (c.as_ref().unwrap(), f.as_ref().unwrap());
                        assert_eq!(cs.st_value, fs.st_value);
                        assert_eq!(cs.st_size, fs.st_size);
                        assert_eq!(cs.st_info, fs.st_info);
                    }
                    let coal_vals = coal_elf
                        .read_ruby_version_symbols(
                            coal_syms[0].unwrap().st_value,
                            coal_syms[1].unwrap().st_value,
                            coal_syms[2].unwrap().st_value,
                            coal_syms[3].unwrap().st_value,
                        )
                        .expect("coal ruby_version_symbols");
                    let full_vals = full_elf
                        .read_ruby_version_symbols(
                            full_syms[0].unwrap().st_value,
                            full_syms[1].unwrap().st_value,
                            full_syms[2].unwrap().st_value,
                            full_syms[3].unwrap().st_value,
                        )
                        .expect("full ruby_version_symbols");
                    assert_eq!(coal_vals, full_vals);
                }
            }
        }

        // 3) System DSOs across all adaptive head tiers (tiny <=16 KiB, medium <=256 KiB,
        //    lookup <=512 KiB, large >256 KiB) must match `DynsymMode::Full`.
        let mut tested = 0usize;
        for cand in [
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
            "/usr/lib/x86_64-linux-gnu/libdl.so.2",
            "/usr/lib/x86_64-linux-gnu/libpthread.so.0",
            "/usr/lib/x86_64-linux-gnu/libyaml-0.so.2",
        ] {
            let Ok(canon) = std::fs::canonicalize(cand) else {
                continue;
            };
            let full = Elf64File::open_with_interp(&canon, DynsymMode::Full, false).unwrap();
            let none = Elf64File::open_with_interp(&canon, DynsymMode::None, false).unwrap();
            assert_eq!(none.soname, full.soname, "{canon:?}");
            assert_eq!(none.needed, full.needed, "{canon:?}");
            assert_eq!(none.rpaths, full.rpaths, "{canon:?}");
            assert_eq!(none.runpaths, full.runpaths, "{canon:?}");
            if cand.contains("libyaml") {
                let lookup =
                    Elf64File::open_with_interp(&canon, DynsymMode::Lookup, false).unwrap();
                let s_l = lookup.find_dynsym("yaml_get_version_string").unwrap();
                let v_l = lookup.find_dynsym("yaml_get_version");
                let s_f = full.find_dynsym("yaml_get_version_string").unwrap();
                let v_f = full.find_dynsym("yaml_get_version");
                assert_eq!(
                    lookup.read_x86_64_yaml_versions(s_l.st_value, v_l.map(|s| s.st_value)),
                    full.read_x86_64_yaml_versions(s_f.st_value, v_f.map(|s| s.st_value)),
                    "retained 12 KiB head must match Full libyaml version decode"
                );
            }
            tested += 1;
        }
        assert!(tested > 0, "expected at least one Linux system DSO");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn cross_project_system_dso_singleflight_and_seed_sharing() {
        let Some(src) = [
            "/usr/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
        ]
        .into_iter()
        .find_map(|p| std::fs::canonicalize(p).ok()) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let copy_a = tmp.path().join("shared_sys_dso_a.so");
        let copy_b = tmp.path().join("shared_sys_dso_b.so");
        std::fs::copy(&src, &copy_a).unwrap();
        std::fs::copy(&src, &copy_b).unwrap();
        let st_a = stat_fingerprint(&copy_a).unwrap();
        let st_b = stat_fingerprint(&copy_b).unwrap();
        let future_now = st_a.ctime_sec.max(st_b.ctime_sec) + 10;

        // 1) Concurrent 4-thread singleflight lookup parses `copy_a` exactly once.
        let barrier = std::sync::Barrier::new(4);
        let res: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        native_ruby_elf::sys_elf_meta_lookup_or_parse(
                            &copy_a,
                            Some(&st_a),
                            true,
                            future_now,
                        )
                        .expect("singleflight lookup")
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for item in &res[1..] {
            assert_eq!(item, &res[0]);
        }
        assert_eq!(
            native_ruby_elf::sys_elf_meta_parse_count(&copy_a),
            1,
            "concurrent threads must share singleflight system-DSO parse"
        );

        // 2) Seeding `copy_b` (as `probe_base_ruby` does for libruby/psych/libyaml)
        //    serves subsequent lookups with 0 parses, while mutating `copy_b`
        //    invalidates fail-closed.
        let seed_meta = res[0].1.clone();
        native_ruby_elf::sys_elf_meta_seed(&copy_b, &st_b, &seed_meta, future_now);
        let got_seeded =
            native_ruby_elf::sys_elf_meta_lookup_or_parse(&copy_b, Some(&st_b), true, future_now)
                .expect("seeded lookup");
        assert_eq!(got_seeded.1, seed_meta);
        assert_eq!(
            native_ruby_elf::sys_elf_meta_parse_count(&copy_b),
            0,
            "seeded system DSO must hit cache without re-parsing"
        );
    }

    #[test]
    fn shared_optional_file_negative_cache_shares_and_invalidates_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();

        let bundle_cfg = home.join(".bundle").join("config");
        let gemrc = home.join(".gemrc");
        let mise_cfg = home.join(".mise").join("config.toml");

        // 1) Initial lookup on absent paths returns None and shares `home` lstat in memo.
        let mut memo = HashMap::new();
        assert_eq!(
            read_shared_optional_file_cached(&bundle_cfg, &mut memo).unwrap(),
            None
        );
        assert_eq!(
            read_shared_optional_file_cached(&gemrc, &mut memo).unwrap(),
            None
        );
        assert_eq!(
            read_shared_optional_file_cached(&mise_cfg, &mut memo).unwrap(),
            None
        );
        assert!(memo.contains_key(&home));

        // 2) Creating a file (even within the same second!) must immediately
        //    invalidate the negative cache fail-closed.
        std::fs::write(&gemrc, b"gem: --no-document\n").unwrap();
        let mut memo2 = HashMap::new();
        let got_gemrc = read_shared_optional_file_cached(&gemrc, &mut memo2)
            .unwrap()
            .expect("newly created .gemrc must be observed immediately");
        assert_eq!(got_gemrc.as_slice(), b"gem: --no-document\n");

        // 3) Creating a previously-absent intermediate directory + file
        //    (`.mise/config.toml` and `.bundle/config`) must invalidate immediately.
        std::fs::create_dir_all(mise_cfg.parent().unwrap()).unwrap();
        std::fs::write(&mise_cfg, b"[tools]\nruby = \"3.4.9\"\n").unwrap();
        let got_mise = read_shared_optional_file_cached(&mise_cfg, &mut HashMap::new())
            .unwrap()
            .expect("newly created .mise/config.toml must be observed immediately");
        assert_eq!(got_mise.as_slice(), b"[tools]\nruby = \"3.4.9\"\n");

        std::fs::create_dir_all(bundle_cfg.parent().unwrap()).unwrap();
        std::fs::write(&bundle_cfg, b"---\nBUNDLE_PATH: \"vendor/bundle\"\n").unwrap();
        let got_bundle = read_shared_optional_file_cached(&bundle_cfg, &mut HashMap::new())
            .unwrap()
            .expect("newly created .bundle/config must be observed immediately");
        assert_eq!(
            got_bundle.as_slice(),
            b"---\nBUNDLE_PATH: \"vendor/bundle\"\n"
        );

        // 4) Updating and deleting a file must invalidate positive cache fail-closed.
        std::fs::write(&gemrc, b"gem: --document\n").unwrap();
        let updated_gemrc = read_shared_optional_file_cached(&gemrc, &mut HashMap::new())
            .unwrap()
            .expect("updated .gemrc");
        assert_eq!(updated_gemrc.as_slice(), b"gem: --document\n");

        std::fs::remove_file(&gemrc).unwrap();
        assert_eq!(
            read_shared_optional_file_cached(&gemrc, &mut HashMap::new()).unwrap(),
            None
        );

        // 5) Symlinked intermediate directory MUST NOT be falsely negative-cached
        //    when a target file is later created inside the symlink destination.
        #[cfg(unix)]
        {
            let ext_dir = tmp.path().join("ext_bundle");
            std::fs::create_dir_all(&ext_dir).unwrap();
            let sym_home = tmp.path().join("sym_home");
            std::fs::create_dir_all(&sym_home).unwrap();
            std::os::unix::fs::symlink(&ext_dir, sym_home.join(".bundle")).unwrap();
            let sym_cfg = sym_home.join(".bundle").join("config");
            assert_eq!(
                read_shared_optional_file_cached(&sym_cfg, &mut HashMap::new()).unwrap(),
                None
            );
            std::fs::write(ext_dir.join("config"), b"---\nBUNDLE_FROZEN: \"true\"\n").unwrap();
            let got_sym = read_shared_optional_file_cached(&sym_cfg, &mut HashMap::new())
                .unwrap()
                .expect("file created via symlinked intermediate dir must never be missed");
            assert_eq!(got_sym.as_slice(), b"---\nBUNDLE_FROZEN: \"true\"\n");
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite3_dso_xdg_cache_and_relocatable_elf_witness_fail_closed() {
        use native_ruby_elf::{
            inspect_sqlite_native_so_at_with_xdg, sqlite_so_elf_parse_count,
            sqlite_so_witness_hit_count, sqlite_so_xdg_hit_count,
        };

        // Synthetic sqlite3_native.so with unique length (0x6400) so no prior
        // test witness shares `(file_len, head_blake3)`.
        let build_so = |ver_bytes: &[u8], needed_lib: &str| -> (Vec<u8>, usize, usize) {
            let total_len = 0x6400usize;
            let mut img = vec![0u8; total_len];
            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&62u16.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[32..40].copy_from_slice(&64u64.to_le_bytes());
            img[54..56].copy_from_slice(&56u16.to_le_bytes());
            img[56..58].copy_from_slice(&2u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());

            let p0 = 64;
            img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
            img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
            img[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
            img[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

            let dyn_off = 0x3000usize;
            let p1 = 64 + 56;
            img[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
            img[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            img[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            img[p1 + 32..p1 + 40].copy_from_slice(&0x100u64.to_le_bytes());

            let gh_off = 0x200usize;
            let sym_off = 0x240usize;
            let str_off = 0x280usize;

            let mut dynstr = vec![0u8];
            let init_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(b"Init_sqlite3_native\0");
            let needed_name_off = dynstr.len() as u32;
            dynstr.extend_from_slice(needed_lib.as_bytes());
            dynstr.push(0);
            img[str_off..str_off + dynstr.len()].copy_from_slice(&dynstr);

            let mut h: u32 = 5381;
            for &b in b"Init_sqlite3_native" {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            img[gh_off..gh_off + 4].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 4..gh_off + 8].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 8..gh_off + 12].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 12..gh_off + 16].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 16..gh_off + 24].copy_from_slice(&u64::MAX.to_le_bytes());
            img[gh_off + 24..gh_off + 28].copy_from_slice(&1u32.to_le_bytes());
            img[gh_off + 28..gh_off + 32].copy_from_slice(&(h | 1).to_le_bytes());

            let init_vaddr = 0x4000usize;
            let s1 = sym_off + 24;
            img[s1..s1 + 4].copy_from_slice(&init_name_off.to_le_bytes());
            img[s1 + 4] = (1 << 4) | 2;
            img[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes());
            img[s1 + 8..s1 + 16].copy_from_slice(&(init_vaddr as u64).to_le_bytes());
            img[s1 + 16..s1 + 24].copy_from_slice(&64u64.to_le_bytes());

            let entries: [(u64, u64); 7] = [
                (1, u64::from(needed_name_off)),
                (5, str_off as u64),
                (10, dynstr.len() as u64),
                (6, sym_off as u64),
                (11, 24),
                (0x6ffffef5, gh_off as u64),
                (0, 0),
            ];
            for (idx, (tag, val)) in entries.iter().enumerate() {
                let o = dyn_off + idx * 16;
                img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
                img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
            }

            let const_vaddr = 0x5000usize;
            let ver_vaddr = 0x5040usize;
            let libver_vaddr = 0x4800usize;
            let const_bytes = b"SQLITE_LOADED_VERSION\0";
            img[const_vaddr..const_vaddr + const_bytes.len()].copy_from_slice(const_bytes);
            img[ver_vaddr..ver_vaddr + ver_bytes.len()].copy_from_slice(ver_bytes);
            img[ver_vaddr + ver_bytes.len()] = 0;

            // `sqlite3_libversion` at `libver_vaddr`: `lea rax, [rip + disp]; ret`
            let ver_disp = (ver_vaddr as i64 - (libver_vaddr as i64 + 7)) as i32;
            img[libver_vaddr..libver_vaddr + 3].copy_from_slice(&[0x48, 0x8d, 0x05]);
            img[libver_vaddr + 3..libver_vaddr + 7].copy_from_slice(&ver_disp.to_le_bytes());
            img[libver_vaddr + 7] = 0xc3;

            let call_rel = (libver_vaddr as i64 - (init_vaddr as i64 + 5)) as i32;
            img[init_vaddr] = 0xe8;
            img[init_vaddr + 1..init_vaddr + 5].copy_from_slice(&call_rel.to_le_bytes());
            img[init_vaddr + 5..init_vaddr + 8].copy_from_slice(b"\x48\x89\xc7");
            img[init_vaddr + 8] = 0xe8;
            img[init_vaddr + 13..init_vaddr + 16].copy_from_slice(b"\x48\x89\xc2");
            let disp_const = (const_vaddr as i64 - (init_vaddr as i64 + 23)) as i32;
            img[init_vaddr + 16..init_vaddr + 19].copy_from_slice(&[0x48, 0x8d, 0x35]);
            img[init_vaddr + 19..init_vaddr + 23].copy_from_slice(&disp_const.to_le_bytes());

            (img, ver_vaddr, dyn_off)
        };

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let clone_a = root.join("clone_a");
        let clone_b = root.join("clone_b");
        let xdg_dir = root.join("xdg_sqlite_dso");
        std::fs::create_dir_all(&clone_a).unwrap();
        std::fs::create_dir_all(&clone_b).unwrap();
        std::fs::create_dir_all(&xdg_dir).unwrap();

        let (bytes, ver_off, dyn_off) = build_so(b"3.53.2", "libc.so.6");
        let so_a = clone_a.join("sqlite3_native.so");
        let so_b = clone_b.join("sqlite3_native.so");
        std::fs::write(&so_a, &bytes).unwrap();
        std::fs::write(&so_b, &bytes).unwrap();
        let st_a = stat_fingerprint(so_a.as_std_path()).unwrap();
        let st_b = stat_fingerprint(so_b.as_std_path()).unwrap();
        assert_ne!(st_a.ino, st_b.ino);

        // 1) Parse inode A on cold XDG -> produces `SqliteTrackedWitness` and `!from_xdg_cache`.
        let non_racy = st_a.ctime_sec.max(st_b.ctime_sec) + 10;
        let parsed = inspect_sqlite_native_so_at_with_xdg(
            so_a.as_std_path(),
            Some(&st_a),
            false,
            non_racy,
            &[],
        )
        .expect("parse sqlite3_native.so");
        assert!(!parsed.from_xdg_cache);
        assert_eq!(parsed.static_ver.as_deref(), Some("3.53.2"));
        let witness = parsed.witness.clone().expect("witness eligible");
        assert_eq!(witness.file_len, bytes.len() as u64);
        assert!(!witness.extra_slices.is_empty());

        // 2) `RelocatableTrackedFile` stores `elf_witness` with `blake3 == None` (0 full-file read)
        //    and verifies cross-clone on clone_b fail-closed!
        let mut witnesses = BTreeMap::new();
        witnesses.insert(so_a.to_string(), witness.clone());
        let mut pre_stats = BTreeMap::new();
        pre_stats.insert(so_a.to_string(), st_a.clone());
        let roots_a = RelocatableRoots::new(&clone_a, &clone_a);
        let items = [(so_a.as_std_path(), false, None)];
        let tracked = collect_relocatable_tracked_files_blake3_with_roots_hint_and_witnesses(
            &items,
            &roots_a,
            non_racy,
            Some(&pre_stats),
            Some(&witnesses),
            true,
        )
        .expect("collect witnessed tracked file");
        assert_eq!(tracked.len(), 1);
        assert!(
            tracked[0].blake3.is_none(),
            "must skip full-file BLAKE3 read"
        );
        assert!(tracked[0].sha256.is_none());
        assert!(tracked[0].elf_witness.is_some());

        let refs: Vec<(&RelocatableTrackedFile, bool)> = vec![(&tracked[0], false)];
        assert_eq!(
            verify_relocatable_tracked_files_parallel(&refs, &clone_b, &clone_b, non_racy, &[]),
            Some(true),
            "byte-identical cross-clone copy must verify via exact ELF witness"
        );

        // Single-byte tamper in head[0..8192) -> fail closed!
        let mut bad_head = bytes.clone();
        bad_head[0x100] ^= 0xff;
        std::fs::write(&so_b, &bad_head).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(&refs, &clone_b, &clone_b, non_racy, &[]),
            None,
            "1-byte head tamper must fail closed"
        );

        // Single-byte tamper in extra_slices (version string) -> fail closed!
        let mut bad_ver = bytes.clone();
        bad_ver[ver_off + 5] = b'9';
        std::fs::write(&so_b, &bad_ver).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(&refs, &clone_b, &clone_b, non_racy, &[]),
            None,
            "1-byte static version tamper must fail closed"
        );

        // Single-byte tamper in PT_DYNAMIC -> fail closed!
        let mut bad_dyn = bytes.clone();
        bad_dyn[dyn_off] = 0;
        std::fs::write(&so_b, &bad_dyn).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(&refs, &clone_b, &clone_b, non_racy, &[]),
            None,
            "1-byte PT_DYNAMIC tamper must fail closed"
        );

        // Size change -> fail closed!
        let mut bad_sz = bytes.clone();
        bad_sz.push(0);
        std::fs::write(&so_b, &bad_sz).unwrap();
        assert_eq!(
            verify_relocatable_tracked_files_parallel(&refs, &clone_b, &clone_b, non_racy, &[]),
            None,
            "size change must fail closed"
        );

        // 3) Stat-validated XDG `rails-sqlite3-dso-v1` cache roundtrip + fail-closed invalidation
        //    + cross-inode witness seeding on a fresh binary size (0x6600) never parsed in-process.
        let mut bytes_c = bytes.clone();
        bytes_c.resize(0x6600, 0);
        // Update PT_LOAD p_filesz/p_memsz to 0x6600 so it's a valid distinct ELF size.
        bytes_c[64 + 32..64 + 40].copy_from_slice(&(0x6600u64).to_le_bytes());
        bytes_c[64 + 40..64 + 48].copy_from_slice(&(0x6600u64).to_le_bytes());
        let so_c = root.join("sqlite3_xdg_c.so");
        let so_d = root.join("sqlite3_xdg_d.so");
        std::fs::write(&so_c, &bytes_c).unwrap();
        std::fs::write(&so_d, &bytes_c).unwrap();
        let st_c = stat_fingerprint(so_c.as_std_path()).unwrap();
        let st_d = stat_fingerprint(so_d.as_std_path()).unwrap();
        assert_ne!(st_c.ino, st_d.ino);

        let mut witness_c = witness;
        witness_c.file_len = 0x6600;
        witness_c.head_blake3 = vci_core::blake3_hex(&bytes_c[..witness_c.head_len]);
        let meta_c = InspectedSqliteMeta {
            interp: parsed.interp.clone(),
            soname: parsed.soname.clone(),
            needed: parsed.needed.clone(),
            rpaths: parsed.rpaths.clone(),
            runpaths: parsed.runpaths.clone(),
            static_ver: parsed.static_ver.clone(),
            libsqlite_soname: parsed.libsqlite_soname.clone(),
        };
        let dirs = vec![xdg_dir.clone()];
        let cache_key = sqlite3_dso_cache_key(so_c.as_str(), &st_c);
        let entry = SqliteDsoCacheEntry {
            written_at_sec: st_c.ctime_sec + 5,
            canonical_path: so_c.to_string(),
            stat: st_c.clone(),
            meta: meta_c,
            witness: Some(witness_c),
            blake3: None,
            dep_metas: Vec::new(),
        };
        write_checked_cache(&dirs, &cache_key, &entry);

        let nr_c = st_c.ctime_sec.max(st_d.ctime_sec) + 20;
        // Direct stat-invalidation checks:
        assert!(read_sqlite3_dso_cache(&dirs, so_c.as_std_path(), &st_c, false, nr_c).is_some());
        assert!(
            read_sqlite3_dso_cache(&dirs, so_c.as_std_path(), &st_c, true, nr_c).is_none(),
            "need_blake3=true must miss when cached entry has blake3=None"
        );
        assert!(
            read_sqlite3_dso_cache(&dirs, so_c.as_std_path(), &st_c, false, st_c.ctime_sec)
                .is_none(),
            "racy now_sec must fail closed"
        );
        let mut mutated = st_c.clone();
        mutated.mtime_nsec = mutated.mtime_nsec.wrapping_add(1);
        assert!(
            read_sqlite3_dso_cache(&dirs, so_c.as_std_path(), &mutated, false, nr_c).is_none(),
            "mtime_nsec change must fail closed"
        );
        let mut mutated_sz = st_c.clone();
        mutated_sz.size += 1;
        assert!(
            read_sqlite3_dso_cache(&dirs, so_c.as_std_path(), &mutated_sz, false, nr_c).is_none(),
            "size change must fail closed"
        );

        // XDG hit on inode C parses ZERO ELFs and seeds cross-inode witness for inode D!
        let got_c = inspect_sqlite_native_so_at_with_xdg(
            so_c.as_std_path(),
            Some(&st_c),
            false,
            nr_c,
            &dirs,
        )
        .expect("XDG hit inode C");
        assert!(got_c.from_xdg_cache);
        assert_eq!(got_c.static_ver.as_deref(), Some("3.53.2"));
        assert_eq!(sqlite_so_xdg_hit_count(so_c.as_std_path()), 1);
        assert_eq!(sqlite_so_elf_parse_count(so_c.as_std_path()), 0);

        let got_d =
            inspect_sqlite_native_so_at_with_xdg(so_d.as_std_path(), Some(&st_d), false, nr_c, &[])
                .expect("cross-inode witness hit inode D seeded by XDG");
        assert!(!got_d.from_xdg_cache);
        assert_eq!(got_d.static_ver.as_deref(), Some("3.53.2"));
        assert_eq!(sqlite_so_witness_hit_count(so_d.as_std_path()), 1);
        assert_eq!(sqlite_so_elf_parse_count(so_d.as_std_path()), 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn libruby_split_dynsym_dynstr_window_and_glibc_stub_dso_head_cap_parity() {
        use native_ruby_elf::{DynsymMode, Elf64, Elf64File, elf_head_cap};

        // 1) Verify glibc 2.34+ stub DSO head cap (`<= 4 KiB`) and medium DSO cap (`4 KiB`).
        assert_eq!(elf_head_cap(14_408, DynsymMode::None), 3_072);
        assert_eq!(elf_head_cap(2_048, DynsymMode::None), 2_048);
        assert_eq!(elf_head_cap(91_000, DynsymMode::None), 4_096);
        assert_eq!(elf_head_cap(1_000_000, DynsymMode::None), 1_024);

        // 2) Verify real host glibc stub DSOs (if present) parse identically to full `Elf64::parse`.
        for stub in [
            "/usr/lib/x86_64-linux-gnu/libdl.so.2",
            "/usr/lib/x86_64-linux-gnu/libpthread.so.0",
        ] {
            let p = Path::new(stub);
            if p.is_file() {
                let raw = std::fs::read(p).unwrap();
                let full = Elf64::parse(&raw).expect("full Elf64 parse stub");
                let streamed =
                    Elf64File::open_with_interp(p, DynsymMode::None, false).expect("streamed stub");
                assert_eq!(streamed.soname.as_deref(), full.soname);
                let full_needed: Vec<&str> = full.needed;
                let stream_needed: Vec<&str> = streamed.needed.iter().map(String::as_str).collect();
                assert_eq!(stream_needed, full_needed);
            }
        }

        // 3) Synthetic sparse DT_GNU_HASH ELF64 (> 128 KiB) mimicking libruby.so.3.4.9:
        //    `.gnu.hash` in head (0x400..0x3800), `.dynsym` candidates across 0x5800..0xf000
        //    (<= 48 KiB span), `.dynstr` split across non-adjacent pages 0x18000 (pg 24) and
        //    0x1b000 (pg 27) with an unreferenced gap at pg 25..26 + DT_SONAME/DT_NEEDED.
        let total_len = 0x24000usize;
        let sh_off = 0x23000usize;
        let mut img = vec![0u8; total_len];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes());
        img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&2u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        let p0 = 64;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        img[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        img[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

        let dyn_off = 0x22000usize;
        let p1 = 64 + 56;
        img[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
        img[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[p1 + 32..p1 + 40].copy_from_slice(&0x100u64.to_le_bytes());

        let gh_off = 0x400usize;
        let sym_off = 0x4000usize;
        let str_off = 0x11000usize;
        let str_sz = 0xd000usize; // 0x11000..0x1e000

        // Place 4 target symbols across non-adjacent `.dynstr` pages (pg 24 and pg 27):
        let targets = [
            "ruby_version",
            "ruby_platform",
            "ruby_patchlevel",
            "ruby_engine",
        ];
        let sym_indices = [260usize, 700usize, 1050usize, 1800usize]; // offsets 0x5860..0xe8c0 (~36 KiB)
        let str_rel_offs = [0x7010usize, 0xa010usize, 0xa040usize, 0x7040usize]; // pg 24 & pg 27
        let soname_rel = 0xa080usize;
        let needed_rel = 0xa0b0usize;

        for (&rel, &name) in str_rel_offs.iter().zip(targets.iter()) {
            img[str_off + rel..str_off + rel + name.len()].copy_from_slice(name.as_bytes());
            img[str_off + rel + name.len()] = 0;
        }
        img[str_off + soname_rel..str_off + soname_rel + 12].copy_from_slice(b"libruby.so.3");
        img[str_off + needed_rel..str_off + needed_rel + 9].copy_from_slice(b"libc.so.6");

        let gnu_hash = |name: &str| -> u32 {
            let mut h: u32 = 5381;
            for &b in name.as_bytes() {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        };
        let nbuckets = 64usize;
        let symoffset = 1usize;
        let bloom_sz = 1usize;
        img[gh_off..gh_off + 4].copy_from_slice(&(nbuckets as u32).to_le_bytes());
        img[gh_off + 4..gh_off + 8].copy_from_slice(&(symoffset as u32).to_le_bytes());
        img[gh_off + 8..gh_off + 12].copy_from_slice(&(bloom_sz as u32).to_le_bytes());
        img[gh_off + 12..gh_off + 16].copy_from_slice(&1u32.to_le_bytes());
        img[gh_off + 16..gh_off + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        let buckets_off = gh_off + 24;
        let chains_off = buckets_off + nbuckets * 4;

        for (i, (&sym_idx, (&str_rel, &name))) in sym_indices
            .iter()
            .zip(str_rel_offs.iter().zip(targets.iter()))
            .enumerate()
        {
            let h = gnu_hash(name);
            let b = (h as usize) % nbuckets;
            img[buckets_off + b * 4..buckets_off + (b + 1) * 4]
                .copy_from_slice(&(sym_idx as u32).to_le_bytes());
            let c_off = chains_off + (sym_idx - symoffset) * 4;
            img[c_off..c_off + 4].copy_from_slice(&(h | 1).to_le_bytes());

            let s = sym_off + sym_idx * 24;
            img[s..s + 4].copy_from_slice(&(str_rel as u32).to_le_bytes());
            img[s + 4] = (1 << 4) | 1; // STB_GLOBAL | STT_OBJECT
            img[s + 6..s + 8].copy_from_slice(&1u16.to_le_bytes());
            img[s + 8..s + 16].copy_from_slice(&((0x1f000 + i * 0x100) as u64).to_le_bytes());
            img[s + 16..s + 24].copy_from_slice(&16u64.to_le_bytes());
        }

        let dyn_entries: [(u64, u64); 8] = [
            (14, soname_rel as u64), // DT_SONAME
            (1, needed_rel as u64),  // DT_NEEDED
            (5, str_off as u64),     // DT_STRTAB
            (10, str_sz as u64),     // DT_STRSZ
            (6, sym_off as u64),     // DT_SYMTAB
            (11, 24),                // DT_SYMENT
            (0x6ffffef5, gh_off as u64),
            (0, 0),
        ];
        for (idx, (tag, val)) in dyn_entries.iter().enumerate() {
            let o = dyn_off + idx * 16;
            img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }

        // Section headers at `sh_off`: [0]=null, [1]=SHT_DYNSYM (link=2), [2]=SHT_STRTAB
        let sh1 = sh_off + 64;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&11u32.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&((str_off - sym_off) as u64).to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());
        let sh2 = sh_off + 128;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(str_sz as u64).to_le_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let so_p = tmp.path().join("libruby_synth.so");
        std::fs::write(&so_p, &img).unwrap();

        let (elf, syms) = Elf64File::open_lookup_with_4_syms(&so_p, false, targets)
            .expect("sparse split dynsym+dynstr prefetch parse");
        assert_eq!(elf.soname.as_deref(), Some("libruby.so.3"));
        assert_eq!(elf.needed, vec!["libc.so.6"]);
        // Cross-check every symbol and DT_* field against full `Elf64::parse`.
        let full = Elf64::parse(&img).expect("full Elf64 parse");
        assert_eq!(full.soname, Some("libruby.so.3"));
        assert_eq!(full.needed, vec!["libc.so.6"]);
        for (i, (&t, sym_opt)) in targets.iter().zip(syms.iter()).enumerate() {
            let sym = sym_opt.expect("symbol must be found");
            assert_eq!(sym.st_value, (0x1f000 + i * 0x100) as u64);
            assert_eq!(sym.st_size, 16);
            let full_sym = full.find_dynsym(t).expect("full Elf64 symbol");
            assert_eq!(sym.st_value, full_sym.st_value);
            assert_eq!(sym.st_size, full_sym.st_size);
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sparse_dynsym_page_tight_coalescing_wide_span_and_same_page_parity() {
        use native_ruby_elf::{Elf64, Elf64File};

        // Synthetic ELF64 with 4 symbols: two on the same 4 KiB page (0x5018, 0x5180)
        // and two far apart across > 64 KiB (0x12030, 0x1c060), verifying page-tight
        // coalescing matches full `Elf64::parse` without reading intermediate pages.
        let sym_off: usize = 0x5000;
        let sym_slots: [usize; 4] = [1, 16, 2218, 3928];
        let max_idx = sym_slots[3];
        let str_off: usize = 0x1e000;
        let str_sz: usize = 0x400;
        let sh_off: usize = str_off + str_sz;
        let img_len = sh_off + 3 * 64;
        let mut img = vec![0u8; img_len];

        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes());
        img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&2u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        let ph0 = 64usize;
        img[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
        img[ph0 + 32..ph0 + 40].copy_from_slice(&(img_len as u64).to_le_bytes());
        img[ph0 + 40..ph0 + 48].copy_from_slice(&(img_len as u64).to_le_bytes());

        let dyn_off: usize = 0x200;
        let dyn_entries: [(i64, u64); 6] = [
            (14, 1),
            (5, str_off as u64),
            (6, sym_off as u64),
            (10, str_sz as u64),
            (0x6ffffef5, 0x400),
            (0, 0),
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let p = dyn_off + i * 16;
            img[p..p + 8].copy_from_slice(&tag.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }
        let ph1 = 64 + 56;
        img[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        img[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[ph1 + 16..ph1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[ph1 + 32..ph1 + 40].copy_from_slice(&((dyn_entries.len() * 16) as u64).to_le_bytes());
        img[ph1 + 40..ph1 + 48].copy_from_slice(&((dyn_entries.len() * 16) as u64).to_le_bytes());

        let mut str_cursor = 1usize;
        let soname_bytes = b"libwide.so.1\0";
        img[str_off + str_cursor..str_off + str_cursor + soname_bytes.len()]
            .copy_from_slice(soname_bytes);
        str_cursor += soname_bytes.len();

        let targets = [
            "ruby_version",
            "ruby_platform",
            "ruby_release_date",
            "ruby_description",
        ];
        let mut name_offs = [0u32; 4];
        for (i, t) in targets.iter().enumerate() {
            name_offs[i] = str_cursor as u32;
            img[str_off + str_cursor..str_off + str_cursor + t.len()].copy_from_slice(t.as_bytes());
            img[str_off + str_cursor + t.len()] = 0;
            str_cursor += t.len() + 1;
        }

        let gh = 0x400usize;
        let nbuckets: u32 = 16;
        let symoffset: u32 = 1;
        let bloom_size: u32 = 1;
        let bloom_shift: u32 = 6;
        img[gh..gh + 4].copy_from_slice(&nbuckets.to_le_bytes());
        img[gh + 4..gh + 8].copy_from_slice(&symoffset.to_le_bytes());
        img[gh + 8..gh + 12].copy_from_slice(&bloom_size.to_le_bytes());
        img[gh + 12..gh + 16].copy_from_slice(&bloom_shift.to_le_bytes());
        let bloom_off = gh + 16;
        img[bloom_off..bloom_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let buckets_off = bloom_off + 8;
        let chains_off = buckets_off + (nbuckets as usize) * 4;
        let mut by_bucket: Vec<Vec<usize>> = vec![Vec::new(); nbuckets as usize];
        for (i, t) in targets.iter().enumerate() {
            let mut h: u32 = 5381;
            for &b in t.as_bytes() {
                h = h.wrapping_mul(33).wrapping_add(b as u32);
            }
            by_bucket[(h % nbuckets) as usize].push(i);
        }
        for (b, list) in by_bucket.iter().enumerate() {
            if let Some(&first_i) = list.first() {
                let first_idx = sym_slots[first_i] as u32;
                img[buckets_off + b * 4..buckets_off + b * 4 + 4]
                    .copy_from_slice(&first_idx.to_le_bytes());
                // Put all targets in this bucket contiguously starting at `first_idx`.
                for (pos, &ti) in list.iter().enumerate() {
                    let idx = sym_slots[first_i] + pos;
                    let mut h: u32 = 5381;
                    for &byte in targets[ti].as_bytes() {
                        h = h.wrapping_mul(33).wrapping_add(byte as u32);
                    }
                    let chain_word = (h & !1) | u32::from(pos + 1 == list.len());
                    let c_off = chains_off + (idx - symoffset as usize) * 4;
                    img[c_off..c_off + 4].copy_from_slice(&chain_word.to_le_bytes());
                    let sp = sym_off + idx * 24;
                    img[sp..sp + 4].copy_from_slice(&name_offs[ti].to_le_bytes());
                    img[sp + 4] = 0x11;
                    img[sp + 6..sp + 8].copy_from_slice(&1u16.to_le_bytes());
                    img[sp + 8..sp + 16]
                        .copy_from_slice(&((0x20000 + ti * 0x100) as u64).to_le_bytes());
                    img[sp + 16..sp + 24].copy_from_slice(&32u64.to_le_bytes());
                }
            }
        }
        let sh1 = sh_off + 64;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&11u32.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&(((max_idx + 8) * 24) as u64).to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());
        let sh2 = sh_off + 128;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(str_sz as u64).to_le_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let so_p = tmp.path().join("libwide.so");
        std::fs::write(&so_p, &img).unwrap();

        let (elf, syms) = Elf64File::open_lookup_with_4_syms(&so_p, false, targets)
            .expect("page-tight sparse dynsym parse");
        let full = Elf64::parse(&img).expect("full Elf64 parse");
        assert_eq!(elf.soname.as_deref(), full.soname);
        for (i, (&t, sym_opt)) in targets.iter().zip(syms.iter()).enumerate() {
            let sym = sym_opt.expect("symbol found");
            assert_eq!(sym.st_value, (0x20000 + i * 0x100) as u64);
            let full_sym = full.find_dynsym(t).expect("full symbol");
            assert_eq!(sym.st_value, full_sym.st_value);
            assert_eq!(sym.st_size, full_sym.st_size);
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite3_dso_cache_dep_metas_warm_seed_and_stat_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let xdg_dir = base.join("xdg");
        std::fs::create_dir_all(&xdg_dir).unwrap();

        let so_p = base.join("sqlite3_native.so");
        let dep_p = base.join("libdep_stub.so");
        std::fs::write(&so_p, b"\x7fELF-fake-sqlite-bytes").unwrap();
        std::fs::write(&dep_p, b"\x7fELF-fake-dep-v1").unwrap();
        let st_so = stat_fingerprint(so_p.as_std_path()).unwrap();
        let st_dep = stat_fingerprint(dep_p.as_std_path()).unwrap();

        let dep_meta = CachedSysElfMeta {
            canonical_path: dep_p.to_string(),
            stat: st_dep.clone(),
            interp: None,
            soname: Some("libdep_stub.so.1".into()),
            needed: Vec::new(),
            rpaths: Vec::new(),
            runpaths: Vec::new(),
        };
        let entry = SqliteDsoCacheEntry {
            written_at_sec: st_so.ctime_sec.max(st_dep.ctime_sec) + 5,
            canonical_path: so_p.to_string(),
            stat: st_so.clone(),
            meta: InspectedSqliteMeta {
                interp: None,
                soname: Some("sqlite3_native.so".into()),
                needed: vec!["libdep_stub.so.1".into()],
                rpaths: Vec::new(),
                runpaths: Vec::new(),
                static_ver: Some("3.53.2".into()),
                libsqlite_soname: None,
            },
            witness: None,
            blake3: None,
            dep_metas: vec![dep_meta],
        };
        let dirs = vec![xdg_dir.clone()];
        let key = sqlite3_dso_cache_key(so_p.as_str(), &st_so);
        write_checked_cache(&dirs, &key, &entry);

        let now_ok = st_so.ctime_sec.max(st_dep.ctime_sec) + 20;
        let hit = read_sqlite3_dso_cache(&dirs, so_p.as_std_path(), &st_so, false, now_ok)
            .expect("warm hit with valid dep_metas");
        assert_eq!(hit.dep_metas.len(), 1);
        assert_eq!(hit.dep_metas[0].canonical_path, dep_p.as_str());

        // Racy dep stat (now == dep.ctime_sec) must drop `dep_metas` fail-closed.
        let hit_racy =
            read_sqlite3_dso_cache(&dirs, so_p.as_std_path(), &st_so, false, st_dep.ctime_sec);
        if let Some(h) = hit_racy {
            assert!(h.dep_metas.is_empty(), "racy dep stat must not be trusted");
        }

        // Mutating the dependency file must drop the stale dep meta fail-closed.
        std::fs::write(&dep_p, b"\x7fELF-fake-dep-v2-longer").unwrap();
        let hit_mut = read_sqlite3_dso_cache(&dirs, so_p.as_std_path(), &st_so, false, now_ok)
            .expect("primary so still valid");
        assert!(
            hit_mut.dep_metas.is_empty(),
            "mutated dep file must invalidate cached dep_meta"
        );
    }

    #[test]
    fn rails_external_cache_roots_vci_entries_snapshot_tracks_buckets() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(xdg.join("vci/rails-base-ruby-v3")).unwrap();

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);
        let roots = RailsExternalCacheRoots::resolve(&proj, &proj, Some(&base), None, false, &env);
        assert!(roots.primary_user_exists);
        assert!(
            roots.primary_user_entries.is_none(),
            "racy newly-created vci/ dir must skip dir snapshot so cold runs avoid getdents64"
        );
        let (_, existing_base, _) =
            roots.xdg_first_dirs_with_existing_and_parent_status("rails-base-ruby-v3");
        assert_eq!(existing_base.len(), 1);
        let (_, existing_missing, _) =
            roots.xdg_first_dirs_with_existing_and_parent_status("rails-sqlite3-dso-v1");
        assert!(existing_missing.is_empty());
        assert!(
            roots.still_valid(),
            "racy vci/ dir without entries snapshot remains valid while stat is unchanged"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn libruby_coalesced_64k_head_dynstr_page_gap_2_and_fadvise_threshold_parity() {
        use native_ruby_elf::{DynsymMode, Elf64, Elf64File, elf_head_cap};

        // 1) Verify `POSIX_FADV_RANDOM` > 64 KiB threshold and `elf_head_cap` tiers.
        assert_eq!(ELF_FADV_RANDOM_MIN_BYTES, 64 * 1024);
        assert_eq!(elf_head_cap(20 * 1024 * 1024, DynsymMode::Lookup), 16_384);
        assert_eq!(elf_head_cap(126 * 1024, DynsymMode::Lookup), 12_288);
        assert_eq!(elf_head_cap(91_000, DynsymMode::None), 4_096);
        assert_eq!(elf_head_cap(14_408, DynsymMode::None), 3_072);

        // 2) Synthetic > 512 KiB ELF64 mimicking `libruby.so.3.4.9`:
        //    - `.gnu.hash` at 0x400 (covered by 16 KiB head on pages 0–3)
        //    - 4 `.dynsym` entries spanning 0x57c8..0xf038 (pages 5, 8+9 coalesced, 15)
        //    - `.dynstr` entries separated by page_gap == 2 (page 23 + page 25, span < 8 KiB)
        //    - `PT_DYNAMIC` past 512 KiB (0x90000)
        let sym_off: usize = 0x5000;
        let sym_slots: [usize; 4] = [83, 577, 845, 1709]; // 0x57c8, 0x8618, 0x9f38, 0xf038
        let str_off: usize = 0x17000;
        let str_sz: usize = 0x3000;
        let dyn_off: usize = 0x90000;
        let sh_off: usize = 0x91000;
        let img_len = sh_off + 3 * 64;
        let mut img = vec![0u8; img_len];

        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes());
        img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&2u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        let ph0 = 64usize;
        img[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
        img[ph0 + 32..ph0 + 40].copy_from_slice(&(img_len as u64).to_le_bytes());
        img[ph0 + 40..ph0 + 48].copy_from_slice(&(img_len as u64).to_le_bytes());

        // Place first symbol name on page 23 (`0x17f87`, rel `0xf87`) and the
        // remaining 3 symbol names + DT_SONAME/DT_NEEDED on page 25 (`0x19016`,
        // rel `0x2016`), so `page_gap == 2` and total span is `< 8 KiB`.
        let targets = [
            "ruby_engine",
            "ruby_patchlevel",
            "ruby_version",
            "ruby_platform",
        ];
        let mut name_offs = [0u32; 4];
        name_offs[0] = 0xf87;
        img[str_off + 0xf87..str_off + 0xf87 + targets[0].len()]
            .copy_from_slice(targets[0].as_bytes());
        let mut str_cursor = 0x2016usize;
        for i in 1..4 {
            name_offs[i] = str_cursor as u32;
            img[str_off + str_cursor..str_off + str_cursor + targets[i].len()]
                .copy_from_slice(targets[i].as_bytes());
            str_cursor += targets[i].len() + 1;
        }
        let soname_rel = str_cursor;
        img[str_off + str_cursor..str_off + str_cursor + b"libruby.so.3.4\0".len()]
            .copy_from_slice(b"libruby.so.3.4\0");
        str_cursor += b"libruby.so.3.4\0".len();
        let needed_rel = str_cursor;
        img[str_off + str_cursor..str_off + str_cursor + b"libc.so.6\0".len()]
            .copy_from_slice(b"libc.so.6\0");

        let dyn_entries: [(i64, u64); 7] = [
            (14, soname_rel as u64),
            (1, needed_rel as u64),
            (5, str_off as u64),
            (6, sym_off as u64),
            (10, str_sz as u64),
            (0x6ffffef5, 0x400),
            (0, 0),
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let p = dyn_off + i * 16;
            img[p..p + 8].copy_from_slice(&tag.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }
        let ph1 = 64 + 56;
        img[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        img[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[ph1 + 16..ph1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        img[ph1 + 32..ph1 + 40].copy_from_slice(&((dyn_entries.len() * 16) as u64).to_le_bytes());
        img[ph1 + 40..ph1 + 48].copy_from_slice(&((dyn_entries.len() * 16) as u64).to_le_bytes());

        let gh = 0x400usize;
        let nbuckets: u32 = 16;
        let symoffset: u32 = 1;
        let bloom_size: u32 = 1;
        let bloom_shift: u32 = 6;
        img[gh..gh + 4].copy_from_slice(&nbuckets.to_le_bytes());
        img[gh + 4..gh + 8].copy_from_slice(&symoffset.to_le_bytes());
        img[gh + 8..gh + 12].copy_from_slice(&bloom_size.to_le_bytes());
        img[gh + 12..gh + 16].copy_from_slice(&bloom_shift.to_le_bytes());
        img[gh + 16..gh + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        let buckets_off = gh + 24;
        let chains_off = buckets_off + (nbuckets as usize) * 4;
        let mut by_bucket: Vec<Vec<usize>> = vec![Vec::new(); nbuckets as usize];
        for (i, t) in targets.iter().enumerate() {
            let mut h: u32 = 5381;
            for &b in t.as_bytes() {
                h = h.wrapping_mul(33).wrapping_add(b as u32);
            }
            by_bucket[(h % nbuckets) as usize].push(i);
        }
        for (b, list) in by_bucket.iter().enumerate() {
            if let Some(&first_i) = list.first() {
                let first_idx = sym_slots[first_i] as u32;
                img[buckets_off + b * 4..buckets_off + b * 4 + 4]
                    .copy_from_slice(&first_idx.to_le_bytes());
                for (pos, &ti) in list.iter().enumerate() {
                    let idx = sym_slots[first_i] + pos;
                    let mut h: u32 = 5381;
                    for &byte in targets[ti].as_bytes() {
                        h = h.wrapping_mul(33).wrapping_add(byte as u32);
                    }
                    let chain_word = (h & !1) | u32::from(pos + 1 == list.len());
                    let c_off = chains_off + (idx - symoffset as usize) * 4;
                    img[c_off..c_off + 4].copy_from_slice(&chain_word.to_le_bytes());
                    let sp = sym_off + idx * 24;
                    img[sp..sp + 4].copy_from_slice(&name_offs[ti].to_le_bytes());
                    img[sp + 4] = (1 << 4) | 1; // STB_GLOBAL | STT_OBJECT
                    img[sp + 6..sp + 8].copy_from_slice(&1u16.to_le_bytes());
                    let vaddr = (0x50000 + ti * 0x40) as u64;
                    img[sp + 8..sp + 16].copy_from_slice(&vaddr.to_le_bytes());
                    img[sp + 16..sp + 24].copy_from_slice(&16u64.to_le_bytes());
                }
            }
        }

        let sh1 = sh_off + 64;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&11u32.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&(((sym_slots[3] + 8) * 24) as u64).to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());
        let sh2 = sh_off + 128;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(str_sz as u64).to_le_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let so_p = tmp.path().join("libruby.so.3.4.9");
        std::fs::write(&so_p, &img).unwrap();

        let (elf, syms) = Elf64File::open_lookup_with_4_syms(&so_p, false, targets)
            .expect("64 KiB head + page_gap<=2 dynstr parse");
        let full = Elf64::parse(&img).expect("full Elf64 parse");
        assert_eq!(elf.soname.as_deref(), full.soname);
        assert_eq!(
            elf.needed.iter().map(String::as_str).collect::<Vec<_>>(),
            full.needed
        );
        for (i, (&t, sym_opt)) in targets.iter().zip(syms.iter()).enumerate() {
            let sym = sym_opt.expect("symbol must be found");
            let full_sym = full.find_dynsym(t).expect("full symbol");
            assert_eq!(sym.st_value, (0x50000 + i * 0x40) as u64);
            assert_eq!(sym.st_value, full_sym.st_value);
            assert_eq!(sym.st_size, full_sym.st_size);
        }
    }

    #[test]
    fn probe_script_meta_xdg_cache_hits_and_invalidates_on_mtime_size_and_content() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let xdg_bucket = base.join("xdg/vci").join(RAILS_PROBE_SCRIPT_CACHE_BUCKET);
        let probe = base.join("vci_probe.rb");
        let v1 =
            b"# frozen_string_literal: true\nmodule VciCollector\n  VERSION = \"1.2.3\"\nend\n";
        std::fs::write(&probe, v1).unwrap();

        let st1 = stat_fingerprint(probe.as_std_path()).unwrap();
        // 1) Racy write (`now == st1.ctime_sec`): returns valid metadata but
        //    refuses to schedule an XDG cache write (fail-closed).
        let (racy_meta, racy_pending) = read_probe_script_meta_cached_at(
            probe.as_std_path(),
            &[],
            std::slice::from_ref(&xdg_bucket),
            st1.ctime_sec,
        )
        .expect("racy read");
        assert_eq!(racy_meta.size, v1.len() as u64);
        assert_eq!(racy_meta.collector_version.as_deref(), Some("1.2.3"));
        assert_eq!(racy_meta.blake3, vci_core::blake3_hex(v1));
        assert!(
            racy_pending.is_none(),
            "racy file must not schedule an XDG cache write"
        );

        // 2) Non-racy (`now > st1.ctime_sec`): schedules PendingProbeScriptCache
        //    and writes XDG entry.
        let now_non_racy = st1.ctime_sec + 30;
        let (cold_meta, pending) = read_probe_script_meta_cached_at(
            probe.as_std_path(),
            &[],
            std::slice::from_ref(&xdg_bucket),
            now_non_racy,
        )
        .expect("cold non-racy read");
        assert_eq!(cold_meta, racy_meta);
        pending
            .expect("non-racy cold miss must return PendingProbeScriptCache")
            .write_at(now_non_racy);

        // 3) Verify XDG hit works across a distinct path key (so in-process
        //    cache misses and XDG cache serves it without reading `vci_probe.rb`).
        let probe2 = base.join("vci_probe_xdg_hit.rb");
        std::fs::write(&probe2, v1).unwrap();
        let st2 = stat_fingerprint(probe2.as_std_path()).unwrap();
        let now2 = st2.ctime_sec + 30;
        let sentinel_entry = ProbeScriptCacheEntry {
            written_at_sec: now2,
            canonical_path: probe2.as_str().to_owned(),
            stat: st2.clone(),
            blake3: "sentinel-xdg-hit-blake3".to_owned(),
            collector_version: Some("9.9.9-from-xdg".to_owned()),
        };
        let key2 = probe_script_cache_key(probe2.as_std_path());
        write_checked_cache(std::slice::from_ref(&xdg_bucket), &key2, &sentinel_entry);

        let (xdg_hit, xdg_pending) = read_probe_script_meta_cached_at(
            probe2.as_std_path(),
            std::slice::from_ref(&xdg_bucket),
            std::slice::from_ref(&xdg_bucket),
            now2,
        )
        .expect("warm XDG hit");
        assert_eq!(xdg_hit.blake3, "sentinel-xdg-hit-blake3");
        assert_eq!(xdg_hit.collector_version.as_deref(), Some("9.9.9-from-xdg"));
        assert!(xdg_pending.is_none(), "warm XDG hit must not re-write");

        // 4) Mutate mtime only -> must invalidate both in-process and XDG caches
        //    fail-closed and re-read true bytes from disk.
        let past2 = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&probe2)
            .unwrap()
            .set_modified(past2)
            .unwrap();
        let st2_mtime = stat_fingerprint(probe2.as_std_path()).unwrap();
        let now2_mtime = st2_mtime.ctime_sec + 30;
        let (after_mtime, pending_mtime) = read_probe_script_meta_cached_at(
            probe2.as_std_path(),
            std::slice::from_ref(&xdg_bucket),
            std::slice::from_ref(&xdg_bucket),
            now2_mtime,
        )
        .expect("re-read after mtime change");
        assert_eq!(after_mtime.blake3, vci_core::blake3_hex(v1));
        assert_eq!(after_mtime.collector_version.as_deref(), Some("1.2.3"));
        if let Some(p) = pending_mtime {
            p.write_at(now2_mtime);
        }

        // 5) Mutate size + content (`VERSION = "2.0.0-new"`) -> must invalidate fail-closed.
        let v2 =
            b"# frozen_string_literal: true\nmodule VciCollector\n  VERSION = \"2.0.0-new\"\nend\n";
        std::fs::write(&probe2, v2).unwrap();
        let st2_edit = stat_fingerprint(probe2.as_std_path()).unwrap();
        let (after_edit, _) = read_probe_script_meta_cached_at(
            probe2.as_std_path(),
            std::slice::from_ref(&xdg_bucket),
            std::slice::from_ref(&xdg_bucket),
            st2_edit.ctime_sec + 30,
        )
        .expect("re-read after content change");
        assert_eq!(after_edit.size, v2.len() as u64);
        assert_eq!(after_edit.blake3, vci_core::blake3_hex(v2));
        assert_eq!(after_edit.collector_version.as_deref(), Some("2.0.0-new"));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn base_ruby_singleflight_inflight_signal_enables_pre_wait_ordering_and_drop_cleanup() {
        use std::sync::Barrier;

        let ruby_bin = NativeBinaryIdentity {
            canonical_path: "/tmp/synthetic-ruby-singleflight-test/bin/ruby".to_owned(),
            stat: StatFingerprint {
                dev: 42,
                ino: 99_999_001,
                size: 123_456,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 0,
                ctime_sec: 1_700_000_000,
                ctime_nsec: 0,
                mode: 0o100755,
            },
            edge_sha256: "deadbeef".to_owned(),
        };
        let ld_stat = StatFingerprint {
            dev: 1,
            ino: 88_888_001,
            size: 32_768,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 0,
            ctime_sec: 1_700_000_000,
            ctime_nsec: 0,
            mode: 0o100644,
        };
        let flight_key = (
            base_ruby_cache_key(&ruby_bin),
            stat_fingerprint_hash_key(&ld_stat),
        );
        let slot = Arc::new((
            Mutex::new(native_ruby_elf::BaseRubyFlightState::InFlight),
            Condvar::new(),
        ));
        {
            let mut map = native_ruby_elf::base_ruby_flight_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(flight_key.clone(), Arc::clone(&slot));
        }

        let started = Arc::new(Barrier::new(2));
        let pre_work_done = Arc::new(Barrier::new(2));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        std::thread::scope(|s| {
            let s_started = Arc::clone(&started);
            let s_done = Arc::clone(&pre_work_done);
            let s_order = Arc::clone(&order);
            let s_slot = Arc::clone(&slot);
            s.spawn(move || {
                let guard = native_ruby_elf::BaseRubyFlightGuard::new(s_slot);
                s_started.wait();
                // Hold flight open until waiter completes independent pre-singleflight work.
                s_done.wait();
                s_order.lock().unwrap().push("owner_complete");
                guard.complete(None);
            });

            started.wait();
            assert!(any_base_ruby_flight_in_flight());
            assert!(native_ruby_elf::base_ruby_flight_is_in_flight(
                &ruby_bin, &ld_stat
            ));
            // Waiter runs independent preparation BEFORE blocking on the condvar.
            order.lock().unwrap().push("waiter_pre_work");
            pre_work_done.wait();

            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap();
            while matches!(*st, native_ruby_elf::BaseRubyFlightState::InFlight) {
                st = cv.wait(st).unwrap();
            }
            order.lock().unwrap().push("waiter_woke");
        });

        assert_eq!(
            *order.lock().unwrap(),
            vec!["waiter_pre_work", "owner_complete", "waiter_woke"]
        );
        assert!(!native_ruby_elf::base_ruby_flight_is_in_flight(
            &ruby_bin, &ld_stat
        ));

        // Verify Drop cleans up `InFlight` and decrements counter on early exit.
        {
            let (lock, _) = &*slot;
            *lock.lock().unwrap() = native_ruby_elf::BaseRubyFlightState::InFlight;
            let _guard = native_ruby_elf::BaseRubyFlightGuard::new(Arc::clone(&slot));
            assert!(any_base_ruby_flight_in_flight());
            assert!(native_ruby_elf::base_ruby_flight_is_in_flight(
                &ruby_bin, &ld_stat
            ));
        }
        assert!(!native_ruby_elf::base_ruby_flight_is_in_flight(
            &ruby_bin, &ld_stat
        ));
        native_ruby_elf::base_ruby_flight_map()
            .lock()
            .unwrap()
            .remove(&flight_key);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn ld_so_cache_xdg_hit_invalidation_tamper_and_hwcaps_fail_closed() {
        use native_ruby_elf::{
            LdCacheResolver, clear_ld_soname_inproc_cache_for, ld_so_cache_disk_read_count,
        };

        let build_cache = |entries: &[(u32, &str, &str, u64)]| -> Vec<u8> {
            let mut strtab = Vec::new();
            let mut push_cstr = |s: &str| -> u32 {
                let off = strtab.len() as u32;
                strtab.extend_from_slice(s.as_bytes());
                strtab.push(0);
                off
            };
            let header_len = 48usize;
            let entries_len = entries.len() * 24;
            let strtab_base = (header_len + entries_len) as u32;
            let mut entry_bytes = Vec::with_capacity(entries_len);
            for (flags, key, val, hwcap) in entries {
                let ko = strtab_base + push_cstr(key);
                let vo = strtab_base + push_cstr(val);
                entry_bytes.extend_from_slice(&flags.to_le_bytes());
                entry_bytes.extend_from_slice(&ko.to_le_bytes());
                entry_bytes.extend_from_slice(&vo.to_le_bytes());
                entry_bytes.extend_from_slice(&0u32.to_le_bytes());
                entry_bytes.extend_from_slice(&hwcap.to_le_bytes());
            }
            let mut buf = Vec::new();
            buf.extend_from_slice(b"glibc-ld.so.cache1.1");
            buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
            buf.resize(header_len, 0);
            buf.extend_from_slice(&entry_bytes);
            buf.extend_from_slice(&strtab);
            buf
        };

        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let ld_path = base.join("ld.so.cache");
        let xdg_bucket = base.join("xdg/vci").join(RAILS_LD_CACHE_BUCKET);
        let dirs = vec![xdg_bucket.clone()];

        let buf_v1 = build_cache(&[
            (
                0x0303,
                "libfoo.so.1",
                "/usr/lib/x86_64-linux-gnu/libfoo.so.1",
                0,
            ),
            (
                0x0303,
                "libhw.so.1",
                "/usr/lib/x86_64-linux-gnu/libhw.so.1",
                0,
            ),
            (
                0x0303,
                "libhw.so.1",
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libhw.so.1",
                1u64 << 62,
            ),
        ]);
        std::fs::write(&ld_path, &buf_v1).unwrap();
        // Wait >1s so mtime/ctime are strictly non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let st_v1 = stat_fingerprint(ld_path.as_std_path()).unwrap();

        // 1) Cold miss reads ld.so.cache once, caches plain + absent entries,
        //    and fails closed on glibc-hwcaps without caching it.
        let before = ld_so_cache_disk_read_count(ld_path.as_std_path());
        {
            let mut r = LdCacheResolver::new(ld_path.as_std_path(), &st_v1, &[], &dirs, false);
            assert_eq!(
                r.lookup("libfoo.so.1").unwrap(),
                Some(Some(PathBuf::from("/usr/lib/x86_64-linux-gnu/libfoo.so.1")))
            );
            assert_eq!(r.lookup("libabsent.so.0").unwrap(), None);
            assert_eq!(r.lookup("libhw.so.1").unwrap(), Some(None));
            let pending = r.into_pending().expect("pending ld cache write");
            pending.write();
        }
        assert_eq!(
            ld_so_cache_disk_read_count(ld_path.as_std_path()),
            before + 1
        );

        // 2) Clear in-process map so only XDG `rails-ld-cache-v1` is warm ->
        //    must hit XDG with ZERO disk reads of ld.so.cache!
        clear_ld_soname_inproc_cache_for(ld_path.as_std_path());
        {
            let mut r = LdCacheResolver::new(ld_path.as_std_path(), &st_v1, &dirs, &dirs, false);
            assert_eq!(
                r.lookup("libfoo.so.1").unwrap(),
                Some(Some(PathBuf::from("/usr/lib/x86_64-linux-gnu/libfoo.so.1")))
            );
            assert_eq!(r.lookup("libabsent.so.0").unwrap(), None);
            assert!(r.into_pending().is_none(), "warm hit should not rewrite");
        }
        assert_eq!(
            ld_so_cache_disk_read_count(ld_path.as_std_path()),
            before + 1,
            "warm XDG rails-ld-cache-v1 hit must perform 0 disk reads of ld.so.cache"
        );

        // 3) hwcaps entry was NOT cached in XDG, so looking it up fails closed
        //    and returns Some(None).
        clear_ld_soname_inproc_cache_for(ld_path.as_std_path());
        {
            let mut r = LdCacheResolver::new(ld_path.as_std_path(), &st_v1, &dirs, &dirs, false);
            assert_eq!(r.lookup("libhw.so.1").unwrap(), Some(None));
        }

        // 4) Tamper with XDG cache file (relative path / corrupted JSON) ->
        //    must reject fail-closed and re-read from disk.
        let key = ld_cache_xdg_key(ld_path.as_std_path(), &st_v1);
        let cache_file = xdg_bucket.join(format!("{key}.json"));
        assert!(cache_file.exists());
        let mut tampered_entries = BTreeMap::new();
        tampered_entries.insert(
            "libfoo.so.1".to_owned(),
            Some("relative/evil.so".to_owned()),
        );
        let bad_entry = LdSoCacheXdgEntry {
            written_at_sec: current_unix_secs() + 10,
            ld_so_cache_path: ld_path.to_string(),
            ld_so_cache_stat: st_v1.clone(),
            entries: tampered_entries,
        };
        write_checked_cache(&dirs, &key, &bad_entry);
        assert!(
            read_ld_so_cache_xdg(&dirs, ld_path.as_std_path(), &st_v1, current_unix_secs())
                .is_none(),
            "relative target path in XDG cache must fail closed"
        );
        std::fs::write(&cache_file, b"{corrupt json").unwrap();
        assert!(
            read_ld_so_cache_xdg(&dirs, ld_path.as_std_path(), &st_v1, current_unix_secs())
                .is_none(),
            "corrupted JSON in XDG cache must fail closed"
        );

        // 5) Mutate ld.so.cache on disk -> stat invalidation must re-read & return new path.
        let buf_v2 = build_cache(&[(
            0x0303,
            "libfoo.so.1",
            "/usr/lib/x86_64-linux-gnu/libfoo.so.1.99",
            0,
        )]);
        std::fs::write(&ld_path, &buf_v2).unwrap();
        let st_v2 = stat_fingerprint(ld_path.as_std_path()).unwrap();
        assert_ne!(st_v2, st_v1);
        let mut r2 = LdCacheResolver::new(ld_path.as_std_path(), &st_v2, &dirs, &dirs, false);
        assert_eq!(
            r2.lookup("libfoo.so.1").unwrap(),
            Some(Some(PathBuf::from(
                "/usr/lib/x86_64-linux-gnu/libfoo.so.1.99"
            )))
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn rbconfig_xdg_cache_hit_invalidation_and_tamper_fail_closed() {
        use native_ruby_elf::{
            clear_rbconfig_inproc_cache_for, load_rbconfig_extracted_with_xdg,
            rbconfig_disk_read_count,
        };

        let make_rbconfig = |patchlevel: &str| {
            format!(
                "# frozen-string-literal: false\n\
                 module RbConfig\n\
                   TOPDIR = File.dirname(__FILE__).chomp!(\"/lib/ruby/3.4.0/x86_64-linux\")\n\
                   CONFIG = {{}}\n\
                   CONFIG[\"MAJOR\"] = \"3\"\n\
                   CONFIG[\"MINOR\"] = \"4\"\n\
                   CONFIG[\"TEENY\"] = \"9\"\n\
                   CONFIG[\"PATCHLEVEL\"] = \"{patchlevel}\"\n\
                   CONFIG[\"arch\"] = \"x86_64-linux\"\n\
                   CONFIG[\"host_cpu\"] = \"x86_64\"\n\
                   CONFIG[\"host_os\"] = \"linux\"\n\
                   CONFIG[\"ruby_version\"] = \"3.4.0\"\n\
                   CONFIG[\"rubylibprefix\"] = \"$(TOPDIR)/lib/ruby\"\n\
                   CONFIG[\"rubyarchdir\"] = \"$(rubylibprefix)/$(ruby_version)/$(arch)\"\n\
                   CONFIG[\"libdir\"] = \"$(TOPDIR)/lib\"\n\
                   CONFIG[\"LIBRUBY\"] = \"libruby.so.3.4.9\"\n\
                   CONFIG[\"ENABLE_SHARED\"] = \"yes\"\n\
                   CONFIG[\"RUBY_SEARCH_PATH\"] = \"\"\n\
                   MAKEFILE_CONFIG = {{}}\n\
                 end\n"
            )
        };

        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let rbcfg_path = base.join("prefix/lib/ruby/3.4.0/x86_64-linux/rbconfig.rb");
        std::fs::create_dir_all(rbcfg_path.parent().unwrap()).unwrap();
        std::fs::write(&rbcfg_path, make_rbconfig("12")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let xdg_bucket = base.join("xdg/vci").join(RAILS_RBCONFIG_CACHE_BUCKET);
        let dirs = vec![xdg_bucket.clone()];

        // 1) Cold miss reads & parses rbconfig.rb once and writes XDG cache.
        let before = rbconfig_disk_read_count(rbcfg_path.as_std_path());
        let (st1, ext1, pending) =
            load_rbconfig_extracted_with_xdg(rbcfg_path.as_std_path(), &[], &dirs, false)
                .expect("cold rbconfig load");
        assert_eq!(ext1.patchlevel, "12");
        assert_eq!(
            rbconfig_disk_read_count(rbcfg_path.as_std_path()),
            before + 1
        );
        pending.expect("pending rbconfig write").write();

        // 2) Clear in-process cache -> warm XDG hit performs ZERO disk reads of rbconfig.rb.
        clear_rbconfig_inproc_cache_for(rbcfg_path.as_std_path());
        let (st2, ext2, pending2) =
            load_rbconfig_extracted_with_xdg(rbcfg_path.as_std_path(), &dirs, &dirs, false)
                .expect("warm xdg rbconfig load");
        assert_eq!(st2, st1);
        assert_eq!(ext2, ext1);
        assert!(pending2.is_none());
        assert_eq!(
            rbconfig_disk_read_count(rbcfg_path.as_std_path()),
            before + 1,
            "warm XDG rails-rbconfig-v1 hit must perform 0 disk reads of rbconfig.rb"
        );

        // 3) Tamper XDG entry (invalid enable_shared, then corrupted JSON) -> fail closed.
        let key = rbconfig_xdg_key(rbcfg_path.as_std_path(), &st1);
        let mut bad_ext = ext1.clone();
        bad_ext.enable_shared = "maybe".to_owned();
        let bad_entry = RbConfigXdgEntry {
            written_at_sec: current_unix_secs() + 10,
            canonical_path: rbcfg_path.to_string(),
            stat: st1.clone(),
            extracted: bad_ext,
        };
        write_checked_cache(&dirs, &key, &bad_entry);
        clear_rbconfig_inproc_cache_for(rbcfg_path.as_std_path());
        assert!(
            read_rbconfig_xdg(&dirs, rbcfg_path.as_std_path(), &st1, current_unix_secs()).is_none(),
            "tampered enable_shared must fail closed"
        );
        std::fs::write(xdg_bucket.join(format!("{key}.json")), b"not-json").unwrap();
        let (_, ext_after_tamper, _) =
            load_rbconfig_extracted_with_xdg(rbcfg_path.as_std_path(), &dirs, &dirs, false)
                .expect("re-read after tamper");
        assert_eq!(ext_after_tamper, ext1);
        assert_eq!(
            rbconfig_disk_read_count(rbcfg_path.as_std_path()),
            before + 2
        );

        // 4) Mutate rbconfig.rb on disk -> stat invalidation re-parses updated PATCHLEVEL.
        std::fs::write(&rbcfg_path, make_rbconfig("999")).unwrap();
        let (_, ext_mut, _) =
            load_rbconfig_extracted_with_xdg(rbcfg_path.as_std_path(), &dirs, &dirs, false)
                .expect("re-read after rbconfig mutation");
        assert_eq!(ext_mut.patchlevel, "999");
        assert_eq!(
            rbconfig_disk_read_count(rbcfg_path.as_std_path()),
            before + 3
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite_so_shared_inode_singleflight_and_toctou_free_content_flight() {
        use native_ruby_elf::{
            inspect_sqlite_native_so_at, sqlite_so_elf_parse_count, sqlite_so_witness_hit_count,
        };

        // Locate a real sqlite3_native.so if vendored in demo/rails-app, else
        // skip cleanly when demo vendor/bundle is not installed.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut real_so: Option<PathBuf> = None;
        let bundle_dir = repo_root.join("demo/rails-app/vendor/bundle");
        if bundle_dir.is_dir() {
            let mut stack = vec![bundle_dir];
            while let Some(d) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&d) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.file_name() == Some(OsStr::new("sqlite3_native.so")) {
                            real_so = Some(p);
                            break;
                        }
                    }
                }
                if real_so.is_some() {
                    break;
                }
            }
        }
        let Some(src_so) = real_so else {
            return;
        };

        // Copy into a fresh temp file so it has a unique inode unseen by other tests.
        let tmp = tempfile::tempdir().unwrap();
        let shared_so = tmp.path().join("shared_sqlite3_native.so");
        let copy_so = tmp.path().join("copy_sqlite3_native.so");
        std::fs::copy(&src_so, &shared_so).unwrap();
        std::fs::copy(&src_so, &copy_so).unwrap();
        let shared_canon = std::fs::canonicalize(&shared_so).unwrap();
        let copy_canon = std::fs::canonicalize(&copy_so).unwrap();
        let st_shared = stat_fingerprint(&shared_canon).unwrap();
        let st_copy = stat_fingerprint(&copy_canon).unwrap();
        let now_non_racy = st_shared.ctime_sec.max(st_copy.ctime_sec) + 10;

        // 1) Co-located `rails` & `rspec` sharing the same canonical `sqlite3_native.so`
        //    inode concurrently must parse ELF at most once (singleflight sharing).
        let parses_before = sqlite_so_elf_parse_count(&shared_canon);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (r1, r2) = std::thread::scope(|s| {
            let b1 = Arc::clone(&barrier);
            let p1 = shared_canon.clone();
            let s1 = st_shared.clone();
            let h1 = s.spawn(move || {
                b1.wait();
                inspect_sqlite_native_so_at(&p1, Some(&s1), false, now_non_racy).unwrap()
            });
            let b2 = Arc::clone(&barrier);
            let p2 = shared_canon.clone();
            let s2 = st_shared.clone();
            let h2 = s.spawn(move || {
                b2.wait();
                inspect_sqlite_native_so_at(&p2, Some(&s2), false, now_non_racy).unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(r1.static_ver, r2.static_ver);
        assert_eq!(r1.needed, r2.needed);
        assert!(
            sqlite_so_elf_parse_count(&shared_canon) <= parses_before + 1,
            "shared-inode concurrent singleflight must parse sqlite3_native.so at most once"
        );

        // 2) Distinct inode with identical bytes (`need_blake3 = false`) must
        //    verify exact witness slices against its own fd with 0 ELF re-parse.
        let copy_parses_before = sqlite_so_elf_parse_count(&copy_canon);
        let copy_hits_before = sqlite_so_witness_hit_count(&copy_canon);
        let r_copy =
            inspect_sqlite_native_so_at(&copy_canon, Some(&st_copy), false, now_non_racy).unwrap();
        assert_eq!(r_copy.static_ver, r1.static_ver);
        assert_eq!(r_copy.needed, r1.needed);
        assert_eq!(sqlite_so_elf_parse_count(&copy_canon), copy_parses_before);
        assert_eq!(
            sqlite_so_witness_hit_count(&copy_canon),
            copy_hits_before + 1
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn sqlite_content_dedup_identical_4k_and_8k_prefix_differs_later_fails_closed() {
        use native_ruby_elf::{
            inspect_sqlite_native_so_at, sqlite_so_elf_parse_count, sqlite_so_witness_hit_count,
        };

        let tmp = tempfile::tempdir().unwrap();
        // Construct two distinct synthetic sqlite3_native.so binaries that share
        // identical length AND identical first 8 KiB (>= 4 KiB prefix) while
        // differing in a later byte (version string in `.rodata` and `PT_DYNAMIC`).
        let (base_bytes, ver_off, _const_off, dyn_off) =
            build_synth_sqlite_so(b"3.53.2", "libc.so.6");
        assert!(ver_off >= 8192, "version string must lie after first 8 KiB");
        assert!(dyn_off >= 8192, "PT_DYNAMIC must lie after first 8 KiB");

        let mut diff_ver = base_bytes.clone();
        diff_ver[ver_off..ver_off + 6].copy_from_slice(b"3.54.0");
        assert_eq!(diff_ver.len(), base_bytes.len());
        assert_eq!(&diff_ver[..4096], &base_bytes[..4096]);
        assert_eq!(&diff_ver[..8192], &base_bytes[..8192]);

        let mut diff_dyn = base_bytes.clone();
        diff_dyn[dyn_off..dyn_off + 16].fill(0);
        assert_eq!(diff_dyn.len(), base_bytes.len());
        assert_eq!(&diff_dyn[..4096], &base_bytes[..4096]);
        assert_eq!(&diff_dyn[..8192], &base_bytes[..8192]);

        let p_base = tmp.path().join("base.so");
        let p_clone = tmp.path().join("clone.so");
        let p_diff_ver = tmp.path().join("diff_ver.so");
        let p_diff_dyn = tmp.path().join("diff_dyn.so");
        std::fs::write(&p_base, &base_bytes).unwrap();
        std::fs::write(&p_clone, &base_bytes).unwrap();
        std::fs::write(&p_diff_ver, &diff_ver).unwrap();
        std::fs::write(&p_diff_dyn, &diff_dyn).unwrap();

        let st_base = stat_fingerprint(&p_base).unwrap();
        let st_clone = stat_fingerprint(&p_clone).unwrap();
        let st_ver = stat_fingerprint(&p_diff_ver).unwrap();
        let st_dyn = stat_fingerprint(&p_diff_dyn).unwrap();
        let non_racy = st_base
            .ctime_sec
            .max(st_clone.ctime_sec)
            .max(st_ver.ctime_sec)
            .max(st_dyn.ctime_sec)
            + 10;

        // Prime exact witness from `base.so`.
        let r_base = inspect_sqlite_native_so_at(&p_base, Some(&st_base), false, non_racy).unwrap();
        assert_eq!(r_base.static_ver.as_deref(), Some("3.53.2"));
        assert_eq!(r_base.needed, vec!["libc.so.6"]);

        // Byte-identical distinct inode hits witness cleanly without ELF re-parse.
        let r_clone =
            inspect_sqlite_native_so_at(&p_clone, Some(&st_clone), false, non_racy).unwrap();
        assert_eq!(r_clone.static_ver.as_deref(), Some("3.53.2"));
        assert_eq!(r_clone.needed, vec!["libc.so.6"]);
        assert_eq!(sqlite_so_witness_hit_count(&p_clone), 1);
        assert_eq!(sqlite_so_elf_parse_count(&p_clone), 0);

        // Concurrent race between `diff_ver.so` and `diff_dyn.so` (both sharing
        // identical length + first 8 KiB with `base.so`!) MUST fail closed on
        // witness verification and independently parse their true differing bytes.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (r_ver, r_dyn) = std::thread::scope(|s| {
            let b1 = Arc::clone(&barrier);
            let pv = &p_diff_ver;
            let sv = &st_ver;
            let h1 = s.spawn(move || {
                b1.wait();
                inspect_sqlite_native_so_at(pv, Some(sv), false, non_racy).unwrap()
            });
            let b2 = Arc::clone(&barrier);
            let pd = &p_diff_dyn;
            let sd = &st_dyn;
            let h2 = s.spawn(move || {
                b2.wait();
                inspect_sqlite_native_so_at(pd, Some(sd), false, non_racy).unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(r_ver.static_ver.as_deref(), Some("3.54.0"));
        assert_eq!(r_ver.needed, vec!["libc.so.6"]);
        assert_eq!(sqlite_so_witness_hit_count(&p_diff_ver), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_diff_ver), 1);

        assert_eq!(r_dyn.static_ver.as_deref(), Some("3.53.2"));
        assert!(r_dyn.needed.is_empty());
        assert_eq!(sqlite_so_witness_hit_count(&p_diff_dyn), 0);
        assert_eq!(sqlite_so_elf_parse_count(&p_diff_dyn), 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn elf_open_with_interp_head_cap_8k_matches_default_on_page1_dynstr() {
        use native_ruby_elf::{DynsymMode, Elf64File};

        let tmp = tempfile::tempdir().unwrap();
        let (bytes, _, _, _) = build_synth_sqlite_so(b"3.53.2", "libyaml-0.so.2");
        let p = tmp.path().join("psych_like.so");
        std::fs::write(&p, &bytes).unwrap();

        let default_elf = Elf64File::open_with_interp(&p, DynsymMode::None, false).unwrap();
        let cap8k_elf =
            Elf64File::open_with_interp_head_cap(&p, DynsymMode::None, false, 8_192).unwrap();
        assert_eq!(default_elf.needed, vec!["libyaml-0.so.2"]);
        assert_eq!(cap8k_elf.needed, default_elf.needed);
        assert_eq!(cap8k_elf.soname, default_elf.soname);
        assert_eq!(cap8k_elf.rpaths, default_elf.rpaths);
        assert_eq!(cap8k_elf.runpaths, default_elf.runpaths);
    }

    #[test]
    fn explicit_xdg_lazy_git_vci_fallback_avoids_git_probe_on_hit_and_falls_back_on_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("demo/rails-app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(repo.join(".git/vci")).unwrap();
        std::fs::write(repo.join(".git/vci/repo-id"), b"v1\nrepo\n").unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(xdg.join("vci/rails-light-v3")).unwrap();
        std::fs::write(xdg.join("vci/rails-light-v3/warm.json"), b"\"from-xdg\"").unwrap();

        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);

        // 1) Explicit XDG hit must NEVER touch `<repo>/.git/vci`.
        let roots_warm =
            RailsExternalCacheRoots::resolve(&proj, &proj, Some(&repo), None, true, &env);
        assert!(roots_warm.explicit_xdg_active);
        assert!(
            roots_warm.git_common_lazy.get().is_none(),
            "resolve() must not eagerly probe .git/vci under explicit XDG_CACHE_HOME"
        );
        let hit: Option<String> =
            roots_warm.read_bucket_with_lazy_fallback("rails-light-v3", |dirs| {
                let p = dirs[0].join("warm.json");
                std::fs::read_to_string(p.as_std_path())
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            });
        assert_eq!(hit.as_deref(), Some("from-xdg"));
        assert!(
            roots_warm.git_common_lazy.get().is_none(),
            "warm explicit XDG hit must leave .git/vci completely unprobed"
        );

        // 2) Cold explicit XDG miss lazily probes `<repo>/.git/vci` once, skips
        //    absent buckets via its entry snapshot, and hits populated repo-local
        //    fallback buckets.
        let xdg_cold = root.join("xdg-cold");
        std::fs::create_dir_all(xdg_cold.join("vci")).unwrap();
        std::fs::write(xdg_cold.join("vci/repo-id"), b"v1\nrepo\n").unwrap();
        let env_cold: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg_cold.as_str().into())]);

        let roots_cold =
            RailsExternalCacheRoots::resolve(&proj, &proj, Some(&repo), None, true, &env_cold);
        assert!(roots_cold.git_common_lazy.get().is_none());
        let miss: Option<String> =
            roots_cold.read_bucket_with_lazy_fallback("rails-light-v3", |_| Some("nope".into()));
        assert!(miss.is_none());
        let git_state = roots_cold
            .git_common_lazy
            .get()
            .expect("cold miss must lazily probe .git/vci once");
        assert!(git_state.exists);
        assert!(
            git_state
                .entries
                .as_ref()
                .is_some_and(|e| e.contains_key(OsStr::new("repo-id"))
                    && !e.contains_key(OsStr::new("rails-light-v3"))),
            ".git/vci snapshot must record existing entries so absent buckets skip ENOENT statx"
        );

        // Populate a repo-local fallback bucket in `.git/vci/rails-light-v3`
        // (even within the same second): `still_valid()` must invalidate
        // immediately and a fresh resolve must read the repo-local fallback.
        std::fs::create_dir_all(repo.join(".git/vci/rails-light-v3")).unwrap();
        std::fs::write(
            repo.join(".git/vci/rails-light-v3/fallback.json"),
            b"\"from-git-vci\"",
        )
        .unwrap();
        assert!(
            !roots_cold.still_valid(),
            "racy .git/vci with entry snapshot must invalidate fail-closed"
        );
        let roots_fb =
            RailsExternalCacheRoots::resolve(&proj, &proj, Some(&repo), None, true, &env_cold);
        let fb_hit: Option<String> =
            roots_fb.read_bucket_with_lazy_fallback("rails-light-v3", |dirs| {
                let p = dirs[0].join("fallback.json");
                std::fs::read_to_string(p.as_std_path())
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            });
        assert_eq!(fb_hit.as_deref(), Some("from-git-vci"));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn write_ld_so_cache_xdg_does_not_spill_duplicate_into_git_vci() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let xdg_bucket = root.join("xdg/vci/rails-ld-cache-v1");
        let git_bucket = root.join("repo/.git/vci/rails-ld-cache-v1");
        let ld_file = root.join("ld.so.cache");
        std::fs::write(&ld_file, b"synthetic-ld-cache-bytes").unwrap();
        // Backdate ld_file so `is_stat_racy` is false.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(ld_file.as_std_path())
            .unwrap()
            .set_modified(old)
            .unwrap();
        let st = stat_fingerprint(ld_file.as_std_path()).unwrap();
        // Skip only if ctime is still in the same second (cannot backdate ctime);
        // in that case wait 1.1s so `write_ld_so_cache_xdg` actually writes.
        if is_stat_racy(&st, current_unix_secs()) {
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }

        let dirs = vec![xdg_bucket.clone(), git_bucket.clone()];
        let key = ld_cache_xdg_key(ld_file.as_std_path(), &st);
        let mut entries = BTreeMap::new();
        entries.insert(
            "libdl.so.2".to_owned(),
            Some("/usr/lib/x86_64-linux-gnu/libdl.so.2".to_owned()),
        );

        // Two sequential/concurrent writers with `[xdg_bucket, git_bucket]` must
        // persist ONLY into `xdg_bucket` and NEVER create `git_bucket`.
        write_ld_so_cache_xdg(&dirs, &key, ld_file.as_std_path(), &st, &entries, false);
        write_ld_so_cache_xdg(&dirs, &key, ld_file.as_std_path(), &st, &entries, false);

        assert!(
            xdg_bucket.join(format!("{key}.json")).is_file(),
            "primary XDG bucket must contain the persisted ld.so.cache entry"
        );
        assert!(
            !git_bucket.exists(),
            "second writer must NOT spill a duplicate rails-ld-cache-v1 entry into .git/vci"
        );
    }

    #[test]
    fn probe_script_meta_racy_concurrent_singleflight_shares_and_invalidates_sequential() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("vci_probe_racy_conc.rb");
        std::fs::write(&probe, b"VERSION = \"1.0.0\"\n# fresh checkout\n").unwrap();

        // Newly written file is racy (`mtime_sec == now`), yet concurrent
        // threads joining the same active flight must share the result cleanly.
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let p = &probe;
                    s.spawn(move || {
                        b.wait();
                        read_probe_script_meta_cached_with_roots(p, None).unwrap().0
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for meta in &results {
            assert_eq!(meta.collector_version.as_deref(), Some("1.0.0"));
            assert_eq!(
                meta.size,
                b"VERSION = \"1.0.0\"\n# fresh checkout\n".len() as u64
            );
        }

        // Same-second sequential mutation MUST be observed immediately (fail-closed).
        std::fs::write(&probe, b"VERSION = \"2.0.0\"\n# updated\n").unwrap();
        let (after, _) = read_probe_script_meta_cached_with_roots(&probe, None).unwrap();
        assert_eq!(after.collector_version.as_deref(), Some("2.0.0"));
        assert_ne!(after.blake3, results[0].blake3);
    }

    #[cfg(unix)]
    #[test]
    fn external_cache_roots_dtype_handles_real_nondir_and_in_tree_symlink_buckets() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("demo/rails-app");
        let xdg = base.join("xdg");
        let outside = base.join("outside-bucket");
        let inside = repo.join("inside-bucket");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(xdg.join("vci/real-bucket")).unwrap();
        std::fs::write(xdg.join("vci/file-bucket"), b"not a dir").unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&inside).unwrap();
        symlink(&outside, xdg.join("vci/link-outside")).unwrap();
        symlink(&inside, xdg.join("vci/link-inside")).unwrap();

        // Wait >1s so `<xdg>/vci` directory mtime is non-racy and `read_dir_entry_kinds` populates.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let env: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(xdg.as_str()),
        )]);
        let roots = RailsExternalCacheRoots::resolve(&proj, &proj, Some(&repo), None, true, &env);
        assert!(roots.primary_user_entries.is_some());
        assert_eq!(
            roots.primary_existing_dir("real-bucket"),
            Some(xdg.join("vci/real-bucket"))
        );
        assert_eq!(roots.primary_existing_dir("file-bucket"), None);
        assert_eq!(roots.primary_existing_dir("absent-bucket"), None);
        assert_eq!(
            roots.primary_existing_dir("link-outside"),
            Some(xdg.join("vci/link-outside"))
        );
        // Symlink pointing inside the working tree MUST be rejected fail-closed!
        assert_eq!(roots.primary_existing_dir("link-inside"), None);
        assert!(
            !roots
                .write_dirs("link-inside")
                .contains(&xdg.join("vci/link-inside"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn from_non_symlink_path_with_roots_matches_and_fails_closed_on_symlink_parent() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("demo/rails-app");
        let ext_gems = base.join("ruby/lib/ruby/gems/3.4.0/gems");
        let bundler_dir = ext_gems.join("bundler-4.0.9");
        let in_proj_dir = proj.join("vendor/gems");
        let in_proj_gem = in_proj_dir.join("local-1.0.0");
        let link_parent = base.join("linked-gems");
        std::fs::create_dir_all(&bundler_dir).unwrap();
        std::fs::create_dir_all(&in_proj_gem).unwrap();
        symlink(&in_proj_dir, &link_parent).unwrap();

        let roots = RelocatableRoots::new_with_canonical(
            &proj,
            &repo,
            true,
            &[ext_gems.as_std_path().to_path_buf()],
        );
        let rp_fast =
            RelocatablePath::from_non_symlink_path_with_roots(bundler_dir.as_std_path(), &roots)
                .unwrap();
        let rp_full =
            RelocatablePath::from_path_with_roots(bundler_dir.as_std_path(), &roots).unwrap();
        assert_eq!(rp_fast, rp_full);
        assert_eq!(rp_fast, RelocatablePath::Absolute(bundler_dir.to_string()));

        // A non-symlink leaf under a symlinked parent pointing inside `project_dir`
        // MUST still resolve to `RelocatablePath::Project(...)`.
        let via_link = link_parent.join("local-1.0.0");
        let rp_link =
            RelocatablePath::from_non_symlink_path_with_roots(via_link.as_std_path(), &roots)
                .unwrap();
        assert_eq!(
            rp_link,
            RelocatablePath::Project("vendor/gems/local-1.0.0".to_owned())
        );
    }

    #[test]
    fn stat_fingerprints_batch_inflight_coalesces_concurrent_and_observes_sequential_mutation() {
        let t = tempfile::tempdir().unwrap();
        let f1 = t.path().join("a.so");
        let f2 = t.path().join("b.so");
        std::fs::write(&f1, b"v1-aaa").unwrap();
        std::fs::write(&f2, b"v1-bbb").unwrap();
        let paths = vec![f1.clone(), f2.clone()];

        let barrier = Arc::new(std::sync::Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let p = &paths;
                    s.spawn(move || {
                        b.wait();
                        stat_fingerprints_batch_inflight(p)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for res in &results {
            assert_eq!(res.len(), 2);
            assert_eq!(res[0].as_ref().map(|s| s.size), Some(6));
            assert_eq!(res[1].as_ref().map(|s| s.size), Some(6));
        }

        // Sequential mutation immediately after completion MUST be observed (0 retention).
        std::fs::write(&f2, b"v2-longer-content").unwrap();
        let after = stat_fingerprints_batch_inflight(&paths);
        assert_eq!(after[1].as_ref().map(|s| s.size), Some(17));
    }

    #[cfg(unix)]
    #[test]
    fn read_dir_kinds_handles_large_dir_and_symlinks_fail_closed() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join("scan");
        std::fs::create_dir_all(dir.join("real_dir")).unwrap();
        std::fs::write(dir.join("real_file.gemspec"), b"# spec\n").unwrap();
        symlink(dir.join("real_file.gemspec"), dir.join("link_file.gemspec")).unwrap();
        symlink(dir.join("real_dir"), dir.join("link_dir")).unwrap();

        // Populate > 400 entries with long names to force multiple 8 KiB
        // `SYS_getdents64` buffer refills on Linux.
        for i in 0..420 {
            let name = format!("gem_{i:04}_padding_for_multi_buffer_getdents64_scan.gemspec");
            std::fs::write(dir.join(name), b"").unwrap();
        }

        let kinds = read_dir_kinds(&dir).expect("read_dir_kinds should succeed");
        assert!(!kinds.contains_key(OsStr::new(".")));
        assert!(!kinds.contains_key(OsStr::new("..")));
        assert_eq!(
            kinds.get(OsStr::new("real_dir")).copied(),
            Some(DirEntryKind::Directory)
        );
        assert_eq!(
            kinds.get(OsStr::new("real_file.gemspec")).copied(),
            Some(DirEntryKind::RegularFile)
        );
        // Symlinks MUST be classified as `Other` (never `RegularFile`/`Directory`)
        // so callers fall back to `statx` / canonicalization fail-closed.
        assert_eq!(
            kinds.get(OsStr::new("link_file.gemspec")).copied(),
            Some(DirEntryKind::Other)
        );
        assert_eq!(
            kinds.get(OsStr::new("link_dir")).copied(),
            Some(DirEntryKind::Other)
        );
        for i in 0..420 {
            let name = format!("gem_{i:04}_padding_for_multi_buffer_getdents64_scan.gemspec");
            assert_eq!(
                kinds.get(OsStr::new(&name)).copied(),
                Some(DirEntryKind::RegularFile)
            );
        }

        assert!(read_dir_kinds(&root.join("missing")).is_none());
        assert!(read_dir_kinds(&dir.join("real_file.gemspec")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn read_dir_kinds_inflight_coalesces_concurrent_and_observes_sequential_mutation() {
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gems");
        std::fs::create_dir_all(dir.join("gem_a-1.0.0")).unwrap();
        std::fs::write(dir.join("spec_a.gemspec"), b"a").unwrap();

        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let d = &dir;
                    s.spawn(move || {
                        b.wait();
                        read_dir_kinds_inflight(d).expect("dir listing")
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for listing in &results {
            assert_eq!(
                listing.get(OsStr::new("gem_a-1.0.0")).copied(),
                Some(DirEntryKind::Directory)
            );
            assert_eq!(
                listing.get(OsStr::new("spec_a.gemspec")).copied(),
                Some(DirEntryKind::RegularFile)
            );
        }

        // Sequential mutation immediately after completion MUST be observed (0 retention).
        std::fs::remove_file(dir.join("spec_a.gemspec")).unwrap();
        std::fs::create_dir(dir.join("gem_b-2.0.0")).unwrap();
        let after = read_dir_kinds_inflight(&dir).expect("fresh listing");
        assert!(!after.contains_key(OsStr::new("spec_a.gemspec")));
        assert_eq!(
            after.get(OsStr::new("gem_b-2.0.0")).copied(),
            Some(DirEntryKind::Directory)
        );
    }

    #[cfg(unix)]
    #[test]
    fn preverify_and_verify_specs_populate_non_symlink_paths_fail_closed() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let bundle_path = root.join("external-vb");
        let vendor_root = bundle_path.join("ruby/3.4.0");
        let default_root = root.join("default_gems");
        let ext_target = root.join("symlink_targets");
        std::fs::create_dir_all(vendor_root.join("specifications")).unwrap();
        std::fs::create_dir_all(vendor_root.join("gems")).unwrap();
        std::fs::create_dir_all(default_root.join("specifications/default")).unwrap();
        std::fs::create_dir_all(default_root.join("gems")).unwrap();
        std::fs::create_dir_all(ext_target.join("symgem-1.0.0")).unwrap();
        std::fs::write(ext_target.join("symgem-1.0.0.gemspec"), b"# sym\n").unwrap();

        let mut selected = BTreeMap::new();
        for i in 0..DIR_SCAN_MIN_ENTRIES {
            let name = format!("gem{i}");
            let spec = LockSpec {
                name: name.clone(),
                version: "1.0.0".to_owned(),
                platform: "ruby".to_owned(),
                deps: Vec::new(),
            };
            let full = spec.full_name();
            std::fs::write(
                vendor_root
                    .join("specifications")
                    .join(format!("{full}.gemspec")),
                b"# real\n",
            )
            .unwrap();
            std::fs::create_dir_all(vendor_root.join("gems").join(&full)).unwrap();
            selected.insert(name, spec);
        }
        // Add one gem whose `.gemspec` AND gem directory are symlinks (`DT_LNK`).
        selected.insert(
            "symgem".to_owned(),
            LockSpec {
                name: "symgem".to_owned(),
                version: "1.0.0".to_owned(),
                platform: "ruby".to_owned(),
                deps: Vec::new(),
            },
        );
        let sym_spec = vendor_root.join("specifications/symgem-1.0.0.gemspec");
        let sym_dir = vendor_root.join("gems/symgem-1.0.0");
        symlink(ext_target.join("symgem-1.0.0.gemspec"), &sym_spec).unwrap();
        symlink(ext_target.join("symgem-1.0.0"), &sym_dir).unwrap();

        let bundle_cfg = BundleConfig {
            path: Some(bundle_path),
            isolated: true,
        };
        let env: ChildEnv = Some(vec![(
            "HOME".into(),
            root.to_string_lossy().into_owned().into(),
        )]);
        let precomputed = BTreeMap::new();

        let direct = verify_specs_on_disk(
            &selected,
            &bundle_cfg,
            "3.4.0",
            &default_root.to_string_lossy(),
            &env,
            &precomputed,
        )
        .expect("verify_specs_on_disk");

        let pre = preverify_vendor_root_specs(&selected, &vendor_root, &precomputed)
            .expect("preverify_vendor_root_specs");
        let via_pre = finish_verify_specs_on_disk(
            &selected,
            pre.gem_paths,
            pre.spec_files,
            pre.gem_dirs_by_name,
            pre.spec_files_by_name,
            pre.gem_path_stats,
            pre.spec_file_stats,
            pre.non_symlink_paths,
            &pre.remaining_spec_names,
            &bundle_cfg,
            "3.4.0",
            &default_root.to_string_lossy(),
            &env,
            &precomputed,
        )
        .expect("finish_verify_specs_on_disk");

        assert_eq!(direct.non_symlink_paths, via_pre.non_symlink_paths);
        for i in 0..DIR_SCAN_MIN_ENTRIES {
            let g_s = vendor_root
                .join(format!("gems/gem{i}-1.0.0"))
                .to_string_lossy()
                .into_owned();
            let s_s = vendor_root
                .join(format!("specifications/gem{i}-1.0.0.gemspec"))
                .to_string_lossy()
                .into_owned();
            assert!(
                direct.non_symlink_paths.contains(&g_s),
                "DT_DIR gem dir should be marked non-symlink"
            );
            assert!(
                direct.non_symlink_paths.contains(&s_s),
                "DT_REG gemspec should be marked non-symlink"
            );
            assert!(
                !direct.gem_path_stats.contains_key(&g_s),
                "DT_DIR gem dir should not emit per-gem statx"
            );
            assert!(
                !direct.spec_file_stats.contains_key(&s_s),
                "DT_REG gemspec should not emit per-gem statx"
            );
        }

        // Symlinked gem MUST NOT be in `non_symlink_paths` AND MUST retain full
        // `StatFingerprint` entries fail-closed.
        let sym_spec_s = sym_spec.to_string_lossy().into_owned();
        let sym_dir_s = sym_dir.to_string_lossy().into_owned();
        assert!(!direct.non_symlink_paths.contains(&sym_spec_s));
        assert!(!direct.non_symlink_paths.contains(&sym_dir_s));
        assert!(direct.spec_file_stats.contains_key(&sym_spec_s));
        assert!(direct.gem_path_stats.contains_key(&sym_dir_s));
    }

    #[cfg(unix)]
    #[test]
    fn relocatable_non_symlink_dir_caches_canon_parent_and_fails_closed_on_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("app");
        let ext_vb = base.join("shared-vb/ruby/3.4.0");
        let gem_dir = ext_vb.join("gems/tzinfo-data-1.2026.5");
        let data_rb = gem_dir.join("lib/tzinfo/data.rb");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(data_rb.parent().unwrap()).unwrap();
        std::fs::write(&data_rb, b"# tz\n").unwrap();

        // Symlink pointing INSIDE project_dir: `from_path_with_roots` must
        // resolve it to `RelocatablePath::Project(...)` fail-closed.
        let in_proj_gem = proj.join("vendor/real_gem");
        std::fs::create_dir_all(&in_proj_gem).unwrap();
        let sym_in_ext = ext_vb.join("gems/linked_into_proj");
        symlink(in_proj_gem.as_std_path(), sym_in_ext.as_std_path()).unwrap();

        let roots = RelocatableRoots::new_with_canonical(&proj, &repo, true, &[]);
        let rp_dir =
            RelocatablePath::from_non_symlink_dir_with_roots(gem_dir.as_std_path(), &roots)
                .expect("non-symlink external gem dir");
        assert!(matches!(rp_dir, RelocatablePath::Absolute(_)));

        // The gem dir should now be cached in `canon_parents`.
        {
            let map = roots.canon_parents.lock().unwrap();
            assert_eq!(
                map.get(gem_dir.as_std_path()).and_then(|o| o.as_deref()),
                Some(gem_dir.as_std_path())
            );
        }

        // Symlinked gem dir going through `from_path_with_roots` resolves into `Project`.
        let rp_sym = RelocatablePath::from_path_with_roots(sym_in_ext.as_std_path(), &roots)
            .expect("symlinked gem dir");
        assert_eq!(
            rp_sym,
            RelocatablePath::Project("vendor/real_gem".to_owned())
        );
    }
}
