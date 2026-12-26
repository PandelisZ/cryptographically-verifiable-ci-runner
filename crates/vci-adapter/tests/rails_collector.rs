//! Runs the Ruby collector's own tests (`ruby/vci-collector/test`) with the
//! Ruby the Rails fixture pins: `$VCI_TEST_RUBY_BIN`, else
//! `mise where ruby@<fixtures/rails-abcd/.ruby-version>`, else `ruby` on PATH
//! if it is a Ruby 3.4. Prints `SKIPPED:` and passes when none is found.

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_owned()
}

fn version(ruby: &Path) -> Option<String> {
    let out = Command::new(ruby)
        .args(["-e", "print RUBY_VERSION"])
        .env_remove("RUBYOPT")
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn find_ruby() -> Option<PathBuf> {
    let want = std::fs::read_to_string(workspace_root().join("fixtures/rails-abcd/.ruby-version"))
        .unwrap()
        .trim()
        .to_owned();
    let mut candidates = Vec::new();
    if let Some(d) = std::env::var_os("VCI_TEST_RUBY_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(d).join("ruby"));
    }
    if let Ok(out) = Command::new("mise")
        .args(["where", &format!("ruby@{want}")])
        .output()
        && out.status.success()
    {
        candidates.push(
            Path::new(String::from_utf8_lossy(&out.stdout).trim())
                .join("bin")
                .join("ruby"),
        );
    }
    candidates.push(PathBuf::from("ruby"));
    candidates
        .into_iter()
        .find(|r| version(r).is_some_and(|v| v.starts_with("3.4.")))
}

#[test]
fn ruby_collector_tests() {
    let Some(ruby) = find_ruby() else {
        eprintln!("SKIPPED: no Ruby 3.4 found (set VCI_TEST_RUBY_BIN or install it with mise)");
        return;
    };
    let mut cmd = Command::new(&ruby);
    cmd.arg(workspace_root().join("ruby/vci-collector/test/collector_test.rb"))
        .current_dir(workspace_root());
    for k in [
        "RUBYOPT",
        "RUBYLIB",
        "BUNDLE_GEMFILE",
        "VCI_OUT",
        "VCI_RAILS_MODE",
    ] {
        cmd.env_remove(k);
    }
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("{text}");
    assert!(out.status.success(), "ruby collector tests failed:\n{text}");
    assert!(text.contains(" 0 failures, 0 errors"), "{text}");
}

#[test]
fn rails_probe_script_xdg_cache_and_concurrent_light_probe_parity() {
    use camino::Utf8PathBuf;
    use vci_adapter::{Adapter as _, RUBY_BIN_ENV, RailsAdapter};

    let Some(ruby) = find_ruby() else {
        eprintln!("SKIPPED: no Ruby 3.4 found");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let xdg = root.join("xdg");
    let col_dir = root.join("collector");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&col_dir).unwrap();
    let src_col = workspace_root().join("ruby/vci-collector");
    for name in ["vci_collector.rb", "vci_probe.rb"] {
        let dst = col_dir.join(name);
        std::fs::copy(src_col.join(name), &dst).unwrap();
    }

    // Build two minimal co-located projects with static zero-gem lockfiles so
    // the native ELF fast path runs deterministically without external gems.
    let rails_app = root.join("app-rails");
    let rspec_app = root.join("app-rspec");
    for (app, runner_gem, runner_ver) in [
        (&rails_app, "minitest", "5.25.0"),
        (&rspec_app, "rspec-core", "3.13.0"),
    ] {
        std::fs::create_dir_all(app.join("config")).unwrap();
        std::fs::create_dir_all(app.join(".bundle")).unwrap();
        std::fs::create_dir_all(app.join("vendor/bundle/ruby/3.4.0/specifications")).unwrap();
        for (g, v) in [("railties", "8.1.3"), (runner_gem, runner_ver)] {
            std::fs::create_dir_all(app.join(format!("vendor/bundle/ruby/3.4.0/gems/{g}-{v}/lib")))
                .unwrap();
            std::fs::write(
                app.join(format!(
                    "vendor/bundle/ruby/3.4.0/specifications/{g}-{v}.gemspec"
                )),
                format!("Gem::Specification.new {{ |s| s.name = \"{g}\"; s.version = \"{v}\" }}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            app.join("Gemfile"),
            format!("source \"https://rubygems.org\"\ngem \"railties\"\ngem \"{runner_gem}\"\n"),
        )
        .unwrap();
        std::fs::write(
            app.join("Gemfile.lock"),
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    {runner_gem} ({runner_ver})\n    railties (8.1.3)\n\nPLATFORMS\n  ruby\n  x86_64-linux\n  x86_64-linux-gnu\n  arm64-darwin\n\nDEPENDENCIES\n  {runner_gem}\n  railties\n\nBUNDLED WITH\n   4.0.9\n"
            ),
        )
        .unwrap();
        std::fs::write(
            app.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
        )
        .unwrap();
        std::fs::write(
            app.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
    }
    // Wait past the copy's ctime second so `is_stat_racy` allows XDG caching.
    std::thread::sleep(std::time::Duration::from_millis(1_100));

    let env: vci_adapter::ChildEnv = Some(vec![
        ("XDG_CACHE_HOME".into(), xdg.as_os_str().to_os_string()),
        (RUBY_BIN_ENV.into(), ruby.as_os_str().to_os_string()),
        ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
    ]);

    let col_dir_utf8 = Utf8PathBuf::from_path_buf(col_dir.clone()).unwrap();
    let rails_dir = Utf8PathBuf::from_path_buf(rails_app).unwrap();
    let rspec_dir = Utf8PathBuf::from_path_buf(rspec_app).unwrap();

    // 1) Concurrent cold probe of rails + rspec exercises shared base-Ruby
    //    singleflight overlap and writes `rails-probe-script-v1`.
    let (v_rails_cold, v_rspec_cold) = std::thread::scope(|s| {
        let h_rails = s.spawn(|| {
            let a = RailsAdapter::new(&rails_dir).with_collector(col_dir_utf8.clone());
            a.tool_versions_with_env(&env).expect("rails cold probe")
        });
        let h_rspec = s.spawn(|| {
            let a = RailsAdapter::new(&rspec_dir).with_collector(col_dir_utf8.clone());
            a.tool_versions_with_env(&env).expect("rspec cold probe")
        });
        (h_rails.join().unwrap(), h_rspec.join().unwrap())
    });

    let base_ruby_dir = xdg.join("vci/rails-base-ruby-v1");
    let probe_script_dir = xdg.join("vci/rails-probe-script-v1");
    let has_base_ruby =
        base_ruby_dir.is_dir() && std::fs::read_dir(&base_ruby_dir).unwrap().next().is_some();
    let has_probe_script = probe_script_dir.is_dir()
        && std::fs::read_dir(&probe_script_dir)
            .unwrap()
            .next()
            .is_some();
    // Cold base-Ruby owner coalesces `probe_script` inside `rails-base-ruby-v1`
    // (avoiding a separate `rails-probe-script-v1` file); when another test in
    // this process already warmed the in-process base-Ruby singleflight, the
    // standalone `rails-probe-script-v1` fallback is written instead.
    assert!(
        has_base_ruby || has_probe_script,
        "expected coalesced rails-base-ruby-v1 or standalone rails-probe-script-v1 XDG entry after cold probe"
    );
    if has_base_ruby {
        let first = std::fs::read_dir(&base_ruby_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&first).unwrap()).unwrap();
        let entry: serde_json::Value = serde_json::from_str(
            envelope
                .get("payload")
                .and_then(|v| v.as_str())
                .expect("expected checked-cache payload"),
        )
        .unwrap();
        assert!(
            entry.get("probe_script").is_some_and(|v| !v.is_null()),
            "expected coalesced probe_script inside rails-base-ruby-v1"
        );
        assert!(
            !has_probe_script,
            "expected zero standalone rails-probe-script-v1 files when coalesced into rails-base-ruby-v1"
        );
    }

    // 2) Delete `rails-light-v3` so only the probe-script / base-ruby bucket is
    //    warm, and verify a fresh probe produces identical tool versions.
    let keep_bucket = if has_base_ruby {
        "rails-base-ruby-v1"
    } else {
        "rails-probe-script-v1"
    };
    for entry in std::fs::read_dir(xdg.join("vci")).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().and_then(|n| n.to_str()) != Some(keep_bucket) {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
    let v_rails_warm_ps = RailsAdapter::new(&rails_dir)
        .with_collector(col_dir_utf8.clone())
        .tool_versions_with_env(&env)
        .expect("rails probe with warm rails-probe-script-v1");
    assert_eq!(v_rails_warm_ps, v_rails_cold);
    assert_eq!(v_rspec_cold.ruby_libs, v_rails_cold.ruby_libs);

    // 3) Mutate `VERSION` in `vci_probe.rb` -> must invalidate `rails-probe-script-v1`
    //    and `rails-light-v3` fail-closed and surface the new collector version.
    let probe_dst = col_dir.join("vci_probe.rb");
    let orig = std::fs::read_to_string(&probe_dst).unwrap();
    let updated = orig.replacen("VERSION = \"", "VERSION = \"99.", 1);
    assert_ne!(updated, orig);
    std::fs::write(&probe_dst, &updated).unwrap();
    let v_rails_edited = RailsAdapter::new(&rails_dir)
        .with_collector(col_dir_utf8)
        .tool_versions_with_env(&env)
        .expect("rails probe after vci_probe.rb edit");
    assert_ne!(v_rails_edited.ruby_libs, v_rails_cold.ruby_libs);
    assert!(
        v_rails_edited.ruby_libs.contains("collector=99."),
        "expected updated collector version in ruby_libs, got {:?}",
        v_rails_edited.ruby_libs
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn colocated_rails_rspec_ld_cache_rbconfig_xdg_and_spec_walk_parity() {
    use camino::Utf8PathBuf;
    use vci_adapter::{Adapter as _, ChildEnv, RUBY_BIN_ENV, RailsAdapter};

    let Some(ruby) = find_ruby() else {
        eprintln!("SKIPPED: no Ruby 3.4 found");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let xdg = root.join("xdg");
    let col_dir = root.join("collector");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&col_dir).unwrap();
    let src_col = workspace_root().join("ruby/vci-collector");
    for name in ["vci_collector.rb", "vci_probe.rb"] {
        std::fs::copy(src_col.join(name), col_dir.join(name)).unwrap();
    }

    let rails_app = root.join("app-rails");
    let rspec_app = root.join("app-rspec");
    for (app, runner_gem, runner_ver) in [
        (&rails_app, "minitest", "5.25.0"),
        (&rspec_app, "rspec-core", "3.13.0"),
    ] {
        std::fs::create_dir_all(app.join("config")).unwrap();
        std::fs::create_dir_all(app.join(".bundle")).unwrap();
        std::fs::create_dir_all(app.join("vendor/bundle/ruby/3.4.0/specifications")).unwrap();
        for (g, v) in [("railties", "8.1.3"), (runner_gem, runner_ver)] {
            std::fs::create_dir_all(app.join(format!("vendor/bundle/ruby/3.4.0/gems/{g}-{v}/lib")))
                .unwrap();
            std::fs::write(
                app.join(format!(
                    "vendor/bundle/ruby/3.4.0/specifications/{g}-{v}.gemspec"
                )),
                format!("Gem::Specification.new {{ |s| s.name = \"{g}\"; s.version = \"{v}\" }}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            app.join("Gemfile"),
            format!("source \"https://rubygems.org\"\ngem \"railties\"\ngem \"{runner_gem}\"\n"),
        )
        .unwrap();
        std::fs::write(
            app.join("Gemfile.lock"),
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    {runner_gem} ({runner_ver})\n    railties (8.1.3)\n\nPLATFORMS\n  ruby\n  x86_64-linux\n  x86_64-linux-gnu\n  arm64-darwin\n\nDEPENDENCIES\n  {runner_gem}\n  railties\n\nBUNDLED WITH\n   4.0.9\n"
            ),
        )
        .unwrap();
        std::fs::write(
            app.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
        )
        .unwrap();
        std::fs::write(
            app.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
    }
    std::fs::create_dir_all(rspec_app.join("spec/models")).unwrap();
    std::fs::create_dir_all(rspec_app.join("spec/support")).unwrap();
    std::fs::create_dir_all(rspec_app.join("spec/factories")).unwrap();
    std::fs::write(rspec_app.join(".rspec"), "--require spec_helper\n").unwrap();
    std::fs::write(
        rspec_app.join("spec/spec_helper.rb"),
        "RSpec.configure { |c| c.order = :random }\n",
    )
    .unwrap();
    std::fs::write(
        rspec_app.join("spec/models/a_spec.rb"),
        "RSpec.describe {}\n",
    )
    .unwrap();
    std::fs::write(
        rspec_app.join("spec/support/helper.rb"),
        "module SupportHelper; end\n",
    )
    .unwrap();
    std::fs::write(
        rspec_app.join("spec/factories/users.rb"),
        "module UserFactory; end\n",
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1_100));

    let env: ChildEnv = Some(vec![
        ("XDG_CACHE_HOME".into(), xdg.as_os_str().to_os_string()),
        (RUBY_BIN_ENV.into(), ruby.as_os_str().to_os_string()),
        ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
    ]);

    let col_dir_utf8 = Utf8PathBuf::from_path_buf(col_dir).unwrap();
    let rails_dir = Utf8PathBuf::from_path_buf(rails_app).unwrap();
    let rspec_dir = Utf8PathBuf::from_path_buf(rspec_app).unwrap();

    // 1) Cold concurrent probe of co-located rails + rspec writes
    //    `rails-ld-cache-v1` and `rails-rbconfig-v1` in XDG.
    let (v_rails_cold, v_rspec_cold) = std::thread::scope(|s| {
        let h_rails = s.spawn(|| {
            let a = RailsAdapter::new(&rails_dir).with_collector(col_dir_utf8.clone());
            a.tool_versions_with_env(&env).expect("rails cold probe")
        });
        let h_rspec = s.spawn(|| {
            let a = RailsAdapter::new(&rspec_dir).with_collector(col_dir_utf8.clone());
            a.tool_versions_with_env(&env).expect("rspec cold probe")
        });
        (h_rails.join().unwrap(), h_rspec.join().unwrap())
    });

    // Wait >1s so newly written XDG entries are strictly non-racy.
    std::thread::sleep(std::time::Duration::from_millis(1_100));

    let base_ruby_bucket = xdg.join("vci/rails-base-ruby-v1");
    let ld_bucket = xdg.join("vci/rails-ld-cache-v1");
    let rbcfg_bucket = xdg.join("vci/rails-rbconfig-v1");
    let probe_script_bucket = xdg.join("vci/rails-probe-script-v1");
    // When this test owned the process-wide base-Ruby singleflight (always true
    // when run standalone, and true for whichever parallel test wins the cold
    // flight), `ld_so_cache`, `rbconfig_extracted`, and `probe_script` must be
    // coalesced inside `rails-base-ruby-v1` with zero standalone sub-bucket
    // file writes.
    if base_ruby_bucket.is_dir() {
        let first = std::fs::read_dir(&base_ruby_bucket)
            .unwrap()
            .next()
            .expect("expected rails-base-ruby-v1 entry")
            .unwrap()
            .path();
        let envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&first).unwrap()).unwrap();
        let entry: serde_json::Value = serde_json::from_str(
            envelope
                .get("payload")
                .and_then(|v| v.as_str())
                .expect("expected checked-cache payload"),
        )
        .unwrap();
        assert!(
            entry.get("ld_so_cache").is_some_and(|v| !v.is_null()),
            "expected coalesced ld_so_cache inside rails-base-ruby-v1"
        );
        assert!(
            entry
                .get("rbconfig_extracted")
                .is_some_and(|v| !v.is_null()),
            "expected coalesced rbconfig_extracted inside rails-base-ruby-v1"
        );
        assert!(
            !ld_bucket.is_dir(),
            "expected no standalone rails-ld-cache-v1 dir when coalesced into rails-base-ruby-v1"
        );
        assert!(
            !rbcfg_bucket.is_dir(),
            "expected no standalone rails-rbconfig-v1 dir when coalesced into rails-base-ruby-v1"
        );
        assert!(
            !probe_script_bucket.is_dir(),
            "expected no standalone rails-probe-script-v1 dir when coalesced into rails-base-ruby-v1"
        );
    }

    // 2) Keep ONLY the coalesced `rails-base-ruby-v1` bucket (drop
    //    `rails-light-v3` and any other buckets) and verify exact ToolVersions
    //    parity.
    for entry in std::fs::read_dir(xdg.join("vci")).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().and_then(|n| n.to_str());
        if name != Some("rails-base-ruby-v1") {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
    let v_rails_partial = RailsAdapter::new(&rails_dir)
        .with_collector(col_dir_utf8.clone())
        .tool_versions_with_env(&env)
        .expect("rails probe with warm ld+rbconfig caches");
    let v_rspec_partial = RailsAdapter::new(&rspec_dir)
        .with_collector(col_dir_utf8)
        .tool_versions_with_env(&env)
        .expect("rspec probe with warm ld+rbconfig caches");
    assert_eq!(v_rails_partial, v_rails_cold);
    assert_eq!(v_rspec_partial, v_rspec_cold);

    // 3) Repeated `list_test_files` on rspec-app hits memoized spec/ walk with identical output.
    let rspec_adapter = RailsAdapter::new(&rspec_dir);
    let specs_1 = rspec_adapter.list_test_files(&env).expect("list specs 1");
    let specs_2 = rspec_adapter.list_test_files(&env).expect("list specs 2");
    assert_eq!(specs_1.len(), 1);
    assert_eq!(
        specs_1.iter().map(|f| &f.abs).collect::<Vec<_>>(),
        specs_2.iter().map(|f| &f.abs).collect::<Vec<_>>()
    );
}
