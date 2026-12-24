// Shared chrome for the vci docs: header, sidebar table of contents, pager,
// copy buttons, tabs and the theme toggle. Plain script, no build step.
(function () {
  var REPO = "https://github.com/PandelisZ/cryptographically-verifiable-ci-runner";
  var PAGES = [
    ["index.html", "Overview"],
    ["get-started.html", "Get started"],
    ["adapters.html", "Test runners"],
    ["examples.html", "Examples"],
    ["benchmarks.html", "Benchmarks"],
    ["configuration.html", "Configuration"],
    ["stores.html", "Stores"],
    ["github-actions.html", "GitHub Actions"],
    ["cli.html", "CLI"],
    ["security.html", "How it works"],
    ["releases.html", "Releases"],
  ];
  var here = location.pathname.split("/").pop() || "index.html";
  var root = document.documentElement;

  // Theme: follow the system unless the reader picked one.
  try {
    var saved = localStorage.getItem("vci-theme");
    if (saved) root.dataset.theme = saved;
  } catch (e) {}

  var ICON = {
    logo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--accent)"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/></svg>',
    theme: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    menu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
    gh: '<svg viewBox="0 0 16 16" fill="currentColor"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg>',
  };

  var header = document.createElement("header");
  header.className = "site-header";
  header.innerHTML =
    '<a class="brand" href="index.html">' + ICON.logo + "vci</a>" +
    '<nav class="top-nav" aria-label="Main">' +
    PAGES.map(function (p) {
      return '<a href="' + p[0] + '"' + (p[0] === here ? ' aria-current="page"' : "") + ">" + p[1] + "</a>";
    }).join("") +
    "</nav>" +
    '<div class="header-tools">' +
    '<button class="icon-btn" id="theme-btn" aria-label="Switch colour theme">' + ICON.theme + "</button>" +
    '<a class="icon-btn" href="' + REPO + '" aria-label="GitHub repository">' + ICON.gh + "</a>" +
    '<button class="icon-btn menu-btn" id="menu-btn" aria-label="Menu">' + ICON.menu + "</button>" +
    "</div>";
  document.body.prepend(header);

  document.getElementById("theme-btn").onclick = function () {
    var dark = root.dataset.theme
      ? root.dataset.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("vci-theme", root.dataset.theme); } catch (e) {}
  };
  document.getElementById("menu-btn").onclick = function () {
    header.querySelector(".top-nav").classList.toggle("open");
  };

  var main = document.querySelector("main");

  // Heading ids, anchors and the sidebar table of contents.
  var toc = document.querySelector(".toc");
  var heads = [].slice.call(main.querySelectorAll("h2, h3"));
  var links = [];
  var section = "";
  heads.forEach(function (h) {
    if (!h.id) {
      var id = h.textContent.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      // Repeated sub-headings ("What is recorded") get their section as a prefix.
      if (document.getElementById(id)) id = section + "-" + id;
      h.id = id;
    }
    if (h.tagName === "H2") section = h.id;
    if (h.closest(".card, .tabs, .steps") && h.tagName === "H3") return;
    if (toc) {
      var a = document.createElement("a");
      a.href = "#" + h.id;
      a.textContent = h.textContent;
      if (h.tagName === "H3") a.className = "sub";
      toc.appendChild(a);
      links.push([h, a]);
    }
    var anchor = document.createElement("a");
    anchor.className = "anchor";
    anchor.href = "#" + h.id;
    anchor.textContent = "#";
    anchor.setAttribute("aria-label", "Link to this section");
    h.appendChild(anchor);
  });
  // Ids are assigned above, after the browser tried to scroll to the hash.
  if (location.hash.length > 1) {
    var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (target) target.scrollIntoView();
  }
  if (toc && links.length) {
    var spy = function () {
      var current = links[0];
      links.forEach(function (l) {
        if (l[0].getBoundingClientRect().top < 120) current = l;
      });
      links.forEach(function (l) { l[1].classList.toggle("active", l === current); });
    };
    addEventListener("scroll", spy, { passive: true });
    spy();
  }

  // Wide tables scroll on their own.
  [].forEach.call(main.querySelectorAll("table"), function (t) {
    var w = document.createElement("div");
    w.className = "table-wrap";
    t.parentNode.insertBefore(w, t);
    w.appendChild(t);
  });

  // Diagrams keep a readable size on a phone and scroll sideways on their own.
  [].forEach.call(main.querySelectorAll('img[src^="assets/diagrams/"]'), function (img) {
    var w = document.createElement("div");
    w.className = "diagram-wrap";
    img.parentNode.insertBefore(w, img);
    w.appendChild(img);
  });

  // Syntax highlighting: Prism from cdnjs, language guessed from the content
  // when a block has no language-* class. Output blocks (data-nocopy) and
  // terminal mock-ups keep their hand-written colours.
  (function () {
    var blocks = [].filter.call(document.querySelectorAll("pre > code"), function (c) {
      var pre = c.parentNode;
      return pre.dataset.nocopy === undefined && !pre.closest(".term") && !/language-/.test(c.className);
    });
    if (!blocks.length) return;
    var guess = function (t) {
      if (/^\s*[\[{]/.test(t) && /[}\]]\s*$/.test(t) && /"\w+"\s*:/.test(t)) return "json";
      if (/^\s*(- )?(uses|runs-on|steps|jobs|with|on|env|name|permissions|run):/m.test(t)) return "yaml";
      if (/^\[\[?[\w.-]+\]\]?\s*$/m.test(t) || /^\w[\w.-]* = /m.test(t)) return "toml";
      if (/RSpec\.|\bexpect\(|^\s*(it|describe|require|end)\b|\bdo\s*$/m.test(t)) return "ruby";
      if (/^\s*(def|import|from|assert)\b|pytest\./m.test(t)) return "python";
      if (/^(\$ |vci |brew |curl |git |cd |export |npm |npx |uv |go |cargo |bundle |mise |ssh-keygen |ln |cat |echo |turso |gh )/m.test(t)) return "bash";
      return null;
    };
    var todo = [];
    blocks.forEach(function (c) {
      var lang = guess(c.textContent);
      if (lang) { c.classList.add("language-" + lang); todo.push(c); }
    });
    if (!todo.length) return;
    window.Prism = window.Prism || {};
    window.Prism.manual = true;
    var base = "https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/";
    var load = function (src, cb) {
      var el = document.createElement("script"); el.src = src; el.async = true; el.onload = cb; el.onerror = function () {};
      document.head.appendChild(el);
    };
    load(base + "prism.min.js", function () {
      load(base + "plugins/autoloader/prism-autoloader.min.js", function () {
        Prism.plugins.autoloader.languages_path = base + "components/";
        todo.forEach(function (c) { Prism.highlightElement(c); });
      });
    });
  })();

  // Copy buttons.
  var copyText = function (text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).catch(function () {
        return copyTextFallback(text);
      });
    }
    return copyTextFallback(text);
  };
  var copyTextFallback = function (text) {
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      ta.style.left = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        var ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) resolve();
        else reject(new Error("execCommand copy failed"));
      } catch (err) {
        document.body.removeChild(ta);
        reject(err);
      }
    });
  };

  [].forEach.call(document.querySelectorAll("pre"), function (pre) {
    if (pre.dataset.nocopy !== undefined) return;
    var b = document.createElement("button");
    b.className = "copy-btn";
    b.textContent = "Copy";
    b.onclick = function () {
      var text = pre.querySelector("code") ? pre.querySelector("code").innerText : pre.innerText;
      copyText(text.replace(/\n$/, "")).then(function () {
        b.textContent = "Copied";
        setTimeout(function () { b.textContent = "Copy"; }, 1400);
      });
    };
    pre.appendChild(b);
  });

  // Self-contained agent setup prompt & "Copy setup for agents" buttons.
  var AGENT_SETUP_PROMPT = [
    "# Set up vci (cryptographically verifiable CI) in this repository",
    "",
    "Configure `vci` for this repository step by step. Report what you find at each step, and ask before modifying shell profiles, creating keys, changing an existing `.vci/allowed_signers` or `[policy]`, or opening pull requests.",
    "",
    "## 1. Install or verify the `vci` CLI",
    "- Run `vci --version`.",
    "- If missing or outdated:",
    "  - **Homebrew (macOS & Linux, recommended — includes all collectors):**",
    "    ```sh",
    "    brew install pandelisz/tap/vci",
    "    ```",
    "  - **Without Homebrew (install script / Cargo, needs Rust 1.85+):**",
    "    ```sh",
    "    curl -fsSL https://raw.githubusercontent.com/PandelisZ/cryptographically-verifiable-ci-runner/main/scripts/install.sh | sh",
    "    ```",
    "    Then ensure `VCI_PY_PLUGIN`, `VCI_JS_PLUGIN`, and `VCI_RUBY_COLLECTOR` point at `~/.local/share/vci/{py/pytest-plugin,js/vitest-plugin,ruby/vci-collector}` (ask before editing shell profiles).",
    "  - **Prebuilt binaries:** https://github.com/PandelisZ/cryptographically-verifiable-ci-runner/releases",
    "- Requirements: `git`, `ssh-keygen` (OpenSSH 8.1+), and an Ed25519 SSH key.",
    "",
    "## 2. Inspect the repository",
    "- Find the repository root (`git rev-parse --show-toplevel`) and default branch (`git symbolic-ref --short refs/remotes/origin/HEAD`, e.g. `origin/main`).",
    "- Check whether `vci.toml`, `.vci/allowed_signers`, `.vci/identities.toml`, `.git-meta`, and `.github/workflows/` already exist.",
    "- Detect the test runner(s) and project directory/directories:",
    "  - `vitest` (Vitest 3.2–5, Node 22.15+; or `node-test` for `node --test`)",
    "  - `pytest` (uv project with `.python-version`, `uv.lock`, pytest 9, `UV_PYTHON_PREFERENCE=only-managed`)",
    "  - `go` (Go modules; exact Go version pinned)",
    "  - `cargo` (Rust via `rustup` and `rust-toolchain.toml`)",
    "  - `rails` (Rails 8 Minitest or RSpec; exact `.ruby-version`, `Gemfile.lock` with `x86_64-linux` platform, `gem \"tzinfo-data\"`)",
    "- Safety check on existing repositories: before running any store-reading command (`vci store info`, `plan`, `run`, `explain`, `fetch`, `push`), check `git diff origin/<default-branch> -- :/vci.toml`. If this checkout is unreviewed or modifies `[store] url` / `token_command`, prefix every `vci` command with `VCI_STORE=git-meta`.",
    "",
    "## 3. Initialize `vci.toml` and trust signers",
    "- If `vci.toml` does not exist yet, initialize it with the detected adapter(s) and the user's public SSH key (never generate a key silently):",
    "  ```sh",
    "  vci init --adapter <vitest|pytest|go|cargo|rails> --key ~/.ssh/id_ed25519.pub --principal <email-or-login>",
    "  # Add --project DIR if the project is not at repo root, and --no-install for Vitest.",
    "  ```",
    "- Review the generated files (`vci.toml`, `.vci/allowed_signers`, `.git-meta`):",
    "  - **SSH signers (`.vci/allowed_signers`):** one line per trusted developer or agent (`<principal> namespaces=\"vci-attest\" ssh-ed25519 <pubkey>`). Give coding agents their own key with an expiry (`valid-before=\"YYYYMMDD\"`).",
    "  - **Keyless GitHub Actions OIDC (optional):** run `vci init --oidc` (or create `.vci/identities.toml` + `gh attestation trusted-root > .vci/sigstore-trusted-root.json`) and list its principal in `policy.no_skip_refs_except = [\"github-actions\"]`.",
    "  - **Environment & policy (`vci.toml`):** keep `refs/heads/main` in `policy.no_skip_refs`, pin toolchains identically locally and in CI, and keep deterministic variables like `TZ = \"UTC\"` (and `CGO_ENABLED = \"0\"` for Go) in `[env] set`.",
    "",
    "## 4. Wire up GitHub Actions and attestation store",
    "- In `.github/workflows/*.yml`, after `actions/checkout@v4` with `fetch-depth: 0` and your pinned toolchain setup (on a hosted runner directly, not a `container:` job), add:",
    "  ```yaml",
    "  - uses: PandelisZ/cryptographically-verifiable-ci-runner@v2",
    "  ```",
    "- **Attestation store:** default is `git-meta` on `refs/meta/main` (no server or secrets required). Optional stores (`sqlite`, `postgres`, `libsql` / Turso) are configured via `VCI_STORE_URL`/`VCI_STORE_TOKEN` in CI and `[store]` + `token_command` locally. Never commit or print store credentials.",
    "- Remind the user that `vci.toml`, `.vci/allowed_signers` (and `.vci/identities.toml` if OIDC), and `.git-meta` must be merged to the default branch before CI skips anything.",
    "",
    "## 5. Verify and explain the daily loop",
    "- Run `vci env` and `vci store info` to verify configuration and store readiness.",
    "- On a feature branch, test the full local loop:",
    "  ```sh",
    "  vci run <unit> --key ~/.ssh/id_ed25519        # run tests, record observed inputs, sign attestation",
    "  vci plan --base-ref origin/<default-branch>  # inspect SKIP vs RUN decisions",
    "  vci push                                     # publish refs/meta/main (no-op on shared stores)",
    "  ```",
    "- If any attested unit still shows `RUN`, run `vci explain <unit> --base-ref origin/<default-branch>` and report the exact failing check.",
    "- Optional: install the official `vci` and `vci-setup` agent skills via `npx skills add PandelisZ/cryptographically-verifiable-ci-runner`.",
    "",
    "Docs: https://pandelisz.github.io/cryptographically-verifiable-ci-runner/"
  ].join("\n");

  var COPY_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  var CHECK_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

  [].forEach.call(document.querySelectorAll("[data-agent-setup-preview]"), function (el) {
    el.textContent = AGENT_SETUP_PROMPT;
  });

  [].forEach.call(document.querySelectorAll("[data-copy-agent-setup]"), function (btn) {
    var defaultLabel = btn.dataset.defaultLabel || btn.textContent.trim() || "Copy setup for agents";
    var timer = null;
    var render = function (copied) {
      btn.innerHTML = (copied ? CHECK_ICON : COPY_ICON) + '<span class="agent-copy-label">' + (copied ? "Copied!" : defaultLabel) + "</span>";
      btn.classList.toggle("is-copied", copied);
    };
    render(false);
    btn.addEventListener("click", function () {
      var container = btn.closest(".setup-actions") || btn.parentNode;
      var status = container ? container.querySelector("[data-copy-status]") : null;
      copyText(AGENT_SETUP_PROMPT).then(function () {
        if (timer) clearTimeout(timer);
        render(true);
        if (status) status.textContent = "Agent setup instructions copied to clipboard.";
        timer = setTimeout(function () {
          render(false);
          if (status) status.textContent = "";
        }, 2000);
      }).catch(function () {
        if (status) status.textContent = "Could not copy automatically. Open the prompt preview below to copy manually.";
      });
    });
  });

  // Tabs. Groups sharing data-sync switch together and remember the choice.
  [].forEach.call(document.querySelectorAll(".tabs"), function (tabs) {
    var panels = [].filter.call(tabs.children, function (c) { return c.classList.contains("tab-panel"); });
    var list = document.createElement("div");
    list.className = "tab-list";
    list.setAttribute("role", "tablist");
    var select = function (name, store) {
      var found = panels.some(function (p) { return p.dataset.tab === name; });
      if (!found) return;
      panels.forEach(function (p) { p.hidden = p.dataset.tab !== name; });
      [].forEach.call(list.children, function (b) {
        b.setAttribute("aria-selected", b.textContent === name ? "true" : "false");
      });
      if (store && tabs.dataset.sync) {
        try { localStorage.setItem("vci-tab-" + tabs.dataset.sync, name); } catch (e) {}
        [].forEach.call(document.querySelectorAll('.tabs[data-sync="' + tabs.dataset.sync + '"]'), function (other) {
          if (other !== tabs && other.vciSelect) other.vciSelect(name, false);
        });
      }
    };
    tabs.vciSelect = select;
    panels.forEach(function (p) {
      var b = document.createElement("button");
      b.setAttribute("role", "tab");
      b.textContent = p.dataset.tab;
      b.onclick = function () { select(p.dataset.tab, true); };
      list.appendChild(b);
    });
    tabs.prepend(list);
    var initial = panels[0].dataset.tab;
    try {
      var s = tabs.dataset.sync && localStorage.getItem("vci-tab-" + tabs.dataset.sync);
      if (s) initial = s;
    } catch (e) {}
    select(panels[0].dataset.tab, false);
    select(initial, false);
  });

  // Previous / next.
  var idx = PAGES.findIndex(function (p) { return p[0] === here; });
  if (idx > 0 && !document.body.classList.contains("home")) {
    var pager = document.createElement("nav");
    pager.className = "pager";
    var prev = PAGES[idx - 1], next = PAGES[idx + 1];
    pager.innerHTML =
      '<a href="' + prev[0] + '"><span>Previous</span>' + prev[1] + "</a>" +
      (next ? '<a class="next" href="' + next[0] + '"><span>Next</span>' + next[1] + "</a>" : "");
    main.appendChild(pager);
  }

  var footer = document.createElement("footer");
  footer.innerHTML =
    '<div class="inner"><span>vci is licensed under MIT.</span>' +
    '<span><a href="' + REPO + '">Source on GitHub</a> · <a href="' + REPO + '/blob/main/docs/REFERENCE.md">Full reference</a></span></div>';
  document.body.appendChild(footer);
})();
