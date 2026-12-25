//! Running `git` with a controlled environment.

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};

use camino::Utf8Path;

use crate::GitError;

/// Environment variables that would redirect git away from the repository we
/// point it at with `-C`, or change which index it uses.
const SCRUBBED_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_QUARANTINE_PATH",
];

/// Identity used for the metadata commit vci rewrites for push, so pushing
/// works where no git user is configured.
pub(crate) const IDENTITY: &[(&str, &str)] = &[
    ("GIT_AUTHOR_NAME", "vci"),
    ("GIT_AUTHOR_EMAIL", "vci@localhost"),
    ("GIT_COMMITTER_NAME", "vci"),
    ("GIT_COMMITTER_EMAIL", "vci@localhost"),
];

pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A git invocation under construction.
pub(crate) struct Git {
    cmd: Command,
    display: Vec<String>,
}

impl Git {
    /// `git -C <dir> ...` with a scrubbed, locale-neutral environment.
    pub fn at(dir: &Utf8Path) -> Self {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(dir.as_std_path());
        for var in SCRUBBED_ENV {
            cmd.env_remove(var);
        }
        cmd.env("LC_ALL", "C")
            .env("LANGUAGE", "C")
            // Never let `git status` and friends rewrite the user's index.
            .env("GIT_OPTIONAL_LOCKS", "0")
            // Paths we pass are literal paths, never globs or magic.
            .env("GIT_LITERAL_PATHSPECS", "1")
            // Read objects as they are, not as replace refs say.
            .env("GIT_NO_REPLACE_OBJECTS", "1");
        Git {
            cmd,
            display: Vec::new(),
        }
    }

    pub fn arg(mut self, a: impl AsRef<str>) -> Self {
        let a = a.as_ref();
        self.cmd.arg(a);
        self.display.push(a.to_owned());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for a in args {
            self = self.arg(a);
        }
        self
    }

    pub fn env(mut self, k: &str, v: impl AsRef<std::ffi::OsStr>) -> Self {
        self.cmd.env(k, v);
        self
    }

    fn describe(&self) -> String {
        self.display.join(" ")
    }

    /// The git subcommand (the first word that is neither an option nor the
    /// value of `-c`), for span attributes.
    #[allow(dead_code)]
    fn subcommand(&self) -> &str {
        let mut skip = false;
        for a in &self.display {
            if skip {
                skip = false;
            } else if a == "-c" {
                skip = true;
            } else if !a.starts_with('-') {
                return a;
            }
        }
        ""
    }

    /// Run and return the raw output whatever the exit status.
    pub fn output(mut self) -> Result<Output, GitError> {
        let _s = vci_core::span!(info, "vci.git.spawn", subcommand = self.subcommand());
        let slow = SlowGit::start(&self);
        self.cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null());
        let mut child = self.cmd.spawn()?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out_pipe = child.stdout.take().expect("stdout piped");
        let mut err_pipe = child.stderr.take().expect("stderr piped");
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe.read_to_end(&mut buf);
            buf
        });
        out_pipe.read_to_end(&mut stdout)?;
        stderr.extend(err_reader.join().unwrap_or_default());
        let status = child.wait()?;
        slow.done();
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    /// Run and require success; returns stdout bytes.
    pub fn run(self) -> Result<Vec<u8>, GitError> {
        let describe = self.describe();
        let out = self.output()?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(command_error(&describe, &out))
        }
    }

    /// Run, require success, and return stdout as trimmed UTF-8.
    pub fn run_str(self) -> Result<String, GitError> {
        let bytes = self.run()?;
        let s = String::from_utf8(bytes).map_err(|_| GitError::NonUtf8)?;
        Ok(s.trim_end_matches(['\n', '\r']).to_owned())
    }

    /// Like `output`, but also returns the command description for errors.
    pub fn output_described(self) -> Result<(String, Output), GitError> {
        let describe = self.describe();
        Ok((describe, self.output()?))
    }

    /// Run with `input` on stdin and return the raw output and description.
    pub fn output_described_with_stdin(
        mut self,
        input: &[u8],
    ) -> Result<(String, Output), GitError> {
        use std::io::Write as _;
        let describe = self.describe();
        let _s = vci_core::span!(info, "vci.git.spawn", subcommand = self.subcommand());
        let slow = SlowGit::start(&self);
        self.cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::piped());
        let mut child = self.cmd.spawn()?;
        let mut stdin = child.stdin.take().expect("stdin piped");
        let mut out_pipe = child.stdout.take().expect("stdout piped");
        let mut err_pipe = child.stderr.take().expect("stderr piped");
        let data = input.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe.read_to_end(&mut buf);
            buf
        });
        let mut stdout = Vec::new();
        out_pipe.read_to_end(&mut stdout)?;
        let stderr = err_reader.join().unwrap_or_default();
        let _ = writer.join();
        let status = child.wait()?;
        slow.done();
        Ok((
            describe,
            Output {
                status,
                stdout,
                stderr,
            },
        ))
    }

    /// Run with `input` on stdin and require success; returns stdout bytes.
    pub fn run_with_stdin(mut self, input: &[u8]) -> Result<Vec<u8>, GitError> {
        use std::io::Write as _;
        let describe = self.describe();
        let _s = vci_core::span!(
            info,
            "vci.git.spawn",
            subcommand = self.subcommand(),
            stdin_bytes = input.len()
        );
        self.cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let slow = SlowGit::start(&self);
        let mut child = self.cmd.spawn()?;
        let mut stdin = child.stdin.take().expect("stdin piped");
        let input = input.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let out = child.wait_with_output()?;
        let _ = writer.join();
        slow.done();
        let out = Output {
            status: out.status,
            stdout: out.stdout,
            stderr: out.stderr,
        };
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(command_error(&describe, &out))
        }
    }

    /// [`Git::run_with_stdin`], stopped once `stop` says so (asked every
    /// 10 ms): its process group (git's own children too, a transport and
    /// `index-pack`: git runs in a group of its own here) is killed, and it
    /// fails as stopped. `Ok(None)` when stopped, else as
    /// [`Git::run_with_stdin`].
    pub fn run_with_stdin_until(
        mut self,
        input: &[u8],
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<u8>>, GitError> {
        use std::io::Write as _;
        use std::os::unix::process::CommandExt as _;
        let describe = self.describe();
        let _s = vci_core::span!(
            info,
            "vci.git.spawn",
            subcommand = self.subcommand(),
            stdin_bytes = input.len()
        );
        self.cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let slow = SlowGit::start(&self);
        let mut child = self.cmd.spawn()?;
        let mut stdin = child.stdin.take().expect("stdin piped");
        let input = input.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let pipe = |r: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                if let Some(mut r) = r {
                    let _ = r.read_to_end(&mut b);
                }
                b
            })
        };
        let out = pipe(child.stdout.take().map(|r| Box::new(r) as _));
        let err = pipe(child.stderr.take().map(|r| Box::new(r) as _));
        let mut stopped = false;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if stop() {
                stopped = true;
                // The group, before the process is waited for (its id, the
                // group's, is not reused before then). After `--`, as
                // POSIX asks of a negative operand (procps' `kill` misreads
                // `-<pgid>` without it).
                let _ = Command::new("kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = child.kill();
                break child.wait()?;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let _ = writer.join();
        let stdout = out.join().unwrap_or_default();
        let stderr = err.join().unwrap_or_default();
        slow.done();
        if stopped {
            return Ok(None);
        }
        let out = Output {
            status,
            stdout,
            stderr,
        };
        if out.status.success() {
            Ok(Some(out.stdout))
        } else {
            Err(command_error(&describe, &out))
        }
    }

    /// Start a long-running command with piped stdin and stdout (stderr
    /// discarded), such as `cat-file --batch`.
    pub fn spawn_piped(mut self) -> Result<std::process::Child, GitError> {
        self.cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(self.cmd.spawn()?)
    }
}

pub(crate) fn command_error(describe: &str, out: &Output) -> GitError {
    GitError::Command {
        args: describe.to_owned(),
        status: out.status.to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    }
}

/// With `VCI_TIMING`, a git command that took 2 s or more is reported
/// (2.3.7: one question about history took about 25 s on vex's runners and
/// nothing else said which command).
struct SlowGit(Option<(String, std::time::Instant)>);

impl SlowGit {
    fn start(git: &Git) -> Self {
        SlowGit(
            std::env::var_os("VCI_TIMING")
                .is_some()
                .then(|| (git.describe(), std::time::Instant::now())),
        )
    }

    fn done(self) {
        if let Some((what, t)) = self.0 {
            let s = t.elapsed().as_secs_f64();
            if s >= 2.0 {
                let what: String = what.chars().take(200).collect();
                vci_core::timing_line!("slow git: {what}: {s:.2}s");
            }
        }
    }
}
