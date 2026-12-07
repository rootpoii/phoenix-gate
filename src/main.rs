//! phoenix-gate: starts Discord Phoenix with its access gate open.

use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(windows)]
use std::io::Write;

#[cfg(windows)]
mod app;

const USAGE: &str = "usage: phoenix-gate [--restart] [--exe <Discord.exe>] [--dry-run]";

fn main() -> ExitCode {
    let mut restart = false;
    let mut dry_run = false;
    let mut exe = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--restart" => restart = true,
            "--dry-run" => dry_run = true,
            "--exe" => {
                let Some(value) = args.next() else {
                    return usage("--exe needs a path");
                };
                exe = Some(PathBuf::from(value));
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => return usage(&format!("unknown argument {other}")),
        }
    }

    #[cfg(windows)]
    {
        let Some(exe) = exe.or_else(default_exe) else {
            eprintln!("Discord Phoenix isn't in %LOCALAPPDATA%\\DiscordPhoenix; pass --exe");
            return ExitCode::from(1);
        };
        let mut log = Log::new(log_path());
        match app::run(&exe, restart, dry_run, &mut log) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log.line(&format!("error: {error}"));
                ExitCode::from(1)
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (restart, dry_run, exe);
        eprintln!("phoenix-gate runs on Windows");
        ExitCode::from(1)
    }
}

fn usage(problem: &str) -> ExitCode {
    eprintln!("{problem}");
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(windows)]
struct Log {
    file: Option<std::fs::File>,
}

#[cfg(windows)]
impl Log {
    fn new(path: Option<PathBuf>) -> Self {
        Self { file: path.and_then(|path| std::fs::File::create(path).ok()) }
    }

    fn line(&mut self, text: &str) {
        println!("{text}");
        if let Some(file) = &mut self.file {
            let _ = writeln!(file, "{text}");
        }
    }
}

#[cfg(windows)]
fn log_path() -> Option<PathBuf> {
    std::env::current_exe().ok().map(|exe| exe.with_file_name("phoenix-gate.log"))
}

#[cfg(windows)]
fn default_exe() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let exe = PathBuf::from(local).join("DiscordPhoenix").join("app").join("Discord.exe");
    exe.is_file().then_some(exe)
}
