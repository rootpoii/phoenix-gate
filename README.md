# **BUILD DOES NOT WORK RIGHT NOW**

# Phoenix Gate

A small Windows tool that starts Discord Phoenix with its access gate open. It patches one function in the new
process before Discord runs its first instruction, then exits. There is no DLL, no plugin, and no Phoenix file is
changed.

## Download
https://phoenix.endcord.com

## What it does

1. Starts `Discord.exe` with `CREATE_SUSPENDED`.
2. Reads the mapped image of the new process.
3. Finds `client.access.read` using the locators in `manifest.json`.
4. Writes `B0 02 C3` (`mov al, 2; ret`) at the start of the function.
5. Resumes the process and exits. Phoenix keeps running.

The patch makes the access read return `2` immediately instead of reading the real access state.

If the function can't be found or the write fails, the process is resumed unchanged, so Discord still starts. The
tool prints the reason and exits with code 1.

## Requirements

- Windows 10 or 11, x64.
- Discord Phoenix. The default location is `%LOCALAPPDATA%\DiscordPhoenix\app\Discord.exe`; use `--exe` if it is
  installed somewhere else.
- Rust stable, only if you build from source.

## Usage

```text
phoenix-gate [--restart] [--exe <Discord.exe>] [--dry-run]
```

```powershell
phoenix-gate
phoenix-gate --restart
phoenix-gate --exe "D:\DiscordPhoenix\app\Discord.exe"
phoenix-gate --dry-run
```

- `--restart` closes a running Phoenix that was started from the same `Discord.exe` before launching a new one.
  Without it, the tool stops with an error if Phoenix is already running (except with `--dry-run`).
- `--exe` sets the path to `Discord.exe`.
- `--dry-run` starts Phoenix suspended, resolves the function and writes the patch, then closes the process without
  letting Discord run. This is the quickest way to check whether a Phoenix update broke the locators.
- `-h`, `--help` prints the usage line.

Exit codes: `0` success, `1` launch or patch error, `2` bad arguments.

## Log

The tool prints every step and writes the same lines to `phoenix-gate.log` next to the executable. The log is
overwritten on each run.

## How it finds the function

Phoenix updates move code around, so fixed offsets don't survive. The scanner reads the image's strings and
cross-references instead:

- `client.access.page` is found by the `desktop_access_gate_blocked` string.
- `client.access.read` is the small function called by that page function.

Both rules live in `manifest.json`. The scanner is generic; the manifest is the only part that knows what to look
for. When a build changes the surrounding code, resolution fails cleanly and nothing is patched.

## Build

```powershell
cargo build --release -p phoenix-gate
```

The executable is `target\release\phoenix-gate.exe`.

```powershell
cargo test
```

The test checks that `manifest.json` still has both gates and that the read is reached through the page stub.

## Source layout

```text
src/main.rs      command line, log, default Phoenix path
src/app.rs       launch, image read, resolve, patch
manifest.json    locators for the access gate
scanner/         string and cross-reference scanner
```

## Notes

- The tool only writes to the memory of the process it started. It doesn't modify the Phoenix installation.
- Because it writes to another process's memory, some antivirus tools may flag it.
- Phoenix's own build-expiry banner is unrelated and stays as it is.
- This is an unofficial tool and is not affiliated with Phoenix or Discord.

## License

MIT.
