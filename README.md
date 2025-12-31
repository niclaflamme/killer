# 🦈 Killer

Find and kill processes by port or fuzzy match, with a fast TUI.

## Why
- Kill whatever owns a port, without hunting through `lsof` output.
- Fuzzy search across process names and command lines.
- Includes a confirmation modal to prevent accidental kills.

## Build for Nic Laflamme
- I store my custom binaries in `~/bin`.
- If you have `~/bin` in your path, you can build the program with `make for:nic`.

## Install
```bash
cargo build --release
cp target/release/killer ~/bin/killer
```

Or with the Makefile.
```bash
make for\:nic
```

## Usage
```bash
killer 3000
killer --port 3000
killer --fuzzy pgdog
killer --fuzzy pgdog --force
```

## TUI controls -- `VIM` style
- `j`/`k` or arrows: move.
- `Enter`: confirm and kill.
- `Esc` or `q`: cancel.

## Notes
- Only checked on macOS.
- Default is SIGTERM; use `--force` to send SIGKILL.
- Port lookups target LISTEN sockets only.

## Build
```bash
cargo check
cargo build --release
```
