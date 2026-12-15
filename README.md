# wincred

A small CLI for the Windows Credential Manager, designed to be invoked from WSL.

## Why

WSL has no native access to the Windows credential store. `wincred.exe` is a tiny
Windows binary (under 500 KB) you can call from Linux side via WSL's Windows interop
to read, write, list, and delete generic credentials owned by the current Windows user.

### Why not just use a Linux keyring under WSL?

You can install GNOME Keyring or KWallet inside Ubuntu WSL, but the UX is
awkward: each unlock pops a GUI dialog asking for a separate master password,
which interrupts CLI flows and breaks scripts running in headless terminals.

Windows Credential Manager avoids both: the vault is unlocked by the Windows
login the user already authenticated with, and there's no GUI prompt to
interrupt anything. As a bonus, entries are shared with Windows-side tools —
a token written by `git-credential-manager` or Python `keyring` on Windows is
the same entry `wincred get` reads from WSL, no duplicate storage.

## Install

Download `wincred.exe` from the [Releases](../../releases) page and put it on your
Windows `PATH`. From WSL, it's then directly callable as `wincred.exe`.

The fastest way, from PowerShell on the Windows side — this lands the binary
in `%USERPROFILE%\.local\bin`, which is on PATH if you have [uv](https://docs.astral.sh/uv/)
installed:

```powershell
iwr https://github.com/vivainio/wincred/releases/latest/download/wincred.exe -OutFile $HOME\.local\bin\wincred.exe
```

Or build from source:

```sh
cargo install --path .
```

## Usage

```
wincred get <target>              # print secret to stdout
wincred get <target> --json       # {"target":..,"username":..,"secret":..}
wincred set <target> [--user U]   # secret read from stdin
wincred delete <target>
wincred list [--prefix P] [--json]
```

Exit codes: `0` ok, `1` not found, `2` usage error, `3` OS error.

## Calling from WSL

Install the Python package into your app's WSL environment:

```sh
uv pip install wincred
```

```python
import wincred

token = wincred.get("github:my-pat")  # None if the target is missing
wincred.set("example:token", "value", username="alice")
wincred.delete("example:token")  # False if the target was already missing
```

The release wheel includes the Windows x86-64 executable. When an operation
needs Windows, the package installs its bundled copy if the executable in the
Windows `.local/bin` is missing or differs from the wheel. After a package
upgrade this happens automatically on the next operation that needs Windows.
Call `wincred.install()` or use the CLI to install it immediately:

```sh
uv tool install wincred
wincred-wsl install
TOKEN=$(wincred-wsl get 'github:my-pat')
```

The installer looks for a Windows `.local/bin` on your WSL PATH first, then uses
the Windows profile reported by `cmd.exe`. To develop from a source checkout,
install the package with `uv pip install .` and use an existing `wincred.exe`,
or place your Windows build at `python/wincred/wincred.exe` before building
the wheel.

The wrapper supports the same credential commands as `wincred.exe`.
Successful `get` results are cached for one hour in the Linux kernel keyring
for your WSL user via `libkeyutils.so.1`. Once a lookup is cached, both plain and JSON reads for that
target work while Windows interop is unavailable. A cache miss or unavailable
keyring uses `wincred.exe`. The wrapper clears its cache when you run `set`
or `delete`. After changing credentials from another tool, call
`wincred.clear_cache()` or run `wincred-wsl clear-cache` to make the next
read fetch from Windows. Otherwise, cached entries expire after one hour.

To call the Windows executable directly:

```sh
TOKEN=$(wincred.exe get 'github:my-pat' | tr -d '\r')
```

Strip `\r` because Windows binaries emit CRLF line endings.

## Performance

Round-trip times measured from WSL2 (Windows 11):

| Operation | Time |
| --- | --- |
| Single `wincred.exe get` | ~60 ms |
| 10 sequential gets | ~570 ms (~57 ms each) |
| PowerShell `-NoProfile` no-op (baseline) | ~345 ms |

Most of the 60 ms is WSL↔Windows interop and PE loader startup; the underlying
`CredReadW` call is microseconds. The native binary is ~6× faster than equivalent
PowerShell `Add-Type` + `CredRead` P/Invoke.

## Limitations

- Only handles `CRED_TYPE_GENERIC` credentials. Domain credentials are not exposed
  to user-mode reads by Windows.
- Credentials are scoped to the current Windows user.
- The secret crosses the WSL/Windows interop boundary in plaintext.

## License

MIT
