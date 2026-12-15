"""Access Windows Credential Manager from Python running in WSL."""

from __future__ import annotations

import ctypes
import errno
import hashlib
from importlib import resources
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager

CACHE_TTL = 3600
INTEROP_TIMEOUT = 5
USER_KEYRING = -4
THREAD_KEYRING = -1
CACHE_NAME = b"wincred:wsl-cache"
OWNER_PERMISSIONS = 0x003F0000


def load_keyutils():
    lib = ctypes.CDLL("libkeyutils.so.1", use_errno=True)
    lib.add_key.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int,
    ]
    signatures = {
        "keyctl_search": [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int],
        "keyctl_read": [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t],
        "keyctl_setperm": [ctypes.c_int, ctypes.c_uint],
        "keyctl_set_timeout": [ctypes.c_int, ctypes.c_uint],
        "keyctl_link": [ctypes.c_int, ctypes.c_int],
        "keyctl_unlink": [ctypes.c_int, ctypes.c_int],
        "keyctl_clear": [ctypes.c_int],
    }
    for name, argtypes in signatures.items():
        function = getattr(lib, name)
        function.argtypes = argtypes
        function.restype = ctypes.c_long
    return lib


def checked(result):
    if result == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


class CredentialCache:
    def __init__(self):
        self.lib = load_keyutils()

    def ring(self):
        return checked(self.lib.keyctl_search(USER_KEYRING, b"keyring", CACHE_NAME, 0))

    def read(self, target):
        try:
            key = checked(self.lib.keyctl_search(self.ring(), b"user", target, 0))
            size = checked(self.lib.keyctl_read(key, None, 0))
            buffer = ctypes.create_string_buffer(size)
            length = checked(self.lib.keyctl_read(key, buffer, size))
            if length <= size:
                return buffer.raw[:length]
        except OSError:
            pass
        return None

    def store(self, target, payload):
        try:
            ring = self.ring()
        except OSError:
            ring = self.publish(b"keyring", CACHE_NAME, b"", USER_KEYRING)
        self.publish(b"user", target, payload, ring, CACHE_TTL)

    def publish(self, key_type, description, payload, destination, ttl=None):
        key = checked(self.lib.add_key(
            key_type, description, payload, len(payload), THREAD_KEYRING
        ))
        try:
            checked(self.lib.keyctl_setperm(key, OWNER_PERMISSIONS))
            if ttl is not None:
                checked(self.lib.keyctl_set_timeout(key, ttl))
            checked(self.lib.keyctl_link(key, destination))
            return key
        finally:
            checked(self.lib.keyctl_unlink(key, THREAD_KEYRING))

    def clear(self):
        try:
            checked(self.lib.keyctl_clear(self.ring()))
        except OSError as exc:
            if exc.errno != errno.ENOKEY:
                raise


@contextmanager
def locked_cache():
    import fcntl

    # Serialize reads and mutations across wrapper processes sharing the user keyring.
    fd = None
    try:
        try:
            cache = CredentialCache()
            lock_dir = Path("/tmp") / f"wincred-wsl-{os.getuid()}"
            lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(lock_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if os.fstat(fd).st_uid != os.getuid():
                raise PermissionError("The wincred cache lock directory has a different owner")
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            cache = None
        yield cache
    finally:
        if fd is not None:
            os.close(fd)


def get_request(args):
    """Recognize cacheable get forms and leave other syntax to the native CLI."""
    options = True
    json_count = 0
    positionals = []
    for arg in args:
        if options and arg == "--json":
            json_count += 1
        elif options and arg == "--" and positionals == ["get"]:
            options = False
        elif options and arg.startswith("-"):
            return None
        else:
            positionals.append(arg)

    if json_count <= 1 and len(positionals) == 2 and positionals[0] == "get":
        return positionals[1], bool(json_count)
    return None


def windows_bin():
    for entry in os.get_exec_path():
        path = Path(entry)
        if path.parts[:2] == ("/", "mnt") and path.as_posix().lower().endswith("/.local/bin"):
            return path

    try:
        profile = subprocess.check_output(
            ["/mnt/c/Windows/System32/cmd.exe", "/c", "echo %USERPROFILE%"],
            cwd="/mnt/c", stderr=subprocess.DEVNULL, timeout=INTEROP_TIMEOUT,
        ).strip()
        if profile:
            path = subprocess.check_output(
                ["wslpath", "-u", os.fsdecode(profile)],
                stderr=subprocess.DEVNULL, timeout=INTEROP_TIMEOUT,
            ).strip()
            if path:
                return Path(os.fsdecode(path)) / ".local" / "bin"
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def binary():
    directory = windows_bin()
    bundle = resources.files("wincred").joinpath("wincred.exe")
    if directory is not None:
        target = directory / "wincred.exe"
        if bundle.is_file():
            return str(_install(directory, bundle))
        if target.is_file():
            return str(target)
    path = shutil.which("wincred.exe")
    return path if path is not None else str(_install(directory, bundle))


def is_wsl():
    return sys.platform == "linux" and "microsoft" in os.uname().release.lower()


def _require_wsl():
    if not is_wsl():
        raise RuntimeError("wincred requires WSL")


def install() -> Path:
    """Install the executable bundled with this package and return its path."""
    _require_wsl()
    return _install(windows_bin(), resources.files("wincred").joinpath("wincred.exe"))


def _install(directory, bundle):
    if not bundle.is_file():
        raise RuntimeError("wincred.exe is missing from this package. Install the release wheel.")
    if directory is None:
        raise RuntimeError("Could not locate the Windows profile. Add its .local/bin to your WSL PATH.")
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "wincred.exe"
    executable = bundle.read_bytes()
    try:
        if target.read_bytes() == executable:
            return target
    except FileNotFoundError:
        pass
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as file:
        temporary = Path(file.name)
    try:
        temporary.write_bytes(executable)
        temporary.chmod(0o755)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return target


class WincredError(RuntimeError):
    """The Windows executable could not complete a credential operation."""

    def __init__(self, message, returncode=3):
        super().__init__(message)
        self.returncode = returncode


def _check_result(result):
    if b"UtilConnectUnix" in result.stderr or (
        b"WSL" in result.stderr and b"socket failed" in result.stderr
    ):
        raise WincredError("Windows interop is unavailable")
    if result.returncode not in (0, 1):
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise WincredError(message or "wincred.exe failed", result.returncode)


def _run(args, **kwargs):
    try:
        return subprocess.run([binary(), *args], **kwargs)
    except subprocess.TimeoutExpired as exc:
        raise WincredError("Windows interop timed out") from exc


def _secret(payload):
    try:
        secret = json.loads(payload)["secret"]
        if isinstance(secret, str):
            return secret
    except (ValueError, KeyError, TypeError):
        pass
    raise WincredError("wincred.exe returned an invalid credential")


def _read(target):
    _require_wsl()
    description = b"wincred:" + hashlib.sha256(os.fsencode(target)).hexdigest().encode()
    with locked_cache() as cache:
        payload = cache.read(description) if cache else None
        if payload is not None:
            return payload, _secret(payload)
        result = _run(
            ["get", "--json", "--", target], capture_output=True, timeout=INTEROP_TIMEOUT
        )
        _check_result(result)
        if result.returncode == 1:
            return None
        secret = _secret(result.stdout)
        if cache:
            try:
                cache.store(description, result.stdout)
            except OSError:
                pass
        return result.stdout, secret


def get(target: str) -> str | None:
    """Return a credential's secret, or None if the target does not exist."""
    result = _read(target)
    return result[1] if result is not None else None


def _mutate(args, **kwargs):
    _require_wsl()
    with locked_cache() as cache:
        if cache:
            # One Windows credential can be looked up under multiple spellings.
            try:
                cache.clear()
            except OSError:
                pass
        return _run(args, **kwargs)


def set(target: str, secret: str, *, username: str = "") -> None:
    """Write a credential to Windows Credential Manager."""
    # The native CLI removes one trailing line ending from stdin.
    result = _mutate(
        ["set", f"--user={username}", "--", target],
        input=secret.encode("utf-8") + b"\r\n",
        capture_output=True, timeout=INTEROP_TIMEOUT,
    )
    _check_result(result)
    if result.returncode:
        raise WincredError("wincred.exe could not store the credential", result.returncode)


def delete(target: str) -> bool:
    """Remove a Windows credential and return whether it was present."""
    result = _mutate(
        ["delete", "--", target], capture_output=True, timeout=INTEROP_TIMEOUT
    )
    _check_result(result)
    return result.returncode == 0


def clear_cache() -> None:
    """Clear credentials cached by this package for the current WSL user."""
    _require_wsl()
    with locked_cache() as cache:
        if cache is not None:
            cache.clear()


def main(args):
    try:
        _require_wsl()
        if args == ["install"]:
            print(f"Installed wincred.exe at {install()}")
            return 0
        if args == ["clear-cache"]:
            clear_cache()
            return 0
        request = get_request(args)
        if request is not None:
            target, as_json = request
            result = _read(target)
            if result is None:
                return 1
            payload, secret = result
            sys.stdout.buffer.write(payload if as_json else secret.encode("utf-8"))
            return 0
        command = next((arg for arg in args if arg != "--json"), None)
        if command in {"set", "delete"}:
            return _mutate(args).returncode
        return _run(args).returncode
    except WincredError as exc:
        print(f"wincred-wsl: {exc}", file=sys.stderr)
        return exc.returncode
    except (OSError, RuntimeError) as exc:
        print(f"wincred-wsl: {exc}", file=sys.stderr)
        return 3


def cli():
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(cli())
