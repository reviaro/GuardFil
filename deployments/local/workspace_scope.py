"""Owner-side storage and symlink alias mappings for privacy across workspaces."""
from __future__ import annotations

import errno
import json
import os
import posixpath
import re
import subprocess
from pathlib import Path
from typing import Optional

if __package__:
    from . import gfbin
else:
    import gfbin

MAX_SCOPE_MOUNTS = 256
MAX_SCOPE_ALIASES = 512
ALIAS_HELPER_TIMEOUT_SEC = 30.0


def _decode(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def _clean_path(value: str) -> str:
    cleaned = posixpath.normpath(value)
    if cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    return cleaned


def _validate_utf8_path(value: str, label: str) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RuntimeError(f"workspace {label} is not valid UTF-8") from exc
    if not encoded or len(encoded) > 4096 or b"\x00" in encoded:
        raise RuntimeError(f"workspace {label} exceeds path bounds")


def _mount_id(path: str) -> int:
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
        raise RuntimeError("Linux did not report the workspace mount identity")
    finally:
        os.close(fd)


def workspace_mounts(source: Path) -> list[dict]:
    """Map the selected source using the host's mount namespace, not the agent's."""
    root = str(source.resolve(strict=True))
    entries = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) < 6:
            raise RuntimeError("invalid Linux mount information")
        entries.append((int(fields[0]), _decode(fields[3]), _decode(fields[4])))
    identity = _mount_id(root)
    entry = next((entry for entry in entries if entry[0] == identity), None)
    if entry is None:
        raise RuntimeError("workspace mount changed while preparing privacy controls; retry the run")
    _, physical_root, mountpoint = entry
    filesystem_root = _clean_path(posixpath.join(physical_root, posixpath.relpath(root, mountpoint)))
    _validate_utf8_path(filesystem_root, "mount root")
    mappings = [{"virtual": "/workspace", "filesystem": format(os.statvfs(root).f_fsid, "x"), "root": filesystem_root}]
    for mount_id, physical_root, point in entries:
        if point == root or not point.startswith(root.rstrip("/") + "/"):
            continue
        # Stacked mounts can share a name. Only the mount actually visible
        # through the host's namespace describes what the mediator will open.
        try:
            if _mount_id(point) != mount_id:
                continue
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                continue
            raise RuntimeError(f"workspace mount {point} changed while preparing privacy controls") from exc
        relative = posixpath.relpath(point, root)
        virtual = "/workspace/" + relative
        clean_root = _clean_path(physical_root)
        _validate_utf8_path(virtual, "mount virtual path")
        _validate_utf8_path(clean_root, "mount root")
        mappings.append({"virtual": virtual,
                         "filesystem": format(os.statvfs(point).f_fsid, "x"), "root": clean_root})
    if len(mappings) > MAX_SCOPE_MOUNTS:
        raise RuntimeError(f"workspace contains more than {MAX_SCOPE_MOUNTS} mounted locations")
    return sorted(mappings, key=lambda m: m["virtual"])


def _resolve_workspace_binary(
    workspace_binary: Optional[Path] = None,
    gf_home: Optional[Path] = None,
) -> Path:
    if workspace_binary is not None:
        p = Path(workspace_binary)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(f"no executable guardfil-workspace at {p}: run guardfil-local.sh up")
        return p.resolve()
    if gf_home is not None:
        try:
            return gfbin.workspace_bin(gf_home)
        except FileNotFoundError as exc:
            raise RuntimeError(str(exc)) from exc
    env_bin = os.environ.get("GUARDFIL_WORKSPACE_BIN")
    if env_bin:
        p = Path(env_bin)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(f"GUARDFIL_WORKSPACE_BIN is not an executable file: {p}")
        return p.resolve()
    raise RuntimeError(
        "guardfil-workspace binary is required for workspace privacy registration; "
        "pass gf_home/workspace_binary or set GUARDFIL_WORKSPACE_BIN"
    )


def workspace_aliases(
    source: Path,
    workspace_binary: Optional[Path] = None,
    gf_home: Optional[Path] = None,
    timeout: float = ALIAS_HELPER_TIMEOUT_SEC,
) -> list[dict]:
    """Invoke guardfil-workspace --describe-aliases for trusted in-workspace symlink mappings."""
    binary = _resolve_workspace_binary(workspace_binary=workspace_binary, gf_home=gf_home)
    root = str(source.resolve(strict=True))
    try:
        proc = subprocess.run(
            [str(binary), "--describe-aliases", "--source", root, "--virtual-root", "/workspace"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"workspace alias inspection failed: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:400]
        raise RuntimeError(
            f"guardfil-workspace --describe-aliases failed (exit {proc.returncode})"
            + (f": {detail}" if detail else "; update guardfil-workspace with guardfil-local.sh up")
        )
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("guardfil-workspace --describe-aliases returned invalid JSON") from exc
    if not isinstance(parsed, list) or len(parsed) > MAX_SCOPE_ALIASES:
        raise RuntimeError("guardfil-workspace --describe-aliases returned an invalid alias list")
    validated: list[dict] = []
    for item in parsed:
        if not isinstance(item, dict) or not set(item.keys()).issubset({"virtual", "target", "directory"}):
            raise RuntimeError("guardfil-workspace --describe-aliases returned an invalid alias entry")
        virtual = item.get("virtual")
        target = item.get("target")
        directory = item.get("directory", False)
        if not isinstance(virtual, str) or not isinstance(target, str) or not isinstance(directory, bool):
            raise RuntimeError("guardfil-workspace --describe-aliases returned an invalid alias entry")
        _validate_utf8_path(virtual, "alias virtual path")
        _validate_utf8_path(target, "alias target path")
        entry: dict = {"virtual": virtual, "target": target}
        if directory:
            entry["directory"] = True
        validated.append(entry)
    return sorted(validated, key=lambda a: a["virtual"])


def workspace_scope(
    source: Path,
    workspace_binary: Optional[Path] = None,
    gf_home: Optional[Path] = None,
) -> dict:
    """Capture host mount and symlink-alias mappings for privacy registration."""
    mounts = workspace_mounts(source)
    aliases = workspace_aliases(source, workspace_binary=workspace_binary, gf_home=gf_home)
    scope: dict = {"mounts": mounts}
    if aliases:
        scope["aliases"] = aliases
    return scope
