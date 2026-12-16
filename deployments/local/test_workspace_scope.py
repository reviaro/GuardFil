"""Host storage identity and helper wiring; these tests use no Docker, FUSE or provider API."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deployments.local.workspace_scope import MAX_SCOPE_ALIASES, workspace_mounts, workspace_scope


def _write_helper(directory: Path, body: str, name: str = "guardfil-workspace") -> Path:
    helper = directory / name
    helper.write_text("#!/bin/sh\n" + body + "\n")
    os.chmod(helper, 0o700)
    return helper


class WorkspaceScopeTest(unittest.TestCase):
    def test_nested_roots_share_storage_coordinates(self):
        with tempfile.TemporaryDirectory(prefix="gf privacy ") as directory:
            parent = Path(directory)
            child = parent / "private"
            child.mkdir()
            a = workspace_mounts(parent)[0]
            b = workspace_mounts(child)[0]
            self.assertEqual(a["filesystem"], b["filesystem"])
            self.assertEqual(b["root"], a["root"] + "/private")
            self.assertEqual(a["virtual"], "/workspace")
            self.assertEqual(b["virtual"], "/workspace")

    def test_owner_selected_symlink_resolves_to_same_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            alias = root / "alias"
            alias.symlink_to(source, target_is_directory=True)
            self.assertEqual(workspace_mounts(source), workspace_mounts(alias))

    def test_workspace_scope_includes_validated_aliases_from_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ws = root / "ws"
            ws.mkdir()
            aliases = [
                {"virtual": "/workspace/reports", "target": "/workspace/team/private", "directory": True},
                {"virtual": "/workspace/single.txt", "target": "/workspace/team/private/secret.txt"},
            ]
            helper = _write_helper(
                root,
                'if [ "$1" != "--describe-aliases" ] || [ "$2" != "--source" ]; then exit 2; fi\n'
                f"printf '%s\\n' '{json.dumps(aliases)}'",
            )
            scope = workspace_scope(ws, workspace_binary=helper)
            self.assertEqual(scope["mounts"][0]["virtual"], "/workspace")
            self.assertEqual(scope["aliases"], aliases)

    def test_workspace_scope_omits_aliases_key_when_helper_returns_empty_list(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ws = root / "ws"
            ws.mkdir()
            gf_home = root / "gf_home"
            (gf_home / "bin").mkdir(parents=True)
            _write_helper(gf_home / "bin", "printf '[]\\n'")
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GUARDFIL_WORKSPACE_BIN", None)
                scope = workspace_scope(ws, gf_home=gf_home)
            self.assertEqual(scope["mounts"][0]["virtual"], "/workspace")
            self.assertNotIn("aliases", scope)

    def test_workspace_scope_uses_env_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ws = root / "ws"
            ws.mkdir()
            helper = _write_helper(
                root,
                """printf '[{"virtual":"/workspace/reports","target":"/workspace/team/private","directory":true}]\\n'""",
            )
            with patch.dict(os.environ, {"GUARDFIL_WORKSPACE_BIN": str(helper)}):
                scope = workspace_scope(ws)
            self.assertEqual(
                scope["aliases"],
                [{"virtual": "/workspace/reports", "target": "/workspace/team/private", "directory": True}],
            )

    def test_workspace_scope_fails_closed_for_missing_old_or_malformed_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ws = root / "ws"
            ws.mkdir()

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GUARDFIL_WORKSPACE_BIN", None)
                with self.assertRaises(RuntimeError):
                    workspace_scope(ws)

            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=root / "missing-helper")

            old_helper = _write_helper(root, "echo 'flag provided but not defined: -describe-aliases' >&2; exit 2", "old")
            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=old_helper)

            failing_helper = _write_helper(root, "echo 'permission denied' >&2; exit 1", "fail")
            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=failing_helper)

            bad_json = _write_helper(root, "printf 'not-json\\n'", "badjson")
            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=bad_json)

            unknown_key = _write_helper(
                root,
                """printf '[{"virtual":"/workspace/a","target":"/workspace/b","extra":1}]\\n'""",
                "unknownkey",
            )
            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=unknown_key)

            too_many = json.dumps([
                {"virtual": f"/workspace/l{i}", "target": f"/workspace/t{i}"}
                for i in range(MAX_SCOPE_ALIASES + 1)
            ])
            overflow = _write_helper(root, f"printf '%s\\n' '{too_many}'", "overflow")
            with self.assertRaises(RuntimeError):
                workspace_scope(ws, workspace_binary=overflow)
