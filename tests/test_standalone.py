from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src" / "keigen_mcp"
REFERENCE_REPO = Path(r"D:\Programming\Keigen")

EXCLUDED_TOKENS = (
    "aiogram",
    "langchain",
    "apscheduler",
    "beautifulsoup4",
    "bs4",
    "pytz",
)


def test_no_reference_repo_paths_or_excluded_deps_in_sources() -> None:
    assert SRC_DIR.is_dir(), f"Expected source directory at {SRC_DIR}"
    files_to_scan = [*SRC_DIR.rglob("*.py"), PROJECT_ROOT / "pyproject.toml"]

    for file_path in files_to_scan:
        text = file_path.read_text(encoding="utf-8")
        lowered = text.lower()
        # Ensure no references to D:\Programming\Keigen (without falsely matching Keigen_MCP)
        assert r"d:\programming\keigen" not in lowered.replace(
            r"d:\programming\keigen_mcp", ""
        ), f"Reference path found in {file_path}"
        assert "d:/programming/keigen" not in lowered.replace(
            "d:/programming/keigen_mcp", ""
        ), f"Reference path found in {file_path}"

        for excluded in EXCLUDED_TOKENS:
            assert (
                excluded not in lowered
            ), f"Excluded dependency/module {excluded!r} referenced in {file_path}"
        # Check Redis specifically as a package/import rather than matching words like 'redirect'
        if file_path.suffix == ".py":
            for line in lowered.splitlines():
                stripped = line.strip()
                assert not stripped.startswith(
                    ("import redis", "from redis")
                ), f"Excluded redis import in {file_path}: {line}"
        elif file_path.name == "pyproject.toml":
            assert (
                '"redis' not in lowered and "'redis" not in lowered
            ), "Excluded redis dependency in pyproject.toml"


def test_runtime_imports_independent_of_reference_repo() -> None:
    env = {
        k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "APP_USER", "APP_PASSWORD"}
    }
    code = (
        "import sys; "
        "import keigen_mcp; "
        "import keigen_mcp.app; "
        "import keigen_mcp.tools; "
        "import keigen_mcp.kleinanzeigen.client; "
        "import keigen_mcp.oauth; "
        "bad = [m.__file__ for m in sys.modules.values() "
        "if getattr(m, '__file__', None) and 'programming\\\\keigen\\\\' in m.__file__.lower()]; "
        "assert not bad, bad"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Standalone import check failed: {proc.stderr}"


def test_reference_repo_unmodified() -> None:
    if not (REFERENCE_REPO / ".git").exists():
        return
    proc = subprocess.run(
        ["git", "-C", str(REFERENCE_REPO), "status", "--short"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (
        proc.stdout.strip() == ""
    ), f"Reference repo {REFERENCE_REPO} has modifications:\n{proc.stdout}"
