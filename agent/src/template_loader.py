"""Loads the static template assets written verbatim into a target repo -- AGENTS.md,
copilot-instructions.md, Directory.Build.props, the tech-stack documents -- from the ratifyr/stacks
checkout at config.TEMPLATES_DIR (fetched by agent/fetch-templates.sh; checked at startup by
templates_check.py). Read on every call, never cached: the files are kilobytes, and a mounted fork
must take effect without a restart.
"""

from __future__ import annotations

from pathlib import Path

from . import config

_AGENT_DIR = Path(__file__).resolve().parents[1]


def templates_dir() -> Path:
    """config.TEMPLATES_DIR, a relative value resolved against the agent directory (agent/ in a
    checkout, /app in the image) rather than the process's working directory."""
    return _AGENT_DIR / config.TEMPLATES_DIR


def load_template(relative_path: str) -> str:
    """The text of a template file, by its path under the templates directory."""
    return (templates_dir() / relative_path).read_text(encoding="utf-8")


def _demo() -> None:
    """Offline self-check: `cd agent && uv run python -m src.template_loader`."""
    import tempfile
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "agents-md").mkdir()
        (Path(tmp) / "agents-md" / "AGENTS.md").write_text("fork\n", encoding="utf-8")
        with patch.object(config, "TEMPLATES_DIR", tmp):  # absolute: used as is, read live
            assert templates_dir() == Path(tmp) and load_template("agents-md/AGENTS.md") == "fork\n"
    with patch.object(config, "TEMPLATES_DIR", "templates"):
        assert templates_dir() == _AGENT_DIR / "templates"  # relative: the agent directory, never the cwd
    print("template_loader self-check: OK")


if __name__ == "__main__":
    _demo()
