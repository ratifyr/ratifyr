"""What a turn's tool grant allows -- the shell, and editing files -- the one derivation behind AIDW_SHELL
and AIDW_WRITE (the env vars the sandbox Stop hooks read) and the shell/no-shell variant of the
repo-config prompt segment.

Generic invariant: never ask a session to run a command, or write a file, its tools don't allow. Same
precedence as the `--tools`/`--disallowedTools` argv build in claude_chat_model (and Copilot's): an
allowlist wins over a blocklist; neither means unrestricted. Copilot-vocabulary names (`builtin:bash`)."""

from __future__ import annotations

SHELL_TOOL = "builtin:bash"
# The file-edit tools (claude_chat_model maps edit and apply_patch to Edit, create to Write).
WRITE_TOOLS = ("builtin:edit", "builtin:create", "builtin:apply_patch")


def has_shell(available_tools: list[str] | None, excluded_tools: list[str] | None = None) -> bool:
    """Whether a CLI turn may run shell commands: with an explicit allow-list, only if it names the shell tool;
    otherwise unless the exclude list names it."""
    if available_tools:
        return SHELL_TOOL in available_tools
    return SHELL_TOOL not in (excluded_tools or [])


def has_write(available_tools: list[str] | None, excluded_tools: list[str] | None = None) -> bool:
    """Any file-edit tool granted, or the shell (it can write files); the read-only audit turns have
    neither."""
    tools = (*WRITE_TOOLS, SHELL_TOOL)
    if available_tools:
        return any(t in available_tools for t in tools)
    return any(t not in (excluded_tools or []) for t in tools)


def grant_env_prefix(available_tools: list[str] | None, excluded_tools: list[str] | None = None) -> str:
    """`"AIDW_SHELL=<0|1> AIDW_WRITE=<0|1> "`, every turn."""
    return (f"AIDW_SHELL={int(has_shell(available_tools, excluded_tools))} "
            f"AIDW_WRITE={int(has_write(available_tools, excluded_tools))} ")


if __name__ == "__main__":
    assert has_shell(None) and has_shell([]) and has_shell(["builtin:view", "builtin:bash"])
    assert not has_shell(["builtin:view", "builtin:edit"])
    assert not has_shell(None, ["builtin:bash"]) and has_shell(None, ["builtin:edit"])
    assert not has_shell(["builtin:view"], [])  # the allowlist wins
    assert has_shell(["builtin:bash"], ["builtin:bash"])
    # AIDW_WRITE: any file-edit tool; the read-only allowlist (config.READ_ONLY_AVAILABLE_TOOLS) has none.
    from .config import READ_ONLY_AVAILABLE_TOOLS

    # A shell can write files, so bash alone is write access.
    assert not has_write(READ_ONLY_AVAILABLE_TOOLS) and has_write(["builtin:view", "builtin:bash"])
    assert grant_env_prefix(["builtin:view", "builtin:bash"]) == "AIDW_SHELL=1 AIDW_WRITE=1 "
    assert all(has_write(["builtin:view", t]) for t in WRITE_TOOLS) and has_write(None) and has_write([])
    assert not has_write(None, [*WRITE_TOOLS, SHELL_TOOL]) and has_write(None, list(WRITE_TOOLS))
    assert has_write(None, ["builtin:edit", "builtin:apply_patch"])
    assert grant_env_prefix(["builtin:view"]) == "AIDW_SHELL=0 AIDW_WRITE=0 " and grant_env_prefix(None) == "AIDW_SHELL=1 AIDW_WRITE=1 "
    assert grant_env_prefix(["builtin:view", "builtin:edit", "builtin:create"]) == "AIDW_SHELL=0 AIDW_WRITE=1 "
    print("tool_grant self-check: all assertions passed")
