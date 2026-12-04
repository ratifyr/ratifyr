"""Boot-time configuration: the repo-root .env, then the process environment (public-release design D15).

The product reads no Key Vault. Boot values come from the environment only: a `.env` or compose's
`env_file` on a self-host, and on the hosted edition the Container Apps definition injects Key Vault
secrets as plain environment variables (infra/main.bicep's `keyVaultUrl` secret references). A
variable already present in the process environment wins over `.env` (load_dotenv never overrides).

AZURE_CONFIG_VAULT_URI is the retired vault loader's variable: if it is still set, boot says so once
-- the values it used to supply must now be in the environment.

Must run before any module that reads os.environ at import time -- see main.py's import order.
The frontend's src/instrumentation.ts follows the same rule.

Offline self-check: `cd agent && uv run python -m src.env_bootstrap`.
"""

from __future__ import annotations

import os
import sys

from dotenv import find_dotenv, load_dotenv

RETIRED_VAULT_VAR = "AZURE_CONFIG_VAULT_URI"


def bootstrap_env() -> None:
    """Loads the nearest .env without overriding variables already set, and warns on stderr when the retired
    vault variable is still set."""
    load_dotenv(find_dotenv())
    if os.environ.get(RETIRED_VAULT_VAR):
        # print, not logging: this runs before main.py's logging.basicConfig, where INFO is dropped.
        print(
            f"[config] {RETIRED_VAULT_VAR} is set but no longer read: put the values it supplied in the "
            "environment (.env locally; Container Apps Key Vault references in Azure) -- docs/CONFIG.md",
            file=sys.stderr,
        )


def _demo() -> None:
    """Self-check: .env is loaded, an existing variable stays, and the retired vault variable is reported."""
    from unittest.mock import patch

    with patch.dict(os.environ, {RETIRED_VAULT_VAR: "https://x.vault.azure.net/", "AGENT_URL": "http://platform"}), \
            patch(f"{__name__}.load_dotenv") as load, patch("sys.stderr") as err:
        bootstrap_env()
        assert load.called and os.environ["AGENT_URL"] == "http://platform"
        assert RETIRED_VAULT_VAR in "".join(str(c) for c in err.write.call_args_list), err.write.call_args_list
    print("env_bootstrap self-check passed")


if __name__ == "__main__":
    _demo()
