"""Drift tests over the deployment wiring the code assumes.

The bearer gate on the MCP transport is a two-ended control: mcp-server
enforces it, agent-api's client presents it. Both read MCP_AUTH_TOKEN, so
docker-compose has to forward the variable to BOTH services or the control
cannot be enabled (the token reaches neither, or reaches the server alone
and the agent 401s on every tool call). These tests pin that wiring and the
operator-facing documentation of it.
"""

from pathlib import Path

import pytest
import yaml
from _pytest.monkeypatch import MonkeyPatch
from pydantic import SecretStr, ValidationError

from sec_recon_agent.config import DEFAULT_MCP_ALLOWED_HOSTS, settings

ROOT = Path(__file__).resolve().parents[1]

OUTBOUND_SECRETS = ("anthropic_api_key", "nvd_api_key", "github_token")
SECRET_SETTINGS = (*OUTBOUND_SECRETS, "mcp_auth_token")


def _compose_env(service: str) -> dict[str, str]:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    environment = compose["services"][service]["environment"]
    assert isinstance(environment, dict)
    return environment


def test_mcp_auth_token_reaches_both_ends_of_the_transport() -> None:
    for service in ("mcp-server", "agent-api"):
        env = _compose_env(service)
        assert "MCP_AUTH_TOKEN" in env, f"{service} does not receive MCP_AUTH_TOKEN"
        assert env["MCP_AUTH_TOKEN"] == "${MCP_AUTH_TOKEN:-}"


def test_mcp_allowed_hosts_reaches_the_server() -> None:
    assert _compose_env("mcp-server")["MCP_ALLOWED_HOSTS"] == "${MCP_ALLOWED_HOSTS:-}"


def test_env_example_documents_both_mcp_variables() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "\nMCP_AUTH_TOKEN=" in text
    assert "\nMCP_ALLOWED_HOSTS=" in text
    # The stale claim the 2026-09-22 audit caught must not come back.
    assert "does NOT publish :8001" not in text


def test_allowed_hosts_blank_means_the_default(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "mcp_allowed_hosts", "")
    assert settings.mcp_allowed_hosts_list == list(DEFAULT_MCP_ALLOWED_HOSTS)
    monkeypatch.setattr(settings, "mcp_allowed_hosts", " , ,")
    assert settings.mcp_allowed_hosts_list == list(DEFAULT_MCP_ALLOWED_HOSTS)


def test_allowed_hosts_parses_a_csv(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "mcp_allowed_hosts", "recon.internal:*, 10.0.0.5:8001 ")
    assert settings.mcp_allowed_hosts_list == ["recon.internal:*", "10.0.0.5:8001"]


def test_run_bounds_are_operator_tunable_in_compose() -> None:
    env = _compose_env("agent-api")
    for name in (
        "AGENT_REQUEST_LIMIT",
        "AGENT_TOOL_CALLS_LIMIT",
        "AGENT_TOTAL_TOKENS_LIMIT",
        "TRIAGE_DEADLINE_SECONDS",
    ):
        assert name in env, f"agent-api does not receive {name}"


def test_blank_run_bounds_keep_the_defaults() -> None:
    """compose forwards an unset host variable as "". A safety bound that reads
    "" as "disabled" ships disabled by default, which is how the first cut of
    this wiring behaved inside the container; blank must mean default."""
    from sec_recon_agent.config import Settings

    blank = Settings(
        _env_file=None,
        agent_request_limit="",
        agent_tool_calls_limit="",
        agent_total_tokens_limit="",
        triage_deadline_seconds="",
    )
    assert blank.agent_request_limit == 25
    assert blank.agent_tool_calls_limit == 40
    assert blank.agent_total_tokens_limit == 250_000
    assert blank.triage_deadline_seconds == 300.0


def test_run_bounds_are_disabled_only_by_an_explicit_off() -> None:
    from sec_recon_agent.config import Settings

    off = Settings(
        _env_file=None,
        agent_tool_calls_limit="off",
        agent_total_tokens_limit="OFF",
        triage_deadline_seconds="none",
    )
    assert off.agent_tool_calls_limit is None
    assert off.agent_total_tokens_limit is None
    assert off.triage_deadline_seconds is None
    tuned = Settings(_env_file=None, agent_tool_calls_limit="12", triage_deadline_seconds="45.5")
    assert tuned.agent_tool_calls_limit == 12
    assert tuned.triage_deadline_seconds == 45.5


@pytest.mark.parametrize(
    ("name", "blank"),
    [
        *((name, "") for name in SECRET_SETTINGS),
        *((name, "   ") for name in OUTBOUND_SECRETS),
    ],
)
def test_blank_secret_loads_as_unset(monkeypatch: MonkeyPatch, name: str, blank: str) -> None:
    """action.yml and compose forward an unset secret as "". Loaded as a set
    value it is used as a credential: an empty bearer to GitHub, an empty
    apiKey to NVD."""
    from sec_recon_agent.config import Settings

    monkeypatch.setenv(name.upper(), blank)
    assert getattr(Settings(_env_file=None), name) is None


@pytest.mark.parametrize("whitespace", ["   ", "\n"])
def test_whitespace_only_mcp_auth_token_refuses_to_load(
    monkeypatch: MonkeyPatch, whitespace: str
) -> None:
    """Empty means the transport runs open. Whitespace is a typo or a
    templating slip: read as unset it would switch the bearer gate off
    without a word, so the process refuses to start instead."""
    from sec_recon_agent.config import Settings

    monkeypatch.setenv("MCP_AUTH_TOKEN", whitespace)
    with pytest.raises(ValidationError, match="leave it empty to run the MCP server open"):
        Settings(_env_file=None)


def test_blank_secrets_in_a_dotenv_file_load_as_unset(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    """`cp .env.example .env` is the documented local setup, and the example
    ships these variables blank."""
    from sec_recon_agent.config import Settings

    for name in (*SECRET_SETTINGS, "log_level"):
        monkeypatch.delenv(name.upper(), raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        'ANTHROPIC_API_KEY=\nNVD_API_KEY="   "\nGITHUB_TOKEN=\nMCP_AUTH_TOKEN=\n'
        "LOG_LEVEL=from-dotenv\n",
        encoding="utf-8",
    )

    loaded = Settings(_env_file=env_file)

    assert loaded.log_level == "from-dotenv"  # the file was read
    for name in SECRET_SETTINGS:
        assert getattr(loaded, name) is None


@pytest.mark.parametrize("name", SECRET_SETTINGS)
def test_non_blank_secret_keeps_its_value(monkeypatch: MonkeyPatch, name: str) -> None:
    from sec_recon_agent.config import Settings

    monkeypatch.setenv(name.upper(), "s3cret")
    loaded = getattr(Settings(_env_file=None), name)
    assert isinstance(loaded, SecretStr)
    assert loaded.get_secret_value() == "s3cret"
