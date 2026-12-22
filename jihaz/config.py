"""Configuration loading (TOML + environment overrides) for JIHĀZ-OSINT."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - pragma: no cover
    tomllib = None  # type: ignore[assignment]

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "jihaz" / "config.toml"
DEFAULT_BASE_DIR = Path.home() / "osint_cases"

DEFAULT_MODELS = [
    # Operator-chosen default: the locally installed 0.5B abliterated model.
    # Abliteration is not a safety boundary; the pipeline relies on local-only
    # inference, no tool access, escaped output and the grounding guard.
    "huihui_ai/qwen2.5-abliterate:0.5b",
    "jihaz-1b",
    "huihui_ai/qwen3-abliterated:0.6b",
    "huihui_ai/qwen2.5-abliterate:1.5b",
    "qwen2.5:1.5b",
    "qwen2.5:3b",
    "llama3.2:1b",
    "llama3.2:3b",
    "gemma3:4b",
]


@dataclass
class AIConfig:
    """Local Ollama synthesis settings."""

    enabled: bool = True
    host: str = "http://127.0.0.1:11434"
    preferred_models: list[str] = field(default_factory=lambda: list(DEFAULT_MODELS))
    chunk_chars: int = 3500
    max_total_chars: int = 60000
    per_file_chars: int = 8000
    num_ctx: int = 8192
    timeout: int = 180
    temperature: float = 0.1
    grounding_check: bool = True
    deepseek_api_key: str | None = None
    deepseek_base_url: str = "https://api.deepseek.com"


@dataclass
class Config:
    """Runtime configuration for the workstation."""

    base_dir: Path = DEFAULT_BASE_DIR
    db_path: Path | None = None
    # Network / opsec
    tor_enabled: bool = False
    tor_host: str = "127.0.0.1"
    tor_port: int = 9050
    tor_strict: bool = True  # never silently fall back to clearnet while TOR is on
    allow_sudo_tor_start: bool = False
    user_agent: str = "Jihaz-OSINT/2.0 (+authorized-security-research)"
    timeout: float = 15.0
    max_retries: int = 2
    rate_limit: float = 0.5  # minimum seconds between requests to the same host
    max_response_bytes: int = 5_000_000
    allow_plain_http: bool = False
    # Workflow
    require_scope_confirmation: bool = True
    # Optional API keys (all capabilities degrade gracefully without them)
    github_token: str | None = None
    hibp_api_key: str | None = None
    urlscan_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    shodan_api_key: str | None = None
    virustotal_api_key: str | None = None
    deepseek_api_key: str | None = None
    # AI synthesis
    ai: AIConfig = field(default_factory=AIConfig)

    def __post_init__(self) -> None:
        self.base_dir = Path(self.base_dir).expanduser()
        if self.db_path is None:
            self.db_path = self.base_dir / "intel.db"
        else:
            self.db_path = Path(self.db_path).expanduser()
        if self.deepseek_api_key and not self.ai.deepseek_api_key:
            self.ai.deepseek_api_key = self.deepseek_api_key
        elif self.ai.deepseek_api_key and not self.deepseek_api_key:
            self.deepseek_api_key = self.ai.deepseek_api_key

    # -- convenience accessors -------------------------------------------------
    @property
    def case_paths(self) -> Path:
        return self.base_dir

    def ensure_dirs(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def redacted_dict(self) -> dict[str, Any]:
        """Config dump with secrets removed (safe for logs/UI)."""
        data: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name in {"github_token", "hibp_api_key", "urlscan_api_key", "abuseipdb_api_key", "shodan_api_key", "virustotal_api_key", "deepseek_api_key"}:
                data[f.name] = "***" if value else None
            elif f.name == "ai":
                data[f.name] = {
                    k: ("***" if (k in {"api_key", "deepseek_api_key"} and v) else v)
                    for k, v in value.__dict__.items()
                }
            elif isinstance(value, Path):
                data[f.name] = str(value)
            else:
                data[f.name] = value
        return data


_ENV_MAP: dict[str, str] = {
    "JIHAZ_BASE_DIR": "base_dir",
    "JIHAZ_TOR": "tor_enabled",
    "JIHAZ_TOR_HOST": "tor_host",
    "JIHAZ_TOR_PORT": "tor_port",
    "JIHAZ_TOR_STRICT": "tor_strict",
    "JIHAZ_ALLOW_SUDO_TOR": "allow_sudo_tor_start",
    "JIHAZ_TIMEOUT": "timeout",
    "JIHAZ_RATE_LIMIT": "rate_limit",
    "JIHAZ_REQUIRE_SCOPE": "require_scope_confirmation",
    "JIHAZ_GITHUB_TOKEN": "github_token",
    "JIHAZ_HIBP_API_KEY": "hibp_api_key",
    "JIHAZ_URLSCAN_API_KEY": "urlscan_api_key",
    "JIHAZ_ABUSEIPDB_API_KEY": "abuseipdb_api_key",
    "JIHAZ_SHODAN_API_KEY": "shodan_api_key",
    "JIHAZ_VIRUSTOTAL_API_KEY": "virustotal_api_key",
    "JIHAZ_DEEPSEEK_API_KEY": "deepseek_api_key",
    # conventional names too
    "GITHUB_TOKEN": "github_token",
    "HIBP_API_KEY": "hibp_api_key",
    "URLSCAN_API_KEY": "urlscan_api_key",
    "ABUSEIPDB_API_KEY": "abuseipdb_api_key",
    "SHODAN_API_KEY": "shodan_api_key",
    "VIRUSTOTAL_API_KEY": "virustotal_api_key",
    "DEEPSEEK_API_KEY": "deepseek_api_key",
    "JIHAZ_AI_HOST": "ai.host",
    "JIHAZ_AI_MODEL": "ai.model_override",
    "JIHAZ_AI_DISABLED": "ai.disabled",
    "JIHAZ_DEEPSEEK_BASE_URL": "ai.deepseek_base_url",
}

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"invalid boolean: {value!r}")


def _coerce(field_name: str, value: Any) -> Any:
    if field_name in {"tor_enabled", "tor_strict", "allow_sudo_tor_start", "allow_plain_http", "require_scope_confirmation"}:
        return _coerce_bool(value)
    if field_name == "base_dir":
        return Path(str(value)).expanduser()
    if field_name == "db_path":
        return Path(str(value)).expanduser()
    if field_name in {"tor_port"}:
        return int(value)
    if field_name in {"timeout", "rate_limit"}:
        return float(value)
    if field_name in {"max_retries", "max_response_bytes"}:
        return int(value)
    return str(value)


def _apply_ai_dict(ai: AIConfig, data: dict[str, Any]) -> None:
    for key, value in data.items():
        if key == "model_override":
            if value:
                ai.preferred_models = [str(value)] + [m for m in ai.preferred_models if m != value]
            continue
        if key == "disabled":
            ai.enabled = not _coerce_bool(value)
            continue
        if not hasattr(ai, key):
            continue
        if key == "preferred_models" and isinstance(value, list):
            ai.preferred_models = [str(m) for m in value]
        elif key == "enabled":
            ai.enabled = _coerce_bool(value)
        elif key == "grounding_check":
            ai.grounding_check = _coerce_bool(value)
        elif key == "temperature":
            ai.temperature = float(value)
        elif key in {"timeout", "num_ctx", "chunk_chars", "max_total_chars", "per_file_chars"}:
            setattr(ai, key, int(value))
        else:
            setattr(ai, key, str(value))


def load_config(path: str | Path | None = None) -> Config:
    """Load configuration from TOML and environment variables.

    Priority: environment > config file > defaults. Missing/invalid config
    files are tolerated so first-run never crashes.
    """
    config = Config()
    cfg_path = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
    data: dict[str, Any] = {}
    if cfg_path.is_file() and tomllib is not None:
        try:
            with open(cfg_path, "rb") as handle:
                data = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError):
            data = {}

    valid_fields = {f.name for f in fields(Config)}
    db_path_explicit = False
    for key, value in data.items():
        if key == "ai" and isinstance(value, dict):
            _apply_ai_dict(config.ai, value)
        elif key in valid_fields:
            try:
                setattr(config, key, _coerce(key, value))
                if key == "db_path":
                    db_path_explicit = True
            except (TypeError, ValueError):
                continue
        elif key == "api_keys" and isinstance(value, dict):
            for k, v in value.items():
                if k in valid_fields:
                    setattr(config, k, str(v))

    for env_key, target in _ENV_MAP.items():
        if env_key not in os.environ:
            continue
        raw = os.environ[env_key]
        try:
            if target.startswith("ai."):
                _apply_ai_dict(config.ai, {target.split(".", 1)[1]: raw})
            elif target in valid_fields:
                setattr(config, target, _coerce(target, raw))
                if target == "db_path":
                    db_path_explicit = True
        except (TypeError, ValueError):
            continue

    # Keep booleans coherent when users set TOR=1 pragmatically.
    config.__post_init__()
    # The default DB follows base_dir unless db_path was explicitly configured.
    if not db_path_explicit:
        config.db_path = config.base_dir / "intel.db"
    return config


def resolve_model(requested: str | None, available: list[str], preferred: list[str]) -> str | None:
    """Pick the first preferred/available model (exact match first, then substring)."""
    if not available:
        return None
    if requested:
        for model in available:
            if model == requested:
                return model
        for model in available:
            if requested in model:
                return model
    for pref in preferred:
        for model in available:
            if model == pref:
                return model
        for model in available:
            if pref in model:
                return model
    return available[0]
