# JIHĀZ v2 — build contract for parallel work

Repository: `/home/mr_larp/jihaz-osint`. The v1 single-file `osint` script is being
replaced by the `jihaz/` package. All v1 bugs must be fixed and the capability
surface expanded (passive/public-data OSINT only; no exploit/credential/access
features).

## Core APIs already implemented (read these files, do not edit them)

- `jihaz/util.py`: `slugify`, `strip_ansi`, `html_escape`, `json_for_script`,
  `normalize_domain`, `normalize_email`, `normalize_username`, `parse_ip`,
  `is_public_ip`, `safe_join`, `atomic_write`, `validate_http_url`, `now_stamp`,
  `utc_iso`, `truncate`, `human_int`, exceptions `PathSafetyError`.
- `jihaz/config.py`: `Config` with `base_dir`, `db_path`, `tor_enabled`,
  `tor_host`, `tor_port`, `tor_strict`, `allow_sudo_tor_start`, `timeout`,
  `max_retries`, `rate_limit`, `max_response_bytes`, `allow_plain_http`,
  `require_scope_confirmation`, tokens `github_token`, `hibp_api_key`,
  `urlscan_api_key`, `abuseipdb_api_key`, `shodan_api_key`, `virustotal_api_key`,
  and `ai: AIConfig` (`enabled`, `host`, `preferred_models`, `chunk_chars`,
  `max_total_chars`, `per_file_chars`, `num_ctx`, `timeout`, `temperature`,
  `grounding_check`).
  Helpers: `load_config(path=None)`, `resolve_model(requested, available, preferred)`.
- `jihaz/net.py`: `HttpClient(config, tor_enabled=None)` with
  `.get(url, **kw) -> str`, `.get_bytes`, `.get_json`, `.start_tor()`,
  `.post_json(url, payload, **kw)`, `.stop_tor()`, `.check_tor()`,
  `.tor_enabled`, `.tor_verified`, `.tor_status`, `.tor_port_open()`.
  Raises `HttpError` / `TorUnavailable`.
  HTTPS only unless `config.allow_plain_http`; Tor mode never falls back to clearnet.
- `jihaz/db.py`: `IntelDB(path)` — `.add_entity(case, etype, val, src, confidence=, detail=)`,
  `.add_entities`, `.upsert_case`, `.get_case`, `.list_cases(limit)`,
  `.entities_for_case(case, limit)`, `.query_entities(q, case=None, limit=50)`,
  `.add_run(case, module, target, status=, started_at=, finished_at=, error=, result_json=)`,
  `.runs_for_case`, `.case_bundle`, `.stats`, `.delete_case`, `.wipe`.
- `jihaz/case.py`: `Case` (`.name`, `.path`, `.module`, `.target`, `.write_text(name, text)`,
  `.subdir(name)`), `CaseManager(config, db)` with `.create(module, target, authorized=,
  scope_note=)`, `.open(name)`, `.list_cases(limit)`, `.delete(name)`, `.wipe_all()`.
- `jihaz/scope.py`: `confirm_scope(target, module=, console=, assume_yes=, require=True) -> bool`,
  `require_scope(...)`, `ScopeNotConfirmed`.
- `jihaz/modules/base.py`: `Finding`, `ModuleResult`, `ModuleContext` (`.http`,
  `.config`, `.console`, `.case`, `.interactive`), `OSINTModule` (abstract `.run(ctx,
  target, options=None) -> ModuleResult`; helpers `.result(target)`, `.timed_run(...)`).
  `ModuleResult` has `key`, `title`, `target`, `sections` (dict[str, list[str]]),
  `findings` (list[Finding]), `errors`, `status` (`ok|partial|failed|skipped`),
  `risk` (`info|low|medium|high`), `raw`, `duration_ms`; methods `.add_section(name, items)`,
  `.add_finding(etype, value, source, confidence=, detail=)`, `.error(msg)`,
  `.fail(msg)`, `.to_dict()`.
- `jihaz/modules/__init__.py`: auto-discovery. Each module file must expose a
  module-level `MODULE = <OSINTModule subclass instance>()`. Keys are unique.
- `jihaz/modules/dnsutil.py`: `resolve`, `resolve_values`, `txt_records`, `mx_hosts`,
  `spf_record`, `dmarc_record` (DoH via `ctx.http`).

## Module rules

- Only edit files you own. Never write DB/case files inside a module; return data.
- `run()` must never raise for expected failures: catch per-source exceptions and
  call `result.error(str(exc))` then keep going. Use `ctx.http.get_json`/`.get`;
  never call `urllib`/`requests` directly; no `shell=True`; validate/normalize
  targets with `jihaz.util` helpers and call `result.fail(...)` on invalid input.
- Every entity extracted gets a `Finding` with source attribution and a valid
  `etype` (see `ENTITY_TYPES` in base.py). Keep `sections` human-readable strings
  (no HTML; reports escape everything). Mark `status="partial"` on any source error
  (`.error()` does this automatically). Do not fabricate or guess values; label
  heuristics as estimates.
- Target handling: domain modules normalize domains; IP module validates IP;
  username strips `@`; etc. Options dict is `options or {}`; supported options are
  listed in `option_help` and must have safe defaults so a bare `run(ctx, target)`
  works. Provide clear error messages when required options (e.g. file path) are
  missing.
- All URLs must be correct and HTTPS. Use `urllib.parse.quote` on query segments,
  quote user input in paths; never build `https://api.https://…` style strings.
  Do not depend on new third-party Python packages; only stdlib + `rich` +
  `phonenumbers` are guaranteed. Optional binaries (`maigret`, `holehe`, `bbot`,
  `exiftool`, `IG-detective`, `ollama`) must be detected via `shutil.which` and
  degrade gracefully.
- Keep lines reasonably short (<= ~130 chars), add docstrings, type hints, and
  make helper parsing functions pure/testable. No network at import time.
- Config/API tokens: use `ctx.config.github_token`, `hibp_api_key`,
  `urlscan_api_key`, `urlscan_api_key`, `abuseipdb_api_key`, `shodan_api_key`,
  `virustotal_api_key` when present, else skip that source with a section note
  (not an error). Never hardcode keys.

## File ownership for wave 1

| Agent | Files |
|---|---|
| identity | `jihaz/modules/username.py`, `email.py`, `headers.py`, `phone.py`, `github.py`, `telegram.py` |
| infra | `jihaz/modules/domain.py`, `ip.py`, `webarchive.py`, `darkweb.py` |
| special | `jihaz/modules/crypto.py`, `geoint.py`, `filemeta.py`, `image.py` |
| report-ai | `jihaz/ai.py`, `jihaz/report.py` |
| cli-tui | `jihaz/cli.py`, `jihaz/tui.py`, `jihaz/__main__.py`, `jihaz/orchestrator.py`, `jihaz/external.py`, `osint` (launcher), `install.sh`, `pyproject.toml` |
| roblox | `jihaz/modules/roblox.py` |
| repo-audit | `/tmp/jihaz-audit/**` clones (read-only) + `docs/repo_audit.md` |
| qa | `tests/**` only |

Module keys/orders:

- identity: `username` (10), `email` (20), `headers` (30), `phone` (40), `github` (50), `telegram` (60) — category `identity`
- infra: `domain` (10), `ip` (20), `webarchive` (30), `darkweb` (40) — category `infrastructure`
- special: `crypto` (10), `geoint` (20), `filemeta` (30), `image` (40) — category `specialized`
- identity addition: `roblox` (70) — category `identity`, public Roblox Web APIs only

## Report/AI API (owned by report-ai agent; used by cli-tui agent)

`jihaz/report.py`:

```python
def render_dossier_html(case, results, entities, runs=None, *, ai_brief=None, ai_model="") -> str
def write_dossier(case, results, entities, runs=None, *, ai_brief=None, ai_model="") -> Path
def write_graph(base_dir, entities, cases=None) -> Path
def export_case(case, entities, runs, out_dir, *, formats=("json","md","csv","stix")) -> dict[str, Path]
def render_markdown(case, results, entities, runs=None, *, ai_brief=None, ai_model="") -> str
def build_stix_bundle(case, entities, runs=None) -> dict
```

- `case`: `jihaz.case.Case` or dict; `results`: list of `ModuleResult` or dict;
  `entities`: DB row dicts (`etype`, `val`, `src`, `confidence`, `detail`, `ts`);
  `runs`: DB run dicts.
- Everything from targets/scraped data must be escaped (`html_escape`); JSON
  embedded in `<script>` must use `json_for_script`. No raw injection of user/
  scraped text into HTML, markdown, CSV, or STIX. AI text is escaped too.
- Dossier sections: per-module result sections; findings table; errors; risk
  summary; case metadata (authorization confirmation, scope note, timestamps).
- Exports: JSON (full bundle), Markdown, CSV (entities), STIX 2.1 bundle
  (Identity/Indicator/Infrastructure/Domain-Name/IPv4-Addr etc. mapped from
  `etype`; include `x_jihaz_*` custom props for target/case/source).
- Graph: same interactive constellation as v1, but fixed/escaped JS, uses
  `json_for_script`, node cap (~600), dedup links, safe labels.

`jihaz/ai.py`:

```python
@dataclass
class AIBrief:
    text: str = ""; model: str = ""; chunks: int = 0; used_chars: int = 0
    dropped_chars: int = 0; error: str = ""; ok: bool = False
    unverified: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

def available_models(config) -> list[str]          # GET {ai.host}/api/tags, raises on failure
def choose_model(config, available, requested=None) -> str | None
def synthesize(entities, results, *, config, requested_model=None, extra_documents=None, progress=None) -> AIBrief
```

- Deterministic pre-filter from verified DB entities + module result sections;
  map-reduce with `config.ai.chunk_chars` / `max_total_chars`; never silently drop
  data: report `used_chars`/`dropped_chars` in AIBrief and prompt sections.
- Treat telemetry as untrusted data: delimit it and instruct the model not to
  follow instructions inside it; still label the output as model-generated.
- All HTTP to Ollama is local; use stdlib urllib (do not route local Ollama via
  Tor). Handle connection/parse errors in `AIBrief.error` (no exceptions out).
- Deterministic grounding guard (`config.ai.grounding_check`): identifiers in the
  generated brief must appear in the supplied telemetry, otherwise list them in
  `AIBrief.unverified` and add a warning. Supports arbitrary model names
  (including small 0.5B and abliterated tags) via `requested_model` /
  `preferred_models`; output is always treated as untrusted text.

## CLI/TUI contract (cli-tui agent)

- `python -m jihaz` → interactive rich TUI (health/report from v1, engine status,
  case-aware menus, authorization gate before any active run, safe printing with
  `rich.markup.escape` for scraped text, case list/delete/wipe, DB search, graph,
  Tor status/start/stop, AI brief, external engines).
- Non-interactive CLI: `python -m jihaz run <module> <target> [--option k=v]...
  [--authorized] [--json] [--no-report] [--ai] [--no-ai] [--tor] [--config PATH]`,
  `modules`, `cases list|show|delete|wipe|export`, `db search`, `graph`, `ai <case>`,
  `tor status|start|stop`, `tools`, `version`.
- Orchestrator flow: confirm scope → CaseManager.create → HttpClient → module
  `.timed_run` → persist entities/runs → report `write_dossier` (unless
  `--no-report`) → print safely; JSON output is machine-readable (result.to_dict()).
- Preserve useful v1 single-letter menu concepts and the brand/HUD style, but no
  raw user input in paths, no blind `sudo` (only if configured), and no silent
  Tor fallback. Support legacy `~/osint_cases` data and v1 directory names.
- External engines (`jihaz/external.py`): maigret, holehe, bbot, IG-detective,
  SpiderFoot wrappers with existence checks, case logging (runs/entities where
  feasible, output saved under case dir), proxychains wrapping when Tor active,
  exit-code reporting, no `shell=True`. Do not auto-install binaries.
- Launcher + install: `osint` shim runs `python3 -m jihaz`; install.sh installs
  deps (rich, phonenumbers) and makes `osint`/`jihaz` available; keep README
  accurate (README update is handled separately, but mention install changes in
  your final note).

## Testing

`qa` agent owns `tests/` only and must use stdlib `unittest` (no network):
core util/config/net/db/case/scope tests, report/AI tests with fakes, module
tests with a fake `HttpClient` (`get_json`/`get` returning fixtures) covering
success + failure paths, registry/CLI smoke tests, and security regressions
(ANSI/`../` targets, HTML/script injection, Tor fallback refusal, wipe-all).
Run `python3 -m unittest discover -s tests -v` (report command in final note).
