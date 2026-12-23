# JIHĀZ AL-ISTIKHBĀRĀT — Local-First OSINT Workstation (v2)

A self-contained, local-first OSINT suite: passive public-source reconnaissance across identity,
infrastructure and specialized targets, persisted in SQLite, rendered into escaped HTML dossiers,
exported as JSON/Markdown/CSV/STIX 2.1, and optionally synthesized by a local Ollama model.
No cloud API keys are required; optional providers activate only when you configure them.

> **Authorized use only.** Only investigate targets you are authorized to investigate (scope letter,
> bug-bounty rules, or your own assets). The tool queries publicly accessible sources and is intended
> for authorized security research, threat intelligence and education.

## What's new in v2

- Rebuilt as a modular Python package (`jihaz/`) with 17 capability modules and an auto-discovery registry.
- **17 modules**: `username`, `email`, `headers`, `phone`, `github`, `telegram`, `roblox`, `domain`, `ip`,
  `webarchive`, `darkweb`, `crypto`, `geoint`, `filemeta`, `image`, `dorks`, `search`.
- **Safety hardening**: authorization confirmation gate, strict HTTPS, real Tor kill-switch (no silent
  clearnet fallback), verified Tor state, path-safe case names, HTML/JS-escaped reports, formula-safe CSV,
  no `shell=True`, no raw scraped markup in terminal output.
- **Unified CLI + TUI**: scriptable JSON output, non-interactive runs, case/DB management, exports, graph.
- **AI briefs**: deterministic pre-filter → local Ollama map-reduce with untrusted-telemetry delimiters,
  truncation accounting, grounding guard and a deterministic fallback when a tiny model returns placeholder
  text. Default preferred model on this workstation is `huihui_ai/qwen2.5-abliterate:0.5b` (configurable).
- **External engines** (optional): maigret, holehe, bbot, IG-detective, SpiderFoot plus red-team recon adapters
  (subfinder, assetfinder, amass, sherlock, theHarvester) with case logging and JSON parsing.
- **Local monitoring & analysis**: watchlists with new-finding diffs, graph/link statistics and shortest-path
  queries, deterministic evidence analysis, and a trusted-local plugin SDK.
- Verified with an offline test suite (see `tests/`) and a static repo/supply-chain audit (`docs/repo_audit.md`).

## Modules

| Key | Category | Target | What it gathers |
|---|---|---|---|
| `username` | identity | username | Native account discovery across public JSON APIs + optional `maigret` |
| `email` | identity | email | MX/SPF/DMARC via DoH, Gravatar, XposedOrNot/HIBP breaches |
| `headers` | identity | raw headers / `.eml` | Received-hop chronology, public IPs, auth results, Message-ID/mailer |
| `phone` | identity | phone (+country code) | E.164, region, carrier, line type, timezone, pivot links |
| `github` | identity | GitHub username | Profile, orgs, repos, gists, keys metadata, commit emails, heuristic ChronINT |
| `telegram` | identity | `@handle` / t.me URL | Public preview, channel counters, encoded search/visual pivots |
| `roblox` | identity | Roblox username / ID | Public profile, avatar, counts, groups, public creations (presence opt-in, off by default) |
| `domain` | infrastructure | domain | DNS records, SPF/DMARC/DKIM, crt.sh subdomains/certs, RDAP, security.txt/robots (optional) |
| `ip` | infrastructure | IP address | Geo/ASN, Shodan InternetDB ports/CVEs, RDAP netblock, PTR, optional AbuseIPDB/VirusTotal |
| `webarchive` | infrastructure | domain | Wayback CDX, Common Crawl index, urlscan.io, dork links |
| `darkweb` | infrastructure | domain / keyword / `.onion` | crt.sh CT, Ahmia index, Tor-only `.onion` fetch when Tor is verified |
| `crypto` | specialized | BTC/ETH address | Balance, tx count/summaries via mempool.space / Blockchair / BlockCypher |
| `geoint` | specialized | ICAO24 / tail / MMSI / `lat,lon` | OpenSky ADS-B snapshot, Nominatim reverse geocode, OSINT pivot links |
| `filemeta` | specialized | local file | MD5/SHA-1/SHA-256/BLAKE2b, magic-byte type, exiftool metadata + GPS, optional VT hash |
| `image` | specialized | image URL | Correctly encoded reverse-image pivots (Lens, Yandex, TinEye, Bing, SauceNAO) |
| `dorks` | specialized | domain / email / username / IP / URL / keyword | Google/Bing/DuckDuckGo dork queries and encoded search links (generated, never fetched) |
| `search` | specialized | query / dork | DuckDuckGo/Bing search-result parsing (titles, snippets, URLs; result pages not fetched) |

## Install

Requirements: Python 3.11+, `rich`, `phonenumbers` (installed by the script), `curl` for Tor routing.

```bash
git clone https://github.com/crazyizzy/jihaz-osint.git
cd jihaz-osint
./install.sh
osint            # interactive TUI
osint --help     # non-interactive CLI
```

`install.sh` copies the package to `~/.local/share/jihaz`, installs `osint`/`jihaz` launchers into
`~/.local/bin`, and installs the two Python dependencies. It does **not** install external engines, edit
shell rc files, or download any AI model. Run `osint tools` to see which optional engines are available.

Optional external engines (detected at runtime, never auto-installed):
`maigret`, `holehe`, `bbot`, `exiftool`, `IG-detective`, `SpiderFoot`, `proxychains4` (for wrapping
external tools under Tor), and Ollama for AI briefs.
Red-team recon adapters (also optional, detected in PATH): `subfinder`, `assetfinder`, `amass`, `sherlock`,
`theHarvester` — passive recon only; no exploit/credential modules are installed or run.

## CLI

```bash
osint modules                                       # list modules and options
osint tools                                         # external engine availability
osint run domain example.com --authorized           # write a case + HTML dossier
osint runway example.com @alice --authorized        # guided passive pass with bounded pivots
osint runway example.com --dry-run                  # show the plan without running
osint run email user@example.com --authorized --json  # machine-readable output
osint run roblox Roblox --authorized --option include_presence=false
osint run filemeta /path/to/image.jpg --authorized
osint run domain example.com --authorized --model huihui_ai/qwen2.5-abliterate:0.5b
osint run domain example.com --authorized --no-ai   # skip AI synthesis
osint run dorks example.com --authorized --json
osint run search "example.com filetype:pdf" --authorized --option engine=bing
osint external holehe user@example.com --authorized # optional engine wrapper
osint external bbot example.com --authorized --option preset=subdomain-enum
osint ai <case-name> --model <ollama-tag>           # synthesize a brief for a stored case
osint cases list | show <case> | export <case> --format stix | delete <case> | wipe --yes
osint db search "8.8.8.8" | stats
osint graph                                         # writes ~/osint_cases/GRAPH.html
osint graph --stats                                 # link/graph statistics + timeline
osint graph --path nodeA nodeB                      # shortest path between entities/cases
osint watch add domain example.com --interval 1440 --authorized
osint watch list | run --authorized | remove <id>
osint plugins                                       # list local plugin modules
osint plugins --audit /path/to/plugin.py            # advisory static audit
osint tor status | start | stop
```

- `--authorized` is required for non-interactive runs when scope confirmation is enabled (default). In an
  interactive TTY you can type `YES` at the prompt instead.
- `--json` emits pure JSON on stdout (warnings/errors on stderr) and never prompts.
- Exit codes: `0` ok/partial, `1` failed module result, `2` scope/usage/validation/routing errors.
- Module options use `--option key=value`. See `osint modules --json`.

The HUD/TUI (`osint` with no subcommand) exposes the same modules plus external engines, Tor menu, graph,
case archive (open dossier, export, delete, wipe-all), intel DB search, AI briefs and SpiderFoot.

## Runway (guided passive pass)

`osint runway` takes what you already know (or prompts with a seed form in an interactive terminal) and
plans a bounded passive pass: initial modules by seed type, prioritized automatic pivots, repetitive
evidence analysis, one case folder, one dossier, and one AI brief at the end.

- Defaults ("deep" profile): max 30 module runs, pivot depth 4, 1200s wall-clock limit, 4 AI reasoning rounds;
  lead queue is
  priority-ordered and deduplicated, with a queue cap and budget/time checks.
- Each pivot round runs the deterministic evidence analyst (`jihaz/analysis.py`): it corroborates entities
  across independent sources, scores confidence, builds identity/email hypotheses, highlights gaps and
  compares source quality. Its high-confidence grounded leads are auto-queued; low-confidence leads (e.g.
  name-derived handle guesses) are held for AI reasoning/approval.
- Only passive internal modules run automatically (including `search` and `dorks`); external engines stay
  explicit and opt-in. Search result pages and external links are not fetched by search/dork modules.
- `--max-runs`, `--max-depth`, `--time-limit`, `--no-report`, `--no-ai`, `--model`, `--case-name` and `--tor` are supported.
- `--ai-reasoning` is on by default in interactive terminals (use `--no-ai-reasoning` to disable; skipped in
  non-interactive/JSON runs because each suggestion requires Y approval). It gives the model the deterministic
  candidate lead list and asks it to select up to N next steps. Candidates include passive modules plus
  available non-interactive external engines (`maigret`, `holehe`, `bbot`) when AI reasoning is enabled.
  Every suggestion is validated against the module registry, allowed target
  type, and candidate/evidence grounding, then requires explicit `Y` approval before it runs; declined,
  duplicate, and invalid suggestions are logged in the dossier. Tiny-model answers that echo candidate numbers
  instead of module names are mapped back to the validated candidate list.
- TUI: `[R] RUNWAY` opens the seed form and the optional AI-reasoning toggle.

## Watchlists, graph analysis and plugins

- **Watchlists** (`osint watch ...`): store module/target pairs with an interval (5–43,200 min) in `intel.db`;
  `osint watch run --authorized [--id N]` runs due watches, creates normal cases/dossiers, diffs findings
  against cumulative `seen_values`, and reports new findings. No daemon is bundled — schedule `watch run`
  with cron/systemd. Authorization is required on every run when scope confirmation is enabled.
- **Graph analysis**: `osint graph --stats [--case NAME] [--json]` reports components, top-degree nodes,
  isolated/cross-case entities and a timeline; `osint graph --path A B` prints a shortest link path.
- **Plugin SDK**: local Python modules in `~/.config/jihaz/plugins` (or `JIHAZ_PLUGINS_DIR`) exposing
  `MODULE = <OSINTModule>` are auto-discovered with collision protection and validation. Plugins are
  arbitrary Python (no sandbox) — install only trusted files. See [docs/PLUGINS.md](docs/PLUGINS.md);
  `osint plugins --audit FILE` gives advisory static warnings.

## Authorization & operational security

- Every run goes through an authorization confirmation prompt (disable via `require_scope_confirmation = false`
  only when operating under your own established scope). Active runs are refused without confirmation.
- **Tor**: `--tor` / `[T]` verifies the exit with `check.torproject.org` before marking Tor active. Requests
  use `curl --socks5-hostname`; if the proxy is down or curl is missing the request fails instead of falling
  back to clearnet. External engines are wrapped with `proxychains4` only when it exists; otherwise they are
  refused while Tor is active. The tool never invokes `sudo` unless `allow_sudo_tor_start` is configured.
- Case names are sanitized; target input can never escape `~/osint_cases`. Dossiers, graph data, Markdown,
  CSV and STIX exports escape untrusted text (no HTML/JS injection; CSV formula neutralization).
- Roblox presence is opt-in (`include_presence=true`) and anonymous-only; the module never uses cookies,
  CSRF tokens, login calls or private endpoints.
- Optional API keys stay in config/env and are redacted from logs/output. No API keys are required.

## AI briefs

AI synthesis runs automatically on every module run (`osint run` and TUI module runs) using the local Ollama
host (`http://127.0.0.1:11434` by default); it never routes model calls through Tor. Disable it per run with
`--no-ai` or globally with `ai.enabled = false`; `osint ai <case>` and TUI `[Z]` re-run it manually.

**Optional DeepSeek cloud models:** add a DeepSeek API token (config `deepseek_api_key = "..."`,
`[ai] deepseek_api_key`, or env `DEEPSEEK_API_KEY` / `JIHAZ_DEEPSEEK_API_KEY`; base URL configurable via
`ai.deepseek_base_url` / `JIHAZ_DEEPSEEK_BASE_URL`). Available DeepSeek models are `deepseek-chat` and
`deepseek-reasoner`; once a key is configured they are preferred by default and selectable with `--model`.
DeepSeek calls use `POST https://api.deepseek.com/chat/completions` with a Bearer token; sending prompts and
OSINT telemetry to DeepSeek's cloud API leaves your machine, unlike local Ollama. Tokens are redacted from
config dumps/logs.

- Deterministic pre-filter: only stored entities and module result sections are supplied (raw module `raw`
  payloads and run JSON are excluded); secret-like values are redacted.
- Map-reduce uses short prompts, `temperature: 0.0`, bounded output tokens, explicit truncation accounting
  (`used_chars`/`dropped_chars`), and wraps telemetry in untrusted-data delimiters.
- Grounding guard (`ai.grounding_check = true`, default): identifier-like tokens in the model output that do
  not occur in the supplied telemetry are listed in `unverified` with a warning.
- Tiny-model quality guard: if a model returns placeholder-only output (e.g. `Not observed in collected
  data.`), the tool replaces it with a clearly-labelled deterministic brief built only from stored evidence.
- All AI output is treated as untrusted text, escaped in reports, and labelled `MODEL-GENERATED — NOT
  VERIFIED`. Abliterated models are supported by exact tag but are **not** a security boundary; the grounding
  guard, local-only inference, no tool access, output escaping and analyst review are the safeguards.

Model selection: any installed Ollama tag can be requested with `--model` or `JIHAZ_AI_MODEL`. Default
preference order starts with `huihui_ai/qwen2.5-abliterate:0.5b` on this workstation, then `jihaz-1b`,
`huihui_ai/qwen3-abliterated:0.6b`, `huihui_ai/qwen2.5-abliterate:1.5b`, and larger instruct models.
`install.sh` only reports which models are present; pull models yourself (`ollama pull <tag>`).

Pre-trained artifacts on Hugging Face: the legacy local model
[`crazyizzy/jihaz-1b`](https://huggingface.co/crazyizzy/jihaz-1b) and its synthetic
training dataset [`crazyizzy/jihaz-1b-telemetry-dataset`](https://huggingface.co/datasets/crazyizzy/jihaz-1b-telemetry-dataset).

## Configuration

TOML at `~/.config/jihaz/config.toml` (or `--config PATH`); environment variables override the file.

```toml
base_dir = "~/osint_cases"     # db_path defaults to <base_dir>/intel.db
tor_enabled = false
tor_host = "127.0.0.1"
tor_port = 9050
tor_strict = true              # never silently fall back to clearnet while Tor is active
allow_plain_http = false
require_scope_confirmation = true
rate_limit = 0.5               # minimum seconds between requests to the same host
# github_token = "..."
# hibp_api_key = "..."
# urlscan_api_key = "..."
# abuseipdb_api_key = "..."
# shodan_api_key = "..."
# virustotal_api_key = "..."
# deepseek_api_key = "..."   # enables deepseek-chat / deepseek-reasoner via api.deepseek.com

[ai]
enabled = true
host = "http://127.0.0.1:11434"
preferred_models = ["huihui_ai/qwen2.5-abliterate:0.5b", "jihaz-1b"]
chunk_chars = 3500
max_total_chars = 60000
per_file_chars = 8000
num_ctx = 8192
timeout = 180
grounding_check = true
```

## Cheatsheets & audits

- [Google Dorking Cheat Sheet](docs/cheatsheets/google-dorking.md)
- [OSINT Workflow Cheat Sheet](docs/cheatsheets/osint-workflow.md)
- [AdvPhishing static audit](docs/repo_audit_advphishing.md) — flagged as a credential-phishing kit; not integrated.

Environment overrides include `JIHAZ_BASE_DIR`, `JIHAZ_TOR`, `JIHAZ_TOR_HOST`, `JIHAZ_TOR_PORT`,
`JIHAZ_RATE_LIMIT`, `JIHAZ_AI_MODEL`, `JIHAZ_AI_HOST`, `JIHAZ_AI_DISABLED`, and the token variables
`GITHUB_TOKEN`, `HIBP_API_KEY`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`,
`VIRUSTOTAL_API_KEY`, `DEEPSEEK_API_KEY` (prefixed `JIHAZ_` forms also accepted).

## Data layout

```
~/osint_cases/
  intel.db              # SQLite: cases, entities, runs, FTS5 search index
  GRAPH.html            # generated interactive nexus graph
  <module>_<target>_<timestamp>/
    DOSSIER.html        # escaped HTML dossier + findings + errors + runs + AI section
    <module>.json/.md/.csv/.stix.json   # exports (cases export)
    <engine>.log        # external engine logs
```

Legacy v1 case directories under `~/osint_cases` remain readable; `cases list` includes DB cases and legacy
directories, and `cases wipe` deletes **all** case directories and DB records (it no longer stops at 20).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite is offline: stdlib `unittest` with fake HTTP clients, temporary directories and no network calls.
CI runs the offline suite on Python 3.11–3.13 via `.github/workflows/ci.yml`. Opt-in network contract checks:
`JIHAZ_LIVE=1 python3 -m unittest discover -s tests -p 'test_live_contract.py' -v` or `python3 scripts/live_smoke.py`.

## Provenance / repo audit

Native implementations were written for this package; no third-party Roblox OSINT repository code was
vendored or executed. Candidate repositories were statically audited (clones under `/tmp`, no execution);
see [docs/repo_audit.md](docs/repo_audit.md) for verdicts, malicious/cautionary examples, and the public
endpoint list used by the native `roblox` module.

## Limitations

- Third-party endpoints and legacy Roblox APIs can change or rate-limit; modules degrade to `partial` with
  errors recorded in the dossier. External accounts/keys are optional for some providers.
- ETH balance lookup depends on Blockchair/BlockCypher availability; BTC uses mempool.space.
- GEOINT/social data is point-in-time public data; carrier/region/timezone and activity-timezone estimates
  are labelled approximate/heuristic. Reverse-image modules build pivot links and do not upload images.
- A 0.5B model is a formatter, not an analyst; verify every AI statement against the evidence table.
- Static repo audits are not a proof of absence of malicious behavior; do not execute untrusted clones.

## License

MIT (see `LICENSE`). Upstream external engines keep their own licenses and are invoked as separate programs.
