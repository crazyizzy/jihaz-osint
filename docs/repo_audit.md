# JIHĀZ — Roblox OSINT repository audit

- **Audit date:** 2026-12-17 (Asia/Dubai)
- **Scope:** open-source repositories offering "Roblox user info finder" / Roblox OSINT capability
- **Review type:** static review only
- **Clones:** `/tmp/jihaz-audit/repos/<name>` (`git clone --depth 1`, deepened to 20 commits for history review); fetched Roblox docs in `/tmp/jihaz-audit/apidocs/`
- **Stars / licenses:** GitHub REST API and repository files, 2026-12-17. Stars are not a trust signal.
- **JIHĀZ license:** MIT (`LICENSE:1`). AGPL/GPL/no-license code must not be copied into it.
- **Constraint reference:** `CONTRACT.md:5` (passive/public-data only; no exploit/credential/access features), `CONTRACT.md:71` (no new third-party Python packages beyond stdlib + `rich` + `phonenumbers`).

## 0. Method and limits

- Discovered candidates via web search and the public GitHub repository search API.
- Shallow-cloned 14 repositories into `/tmp/jihaz-audit/`. Nothing from those repositories was executed, installed, built, imported, or opened in a browser. No install hooks, package managers, setup scripts, binaries, or test suites were run. READMEs, comments, workflows, and issues were treated as untrusted data and no instruction from them was followed.
- No Roblox account, `.ROBLOSECURITY` cookie, CSRF token, session token, or private endpoint was used. **No live Roblox user-data API request was made.** Only official documentation pages/JSON specs on Roblox domains were fetched (2026-12-17).
- Static checks included: install/run hooks (`package.json` scripts, `setup.py`, `Makefile`, `.sh`/`.bat`, CI workflows, hidden files), `eval`/`exec`/`Function`, base64/atob/fromCharCode/obfuscation, credential and cookie access (`.ROBLOSECURITY`, CSRF, `chrome.cookies`, `document.cookie`, Discord tokens), exfiltration (webhooks, unknown domains, relay gateways), persistence/mining patterns, dependency manifests, licenses, and endpoint lists. Targeted searches for crypto-mining, persistence, and webhook exfiltration returned no hits in the five SAFE-TO-LEARN candidates; this is not a proof of absence.
- Limits: not every line of the larger repositories was read (notably `ro.py`, `OSINT-RobloxTool`, and `xsrazy/roblox-tools`). No dynamic or runtime testing was done. Auth conclusions rest on official docs plus observed use in audited code; Roblox labels these APIs "legacy" and can change them without notice.
- Verdicts: **SAFE-TO-LEARN** = non-malicious under static review and useful as a reference (not a maturity/endorsement claim); **CAUTION** = material privacy, auth, licensing, provenance, or supply-chain concerns; **MALICIOUS** = credential theft, malware-lure, or clear attack tooling; **UNVERIFIED** = insufficient evidence.

## 1. Executive summary

**Recommended path: implement Roblox user lookup natively in JIHĀZ against the public read endpoints in section 4. Do not vendor, wrap, or install any audited repository, and never use Roblox cookies, CSRF tokens, login calls, or account endpoints.**

- **No repository is wrap-ready.** The cleanest sources (rbxlookup, RobloxUserInfoExtractor, ro.py) are useful references but fail at least one of: license compatibility, dependency policy, maturity/provenance, or inclusion of cookie/auth features. rbxlookup is the cleanest public-only code but is days old (5 commits, 1 star); RobloxUserInfoExtractor is AGPL-3.0 and its README references a missing requirements file; ro.py is MIT and mature but adds dependencies and supports credentialed login.
- **Trust tiers**
  - *Reference-only, lowest observed risk (SAFE-TO-LEARN):* rbxlookup, RobloxUserInfoExtractor, ro.py (public read subset), RoPY, bloxfinder.
  - *CAUTION:* void, LookBlox, bloxsint, xsrazy/roblox-tools, OSINT-RobloxTool, mcp-roblox.
  - *Do not touch (MALICIOUS):* snoop-recon-suite, chrome-extension-logger-poc, Roblox-Cookie-Logger; plus BuildWare Tools and BloxPayload (metadata-only, not cloned).
- **Auth boundary:** Official docs label all users/friends/groups/games/avatar/thumbnails/badges/inventory/presence domain APIs as **legacy with cookie authentication** and warn they "can incorporate breaking changes without notice" and are "not recommended for production." At the same time, username lookup, profiles, batch lookup, search, username history, social counts, group roles, user games, and thumbnails were all called without cookies by multiple audited tools. Treat keyless access as **best-effort** and handle 401/403/429 gracefully. The official replacement for the legacy profile endpoint is the Open Cloud `GET https://apis.roblox.com/cloud/v2/users/{user_id}`, which requires an API key or OAuth 2.0 (`user.advanced:read`, `user.social:read`) and is therefore **not** usable in a keyless module.
- **Privacy/auth-gated:** friends/follower/following **lists**, user badges, and avatar-3D are session-backed in a Nov-2026 production implementation (`roblox-tools-xsrazy`, README:144; `src/api/social.js:4-6`). Counts, not lists, are the safe public summary. Presence is officially cookie-authenticated and privacy-sensitive — **exclude it**.
- **Malicious examples:** a 74-star repo that is actually an activity-farmed lure with obfuscated web payload (`snoop-recon-suite`), two working `.ROBLOSECURITY` stealers (`chrome-extension-logger-poc`, `Roblox-Cookie-Logger`), and a removed "BuildWare Tools" ecosystem whose copycat plugin advertises cookie/token harvesting.
- **No code from any audited repo should be copied into JIHĀZ.** Reimplement from official endpoint documentation; use the safe repos only to cross-check field names and error behavior.

## 2. Ranked candidates

Stars and commit metadata fetched 2026-12-17. HEAD-date is the last commit date from `git log`.

| # | Repository | HEAD | License | Last commit | Stars | Purpose | Verdict | Key evidence (file:line) |
|---|---|---|---|---|---|---|---|---|
| 1 | [questionmarking/rbxlookup](https://github.com/questionmarking/rbxlookup) | `0c3ed5e8d48b` | MIT | 2026-12-16 | 1 | Terminal public Roblox profile lookup | **SAFE-TO-LEARN** | `README.md:7`; `src/rbxlookup/api.py:135-239`; `src/rbxlookup/ui.py:151-166`; `.github/workflows/ci.yml:23-33` |
| 2 | [N4rr34n6/RobloxUserInfoExtractor](https://github.com/N4rr34n6/RobloxUserInfoExtractor) | `5592748a0596` | AGPL-3.0 | 2026-03-23 | 15 | Username/ID lookup, groups, social lists, CSV export | **SAFE-TO-LEARN** (behaviorally; AGPL blocks copying) | `RobloxUserInfoExtractor.py:35-36,70-73,81-84,117-156,192-215`; `README.md:9,44-46`; `LICENSE` |
| 3 | [ro-py/ro.py](https://github.com/ro-py/ro.py) | `0f2cc60a4c6f` | MIT | 2025-09-02 | 129 | Async Roblox web API wrapper (public + credentialed) | **SAFE-TO-LEARN** (public subset; do not use auth features) | `docs/tutorials/roblosecurity.md:9,25-51`; `docs/tutorials/authentication.md:2-6`; `roblox/client.py:85`; `setup.py` |
| 4 | [notrtdsx/RoPY](https://github.com/notrtdsx/RoPY) | `0188ab1f606a` | GPL-3.0 | 2026-06-04 | 5 | Simple profile/follower/friend-count script | **SAFE-TO-LEARN** | `RoPY.py:20,235-246`; `README.md:1` |
| 5 | [mateocallec/bloxfinder](https://github.com/mateocallec/bloxfinder) | `2740564778c9` | MIT | 2025-10-14 | 1 | PHP friend-graph crawler → Obsidian | **SAFE-TO-LEARN** | `src/core/Crawler.php:22,30-41,69-84`; `src/core/Indexer.php:75,148`; `scripts/install.sh:5-8` |
| 6 | [Anubiz1337/void](https://github.com/Anubiz1337/void) | `7eb65976069b` | MIT | 2026-10-17 | 3 | Terminal multi-tool (OSINT + Roblox) | **CAUTION** | `functions/roblox.py:70-87,302-310,543-544`; `functions/osint.py:64`; all commits same day |
| 7 | [numerologue/LookBlox](https://github.com/numerologue/LookBlox) | `3df8599d8e27` | MIT | 2025-09-05 | 2 | Discord bot for Roblox OSINT lookups | **CAUTION** | `lookblox.py:8-10,31-36,75-115,184-199,211` |
| 8 | [phishontop/bloxsint](https://github.com/phishontop/bloxsint) | `60650e69982e` | none | 2023-01-05 | 46 | Profile/gambling/group/social-link scraper | **CAUTION** | `main.py:11`; `core/account.py:11-15,41-45`; `core/website.py:71-74,89-92`; `core/gamble.py:15,25`; `core/lookup.py:25-34` |
| 9 | [xsrazy/roblox-tools](https://github.com/xsrazy/roblox-tools) | `15e8d8a29d10` | MIT | 2026-11-06 | 0 | Source snapshot of a production Roblox tools site | **CAUTION** | `src/api/social.js:4-6,15,26`; `src/api/badges.js:3-5,14`; `src/api/avatar-3d.js:15,22`; `src/api/appeal.js:23-28`; `src/api/history.js:7-14`; `README.md:144,209-211` |
| 10 | [watcherlsd/OSINT-RobloxTool](https://github.com/watcherlsd/OSINT-RobloxTool) | `911e5fa26e3f` | none | 2026-01-10 | 1 | Single-file "Roblox OSINT" analyzer | **CAUTION** | `OSBLOX.py:56-60,583-651,2801`; no README/LICENSE |
| 11 | [pipeworx-io/mcp-roblox](https://github.com/pipeworx-io/mcp-roblox) | `4063634cc84d` | MIT | 2026-11-09 | 0 | MCP "Roblox" server | **CAUTION** | `lib/index.js:11-15,54,62,83,106-115`; `README.md:33,41`; `.github/workflows/publish.yml:63-65,324-334` |

### Evidence notes

1. **rbxlookup — SAFE-TO-LEARN (cleanest reference, low maturity).** README states public data only, no login, no API key (`README.md:7`). It resolves usernames via `POST https://users.roblox.com/v1/usernames/users` (`src/rbxlookup/api.py:135-147`), reads profile, social counts and groups (`src/rbxlookup/api.py:223-239`), paginates username history (`:164-182`), and reads public collectibles/RAP (`:202-220`). Avatar rendering invokes a hard-coded `chafa`/`viu` argv list with the PNG on stdin (`src/rbxlookup/ui.py:151-166`); CI is plain pip + pytest (`.github/workflows/ci.yml:23-33`). Targeted scans found no cookies, webhooks, eval, or install hooks. Caveats: only five commits across 2026-12-15/16, 1 star, no maintenance history; relies on legacy endpoints and an optional external binary. Good reference for endpoint composition, graceful degradation, and mocked tests; do not wrap.

2. **RobloxUserInfoExtractor — SAFE-TO-LEARN (AGPL, no code reuse).** Uses only Roblox public reads: user search (`RobloxUserInfoExtractor.py:35-36`), username history (`:70-73`), groups (`:81-84`), profile + counts (`:192-215`), friends/followers/following lists (`:142-156`), plus batch name resolution with `POST users.roblox.com/v1/users` (`:117-139`). No auth headers/cookies, no webhook, no install hook found. Caveats: **AGPL-3.0** (`LICENSE`) — not compatible with copying into MIT JIHĀZ; `README.md:44-46` tells users to install a `requirements.txt` that is not tracked, while the script imports third-party `requests` and `bs4` (`RobloxUserInfoExtractor.py:1-3`); unbounded retry loop when `max_retries` is unset (`:19-33`); unencoded username interpolation into a query (`:36`); README promotes a third-party Telegram bot (`README.md:9`) — do not send targets to it. Its keyless list fetch may now fail given late-2026 session gating.

3. **ro.py — SAFE-TO-LEARN (public reads only; do not use account features).** Mature, 129-star MIT wrapper. It explicitly documents extracting and using `.ROBLOSECURITY` (`docs/tutorials/roblosecurity.md:9,25-51`), accepts tokens in the client (`docs/tutorials/authentication.md:2-6`), and stores the token in the session (`roblox/client.py:85`). `setup.py` has no custom commands, but requires `httpx` and `python-dateutil` (outside JIHĀZ's dependency policy). CI workflows are docs-only (`.github/workflows/dev-docs.yml`, `release-docs.yml`) and use older action major tags. No webhook/exfil/eval patterns found in targeted scans. Use only as a field/endpoint reference.

4. **RoPY — SAFE-TO-LEARN (low risk, stale).** Only network target is `https://users.roblox.com/v1/users/` (`RoPY.py:20`), with retry/backoff and avatar-domain validation; no cookies or exfiltration found. It reads `avatarUrl`, `followersCount` and `friendsCount` from the profile response (`RoPY.py:235-246`), none of which appear in the current documented `GET /v1/users/{userId}` response, so those parts are stale. README says the project moved to GitLab (`README.md:1`). GPL-3.0 — do not copy code.

5. **bloxfinder — SAFE-TO-LEARN (small; do not run its installer).** MIT PHP crawler: friends list (`src/core/Crawler.php:22,30-41`), avatar headshots (`src/core/Indexer.php:75`), profile (`:148`). No cookies or exfiltration seen. Caveats: the friend-list endpoint may now be privacy-gated; its fetch loop retries forever (`src/core/Crawler.php:69-84`); `scripts/install.sh:5-8` invokes `sudo apt-get` and a PPA — never run as part of any integration. 1 star, effectively unmaintained since 2025-10.

6. **void — CAUTION.** MIT, stdlib-only, no cookies. Useful public endpoint examples (`functions/roblox.py:70-87` username→ID, `:302-310` presence, `:543-544` internal omni-search). Problems: presence is called keylessly even though official docs mark it cookie-auth; it performs a plaintext HTTP third-party IP lookup (`functions/osint.py:64`); ten "releases" share the same day (2026-10-17) with no tests; several endpoints are internal/undocumented. Treat only as an endpoint checklist.

7. **LookBlox — CAUTION.** MIT Discord bot using public endpoints (`lookblox.py:31-36,75-115`). Every lookup is sent to a Discord log channel with the requesting Discord user and the queried Roblox profile (`lookblox.py:184-199`); credentials/IDs are placeholders to edit (`:8-10`); it cannot run locally without a Discord bot token and always logs (`:211`). Not malicious, but tracking/logging plus third-party dependency make it unsuitable for JIHĀZ.

8. **bloxsint — CAUTION (no license).** Accepts a `.ROBLOSECURITY` cookie via CLI (`main.py:11`), uses it to obtain a CSRF token from `auth.roblox.com/v2/login` and retries group social links with cookie + CSRF (`core/account.py:11-15,41-45`), posts target usernames into third-party "earn" auth flows with empty passwords (`core/website.py:71-74,89-92`), scrapes gambling sites (`core/gamble.py:15,25`), and can store results in an external MongoDB link (`core/lookup.py:25-34`). No evidence the user's cookie is sent anywhere except Roblox; the secret-handling and third-party-targeting design is still unacceptable here. No LICENSE file → no reuse. 46 stars, last code change 2023.

9. **xsrazy/roblox-tools — CAUTION (useful auth-boundary evidence, not a dependency).** MIT, ~7 MB snapshot of a production site (README says it is not the deploy source: `README.md:209-210`). It uses a server-side `.ROBLOSECURITY` cookie for friends/follower/following lists, badges and avatar-3D (`src/api/social.js:4-6,15,26`; `src/api/badges.js:3-5,14`; `src/api/avatar-3d.js:15,22`), and README states six tools require a signed-in session (`README.md:144`). Public user/counts/presence calls are unauthenticated (`src/api/user.js:95-107`; presence still keyless there). It also writes to Cloudflare D1 (`src/api/history.js:7-14`) and calls Google Gemini/Pollinations for appeal drafts (`src/api/appeal.js:23-28,120-129,176,223`). No cookie leak beyond Roblox was seen in reviewed files. Use only as evidence of which endpoints are session-gated; keep targets local.

10. **OSINT-RobloxTool — CAUTION (no license, no README).** One 4,605-line script, two commits on the same day, no tests, no license. Its endpoint table declares non-public/auth-only paths — friend-requests, mutual-friends, economy transactions/currency, `auth.roblox.com/v1/description/verify`, `chat.roblox.com/v2/get-conversations` (`OSBLOX.py:583-651`) — with no cookie handling, so those paths fail or probe private surfaces. It emits speculative "risk" and relationship labels including ROMANTIC/FAMILY/SUSPICIOUS (`OSBLOX.py:56-60`) from public data, an accuracy and ethics hazard. Targeted scans found only Roblox hosts, no exfil, and `os.system` used solely for clearing the terminal (`:2801`).

11. **mcp-roblox — CAUTION (third-party relay, not a local implementation).** MIT npm package (0 stars). The local code is only a bridge: every JSON-RPC message goes to `gateway.pipeworx.io` (`lib/index.js:11-15,54,106-115`), an optional `PIPEWORX_API_KEY` is sent as Bearer (`lib/index.js:62,83`), and the README directs users to the hosted gateway (`README.md:33,41`). For a local-first OSINT suite this sends queries to a third party. The publish workflow runs `npm install -g npm@latest` (`.github/workflows/publish.yml:63-65`) and downloads an unpinned binary into `/usr/local/bin` (`:324-334`) — CI supply-chain risk, though not executed on install. `package.json` has no dependencies or install scripts.

## 3. Malicious and cautionary examples

| Repository | HEAD / metadata | License | Verdict | Evidence |
|---|---|---|---|---|
| [xXLoneWolf589Xx/snoop-recon-suite](https://github.com/xXLoneWolf589Xx/snoop-recon-suite) | `b6fac9acde4f`, 74 stars, 2026-12-16 | none (README claims MIT; no LICENSE file) | **MALICIOUS** (lure/malware distribution; payload not detonated) | `README.md:4,8,210`; `.github/workflows/lksdSjfcDob.yml`; `.github/MtojgKjMKYmpBsC`; `index.html:30,63-65`; git history |
| [tcpcon/chrome-extension-logger-poc](https://github.com/tcpcon/chrome-extension-logger-poc) | `016d6afa182c`, 131 stars, 2023-04-13 | GPL-3.0 | **MALICIOUS** | `extension/manifest.json:11-17`; `extension/scripts/log.js:1-65` |
| [pebriv/Roblox-Cookie-Logger](https://github.com/pebriv/Roblox-Cookie-Logger) | `26c3b33560c4`, 82 stars, 2021-03-11 | custom (`LICENSE.txt`, NOASSERTION) | **MALICIOUS** | `Advanced logger.py:22,28-29,83,100,119,123-138,174`; `README.md:96-103` |
| `v4lkyr0/buildware-tools` (BuildWare Tools) | repo 404 at audit time; third-party index showed ~1.6k stars | unknown | **UNVERIFIED — treat as MALICIOUS/do not download** | GitHub API 404; a copycat repo `courtycameron1-beep/Discord-Roblox-Phisher` describes itself as a BuildWare-Tools plugin for Discord-token and Roblox-cookie harvesting (metadata only) |
| [yuhertz/BloxPayload](https://github.com/yuhertz/BloxPayload) | 5 stars, 2026-06-05 | none | **MALICIOUS** (not cloned; self-described) | Repository description advertises brute-forcing Roblox accounts for credentials |

- **snoop-recon-suite** advertises "40+ modules" but tracks only README, a workflow, a hidden stamp file, `index.html`, and two SVGs. README download buttons (lines 4, 8, 210) point to a GitHub Pages site; the inline script contains unicode-unescaping, `atob`, and `Uint8Array` decoding (`index.html:30,63-65`). The last 20 commits are all by `github-actions[bot]` with randomized subjects, and a randomly named hourly workflow (`.github/workflows/lksdSjfcDob.yml`) appends to `.github/MtojgKjMKYmpBsC` with `contents: write`. README claims MIT but no LICENSE file exists. This is a high-confidence lure; **I stopped inspecting its payload** per policy, did not open the Pages site, and did not deobfuscate the script.
- **chrome-extension-logger-poc** asks for the `cookies` permission and host access to all HTTPS sites (`extension/manifest.json:11-17`), reads `.ROBLOSECURITY` via `chrome.cookies.get` (`extension/scripts/log.js:63-65`), calls `mobileapi/userinfo` with that cookie (`:7-12`), resolves the victim's IP (`:4`), and POSTs cookie + username/Robux/Premium/IP to a Discord webhook (`:1,15-60`).
- **Roblox-Cookie-Logger** base32-obfuscates its webhook (`Advanced logger.py:22`), extracts `.ROBLOSECURITY` from browser cookie listings and posts it to Discord (`:28-29` and repeated blocks), fetches a remote Pastebin payload (`:100`; URL redacted), queries `wmic` for a machine UUID (`:119`), and harvests/enumerates Discord account data (`:83,123-138,174`). It is old and uses placeholders for webhooks, but the design is a credential stealer.
- **BuildWare / BloxPayload** were not cloned. BuildWare's advertised Roblox-lookup "multi-tool" ecosystem is also associated with token/cookie-harvester plugins; the original repo is gone. BloxPayload openly advertises credential brute-forcing. Neither has any place in JIHĀZ.

### Sketchy-pattern warning list

- Discord-webhook exfiltration of `.ROBLOSECURITY` (with IP/username/Robux enrichment).
- Browser cookie enumeration, Discord-token theft, hardware-ID lookup, base32/base64-obfuscated webhook configuration, remote Pastebin payload fetch.
- Obfuscated inline JavaScript in a fake "tool" page, download buttons, fake "MIT" claim without a LICENSE file, random workflow/file names, hourly bot commits to manufacture activity.
- Credential flows that accept or request `.ROBLOSECURITY` / CSRF tokens, even when user-supplied (bloxsint, xsrazy/roblox-tools) — unacceptable for JIHĀZ.
- Third-party data sinks: Discord log channels (LookBlox), hosted MCP gateways (mcp-roblox), external MongoDB links (bloxsint), Cloudflare D1 + Gemini/Pollinations (xsrazy), plaintext HTTP third-party IP lookup (void), third-party earn-site auth requests (bloxsint).
- Unbounded retry loops and randomized browser user agents (RobloxUserInfoExtractor, bloxfinder) — operational/ToS risk; do not imitate.
- Speculative sensitive inference ("ROMANTIC", "FAMILY", "risk assessment") from public Roblox data (OSINT-RobloxTool) — avoid fabricated or stigmatizing labels.
- Missing or stripped licensing: no LICENSE in bloxsint/OSINT-RobloxTool/snoop, README license claims with no file, GPL/AGPL code that cannot be imported into MIT JIHĀZ.

No live secrets or live webhook URLs were surfaced in the reviewed snippets; the malicious repos use placeholder webhook configuration. Their exfiltration design is explicit regardless.

## 4. Official/public Roblox APIs worth implementing natively

**Official-doc posture (docs fetched 2026-12-17).** The domain references for users, friends, groups, games, avatar, thumbnails, badges, inventory, and presence are all marked `type: legacy` with `auth: [cookie]` and carry the warning that legacy cookie-auth APIs can break without notice and are not recommended for production. The "Users (legacy)" feature doc labels the legacy user endpoints as cookie-auth and says each endpoint's Auth line should be checked. The official replacement for `GET users.roblox.com/v1/users/{userId}` is `GET https://apis.roblox.com/cloud/v2/users/{user_id}`, requiring API key or OAuth 2.0 and scopes such as `user.advanced:read` and `user.social:read`. The username-lookup and batch-user POST endpoints are explicitly documented as not needing X-CSRF-Token protection because they are effectively GETs.

This creates a documentation/practice gap: audited tools call many read endpoints without cookies. **Because I made no live calls, treat keyless use as expected-but-best-effort.** Send no cookies or CSRF tokens, check status codes, and degrade gracefully.

### 4.1 Recommended keyless implementation set

All URLs below are official Roblox endpoints. "Keyless use observed" means at least one audited repo calls it without cookies/credentials.

| Method | URL | Purpose | Auth status | Keyless use observed | Recommendation |
|---|---|---|---|---|---|
| POST | `https://users.roblox.com/v1/usernames/users` | Resolve usernames → IDs (also matches previous usernames); body: `usernames`, `excludeBannedUsers` | Legacy cookie label; docs say no X-CSRF token needed | rbxlookup, LookBlox, void, RUIE, xsrazy | **Implement** |
| POST | `https://users.roblox.com/v1/users` | Batch user IDs → profiles; body: `userIds`, `excludeBannedUsers` | Legacy cookie label; docs say no X-CSRF token needed | xsrazy, RUIE (chunk ≤100 IDs) | Implement optional (batch enrichment) |
| GET | `https://users.roblox.com/v1/users/{userId}` | Profile: `id`, `name`, `displayName`, `description`, `created`, `isBanned`, `hasVerifiedBadge` | Legacy cookie label; official "use instead" = Cloud API | rbxlookup, LookBlox, RUIE, void, xsrazy | **Implement** (best-effort) |
| GET | `https://users.roblox.com/v1/users/search?keyword={keyword}` | Search users by keyword | Legacy cookie label | RUIE | Implement optional |
| GET | `https://users.roblox.com/v1/users/{userId}/username-history` | Previous usernames (paginated; limit 10/25/50/100, sortOrder) | Legacy cookie label | rbxlookup, LookBlox, RUIE | **Implement** (respect empty/private results) |
| GET | `https://friends.roblox.com/v1/users/{userId}/friends/count` | Friend count | Legacy cookie label | rbxlookup, LookBlox, RUIE, xsrazy | **Implement** |
| GET | `https://friends.roblox.com/v1/users/{userId}/followers/count` | Follower count | Legacy cookie label | rbxlookup, LookBlox, RUIE, xsrazy | **Implement** |
| GET | `https://friends.roblox.com/v1/users/{userId}/followings/count` | Following count | Legacy cookie label | rbxlookup, LookBlox, RUIE, xsrazy | **Implement** |
| GET | `https://groups.roblox.com/v2/users/{userId}/groups/roles` | Group memberships + roles | Legacy cookie label | rbxlookup, LookBlox, RUIE, xsrazy | **Implement**; docs list `includeLocked`, `includeNotificationPreferences`, `discoveryType` query params, while tools call the bare path — follow docs if strictness appears |
| GET | `https://groups.roblox.com/v1/groups/{groupId}` | Group details (name, owner, memberCount, etc.) | Legacy cookie label | void, LookBlox, OSBLOX | Optional (enrichment) |
| GET | `https://games.roblox.com/v2/users/{userId}/games` | Games created by a user (paginated; `accessFilter`, `limit`, `cursor`, `sortOrder`) | Legacy cookie label | LookBlox, void, OSBLOX | **Implement** optional |
| GET | `https://games.roblox.com/v1/games?universeIds={csv}` | Game details (max 50 IDs per docs) | Legacy cookie label | void, OSBLOX, xsrazy | Optional (game metadata) |
| GET | `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds={csv}` | Avatar headshot thumbnail URLs (`size`, `format`, `isCircular`) | Legacy cookie label | LookBlox, void, OSBLOX, xsrazy | **Implement** |
| GET | `https://thumbnails.roblox.com/v1/users/avatar?userIds={csv}` | Full avatar thumbnail URLs (`size`, `format`, `isCircular`) | Legacy cookie label | LookBlox, void, OSBLOX, xsrazy | **Implement** optional |
| GET | `https://avatar.roblox.com/v1/users/{userId}/avatar` | Avatar details: assets, body colors, scales | Legacy; official docs mark the v1/v2 avatar user endpoints **deprecated** | xsrazy, void, OSBLOX | Optional/best-effort; prefer thumbnails for images; expect deprecation |

### 4.2 Optional / privacy-gated / uncertain

| Method | URL | Purpose | Why uncertain | Recommendation |
|---|---|---|---|---|
| GET | `https://badges.roblox.com/v1/users/{userId}/badges` | Badges awarded to a user (paginated) | Docs say it respects inventory privacy settings; one Nov-2026 implementation treats it as session-backed (`src/api/badges.js:3-5,14`); official replacement is Cloud `inventory-items` with badges | Optional, best-effort; distinguish "unavailable" from "none"; never use cookies |
| GET | `https://inventory.roblox.com/v1/users/{userId}/can-view-inventory` | Whether a user's inventory is visible | Legacy docs; used keyless by xsrazy; not evaluated for default-on use | Optional gate before collectibles |
| GET | `https://inventory.roblox.com/v1/users/{userId}/assets/collectibles` | Public limited collectibles / RAP (docs: 403 if inventory hidden) | Privacy-gated; docs differ from observed keyless use; optional beyond core lookup | Optional, best-effort |
| GET | `https://thumbnails.roblox.com/v1/users/avatar-3d?userId={id}` | Avatar 3D model data | Session-backed in xsrazy (`src/api/avatar-3d.js:22`); legacy | **Skip** in keyless mode |
| POST | `https://presence.roblox.com/v1/presence/users` | Online/presence status for user IDs | Official domain is explicitly legacy cookie-auth; privacy-sensitive; xsrazy README says "Last Online" is not offered | **Skip**; do not implement without auth, and never with cookies in JIHĀZ |

### 4.3 Do not implement in a cookie-free module

- `POST https://presence.roblox.com/v1/presence/users` — official legacy cookie-auth; privacy-restricted.
- `GET https://friends.roblox.com/v1/users/{userId}/friends`, `/followers`, `/followings` — lists are privacy-gated/require a signed-in session per a Nov-2026 production implementation (`xsrazy` README:144, `src/api/social.js:4-6`); counts are the public alternative.
- `GET https://friends.roblox.com/v1/users/{userId}/friend-requests`, `/mutual-friends/{otherId}`, `/friends/inactive`, `/friends/online`, `/friends/statuses` — auth/private surfaces.
- `GET https://users.roblox.com/v1/users/authenticated` and its sibling endpoints — own account only; auth.
- `GET https://users.roblox.com/v1/birthdate`, `/v1/gender`, `/v1/description` — own account; auth. Do not attempt to retrieve another user's birthdate/gender.
- `POST https://auth.roblox.com/v2/login` and any CSRF-token acquisition — requires a cookie; never use. `GET https://auth.roblox.com/v1/description/verify` — account verification surface.
- `POST https://chat.roblox.com/v2/get-conversations` — private messages; auth.
- `GET https://economy.roblox.com/v1/users/{userId}/currency` and `/v2/users/{userId}/transactions` — account-private/auth.
- `POST https://contacts.roblox.com/v1/user/get-tags` — auth.
- `GET https://inventory.roblox.com/v2/users/{userId}/items` and other v2 inventory item endpoints — auth/private.
- `GET https://groups.roblox.com/v1/groups/{groupId}/social-links` (the path bloxsint calls with cookie + CSRF) — auth surface; do not reproduce.
- `GET https://accountinformation.roblox.com/v1/users/{userId}/roblox-badges` — declared by OSINT-RobloxTool, undocumented/not verified as public; avoid.

### 4.4 Official authenticated alternatives (not for the current keyless module)

- `GET https://apis.roblox.com/cloud/v2/users/{user_id}` — official replacement for the legacy profile endpoint. Auth: API key (`x-api-key`) or OAuth 2.0 Bearer; scopes `user.advanced:read`, `user.social:read`; some fields (e.g., identity verification, social profiles) are omitted without scopes. JIHĀZ currently has no Roblox API-key field, and a keyed path would be a config/contract change.
- `GET https://apis.roblox.com/cloud/v2/users/{user_id}/inventory-items` — official replacement for badge listing (filter `badges=true`). Also requires Cloud auth. Do not introduce keys just for this capability.

### 4.5 Implementation notes

- Build a host allowlist for the Roblox API subdomains used (`users`, `friends`, `groups`, `games`, `thumbnails`, `avatar`, optionally `badges`/`inventory`); block `auth`, `presence`, `chat`, `economy`, `contacts` hosts outright. Only allow image fetches from Roblox CDN hosts returned in thumbnail responses.
- Never send `Cookie`, `Authorization`, or `X-CSRF-Token` headers on these requests. No login, no `/v1/usernames/validate` signup probing, no account endpoints.
- URL-encode usernames and cursors; use `ctx.http.get_json`/`get` per `CONTRACT.md`; no new dependencies; no network at import time.
- Treat 401/403 as privacy/auth-unavailable, 404 as not found, 429 as rate-limited; honor `Retry-After`, back off, and mark results partial. One audited implementation reports that some Roblox endpoints reject datacenter/VPN egress (`xsrazy` README:211; unverified) — Tor mode should expect extra failures and must not attempt evasion.
- Do not mimic the audited tools' random user-agent rotation or HTML scraping; use JSON APIs and a stable, honest client identity.
- Privacy settings must be respected: hide unavailable inventory/badges rather than infer them; do not derive sensitive traits; distinguish empty, private, and failed results. Public Roblox data is still personal data; keep collection minimal and follow Roblox terms and applicable law.
- Suggested keyless MVP: username→ID, profile, username history, social counts, groups, created games, thumbnails; optional badge/inventory lookups behind explicit flags. Exclude presence, social lists, and anything needing a cookie/session.
- Validate keyless behavior during the implementation's own test phase only if policy permits; do not ship a silent fallback to cookies or private endpoints.

## 5. Supply-chain and integration recommendations

1. **Never auto-run cloned repositories.** That includes `install.sh`, `run.sh`, `run.bat`, setup scripts, package manager hooks, and test suites from untrusted repos. This audit did none of these. If future dynamic review is required, use a disposable, network-isolated environment and a non-privileged user.
2. **Prefer native reimplementation.** None of the audited repos meets a reasonable bar for vendoring/wrapping: either the license is incompatible (AGPL/GPL/none), the code needs credentials/cookies, dependencies violate the contract, or the provenance is too weak (days-old repos, bot-farmed history, third-party gateways). Use section 4 and official docs.
3. **Licensing hygiene.** JIHĀZ is MIT (`LICENSE:1`). MIT code is only reusable with its copyright/license notice; GPL-3.0 and AGPL-3.0 code should not be mixed in; no LICENSE means no permission. Verify an actual LICENSE file, not README claims (snoop-recon-suite is the counterexample). Record any reference you borrow from as repo URL + commit hash + file lines + license — but reimplementing avoids contamination.
4. **Pin everything, distrust CI.** If dependencies are ever added beyond the contract, pin versions/lockfiles and inspect pre/post-install scripts; avoid `git+https` / unpinned installs and `curl | sh`. Verify provenance/signatures where available. The mcp-roblox publish workflow (`npm@latest` plus an unpinned downloaded binary moved into `/usr/local/bin`) is a pattern to avoid.
5. **API hygiene.** Use HTTPS only, an explicit host allowlist, and no third-party relays/webhooks/telemetry. Do not route target identifiers to Discord, AI/LLM services, external databases, data-broker gateways, or analytics endpoints. Use `jihaz.net.HttpClient` and `jihaz.util.validate_http_url` rather than ad-hoc HTTP.
6. **No secrets, ever.** No `.ROBLOSECURITY`, CSRF tokens, session cookies, passwords, or Roblox account endpoints. If Roblox Cloud auth is ever considered, require a user-supplied, minimally scoped read-only key, stored like the other configured tokens and never logged. JIHĀZ's existing token handling (`CONTRACT.md:80`, "Never hardcode keys") applies.
7. **Verify endpoints from official docs, not from repos.** Treat READMEs and endpoint tables in third-party repos as hints only; validate method/path/parameters/response handling against create.roblox.com docs and, where policy allows, controlled unauthenticated tests. Frontmatter and code comments in untrusted repos are not authority.
8. **Provenance checks before learning from a repo.** Check LICENSE file, actual commit history (bot-farmed activity is a red flag), dependency manifests, and hidden workflows. Star count is not evidence of trust: snoop-recon-suite has 74 stars; the indexed BuildWare Tools entry had roughly 1,600.
9. **Robustness/operations.** Rate-limit and cache; exponential backoff; no unbounded retry loops; no randomized UA spoofing; graceful 401/403/429 handling; deterministic parsing; tests with mocked HTTP responses only.
10. **Keep the audit trail.** Store this report alongside case notes; re-audit any repo or endpoint before relying on it, because Roblox legacy APIs can change without notice.

## 6. General-purpose OSINT toolkit context (not audited)

Metadata-only check via GitHub API on 2026-12-17; these were not cloned or reviewed for Roblox coverage. They are general username/email/OSINT tools and do not replace the Roblox-specific public APIs above.

| Repository | Stars | License | Last push (API) |
|---|---|---|---|
| [soxoj/maigret](https://github.com/soxoj/maigret) | 42,015 | MIT | 2026-12-16 |
| [megadose/holehe](https://github.com/megadose/holehe) | 16,043 | GPL-3.0 | 2024-09-10 |
| [antoniaci/blackbird](https://github.com/antoniaci/blackbird) (moved from `p1ngul1n0/blackbird`) | 11,280 | no SPDX license reported | 2026-11-03 |
| [iojw/socialscan](https://github.com/iojw/socialscan) | 1,883 | MPL-2.0 | 2026-10-28 |
| [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) | 123,171 | MIT | 2026-12-16 |
| [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot) | 25,600 | MIT | 2026-04-13 |
| [blacklanternsecurity/bbot](https://github.com/blacklanternsecurity/bbot) | 11,628 | AGPL-3.0 | 2026-12-17 |

For Python API wrappers beyond ro.py: `noblox/noblox.js` (311 stars, MIT, last push 2026-03-29) and `RbxAPI/Pyblox` (32 stars, MIT, last push 2024-02-17) appeared in discovery but were not audited. PyPI packages such as `robloxinfo` were not installed or reviewed.

## 7. Sources

- Roblox official Cloud API reference (docs fetched 2026-12-17): [Cloud API index](https://create.roblox.com/docs/cloud/llms.txt), [Users](https://create.roblox.com/docs/cloud/reference/features/users), [Users (legacy)](https://create.roblox.com/docs/cloud/reference/features/users-legacy), and domain references for [users](https://create.roblox.com/docs/cloud/reference/domains/users), [friends](https://create.roblox.com/docs/cloud/reference/domains/friends), [groups](https://create.roblox.com/docs/cloud/reference/domains/groups), [games](https://create.roblox.com/docs/cloud/reference/domains/games), [avatar](https://create.roblox.com/docs/cloud/reference/domains/avatar), [thumbnails](https://create.roblox.com/docs/cloud/reference/domains/thumbnails), [badges](https://create.roblox.com/docs/cloud/reference/domains/badges), [inventory](https://create.roblox.com/docs/cloud/reference/domains/inventory), and [presence](https://create.roblox.com/docs/cloud/reference/domains/presence).
- Audit clones (repo-relative paths in this report): `/tmp/jihaz-audit/repos/`; fetched docs: `/tmp/jihaz-audit/apidocs/`.
- Candidate discovery and metadata: GitHub REST search/repos API (unauthenticated), 2026-12-17.
