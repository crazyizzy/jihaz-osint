# OSINT Workflow Cheat Sheet

Entity-first pivoting map for the JIHĀZ v2 workstation. Confirm authorization before any active run.

## Domain
`osint run domain example.com --authorized` — DNS (A/AAAA/MX/TXT/NS/CNAME/CAA/SOA), SPF/DMARC/DKIM,
crt.sh subdomains/certs, RDAP registration, optional security.txt/robots (disable with `--option http_probe=false`),
then `webarchive` for Wayback/Common Crawl/urlscan, `search` for DuckDuckGo/Bing result parsing, and `dorks` for query pivots.

## Email
`osint run email user@example.com --authorized` — MX/SPF/DMARC (DoH), Gravatar, XposedOrNot (unverified),
HIBP only with `hibp_api_key`. Pivot to `headers` for raw `.eml`/header forensics and `dorks` for registry/document hits.

## Username / person
`osint run username handle --authorized` — native platform JSON checks + optional `maigret`;
`github` for public profile/commit metadata + heuristic ChronINT; `telegram` for public preview; `roblox` for public
profile/avatar/groups (presence opt-in). Branch to social links manually.

## IP / infrastructure
`osint run ip 8.8.8.8 --authorized` — geo/ASN, Shodan InternetDB ports/CVEs, RDAP netblock, PTR,
optional AbuseIPDB/VirusTotal keys. Pivot to `domain` on hostnames and `crypto` on wallet addresses.

## Files / media / geospatial
`osint run filemeta /path/file --authorized` — hashes, magic/extension mismatch, exiftool metadata/GPS;
`image https://...` for reverse-image pivots; `geoint 406c39` (ICAO24/tail/MMSI/lat,lon) for OpenSky/Nominatim;
`crypto <address>` for BTC/ETH ledgers.

## Case hygiene
- Guided pass: `osint runway <seed...> --authorized` (bounded pivots, one case; `--dry-run` previews the plan).
- Every run writes `~/osint_cases/<module>_<target>_<timestamp>/DOSSIER.html` and records entities in `intel.db`.
- Search: `osint db search "8.8.8.8"`; list/export/delete: `osint cases ...`; graph: `osint graph`.
- `osint run repo ...` is not a built-in module today; review/audit repositories outside the tool before adopting them.
- Use `--json` for machine-readable output and `--no-ai` to skip automatic AI briefs.
