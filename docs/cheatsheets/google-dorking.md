# Google Dorking Cheat Sheet

Authorized, passive search-operator reference. JIHĀZ `dorks` generates these queries and search links
without contacting search engines; run them manually and stay within scope.

## Core operators
- `site:example.com` — results from one domain; `site:*.example.com -site:www.example.com` — subdomains.
- `inurl:keyword`, `intitle:keyword`, `allintext:keyword`, `filetype:pdf`, `ext:env` — narrow URL/title/content/type.
- `-term` exclude, `OR` alternatives, `"exact phrase"`.
- `"@example.com" filetype:pdf` — email-pattern hunting in indexed documents.
- `intitle:"index of"` — open directory listings; `inurl:login OR inurl:admin` — exposed panels.

## High-signal query patterns
- `site:example.com (filetype:env OR filetype:bak OR filetype:sql OR filetype:old OR filetype:zip)`
- `site:example.com ("api_key" OR "apikey" OR "secret" OR "token" OR "password")`
- `site:example.com (inurl:.env OR inurl:config.json OR inurl:wp-config.php)`
- `site:github.com "example.com" ("password" OR "token" OR ".env")`
- `"user@example.com" (site:pastebin.com OR site:gist.github.com OR site:rentry.co)`
- `site:t.me/handle` / `"@handle" (site:github.com OR site:reddit.com OR site:instagram.com)`

## Search engines
- Google `https://www.google.com/search?q=...`; Bing `https://www.bing.com/search?q=...`;
  DuckDuckGo `https://duckduckgo.com/?q=...`; Brave `https://search.brave.com/search?q=...`.

## Safe practice
- Only search targets within your authorized scope; never use results to authenticate or access data you are not entitled to.
- Search engines may challenge automated use; use generated links manually and consider a clean browser profile or verified Tor when appropriate.
- Judge results by provenance; archive the URL and timestamp in your case dossier instead of relying on snippets.
- In JIHĀZ: `osint run dorks example.com --authorized` (or `--no-ai` to skip AI synthesis).
