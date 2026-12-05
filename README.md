# JIHĀZ AL-ISTIKHBĀRĀT // Local-First OSINT Command Suite

A self-contained, zero-subscription OSINT workstation built in Python with a live terminal HUD, persistent SQLite cross-case correlation, an interactive constellation graph (`GRAPH.html`), end-to-end Tor routing, and a custom fine-tuned **1B local LLM telemetry synthesizer (`jihaz-1b`)**.

## Why a 1B Parameter Model? (Design Philosophy)
* **AI Should Not Replace Human Reasoning:** Chasing novel deductive reasoning in LLMs for intelligence work is a flawed goal—machines cannot outperform human analysts at contextual judgment, intuition, and investigative synthesis, and trying to force them to do so only introduces confident hallucinations.
* **Deterministic Outer Architecture + Narrow 1B Execution:** Instead of feeding raw, multi-megabyte HTML/JSON dumps into a massive model, Python deterministically extracts verified entities from `intel.db` and slices them into tight **1,800-character map-reduce windows**. A custom fine-tuned **1B parameter model (`jihaz-1b`, based on `Llama-3.2-1B`)** then performs one narrow, predictable job: organizing verified telemetry into a clean 3-part dossier at 50–90 tokens/sec offline on a standard laptop CPU.
* **100% Local Sovereignty & Full-Stack Tor (`[T]`):** Zero cloud API keys, zero external telemetry, and end-to-end Tor routing across both CLI binaries (`proxychains4`) and Python HTTP requests (`127.0.0.1:9050`).

## Modules
* **`[1]` Username Deep Recon:** Maigret (3,000+ platforms + HTML dossier)
* **`[2]` Email & Breach Intel:** Holehe + XposedOrNot leak lookup
* **`[3]` Domain Attack Surface:** BBOT (`subdomain-enum` & `kitchen-sink`)
* **`[4]` Full Person Pivot:** Chained XposedOrNot + Holehe + Maigret
* **`[5]` Phone Signal Intel:** E.164 carrier, region, line type & timezone telemetry
* **`[6]` IP & CVE Infrastructure:** Keyless Shodan InternetDB + ASN/Geo
* **`[7]` File & EXIF Forensics:** ExifTool metadata & GPS coordinate extraction
* **`[8]` Wayback & Dork Engine:** Wayback CDX archived endpoint enumeration
* **`[9]` Instagram OSINT:** `IG-detective` integration
* **`[W]` Crypto Wallet Tracer:** Keyless BTC (`mempool.space`) & ETH (`BlockCypher`) ledger lookups
* **`[D]` Dark-Web & SSL Recon:** `crt.sh` Certificate Transparency + Ahmia `.onion` search
* **`[P]` Telegram & Visual Pivot:** `t.me`, `tgstat`, Yandex, Google Lens & TinEye pivots
* **`[A]` Aviation & Maritime GEOINT:** Live OpenSky ADS-B transponder telemetry & tracking portals
* **`[H]` Origin-IP Unmasker & Header Forensics:** SPF/MX/subdomain origin IP discovery & `.eml` hop/auth parser
* **`[L]` Pattern-of-Life (CHRONINT) & GitHub Leaks:** Extracts `.gitconfig` commit emails & estimates local timezone/sleep hours
* **`[Z]` Local AI Brief Generator:** Offline Ollama map-reduce synthesizer (`jihaz-1b`)
* **`[F]` SpiderFoot Web Engine** | **`[G]` Tactical Nexus Graph** | **`[S]` SQLite Intel-DB** | **`[C]` Case & Dossier Archive**

## Quick Install
```bash
git clone https://github.com/jihaz-osint.git

cd jihaz-osint
./install.sh
osint
```

## Disclaimer
This project queries publicly accessible open-source intelligence endpoints and is intended strictly for authorized security research, threat intelligence, and educational purposes.
## Credits & Upstream Engines
JIHĀZ-OSINT orchestrates and correlates data from the following open-source projects and public intelligence APIs:

* **CLI & Framework Engines:** [Maigret](https://https://github.com/soxoj/maigret), [Holehe](https://https://github.com/megadose/holehe), [BBOT](https://https://github.com/blacklanternsecurity/bbot), [SpiderFoot](https://https://github.com/smicallef/spiderfoot), `IG-detective`, [ExifTool](https://exiftool.org/), [Rich](https://https://github.com/Textualize/rich), and [phonenumbers](https://https://github.com/daviddrysdale/python-phonenumbers).
* **Public Telemetry & APIs:** [XposedOrNot](https://xposedornot.com/), [Shodan InternetDB](https://internetdb.shodan.io/), [Wayback Machine CDX](https://web.archive.org/), [crt.sh](https://crt.sh/), [Ahmia](https://ahmia.fi/), [mempool.space](https://mempool.space/), [BlockCypher](https://www.blockcypher.com/), [OpenSky Network](https://opensky-network.org/), [Google DNS-over-HTTPS](https://dns.google/), and the [GitHub Public API](https://api.https://github.com/).
* **Local AI & Fine-Tuning Stack:** [Meta Llama 3.2 (1B)](https://huggingface.co/meta-llama/Llama-3.2-1B-Instruct), [Unsloth](https://https://github.com/unslothai/unsloth), and [Ollama](https://ollama.com/).
