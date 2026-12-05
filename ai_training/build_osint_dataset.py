import json, random

users = ["a_mansoor", "k_alhashimi", "dev_raptor", "noor_sec", "t_alzaabi", "cyber_nomad", "m_khalifa", "z_rahman"]
domains = ["nexus-corp.ae", "aljadaf-logistics.com", "desertcloud.io", "gulfpay-tech.net", "meridian-holdings.ae"]
breaches = ["LinkedIn", "Apollo", "Collection1", "Dropbox", "Canva", "Adobe", "Twitter2023", "StealerLog_2025"]
cves = ["CVE-2023-38408", "CVE-2024-6387", "CVE-2021-44228", "CVE-2023-44487", "CVE-2024-21626"]
ports = [[22, 80, 443], [22, 3306, 8080], [21, 22, 443, 8443], [80, 443, 9200]]

sys_prompt = (
    "You are JIHĀZ-1B, an institutional OSINT analyst. Synthesize pre-filtered telemetry into a strict, "
    "factual 3-part brief: 1. KEY IDENTIFIERS, 2. EXPOSURE & RISKS, 3. RECOMMENDED NEXT PIVOTS. Never invent data."
)

samples = []
for i in range(600):
    u = random.choice(users) + str(random.randint(1, 99))
    d = random.choice(domains)
    em = f"{u}@{d}"
    ip = f"{random.randint(45, 195)}.{random.randint(10, 240)}.{random.randint(1, 250)}.{random.randint(2, 254)}"
    br = random.sample(breaches, k=random.randint(1, 3))
    pts = random.choice(ports)
    cv = random.sample(cves, k=random.randint(0, 2))
    tz = random.choice(["UTC+4", "UTC+1", "UTC+0", "UTC+3"])

    telemetry = (
        f"- [USERNAME] {u} (source: Target)\n"
        f"- [EMAIL] {em} (source: GitHub-Commits)\n"
        f"- [DOMAIN] {d} (source: crt.sh)\n"
        f"- [IP] {ip} (source: Origin-Probe)\n"
        f"- [PORTS] {pts} (source: Shodan InternetDB)\n"
        + "".join(f"- [BREACH] {em} -> {b} (source: XposedOrNot)\n" for b in br)
        + "".join(f"- [CVE] {ip} -> {v} (source: Shodan InternetDB)\n" for v in cv)
        + f"- [CHRONINT] Estimated Timezone {tz} (source: GitHub-Events)"
    )

    risk_lines = [f"- Email `{em}` exposed in {len(br)} breach(es): {', '.join(br)}."]
    if cv:
        risk_lines.append(f"- Origin host `{ip}` exposes vulnerable services ({', '.join(cv)}) on ports {pts}.")
    else:
        risk_lines.append(f"- Origin host `{ip}` exposes ports {pts} with no indexed CVEs.")

    pivots = [
        f"- Pivot `{u}` across Maigret & Telegram (`t.me/{u}`) to verify cross-platform reuse.",
        f"- Audit origin IP `{ip}` SSL certificates and historical Wayback endpoints on `{d}`.",
        f"- Correlate breach timestamps ({', '.join(br)}) against `{tz}` active hours.",
    ]

    brief = (
        "1. KEY IDENTIFIERS\n"
        f"- Primary Handle: `{u}` | Attributed Email: `{em}`\n"
        f"- Infrastructure: `{d}` -> Origin IP `{ip}` | Activity Baseline: `{tz}`\n\n"
        "2. EXPOSURE & RISKS\n" + "\n".join(risk_lines) + "\n\n"
        "3. RECOMMENDED NEXT PIVOTS\n" + "\n".join(pivots)
    )

    samples.append({
        "conversations": [
            {"from": "system", "value": sys_prompt},
            {"from": "human", "value": f"Analyze this telemetry:\n{telemetry}"},
            {"from": "gpt", "value": brief},
        ]
    })

out_file = "osint_train.jsonl"
with open(out_file, "w", encoding="utf-8") as f:
    for s in samples:
        f.write(json.dumps(s) + "\n")
print(f"Generated {len(samples)} training examples -> {out_file}")
