# AdvPhishing static audit (`Ignitetch/AdvPhishing`)

- **Reviewed:** 2026-12-22; shallow clone under `/tmp/jihaz-audit/AdvPhishing`; static review only, no scripts executed.
- **Verdict:** **Do not integrate or run.** This is a credential-phishing kit, not an OSINT module. Nothing was copied into JIHĀZ.
- **Evidence:**
  - README describes capturing victim credentials and OTPs to access accounts, alongside an ETH wallet demand to "activate" the tool — a monetization/scam lure.
  - `AdvPhishing.sh` (105 KB) repeatedly starts `ngrok http 4444` tunnels and local listeners, then serves cloned login pages from `sites/` (dozens of provider templates).
  - `config.php`/`PHPMailer` configure outbound mail for captured data; `post.php` redirects after submission; setup scripts install dependencies and launch servers.
- **Security concerns:** credential theft, phishing, likely unauthorized network exposure, and untrusted install/run scripts; automated use would be abusive regardless of authorization claims.
- **Changes made locally:** none. I did not improve phishing or credential-capture capability. A full line-by-line audit of the large shell script was not completed; absence of a separate hidden backdoor is not asserted.
- **Defensive alternative:** if the goal is awareness training, build a consent-banner demo with a local-only form that records nothing but a synthetic token, isolated from the network.
