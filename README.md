# ClickUp Redirect Phishing — Investigation Case Study

> Manual analysis of a multi-stage phishing chain that abused a legitimate ClickUp shared document as a redirect, defeated automated sandbox scoring, and established a 37-hour C2 channel on a victim Android endpoint.

**Sandbox verdict:** 4/10 (clean)
**Analyst verdict:** Malicious — credential harvest + persistent C2
**Outcome:** Endpoint isolated, credentials reset, IOCs blocked org-wide before lateral movement

---

## Why this case matters

Automated sandboxes routinely under-score this attack pattern because every single hop uses trusted infrastructure: ClickUp for the lure, Cloudflare for the C2 fronting, Google Workspace fonts for the credential page. There's no malicious binary to detonate. The signal is in the **timing, beacon cadence, and brand-fingerprint artifacts** — none of which a 2-minute automated detonation will catch.

This repo documents the full manual workflow: PCAP analysis, IOC extraction, MITRE mapping, and detection content (KQL + Sigma + Suricata).

## Repo contents

| Path | What's in it |
|------|--------------|
| [`docs/case-study.md`](docs/case-study.md) | Full incident write-up — narrative, analysis, lessons learned |
| [`docs/attack-chain.md`](docs/attack-chain.md) | Stage-by-stage kill chain with packet-level evidence |
| [`docs/mitre-mapping.md`](docs/mitre-mapping.md) | ATT&CK technique mapping with detection rationale |
| [`iocs/iocs.csv`](iocs/iocs.csv) | Machine-readable IOC list (domains, IPs, URL patterns) |
| [`iocs/iocs.stix2.json`](iocs/iocs.stix2.json) | STIX 2.1 bundle for TIP ingestion |
| [`detections/kql/`](detections/kql/) | Microsoft Sentinel / Defender XDR hunting queries |
| [`detections/sigma/`](detections/sigma/) | Generic Sigma rules |
| [`detections/suricata/`](detections/suricata/) | Network IDS signatures |
| [`timeline/timeline.md`](timeline/timeline.md) | Reconstructed packet-level timeline |
| [`evidence/tshark-commands.md`](evidence/tshark-commands.md) | Reproducible TShark queries used during analysis |

## TL;DR — the attack in one paragraph

A user received a link to a ClickUp shared document. ClickUp is legitimate, so DNS/proxy filters passed it. The doc hosted a redirect to a CAPTCHA gate (anti-sandbox), which then loaded a credential page that dynamically rendered either an HMRC (UK GOV.UK fonts) or Google Workspace (Google Sans + Roboto) login form depending on the victim's email domain. Credentials were POSTed to the kit; immediately after, the kit performed an `api.ipbase.com` geolocation lookup on the victim. Roughly 3.5 hours later the device began beaconing to `reset.todiofea.network` every ~27 minutes for 37 hours, downloading 1.5 MB of payload data — classic post-credential-theft C2 implant behavior, fronted by Cloudflare to evade reputation-based blocks.

## Key indicators

```
Domain     reset.todiofea.network          [Primary C2 — 37h beacon]
Domain     town.crosai.best                [Secondary staging endpoint]
Domain     api.ipbase.com                  [Victim geolocation — kit telemetry]
IP         104.21.68.215                   [Cloudflare-fronted C2]
IP         104.21.36.155, 172.67.196.119   [Cloudflare-fronted secondary]
Pattern    doc.clickup.com/* → external redirect to non-clickup TLD
```

Full IOC list with hashes and context: [`iocs/iocs.csv`](iocs/iocs.csv)

## How to use this repo

**Threat hunters** — start with [`detections/kql/`](detections/kql/). The queries are tagged with MITRE technique IDs and tested against Defender XDR `DeviceNetworkEvents` and `EmailUrlInfo` schemas.

**SOC engineers** — the [Suricata rules](detections/suricata/) flag the C2 beacon cadence and the kit's distinctive POST-then-DNS-lookup sequence.

**IR analysts** — the [case study](docs/case-study.md) walks through the manual override of a "clean" sandbox verdict. Useful as a training reference.

## Sanitization note

All victim identifiers, internal IP ranges, employer-specific tooling references, and timestamps anchored to a real incident date have been redacted or generalized. Public threat intelligence (malicious domains, Cloudflare IPs, kit fingerprints) is preserved because it is already in circulation on AnyRun, URLhaus, and vendor blogs.

## License

Detection content released under MIT. Documentation under CC BY 4.0.
