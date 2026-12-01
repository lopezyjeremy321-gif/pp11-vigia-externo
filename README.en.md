# Vigía externo (PP11) · what the internet sees of your clients, every month

**Passive** attack-surface monitoring for small businesses and MSPs (white-label). Discovers subdomains from public certificate logs, checks email (SPF/DMARC), certificates, browser protections and dangling DNS, matches visible software against the **CISA KEV** catalog, diffs month over month and produces a **plain-language report** (EN/ES, HTML and PDF) under the MSP's brand.

Demo (synthetic data): https://pp11-vigia-externo.vercel.app/ · MSP panel: https://pp11-vigia-externo.vercel.app/panel/

| Check | Result |
|---|---|
| Seeded lab risks (3 clients × 2 months) | 15/15 detected, 0 false positives |
| Month-over-month diffs | 3/3 correct |
| CISA KEV catalog | 1,810 exploited vulnerabilities |
| Live passive run on 2 of my own domains | worked; wildcard certificates hide subdomains, hence the declared inventory |
| Accessibility (axe, 7 pages, light and dark) | 0 violations |
| Tests | 14/14 |

No port scanning, subdomain brute force, fuzzing or exploitation. Only domains with written authorization from the owner.

```
pip install -r requirements.txt
python scripts/make_lab.py && python scripts/run_lab.py && python scripts/build_site.py
python -m unittest discover -s tests -t .
```

Author: Jeremy López · Jeiperd Solutions · Español: [README.md](README.md) · MIT License
