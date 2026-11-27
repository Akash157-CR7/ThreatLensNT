# Data sources

All sources are free. Each one was checked against its provider's documentation on
**2026-11-28**. ThreatLens NT is a **non-commercial** portfolio project. Re-check the
terms below before any other kind of use.

| | CISA KEV | ASD's ACSC | abuse.ch ThreatFox |
|---|---|---|---|
| What | Vulnerabilities confirmed as exploited in the wild | Australian government alerts and advisories | Indicators of compromise (malicious domains, IPs, URLs) |
| Stored in | `threats` (`vulnerability`) | `threats` (`alert` / `advisory`) | `iocs` ([ADR 0003](decisions/0003-iocs-separate-table.md)) |
| Key needed | No | No | **Yes**: free Auth-Key |
| Licence | CC0 1.0 | CC BY 4.0 | abuse.ch Terms of Use (not an open licence) |
| Our schedule | Every 6 h | Every 2 h | Every 6 h, last 1 day of IOCs |

## CISA Known Exploited Vulnerabilities (KEV)

- **Feed:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (about 2 MB). Schema: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json`.
  Mirror: [github.com/cisagov/kev-data](https://github.com/cisagov/kev-data).
- **Format:** top-level `catalogVersion`, `dateReleased`, `count`, `vulnerabilities[]`.
  - **Required fields per entry:** `cveID`, `vendorProject`, `product`, `vulnerabilityName`,
    `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`.
  - **Optional fields per entry:** `knownRansomwareCampaignUse` (`Known`/`Unknown`),
    `forensicTriage` (`Yes`/`No`, added for CISA directive BOD 26-04), `notes`, `cwes[]`.
- **Things to know:**
  - CVE numbers can have 4–19 digits after the year (e.g. `CVE-2026-120705`).
  - KEV has no CVSS score, so `severity` stays empty until the optional NVD enrichment is added.
- **Licence:** CC0 1.0. It does not permit use of the CISA logo or the DHS seal.
- **Updates:** usually on US weekdays during business hours. CISA publishes no rate limit.
  We download the catalogue at most 4 times a day.

## ASD's ACSC alerts and advisories

- **Feeds (RSS 2.0):** `https://www.cyber.gov.au/rss/alerts` and `https://www.cyber.gov.au/rss/advisories`.
  The site's robots.txt does not block `/rss`.
- **Item fields:** `title`, `link`, `description` (may contain HTML), `pubDate`, `dc:creator`, `guid`.
  - There are **no** structured CVE, vendor, product or severity fields.
  - We extract CVE IDs from the text and keep the plain text for keyword matching later.
- **Licence:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), per
  [cyber.gov.au/copyright](https://www.cyber.gov.au/copyright).
  - Any page or email that shows ASD content must carry this attribution:
    > Source: ASD's ACSC, cyber.gov.au. © Commonwealth of Australia, CC BY 4.0.
  - Some items on the site carry third-party copyright (e.g. joint advisories). Always link
    back to the original.
- **Safety:**
  - The XML is parsed with `defusedxml` and DTDs are forbidden, which blocks XML bomb and
    XXE attacks.
  - HTML is stripped before storage.
  - Links are only accepted if they point to `https://www.cyber.gov.au/`.
- **Firewall gotcha:** cyber.gov.au silently drops requests whose User-Agent contains
  `github.com` (found 2026-11-28). Our User-Agent names the project and says it is
  non-commercial, but carries no repository URL.

## abuse.ch ThreatFox

- **API:** `POST https://threatfox-api.abuse.ch/api/v1/` with header `Auth-Key: <key>`
  and body `{"query": "get_iocs", "days": 1}`. `days` can be 1–7.
- **Response:**
  - Top level: `query_status` (`ok`), plus `data[]`.
  - Fields per IOC: `id`, `ioc`, `ioc_type`, `threat_type`, `malware`,
    `malware_printable`, `malware_alias` (comma-separated), `confidence_level` (0–100),
    `first_seen` / `last_seen` (`YYYY-MM-DD HH:MM:SS UTC`), `reference`, `tags`.
- **Key:** free from [auth.abuse.ch](https://auth.abuse.ch/). Sign in with GitHub, Google,
  LinkedIn, X or an emailed link, then copy your Auth-Key into `.env` as `THREATFOX_AUTH_KEY`.
  Without a key, the collector records its runs as `skipped`.
- **Terms ([abuse.ch/terms-of-use](https://abuse.ch/terms-of-use/), last updated 21 Oct 2026):**
  - Free accounts are for **not-for-profit purposes**. Commercial use may require a paid subscription.
  - No high-volume automated harvesting. Query-volume limits apply, and accounts over the
    limits can be restricted for up to 72 hours.
  - The data must not be used to train or improve AI models without written consent.
  - **There is no open licence.** So we do **not** publish real ThreatFox data: the test
    fixtures are synthetic, and the dashboard will only show data to signed-in users.
- **A missing or invalid key** gets HTTP 401 with `{"error": "Unauthorized"}` (checked 2026-11-28). The run is then recorded as failed with "ThreatFox rejected the Auth-Key".
- **Why the key goes in a header:** the bulk export files put the key in the URL, where it
  could leak into logs. We use the API, which sends it in a header.
- **Safety:** IOC values are live malicious addresses. They are stored as plain text and
  must never be rendered as clickable links.

## Planned (optional, later phases)

- **NVD CVE API 2.0** (free key): CVSS scores and CPE product identifiers.
- **MITRE ATT&CK Enterprise** (STIX from MITRE's GitHub): technique context for malware
  families. Check MITRE's terms of use before adding it.
