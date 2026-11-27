# ADR 0003: Store ThreatFox IOCs in their own table

- **Status:** Accepted
- **Date:** 2026-11-28

## Context

The original data model put every feed item, IOCs included, into `threats`. But:

- KEV and ASD items describe **software weaknesses**. They can be matched to the products
  a business runs.
- ThreatFox items describe **attacker infrastructure**: a malicious domain, IP or URL.
  They never name a product a business runs, so they can never be matched to an asset.
- ThreatFox produces hundreds to thousands of IOCs per day. Within days they would
  outnumber the vulnerabilities in `threats`, slowing and cluttering every matching query.

## Decision

- Add an `iocs` table with IOC-specific columns: `ioc`, `ioc_type`, `malware`,
  `malware_aliases`, `confidence_level`, `first_seen_at`, `last_seen_at`, `tags`.
- `threats` keeps only matchable items: KEV vulnerabilities and ASD alerts and advisories.
- Both tables share the same collection pipeline. It looks rows up by
  `(source, external_id)` and uses `content_hash` to tell new, changed and unchanged rows apart.

## Consequences

- The matching engine (Phase 4) only queries `threats`.
- The dashboard (Phase 6) shows IOCs as context, e.g. "malware families active this week",
  with ATT&CK techniques where available.
- IOC values are live malicious addresses. They are stored as text and never rendered
  as links.
- `iocs` will keep growing, so a retention job is needed later. ThreatFox itself drops
  IOCs about 6 months after they expire.
