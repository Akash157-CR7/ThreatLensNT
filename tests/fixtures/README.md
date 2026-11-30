# Test fixtures

Saved feed responses so tests never call the network.

| Path | Origin | Licence / notes |
|---|---|---|
| `cisa_kev/catalog_sample.json` | Real CISA KEV catalogue, trimmed to 4 entries (downloaded 2026-11-28) | CC0 1.0. Not endorsed by CISA. |
| `asd_acsc/alerts_sample.xml`, `asd_acsc/advisories_sample.xml` | Real ASD's ACSC RSS feeds, trimmed (downloaded 2026-11-28) | © Commonwealth of Australia 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Source: ASD's ACSC, cyber.gov.au. Changes: items removed. |
| `asd_acsc/xml_bomb.xml`, `asd_acsc/xxe.xml` | Hand-written attack samples | Prove the XML parser refuses entity-expansion and external-entity attacks. |
| `threatfox/*.json` | **Synthetic**, written to match the documented ThreatFox API response | No real ThreatFox data is redistributed (its terms don't grant an open licence). Domains use reserved `example.*` names and IPs use the 192.0.2.0/24 documentation range. |
| `mitre_attack/enterprise_sample.json` | **Synthetic** STIX 2.1 bundle in the shape of MITRE's Enterprise ATT&CK release (real IDs such as S0154, T1059.001, but a handful of hand-written objects) | Includes revoked, deprecated and unsafe-URL objects to test that they are skipped. ATT&CK® is a registered trademark of The MITRE Corporation. |
