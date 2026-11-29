# ADR 0004: Product aliases scoped by vendor, resolved at read time

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

Matching (Phase 4) compares what a business says it runs with what CISA KEV says is
being exploited. A survey of the 1,808 KEV entries (catalogue 2026.11.27) showed the
names rarely line up:

- **Business names are not KEV names.** A FortiGate firewall runs `FortiOS`, "M365"
  means the Office apps, and a Synology NAS is `DiskStation Manager (DSM)`.
- **KEV often names a component.** Microsoft lists `Win32k` (25 entries) and `MSHTML`,
  which are parts of Windows. Google lists Chrome as `Chromium V8` (41), `Chromium Blink`,
  and more.
- **The same product is spelled many ways.** For example `Acrobat and Reader` and
  `Reader and Acrobat`, Confluence spelled 5 ways, and VMware products filed under
  Broadcom as well as VMware.
- **A bare product name can be dangerous.** Microsoft's `Office` and Trend Micro's
  `OfficeScan` share a prefix, and "NAS" is a different product for every vendor.

The brief asked for an alias table such as "M365" → microsoft / office 365.

## Decision

1. **Two alias tables.**
   - `vendor_aliases`: alias → canonical vendor (`msft` → `microsoft`).
   - `product_aliases`: (vendor, alias) → (canonical vendor, canonical product). The
     `vendor` column scopes the alias: (`synology`, `nas`) cannot affect QNAP, and no
     Microsoft alias can capture `OfficeScan`. A NULL vendor means "any vendor". It is
     used only for unambiguous brand names (M365, FortiGate, ScreenConnect), so an
     asset bought through a reseller still resolves to the right maker.
2. **Canonical names follow KEV's spelling**, normalised (`office`, `fortios`,
   `diskstation manager dsm`). The same resolver runs on business assets and on KEV
   entries, so both meet at the same pair.
3. **Resolution is fixed and has no chaining.** Look up the vendor alias, then the
   product under that vendor, then under any vendor, then again with the vendor's name
   stripped from the start of the product ("Synology NAS" → "nas"). An alias never
   points at another alias, so a bad file cannot cause a loop.
4. **Canonical names are worked out when they are read, not stored on assets.**
   `assets` keeps exactly what the business wrote. Adding or fixing an alias therefore
   takes effect immediately, with no re-indexing step to forget.
5. **The alias file is the source of truth.** `app/data/product_aliases.toml` is
   reviewed in git and validated (no ambiguous or conflicting aliases) before
   `python -m app.seed` replaces the tables with it.
6. **Some names are deliberately not aliased:** `SharePoint Online` and `Exchange Online`
   (Microsoft-run cloud services, not the self-hosted servers in KEV), `Windows Server`
   versus `Windows`, and Edge versus Chrome.

## Consequences

- Resolution is pure and deterministic, and covered by unit tests that use the real
  alias file, including the trap cases.
- Every lookup reads the small alias tables (about 200 rows) into memory once. That is
  cheap now, and later phases can cache it.
- Phase 4 still has to handle what aliases cannot:
  - combined KEV products (`iOS, iPadOS, and macOS`, `Apex One and OfficeScan`);
  - the 125 "Multiple Products" entries (7% of KEV);
  - names that need fuzzy matching.
- The resolver can rename a vendor (`broadcom` → `vmware`), so matching must always
  compare resolved pairs, never raw KEV text.
