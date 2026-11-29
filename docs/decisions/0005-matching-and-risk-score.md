# ADR 0005: Rule-based matching with a review band, and a weighted risk score

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

- **KEV names are inconsistent.** 203 of the 1,808 KEV entries combine several products in
  one field, e.g. "iOS, iPadOS, and macOS".
- **Some entries hide their products.** 125 entries say only "Multiple Products" and name the
  real products in the description.
- **ASD items have no product fields at all.**
- **Businesses write names their own way:** "M365", "FortiGate", "Synology NAS".
- **False positives cost trust.** A small business that gets one wrong alert
  ("Office" vs "OfficeScan") learns to ignore all of them.
- **No versions.** KEV has no affected-version data, so matching can only be at the product
  level.

## Decision

1. **Rules, not machine learning.** Matching is a fixed set of explainable rules: exact,
   component, description, fuzzy, text. Each match stores a plain-English reason. Anyone
   can see why a match happened, and every rule has a test.
2. **Fuzzy matching only within a vendor, using `fuzz.ratio`.** Vendor names have to agree
   after aliasing. `partial_ratio` and `token_set_ratio` are not used, because both score a
   name inside a longer name as a perfect match.
3. **A review band.**
   - Below 0.85: discarded.
   - 0.85 up to 0.95: stored as `needs_review`.
   - 0.95 or more: `matched`.
   - Both thresholds are settings.
   - They were raised from the planned 0.80 and 0.92 after tests on the real catalogue
     found different products scoring exactly 80%.
4. **People win.** `confirmed` and `dismissed` are never changed or removed by the engine.
   Unreviewed matches the engine no longer finds are removed.
5. **A weighted 0–100 risk score.** The weights fall in the order KEV > ransomware >
   recency > CVSS > confidence, as 40/25/20/10/5. A strict ranking (every ransomware item
   above every non-ransomware item, and so on) was considered and rejected, because it
   would rank a three-year-old patched-everywhere bug above last week's new one. The weights
   still make sure any KEV item outranks any non-KEV item.
6. **The score is recomputed on every run,** so it reflects the threat's current age.

## Consequences

- **Matches are explainable and stable.** Results stay reproducible across runs and are easy
  to defend in a portfolio review.
- **Some real matches need review.** Fuzzy and ASD-text matches wait for a person, which
  costs reviewer time and is the price of few false positives. The review screen comes in
  Phase 6.
- **Phase 5 needs a baseline.** The first run produces hundreds of matches per business, so
  alerts must start from a baseline.
- **CVSS is neutral for now.** Adding the optional NVD data later only changes one input of
  the score.
