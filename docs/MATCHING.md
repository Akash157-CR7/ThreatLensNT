# Matching threats to assets

The matching engine decides which collected threats affect which businesses, how sure
it is, and how urgent each one is. The code is in `app/matching/`:

| File | What it does |
|---|---|
| `engine.py` | Pure matching logic. No database, no network. |
| `products.py` | Splits combined product names, reads description subjects, checks whole words. |
| `score.py` | The 0–100 risk score and its bands. |
| `store.py` | Loads inputs from the database and saves the results. |

## Quick start

```bash
make match ORG=1 DRY=1   # what would match Top End Ledger Co.; saves nothing
make match ORG=1         # match and save one business
make match               # match and save every business
```

The same commands without `make`:
- `python -m app.match --org 1 --dry-run`
- `python -m app.match --all`
- `--limit 0` shows every row.
- `--status needs_review` shows only the rows waiting for review.

The worker matches automatically:
- after any KEV or ASD collection run that brought new or changed threats;
- once a day (`MATCH_INTERVAL_HOURS`), because risk scores depend on a threat's age.

## Step 1: normalise and resolve names

Both sides go through the same [alias resolver](INVENTORY.md#aliases) as the inventory:
1. Lowercase the names and strip punctuation.
2. Map the vendor name through the vendor aliases.
3. Map the product name through the product aliases, scoped by vendor.

After this, a business's "MSFT / M365" and KEV's "Microsoft / Office" are both
`microsoft / office`. KEV's own component names are cleaned up too, e.g. "Win32k" becomes
`microsoft / windows`.

## Step 2: compare, strongest method first

| Method | Rule | Confidence | Example |
|---|---|---|---|
| **exact** | The resolved vendor and product are identical. | 1.00 | M365 and KEV "Office" |
| **component** | One part of a combined KEV name matches exactly. | 1.00 | iPad and "iOS and iPadOS" |
| **description** | A KEV "Multiple Products" entry from the **same vendor** names the product before "contain(s)/has/is". | 0.95 | FortiGate (FortiOS) and "FortiOS, FortiPAM, … contain a path traversal…" |
| **fuzzy** | `rapidfuzz` `fuzz.ratio` between product names from the **same vendor**. | the similarity | "Worry-Free Business Security" and "… Agents": 0.89 |
| **text** | An ASD alert or advisory mentions both the vendor and the product as whole words. | 0.85 | "Fortinet urges FortiOS customers…" |

Each (asset, threat) pair keeps only its highest-confidence result.

### Thresholds

| Confidence | Result | Setting |
|---|---|---|
| 0.95 or more | **matched** | `MATCH_AUTO_CONFIDENCE` |
| 0.85 to under 0.95 | **needs review**: no alert until a person confirms it | `MATCH_MIN_CONFIDENCE` |
| under 0.85 | no match | |

So with the defaults:
- exact, component and description matches are automatic;
- ASD text mentions always need review;
- fuzzy matches need review unless they are typo-close, e.g. "ScreenConect" is 0.96.

**Why 0.85 and not the 0.80 in the original plan:** testing against the real catalogue
showed several pairs of *different* products scoring exactly 80%:
- "Chrome OS" vs "Chrome";
- FortiManager vs FortiAnalyzer;
- RV340 vs RV345.

At 0.80 each of these would have put dozens of wrong items in front of a reviewer.

### Rules that stop false positives

- **Vendors are never fuzzy-matched.** Apple iOS can't match Cisco IOS, and Foxit PDF Reader
  can't match Adobe Acrobat and Reader.
- **Plain `fuzz.ratio`, never `partial_ratio`:**
  - `partial_ratio` scores "office" inside "officescan" as 100.
  - `fuzz.ratio` scores the pair 75, so there is no match.
  - Windows vs Windows Server scores 67, also no match.
- **Whole words only in text.** "ios" does not match inside "bios", and "office" does not
  match inside "officescan".
- **Short names aren't searched in text.** Names under 3 characters, such as "os", "ie",
  and the vendor aliases "ms" and "hp", look like ordinary words or units ("900 ms").
- **Text needs both names.** An ASD item must mention the vendor *and* the product.
  "Every small office should use MFA" doesn't match Microsoft Office.
- **Descriptions are only read up to the verb.** In "FortiProxy contains a flaw like
  FortiOS", only FortiProxy is affected.
- **Cloud services stay separate.** SharePoint Online and Exchange Online never match the
  self-hosted Server products that KEV lists. See [INVENTORY.md](INVENTORY.md).

Every one of these is a test in `tests/matching/test_engine.py` (search for `TRAPS`).

**A known grey area:** "ChromeOS", written without a space, is 86% similar to "Chrome",
so it lands in *needs review*. We accept that, because ChromeOS ships the Chrome browser
and many Chrome bugs do affect it.

## Step 3: risk score (0–100)

A weighted sum. The weights fall in the order the project brief sets:
KEV > ransomware > recency > CVSS > confidence.

| Factor | Points |
|---|---|
| In CISA KEV (known exploited) | 40 |
| Known ransomware use (KEV field) | 25 |
| Recency (KEV date added; ASD date published) | 20 if 30 days old or less, 15 if 90 or less, 8 if a year or less, 3 if older or unknown |
| CVSS base score | 0–10 (score ÷ 10 × 10). Unknown counts as 5 |
| Match confidence | 0–5 |

| Band | Score |
|---|---|
| critical | 80+ |
| high | 60–79 |
| medium | 40–59 |
| low | under 40 |

What the weights guarantee:
- **Any KEV item outranks any non-KEV item.** KEV alone is worth 40 points; a non-KEV item
  can earn at most 20 + 10 + 5 = 35 from everything else.
- **Within KEV, the order isn't strict.** A brand-new KEV item without ransomware can outrank
  a three-year-old one with ransomware. We think that's right for small businesses, because
  a new item is the one most likely to be unpatched.

Worked examples (from `tests/matching/test_score.py`):

| Match | Sum | Score | Band |
|---|---|---|---|
| KEV, ransomware, added 10 days ago, exact | 40 + 25 + 20 + 5 + 5 | 95 | critical |
| KEV, added 10 days ago, exact | 40 + 20 + 5 + 5 | 70 | high |
| KEV, ransomware, added 3 years ago | 40 + 25 + 3 + 5 + 5 | 78 | high |
| KEV, added 3 years ago | 40 + 3 + 5 + 5 | 53 | medium |
| ASD alert, this week, text mention | 20 + 5 + 4 | 29 | low |

**CVSS:** KEV publishes no CVSS score, so every match currently gets the neutral 5 points.
The optional NVD enrichment (a free API key) would fill this in. See
[DATA_SOURCES.md](DATA_SOURCES.md).

## Step 4: save, without overwriting people

Matches are stored in the `matches` table. Each (asset, threat) pair is stored once, along
with its method, confidence, score, status and a plain-English reason.

| Status | Set by | What re-running does |
|---|---|---|
| `matched` | engine | updated; removed if the engine stops finding it |
| `needs_review` | engine | updated; removed if the engine stops finding it |
| `confirmed` | a person | never changed or removed |
| `dismissed` | a person | never changed or removed, so a dismissed match never comes back |

Reviews happen on the dashboard's Matches page (filter by "needs review"; see
[DASHBOARD.md](DASHBOARD.md)).

**Concurrency:** the worker and the CLI can't interleave runs for the same business. Each run
takes a PostgreSQL advisory lock for that organisation until it commits.

**Ids:** re-importing an inventory updates assets in place, so their ids, and therefore their
matches and review decisions, are kept.

## Limits to know about

- **No version checks.** KEV doesn't list affected versions. A match means "you run this
  product, make sure it's fully patched", not "your version is vulnerable". The CLI says so
  on every run.
- **The first run finds the whole history.** KEV goes back to 2021, so each demo business
  gets roughly 300–425 matches on the first run, mostly old and in the medium band. The
  alerts treat the first run as a baseline: one summary email, not hundreds of alerts (see
  [ALERTS.md](ALERTS.md)).
- **ASD items rank low.** They aren't in KEV and have no ransomware flag, and text matches
  always need review. They're context, not the main alert source.
- **Cloud and local software** (Xero, MYOB AccountRight, Square, SharePoint Online) rarely or
  never appear in KEV. "No matches" isn't the same as "safe".
