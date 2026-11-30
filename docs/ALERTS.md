# Plain-English alerts

ThreatLens NT emails each business when a threat affects software it uses. The emails
are written for a small-business owner with no IT staff. Every section answers four
questions:

1. **What is happening?** The flaw in plain words, plus a note when ransomware gangs use it.
2. **Does it affect you?** Which of *your* products, as you wrote them in your inventory.
3. **What should you do?** One to three numbered steps.
4. **By when?** A real date.

The original technical description stays at the bottom of each section, marked "For your
IT provider", along with the CVE ID, the vendor's advisory and the NVD link.

The code is in `app/alerting/`:

| File | What it does |
|---|---|
| `plain.py` | The wording rules |
| `content.py` | Builds what each email contains |
| `render.py` | Jinja2 templates |
| `mailer.py` | SMTP |
| `store.py` | The outbox: claiming items, sending and retrying |

## Quick start

```bash
make alerts-preview ORG=1   # print the email that is due for business 1; sends nothing
make alerts                 # send due alerts (to Mailpit)
make digest                 # send the weekly digest now
```

Then open <http://127.0.0.1:8025> to read them. Mailpit catches every email, so nothing
reaches the internet.

Other commands:
- `python -m app.alerts preview --org 1 --kind digest --html`
- `python -m app.alerts history --org 1`
- `python -m app.alerts history --org 1 --show 4`

## The three kinds of email

| Kind | When | What it covers |
|---|---|---|
| **First summary** | The first time a business is alerted | Everything already matched, **grouped by product** (Windows, Chrome, …), most urgent first |
| **Immediate** | After every matching run (the worker re-matches after each feed update) | New matches with a risk score of **70 or more** (`ALERT_IMMEDIATE_MIN_SCORE`) |
| **Weekly digest** | Monday 08:00 Darwin time (`ALERT_DIGEST_DAY`, `ALERT_DIGEST_HOUR`) | Every other new match since the last email. No email if there's nothing new |

**Why a first summary.** KEV goes back to 2021, so the first matching run finds 300–425
known flaws per demo business. Sending each one as an alert would bury the owner on day
one. Instead they get one email that groups everything by product: the fix is the same
for every Windows flaw, so one Windows section is enough. After that, only new problems
are emailed.

**Why 70.** A KEV entry added in the last 30 days with an exact product match scores
exactly 70 (see [MATCHING.md](MATCHING.md)). So any newly exploited flaw in software you
use is emailed straight away. Old flaws with known ransomware use score 78, so they're
immediate too.

**Only confirmed matches are emailed.** `needs_review` matches never are, and neither are
`dismissed` ones. When a person confirms a review, the match goes out in the next email.

**Long emails are trimmed.** An email shows at most 10 sections. The rest are counted
("And 12 more issues. Across all 22 issues: 3 high and 19 medium.") and are all listed on
the dashboard's Matches page.

## How the wording is made

The plain English comes from **fixed rules**, not an AI service. An AI service would:
- cost money, which breaks the $0 rule;
- give different wording on every run;
- be hard to test.

Every phrase is in `app/alerting/plain.py` and has a test.

### What the flaw does

The KEV title names the type of flaw. 19 patterns cover 88% of the 1,808 KEV titles (measured 2026-11-30):

| Title contains | Email says the flaw… |
|---|---|
| Remote Code Execution | lets an attacker run their own programs on it, often from anywhere on the internet |
| OS Command Injection | lets an attacker run commands on the device as if they were you |
| Privilege Escalation | lets someone who has already got in a little way (for example through a fake email) take full control |
| Authentication Bypass | lets an attacker get in without a valid password |
| Use-After-Free, Out-of-Bounds, Type Confusion… | is a memory bug that attackers can use to crash it or take control of it |
| Path Traversal | lets an attacker read or change files they should not be able to reach |
| *(anything else)* | could let attackers get in or cause damage |

### What to do: KEV's required action

KEV's "required action" field comes in only a few forms, and each maps to steps:

| KEV says | Steps |
|---|---|
| "Apply updates per vendor instructions." (893 entries) | 1. how to update *this kind* of product |
| "Apply mitigations … or discontinue use …" | 1. update; 2. if you can't update straight away, follow the vendor's instructions (link below), or stop using it |
| "The impacted product is end-of-life …" | 1. it will never be fixed, replace it; 2. until then, disconnect it from the internet |

US-government references (BOD 22-01, BOD 26-04) are dropped.

"Stop using it" is never suggested for an operating system, Office or a phone. It isn't
realistic advice, and updates are always available.

**How to update depends on the product.** For example:
- Windows: *Settings, then Windows Update…*
- iPhone/iPad: *Settings, then General, then Software Update*
- firewall, NAS or router: *log in to the admin page and install the latest firmware*
- WordPress: *Dashboard, then Updates*
- anything else: *install the latest version, or ask your IT provider*

**A third step is added when it matters:**
- if ransomware gangs use the flaw: *check your backups work and one copy is kept offline*;
- for a firewall, router, Wi-Fi, NAS, remote-access or backup product: *change the admin
  password and look for accounts you don't recognise*.

### By when

KEV's `dueDate` is a deadline for US federal agencies, so we don't present it as yours.
Each business gets its own deadline from the risk band, written as a Darwin date
("within 2 days, by Wednesday 2 December 2026"):

| Band | Deadline |
|---|---|
| critical | 2 days |
| high | 7 days |
| medium | 14 days |
| low | 30 days |

### Reading level

`tests/alerting/test_content.py` computes the
[Flesch–Kincaid grade](https://en.wikipedia.org/wiki/Flesch%E2%80%93Kincaid_readability_tests)
of everything a non-technical reader sees: the introduction, "what is happening", the notes
and the steps. **The test fails above grade 9.** It already caught one phrase at grade 9.1,
which was simplified.

Every email also says plainly: *"We don't know which version you run. If it is already fully
up to date, you are probably safe, but please check."* KEV doesn't list affected versions.

## Never twice, never lost: the outbox

Tables: `alerts` (one row per email) and `alert_items` (which asset and threat pairs each
email covered).

Each run, for each business, in two transactions:

1. **Claim.** Render the email and save it as `pending`, with one `alert_item` per
   (asset, threat) pair. Commit.
2. **Deliver.** Send every `pending` alert, and every `failed` one under
   `ALERT_MAX_ATTEMPTS` (default 5). Mark each `sent` or `failed`. Commit.

What this guarantees:
- **Never twice.** `alert_items` has `UNIQUE (asset_id, threat_id)`, so the database
  itself refuses a second alert for the same pair. A test checks this. The pair is the key,
  not the match row, so a match that is removed and found again later is still not
  re-sent.
- **Never lost.** A failed email keeps its claimed items and is retried word for word on
  the next run. It also keeps the same `Message-ID`, so a mail client can spot a duplicate.
- **The only duplicate case.** If the process dies after the mail server accepted an email
  but before step 2 commits, that email is sent again on the next run. This is the usual
  trade-off of the outbox pattern, and the better failure: an extra email, rather than a
  missing warning.
- **Concurrency.** Both steps hold the business's advisory lock, the same one matching uses.
  So an email is never built from half-saved matches, and two processes never send the
  same alert.

## Security

- **Escaped HTML.** The HTML template is auto-escaped. Text from feeds or inventory files,
  such as a product called `<script>`, shows as text and can never become markup. The
  plain-text body isn't escaped, because it isn't HTML. Missing template values raise an
  error rather than leaving a section blank.
- **No header injection.** Emails are built with Python's `EmailMessage`, which refuses line
  breaks in headers. `ALERT_FROM` is checked when settings load, and organisation names and
  emails are checked on import.
- **Nothing remote.** No images, scripts, stylesheets or tracking pixels. Styles are inline.
  Links are shown in full, so people can see where they go. They are https-only, from the
  same URL check the collectors use. IOCs (malicious addresses) are never included.
- **Errors leak nothing.** SMTP errors are stored as the error type only. Server replies can
  echo addresses or credentials.
- **Transport.** `SMTP_STARTTLS=true` is required when `ENVIRONMENT=production` and the mail
  server isn't local. The SMTP password is stored as a secret (`SecretStr`) in `.env`, never
  in code.
- **No auto-replies.** Emails carry `Auto-Submitted: auto-generated` (RFC 3834), so
  out-of-office replies don't bounce back and forth.

## Before real businesses get these emails

- **Spam Act 2003 (Australia).** These are service alerts, not marketing. Even so, a real
  service should record each business's consent and offer an easy way to stop the emails.
  Get advice before going live.
- **ASD content needs attribution.** Any email that includes ASD content carries "Source:
  ASD's ACSC, cyber.gov.au. © Commonwealth of Australia, CC BY 4.0." (see
  [DATA_SOURCES.md](DATA_SOURCES.md)). KEV is CC0, but we credit CISA anyway.
- **Use a real mail service.** Mailpit is for development only. A real deployment needs a
  mail service with SPF/DKIM set up, or the emails will land in spam.
