# Three-minute demo script

A script for recording a short video of ThreatLens NT. The timings add up to 3:00. The
lines in *italics* are what to say, so read them out or paraphrase. Everything shown uses
the three **fictional** demo businesses and real public threat data.

## Before you record (about 5 minutes)

1. Start everything and get a clean demo:

   ```bash
   make demo         # first time; says where the demo password is
   make demo-reset   # before each take: fresh matches and emails, empty Mailpit inbox
   make demo-tip     # note the vendor and product it prints for the live step
   ```

2. Open two browser tabs: <http://127.0.0.1:8000> (signed in as `demo@threatlens.example`;
   the password is in `data/private/demo-login.txt`) and <http://127.0.0.1:8025>
   (Mailpit).
3. Open a terminal in the project folder, with a large font.
4. Zoom the browser to about 125%, close other tabs, and turn off notifications.
5. Practise the live step once, then run `make demo-reset` again.

## The script

### 0:00–0:20 · The problem (Home page)

*"Small businesses and community organisations in the Northern Territory rarely have IT
security staff. Threat intelligence exists, from CISA, the Australian Signals Directorate
and abuse.ch, but it's scattered, technical, and written for big security teams.
ThreatLens NT turns it into plain-English alerts about the software each business actually
uses."*

Show **What needs your attention** (critical threats, one possible match to decide on, data
up to date), then the three business cards with their risk bars.

### 0:20–0:40 · The data (Data sources page)

*"A background worker collects CISA's Known Exploited Vulnerabilities catalogue, ASD's
alerts and advisories, and abuse.ch ThreatFox, every few hours. Every run is recorded, so
a failing feed is visible and never stops the others."*

Point at the green dots and "Updated … ago" (KEV has about 1,800 items). Mention MITRE
ATT&CK, which adds technique context for malware.

### 0:40–1:05 · A business and its software (Businesses → Top End Ledger Co.)

*"Each business lists its software the way it knows it: 'Microsoft 365', 'FortiGate'.
An alias table maps those names to the ones threat feeds use, so 'M365' matches
Microsoft Office and 'FortiGate' matches FortiOS."*

Point at **Fix these first** (Synology NAS within 2 days), then the product list with its
risk badges.

### 1:05–1:30 · Matching you can explain (Threats and To review)

*"Each threat appears once, with every business it affects. Open one and you get the same
plain-English answers as the email. Matching uses fixed rules, not a black box: a near miss
goes to review instead of becoming a false alarm."*

On **Threats**, open the top row. Then go to **To review**: the card compares "Worry-Free
Business Security" with "… Agents" (89% similar). Click **Same product: alert them**; the
card updates in place and a confirmation appears.

*"The risk score puts known-exploited first, then ransomware use, then how new it is."*

### 1:30–2:05 · Live: a brand-new threat (Organisation page + terminal)

*"Let's say this business also runs a product that CISA flagged in the last few days."*

On **Katherine River Trails**, under "Add a product", type the **vendor and product from
`make demo-tip`** and click **Add product**. The page says
"Matching updated: … matches".

In the terminal:

```bash
make alerts
```

*"Because that flaw is newly known to be exploited, it scores 70 or more, so the business
is emailed straight away. Everything older waits for the weekly digest."*

### 2:05–2:35 · The plain-English email (Mailpit tab)

Open the newest email, "Action needed: … urgent security issue(s) for Katherine River
Trails". A product can have more than one recent KEV entry.

*"Every alert answers four questions: what is happening, does it affect you, what should
you do in one to three steps, and by when. The wording is written for a business owner,
and a test keeps it at a Year 9 reading level. The technical details are at the bottom
for their IT provider."*

Scroll slowly through the four headings, then to "For your IT provider".

### 2:35–2:50 · Security, in one breath (back to the dashboard)

*"Because it's a security tool, it's built like one: argon2 passwords checked against
known breaches, server-side sessions, CSRF tokens, rate-limited sign-in, a strict Content
Security Policy, least-privilege database roles and hardened containers. CI runs over
750 tests, plus bandit, pip-audit, Trivy and CodeQL on every push."*

Optional: show `docs/SECURITY.md` on GitHub (threat model and the OWASP Top 10 table).

### 2:50–3:00 · Close

*"It all runs locally with one command, `make demo`, and costs nothing. The code, the
architecture diagrams and the decisions behind it are on GitHub."*

## If something goes wrong live

| Problem | What to do or say |
|---|---|
| `make demo-tip` finds nothing new | Add **Fortinet / FortiWeb** instead, then run `make digest`: *"older flaws go in the weekly digest"*. |
| No email appears | Run `make alerts` again, and check `docker compose logs worker`. |
| Signed out | Sessions end after 30 idle minutes: sign in again. |
| The data looks different after re-recording | `make demo-reset` |

## After recording

`make demo-reset` removes anything you added during the demo. The demo login stays.
`make demo-password` gives it a new password.
