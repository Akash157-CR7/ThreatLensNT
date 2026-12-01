# Dashboard

The dashboard is a set of server-rendered pages (FastAPI, Jinja2, HTMX) at
<http://127.0.0.1:8000>. Every page requires signing in.

## Quick start

```bash
make up                              # rebuild and start everything (applies migration 0006)
make user EMAIL=you@example.com      # create an admin; you are asked for a password (12+ chars)
make user EMAIL=staff@example.com ROLE=viewer
```

Then open <http://127.0.0.1:8000> and sign in.

| Command | What it does |
|---|---|
| `python -m app.users list` | List users |
| `python -m app.users password --email …` | Set a new password; signs the user out everywhere |
| `python -m app.users disable --email …` | Stop a user signing in |

Passwords are never given as command-line arguments. Arguments end up in shell history and
are visible to other users in the process list.

## Pages

| Page | What it shows | Admins can also |
|---|---|---|
| **Home** `/` | **What needs your attention:** a few action cards that appear only when relevant (critical or high threats, possible matches to decide on, emails that failed, a data source that stopped updating), each with one button. **Your businesses:** one card each, with a risk bar (critical, high, medium, low) and its most urgent product. **Most urgent threats:** the top 5, in plain English | |
| **Businesses** `/organisations` | A card per business with its risk bar and what to fix first. Each business's page has a risk overview, **"Fix these first"** (its most urgent products, with deadlines), and its software and devices with a risk badge each | Add or edit a business; add, edit or remove products inline. Saving re-matches that business straight away |
| **Threats** `/threats` | **One row per threat** (not per business), highest risk first, with the affected businesses as tags and a one-line plain-English summary. Tabs for critical, high, medium, low and dismissed; live search (product, vendor or CVE); a business filter. Opening a row loads the same four answers as the emails, plus every business it affects and why it matched | Per business: **Dismiss**, **Undo** or **Restore** |
| **To review** `/review` | One card per uncertain match: the business's product next to the threat's product, with how similar they are. The sidebar shows how many are waiting | **Same product: alert them** (it goes in the next email) or **Not the same** (never emailed), with **Undo**. Who reviewed, and when, is recorded |
| **Emails sent** `/alerts` | Every email with a status dot, its kind (first summary, urgent alert, weekly digest), when, and any error. Opening one shows its stored plain-text version | |
| **Data sources** `/feeds` | A card per source with a green, amber, red or grey dot and a plain note ("Updated 8 minutes ago", "No successful update since…"); malware families most active in ThreatFox this week, with their MITRE ATT&CK techniques; the 20 most recent updates | |

Old `/matches` links redirect: `?status=needs_review` goes to `/review`, `?band=…` goes to
the matching Threats tab.

**Design:**
- a sidebar with icons (Lucide 1.70.0, ISC licence, stored in `app/web/templates/icons/`);
- friendly labels instead of database values ("Needs review", "CISA Known Exploited
  Vulnerabilities");
- relative times;
- confirmation messages after actions, and loading indicators;
- empty states that say what to do next;
- layouts that work on a phone;
- an automatic dark mode.

All of it still fits the strict CSP: no inline scripts or styles, no CDN. Risk bars are
server-rendered SVG.

**Viewers** see everything but can't change anything. The edit buttons are hidden, and the
server refuses viewer edits with 403 in any case.

**Forms use the import rules.** The web forms use the same validation as TOML imports
(`app/inventory/schemas.py`): the same length limits, no control characters, valid emails,
and no duplicate assets. Organisation names must be unique, ignoring case.

## How sign-in is protected

| Threat | Protection |
|---|---|
| **Stolen password database** | Passwords are hashed with **argon2id** (`argon2-cffi`, RFC 9106 defaults), with a fresh salt per password. Older hashes are upgraded at sign-in if the parameters are raised. |
| **Weak passwords** | 12–128 characters, not repetitive, not containing the email's name. Length matters more than symbol rules (NIST SP 800-63B). |
| **Discovering which emails have accounts** | Every failure gets the same message, "Email or password is incorrect.", and an unknown email still runs one full argon2 check, so the timing is the same. |
| **Password guessing** | Sign-in is refused (HTTP 429) after **5 failures per email** or **20 per IP address** in **15 minutes**, counted in the database (`login_attempts`, kept for one day). Failures before a successful sign-in stop counting. |
| **Stolen session database** | The cookie holds a random 256-bit token. The database stores only its SHA-256 hash. |
| **Session hijacking** | The cookie is `HttpOnly` (scripts can't read it), `SameSite=Lax`, `Path=/`. In production it is also `Secure` and named `__Host-…`, so it only travels over https and can't be set by a subdomain. |
| **Session fixation** | Every sign-in creates a brand-new token. A token planted before sign-in never becomes valid. |
| **Forgotten sessions** | A session ends after **30 idle minutes** or **8 hours** in total, whichever is first. Signing out deletes it server-side, so a copied cookie stops working too. Disabling a user or changing their password ends all their sessions. |
| **Cross-site request forgery (CSRF)** | Every POST must carry the session's random CSRF token (a hidden form field, or the `X-CSRF-Token` header that HTMX sends). Tokens are compared in constant time. The `Origin` header must be this site if present. The sign-in form, which has no session yet, uses a double-submit cookie (`SameSite=Strict`). |
| **Open redirects** | `?next=` only accepts paths on this site (`/…`), never `//other.site` or a full URL. |
| **Cross-site scripting (XSS)** | All templates auto-escape, and missing values are errors (`StrictUndefined`). There is no `|safe` anywhere (a test checks). Feed and inventory text is always shown as text. |
| **Script injection, clickjacking, data leaks** | Security headers on every response: a strict **Content-Security-Policy** (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, a `Permissions-Policy` that turns off camera, microphone and location, `Cross-Origin-Opener-Policy`, and `Cache-Control: no-store` on pages. |
| **Supply chain (front end)** | No CDN. **htmx 2.0.11** (0BSD licence) is stored in the repo at `app/web/static/vendor/htmx-2.0.11.min.js`. It was checked against npm's published sha512 before being added. Its SHA-256 is `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`. htmx is configured to inject no inline styles and to run no scripts from responses. |
| **Malicious addresses** | IOC values (malicious domains and IPs) are never shown, let alone as links. |

**Known limits:**
- **Rate limiting by IP address doesn't work behind Docker's port forwarding.** Every request
  from your computer reaches the container from the Docker network's address, so the per-IP
  limit acts as one shared limit. The per-email limit is unaffected.
- **Proxy headers are ignored.** `X-Forwarded-For` is ignored on purpose, because anyone can
  send it. A real deployment behind a reverse proxy would need to trust that one proxy
  explicitly.
- **Someone can lock an email out.** The per-email limit lets anyone lock a known email out
  for up to 15 minutes. It lifts by itself.
- **Not yet built.** There's no multi-factor authentication and no self-service password
  reset; an admin resets passwords with the command line. Both are candidates for later
  work.

## Settings (`.env`)

| Setting | Default | Meaning |
|---|---|---|
| `SESSION_IDLE_MINUTES` | 30 | Sign out after this long without a request |
| `SESSION_MAX_HOURS` | 8 | Sign out this long after sign-in, regardless of activity |
| `COOKIE_SECURE` | empty | Empty means `Secure` cookies in production only. Plain `http://127.0.0.1` needs them off. `false` is refused in production. |
| `LOGIN_MAX_FAILURES` | 5 | Failures per email before a lockout |
| `LOGIN_MAX_FAILURES_PER_IP` | 20 | Failures per IP address before a lockout |
| `LOGIN_WINDOW_MINUTES` | 15 | The window both limits count over, and how long a lockout lasts |

## MITRE ATT&CK on the Data sources page

- **The download.** The worker downloads MITRE's Enterprise ATT&CK STIX bundle (about 55 MB,
  release 20.1 on 2026-11-30) and keeps only software entries (malware and tools), their
  aliases, and the techniques each one "uses". It checks daily and only downloads when the
  stored copy is more than `ATTACK_INTERVAL_HOURS` (168) old, so restarting the worker
  doesn't download the file again.
- **The data is replaced all at once.** The data is swapped in one transaction, and each sync
  is recorded on the Data sources page as source `mitre_attack`. A failed download keeps the old copy.
- **How families are matched.** ThreatFox malware families are matched to ATT&CK by exact
  name or alias, ignoring case and punctuation ("Beacon" finds S0154 Cobalt Strike). There is
  no fuzzy matching here, because a wrong technique list would be worse than none.
- **What isn't covered.** KEV vulnerabilities have no ATT&CK link in the data, so techniques
  are shown for malware only.
- **Without a ThreatFox key the panel is empty.** It says why, and nothing is made up.

Licence and attribution: see [DATA_SOURCES.md](DATA_SOURCES.md#mitre-attck).
