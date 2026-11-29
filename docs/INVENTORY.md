# Organisations and their assets

ThreatLens NT needs to know which software and devices each business runs. That list
is its **inventory**. You write it in a small text file ([TOML](https://toml.io)) and
import it.

## Quick start

```bash
make seed        # load the alias table + 3 fictional demo businesses
make inventory   # list organisations
docker compose run --rm worker python -m app.inventory_cli assets --org 1
```

The three demo businesses are **fictional**. They are marked `demo` everywhere and use
`.example` email addresses, which can never receive mail. Remove them with
`make seed-clean`.

| Business | Town | Highlights |
|---|---|---|
| Top End Ledger Co. (accounting) | Darwin | FortiGate VPN, Synology NAS, ScreenConnect run by their IT provider |
| Katherine River Trails (tourism) | Katherine | WordPress bookings, iPhones, Windows 10 past end of support |
| Red Centre Community Hub (not-for-profit) | Alice Springs | SonicWall, QNAP, Cisco RV340, Trend Micro beside Microsoft Office |

## Adding a real business

1. Copy `app/data/demo_organisations.toml` into `data/private/`. That folder is
   git-ignored because contact emails are personal data.
2. Edit it: one `[[organisation]]` block per business, then one `[[organisation.asset]]`
   block per product.
3. Import it: `make import FILE=data/private/my_business.toml`

```toml
[[organisation]]
name = "Example Plumbing"          # unique, ignoring case
sector = "Trades"
town = "Palmerston"
contact_email = "office@exampleplumbing.example"

  [[organisation.asset]]
  vendor = "Fortinet"              # required
  product = "FortiGate"            # required: write it as the business knows it
  version = "7.2.8"                # optional
  category = "firewall"            # optional, see below
  notes = "Office firewall, VPN on" # optional
```

`category` is one of: `os`, `office`, `email`, `browser`, `firewall`, `router`, `wifi`,
`nas`, `backup`, `remote-access`, `security`, `website`, `accounting`, `pos`, `mobile`,
`other`.

### How importing works

- **All or nothing.** The whole file is checked first. If anything is wrong, every
  problem is listed with where it is (e.g. `organisation[1].contact_email`) and nothing
  is changed.
- **Safe to re-run.** Organisations are matched by name, ignoring case. Each listed
  organisation's assets become exactly the ones in the file:
  - new assets are added;
  - changed ones are updated in place, keeping their id;
  - assets no longer listed are removed.
- **Other organisations are untouched.** Businesses that are not in the file are left
  as they are.
- **Typos are errors.** An unknown key (e.g. `categroy`) is rejected, not ignored. So is
  any text containing control characters.

## Aliases: how names are matched up

Businesses and threat feeds name the same product differently. For example a business
writes "FortiGate" and CISA KEV writes "FortiOS". `app/data/product_aliases.toml` maps
one to the other, and is loaded into the database by `make seed`.

```bash
docker compose run --rm worker python -m app.inventory_cli resolve "Fortinet" "FortiGate"
#   Fortinet / FortiGate  ->  fortinet / fortios  (product alias)
docker compose run --rm worker python -m app.inventory_cli aliases --vendor microsoft
```

To add an alias, edit the TOML file (its header explains the format), then run
`docker compose run --rm worker python -m app.seed --aliases-only`. The file is
validated first, so conflicting or ambiguous aliases are refused. Why aliases are
scoped by vendor: [ADR 0004](decisions/0004-aliases-scoped-by-vendor.md).

## What ThreatLens NT cannot see

Cloud services the business only uses, such as MYOB, Xero, Square, SharePoint Online or
Exchange Online, are patched by their providers and rarely get CVEs. They can stay in the
inventory for completeness, but KEV will not match them. ThreatLens NT is most useful
for the things the business runs or owns: firewalls, routers, NAS boxes, PCs, websites,
and remote-access tools.
