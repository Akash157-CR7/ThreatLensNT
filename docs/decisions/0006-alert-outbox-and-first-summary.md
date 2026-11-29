# ADR 0006: Email alerts use an outbox, a first summary, and rule-based wording

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

- **The brief.** Alerts must be plain English, come as immediate alerts and a weekly digest,
  be delivered through Mailpit, and never send the same match twice.
- **The first run is huge.** It finds 300–425 matches per demo business, because KEV goes
  back to 2021.
- **Emails can fail.** SMTP fails sometimes, and a lost security warning is worse than a
  repeated one.
- **The data model needed a change.** The original model had `alerts.channel` and match
  statuses new/reviewed/sent/dismissed.

## Decision

1. **Outbox pattern.**
   - Claiming an email and sending it are separate transactions.
   - A failed email stays in the outbox and is retried word for word, up to 5 times.
   - `alert_items` has `UNIQUE (asset_id, threat_id)`, so "never twice" is a database
     rule.
2. **"Sent" is not a match status.** Matches keep the review states from ADR 0005
   (matched / needs_review / confirmed / dismissed). Delivery is recorded in
   `alert_items`. A person's review decision and the delivery state are separate facts, so
   neither can overwrite the other.
3. **`kind` instead of `channel`.** Email is the only channel, so the column that matters is
   the kind of email: first, immediate or digest.
4. **A first summary.** A business's first email covers everything already matched, grouped
   by product. After that, only new matches are emailed.
5. **Immediate alerts at a score of 70 or more,** which is where a KEV entry added in the
   last 30 days with an exact match lands. Everything else goes in the weekly digest.
6. **Rules, not AI, for the plain English.**
   - The wording is fixed phrases chosen from the KEV title, the required action and the
     product category.
   - An AI rewrite was rejected: it would cost money (against the $0 rule), give different
     wording each run, and be hard to test.
7. **Our own deadlines.** The deadline comes from the risk band (2, 7, 14 or 30 days). KEV's
   `dueDate` is for US federal agencies.

## Consequences

- **No lost alerts.** The only duplicate is a crash after sending and before the commit.
- **Calm first contact.** Owners see one summary instead of hundreds of emails.
- **Wording is predictable and testable,** including a reading-level test (grade 9 or
  below). New KEV flaw types fall back to a general sentence until a pattern is added.
- **Phase 6** adds the dashboard pages for alert history and review. Confirming a review
  there makes the match eligible for the next email.
