# Commercial license

ratifyr is licensed under the [Business Source License 1.1](LICENSE). This page explains in plain
words when you need a commercial license from Bancroftway Systems LLC ("Bancroftway") and what one gives you.
[LICENSE](LICENSE) is the binding text; where this page and LICENSE differ, LICENSE controls.

**Free to evaluate and for non-commercial use; a license the day generated code or a report goes
into production use.**

## Free, without a license

- **Evaluation, by anyone, without time limit.** Companies included: proofs of concept, pilots and
  reading the reports to decide whether to buy, as long as nothing ratifyr produced reaches a
  production environment before you hold a license. Evaluation months are never charged.
- **Individuals**, for personal, hobby, study and research use: not in a business and not to earn
  income.
- **Non-profit organizations and government institutions**, for their own purposes. A non-profit
  organization is one that by its legal status may not distribute profits to owners or members: a
  charity, a non-profit school or university, a public research organization, a trade association.
  Not covered: a commercial enterprise owned by a government, and an organization controlled by, or
  run for the benefit of, a for-profit.
- **Open source projects**: work on any project published under an OSI-approved license in a public
  repository, whoever owns it, to the extent the use serves that project.
- **Anyone paid to build for a non-profit organization's own use, or for an open source project.**
- **Reading, building, testing, auditing and contributing** to the code.

None of these covers offering ratifyr, or what it produces, to others as a service.

## When you need one

A for-profit needs a commercial license when it makes production use of ratifyr: when code, tests,
documents or reports that ratifyr produced, whenever they were produced, are

- deployed, released or relied on in its operations or for its customers or users, including
  internal tools; or
- merged into a branch that a production environment is built from (one that serves real customers,
  users or business operations; preview and test environments do not count).

Offering ratifyr to others as a hosted, managed or embedded service also needs one.

## What it includes

- **Production use** for the number of seats you buy. A seat is a distinct person who starts or
  resumes a session in a calendar month; a shared or machine account is a seat too. Org Settings
  shows "N of M seats used this month". Going over shows a warning and never blocks; the extra
  seats are billed at the next invoice or the annual true-up.
- **Perpetual use of the versions released during your term.** Your license token names the last
  release date it covers. Every version released on or before that date stays licensed after your
  term ends, for the number of seats you held at its end.
- **No evaluation stamp.** The interface and the reports show "Licensed to" your organization
  instead of the evaluation banner.
- **Support**, if you choose it on the order form.

Prices for every tier, with a dated price history: `bancroftway.com/ratifyr/pricing`. To buy, use
the order form linked from [bancroftway.com/ratifyr](https://bancroftway.com/ratifyr/).

## If generated code already went into production without one

Under the Business Source License, rights end when unlicensed production use starts. We usually
resolve this by selling a license that covers the period from the first production use, at the
highest per-seat price published on the day we notify you (or on the day you buy, if you come to us
first), for the highest monthly seat count in that period, together with a license going forward.
Evaluation months are never part of that period. Once you have paid, we treat that use as licensed
from the start and restore your rights under LICENSE for the versions you used. We may decline
where use was concealed or the provenance record is incomplete or altered, and we may enforce our
rights if you have not resolved it within 32 days of our notice.

## No phone-home, and the record you keep

ratifyr sends nothing to Bancroftway: no telemetry and no online license check. Your license is an
offline-signed token that the agent verifies against the public keys it ships with. Without one,
ratifyr runs in evaluation mode and says so on every page, pull request and report. If yours is one
of the free uses above, declare it in Org Settings (`AIDW_LICENSE_FREE_USE`: `personal`,
`non-profit` or `open-source`): the banner goes away, and the footer, the reports and the record
show the free use instead of evaluation. The declaration is yours, and it is recorded.

ratifyr writes a small record into your own repository (`.ai-dev-workflow/provenance.jsonl`, plus a
line in `AGENTS.md`, commit trailers and the report's metadata): run ids, timestamps, the version,
the license status (evaluation, or your opaque license id), seat counts, and a hash of the
repository's origin URL and first commit. It holds no other personal data and never leaves your
repository. It is how you show which runs were licensed, so keep it.

## Every version opens up after four years

Four years after a version is first publicly distributed, it becomes available under the Apache
License, Version 2.0. [docs/CONTINUITY.md](docs/CONTINUITY.md) covers this and what you can do to be
ready.

## Contributors

A named person whose non-trivial pull request is merged may ask for a free commercial license for
their personal use (not for an employer's business). We grant it at our discretion: one seat, for
one year, renewable, not transferable.

## Trademarks and third-party components

The ratifyr and Bancroftway names and logos are covered by [TRADEMARKS.md](TRADEMARKS.md), not by
LICENSE. Third-party components keep their own licenses, listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
