# Continuity

What happens to your ratifyr deployment if Bancroftway Systems stops existing or stops selling
licenses, and what you can do today to be ready for that.

## What the license promises

**Every version opens up after four years.** ratifyr is licensed under the
[Business Source License 1.1](../LICENSE). Four years after a version is first publicly
distributed, that version becomes available under the Apache License, Version 2.0, with no
conditions of ours. The license fixes this for each version; it does not depend on anything
Bancroftway does or fails to do, so it holds even if we disappear.

**Paid licenses are perpetual per version.** Our commercial terms grant a perpetual license to the
versions released during your term, for the seats you held at its end. They are to survive
Bancroftway's insolvency, dissolution or sale and bind whoever buys the company, and they are to be
written as a license of intellectual property under section 365(n) of the US Bankruptcy Code, which
lets a licensee keep its rights if a US bankruptcy trustee rejects the agreement. Your order form
states the exact terms.

Two things stay ours even after a version opens up: the ratifyr and Bancroftway names and logos
([TRADEMARKS.md](../TRADEMARKS.md)), and third-party components keep their own licenses
([THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)).

## What you can build without us

- **This repository builds from a clean clone.** The Dockerfiles fetch what they need from public
  sources at build time; no Bancroftway service is involved. [SELF_HOSTING.md](../SELF_HOSTING.md)
  runs the result.
- **The supporting repositories are MIT-licensed**, and public from 0.1.0. `ratifyr/images` builds the
  toolchain and scanner images. `ratifyr/stacks` holds the project templates ratifyr copies into new
  repositories.
- **Nothing phones home.** ratifyr makes no license check over the network. A license token
  verifies offline against the public keyring shipped in the agent
  ([agent/src/license_keys.json](../agent/src/license_keys.json)).

## What stays private to Bancroftway

None of these is needed to build or run ratifyr:

- **The operations repository** that deploys Bancroftway's own hosted edition.
- **The license-token issuer key**, which signs the license tokens Bancroftway sells. Tokens
  already issued keep verifying with the public keys in each release; if a key is ever compromised,
  we publish its revocation and reissue the tokens it signed.
- **The hosted edition's provenance key**, which signs provenance records written by the hosted
  edition. A self-hosted deployment creates its own on first boot and keeps it in its database.

## What to do today

- **Mirror what you run.** Keep a fork or mirror of this repository at the release tag you use,
  and of `ratifyr/images` and `ratifyr/stacks`.
- **Keep the images.** Copy the image digests you run into your own registry, together with their
  `ratifyr-sources` artifacts (*coming in 0.1.0*).
- **Keep your license.** Store the license token and the PDF somewhere you control. They verify
  offline.
- **Back up your deployment.** The database, the agent's data volume and `.env` belong together, as
  [SELF_HOSTING.md](../SELF_HOSTING.md) explains.
