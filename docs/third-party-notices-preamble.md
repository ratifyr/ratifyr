This file lists the third-party software the ratifyr source tree depends on in production (the
frontend's npm packages and the agent's Python packages), each under its own license; this
repository's license (the Business Source License 1.1) grants nothing to them. It is generated from the
production dependency SBOM by `scripts/third-party-notices.sh`; only this preamble is written by
hand.

- **Container images carry their own notices.** Each published image (frontend, agent, sandbox)
  holds `/licenses/THIRD-PARTY-NOTICES.md` generated from that image's SBOM, plus the license
  texts of every tool not installed by a package manager under `/licenses/<tool>/`. Components
  under a redistribution grant rather than an open-source license (the Microsoft ODBC Driver 18
  for SQL Server, EULA §2 "Distributable Code"; GitHub Copilot CLI, license §2) are named there
  with the grant. Copyleft components that run as separate programs in the images have their
  exact-version corresponding source published next to each release as
  `ghcr.io/ratifyr/ratifyr-sources:<tag>`.
- **Fonts.** Noto Sans is licensed under the SIL Open Font License 1.1 (`OFL-1.1`). The repository
  carries the Latin subset of the variable font (`src/fonts/noto-sans-latin-wght-normal.woff2`, from
  `@fontsource-variable/noto-sans` 5.3.0, unmodified) and the app serves it itself; nothing is fetched
  from Google. Its copyright notice and license travel with it: `public/fonts/OFL.txt`, and the full
  text at the end of this preamble.
- **Brand assets.** The Bancroftway and ratifyr names, logos and brand image files
  (`public/brand/`, and the icons in `src/app/`) are not part of the Licensed Work under the
  repository's license; `TRADEMARKS.md` governs their use.
- **Stack templates.** The agent image carries the `ratifyr/stacks` templates at `/app/templates`
  (fetched at build at the commit `agent/templates.lock.json` pins), under the MIT License in
  `/app/templates/LICENSE`; the files ratifyr copies from them into a repository stay MIT.
- **Vulnerability data.** Scanner databases downloaded at run time (trivy, OSV, grype) remain under
  their providers' terms.

### Noto Sans (OFL-1.1)

```
Copyright 2022 The Noto Project Authors (https://github.com/notofonts/latin-greek-cyrillic)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
https://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded, 
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```
