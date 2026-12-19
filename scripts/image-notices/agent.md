## About this image

The ratifyr agent image, published by Bancroftway Systems. ratifyr's own code (`/app`) is under the
license in `/licenses/LICENSE` (the Business Source License 1.1), which grants nothing to the components below;
each stays under its own license.

- **Base.** ratifyr's base-python image (ratifyr/images, MIT; its license is listed below as
  `ratifyr-images`): files from Ubuntu 26.04 packages, cut into slices with Canonical's chisel and
  redistributed unmodified, each package's copyright and license terms kept in full at
  `/usr/share/doc/<package>/copyright`; CPython, whose license is under `/licenses/python/`.
- **Microsoft ODBC Driver 18 for SQL Server** (`msodbcsql18`) is redistributed under its EULA, section 2
  "Distributable Code"; the EULA is at `/licenses/msodbcsql18/LICENSE.txt`, and its terms flow down to
  you.
- **PostgreSQL client library** (`libpq5`) and the libraries it links that the base lacks (`libldap2`,
  `libsasl2-2`): Ubuntu 26.04 packages copied whole and redistributed unmodified, each package's
  copyright and license terms kept in full at `/usr/share/doc/<package>/copyright`. psycopg's C module
  (`psycopg-c`, LGPL-3.0, listed below) links `libpq`.
- **Docker CLI** (the static `docker` binary): Apache-2.0, LICENSE and NOTICE under `/licenses/docker/`.
  The Go modules compiled into it are listed below from the binary's build information; their licenses
  are those of the docker/cli source at that version.
- **Python packages** in `/app/.venv` are listed below with the license texts they ship.
- **Stack templates** at `/app/templates` (ratifyr/stacks) are under the MIT License in
  `/app/templates/LICENSE`; the files ratifyr copies from them into a repository stay MIT.
