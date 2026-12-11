## About this image

The ratifyr frontend image, published by Bancroftway Systems. ratifyr's own code is under the license in
`/licenses/LICENSE` (the Business Source License 1.1), which grants nothing to the components below; each stays
under its own license.

- **Base.** ratifyr's base-node image (ratifyr/images, MIT; its license is listed below as
  `ratifyr-images`): files from Ubuntu 26.04 packages, cut into slices with Canonical's chisel and
  redistributed unmodified, each package's copyright and license terms kept in full at
  `/usr/share/doc/<package>/copyright`; Node.js, whose license is under `/licenses/node/`.
- **npm packages.** The Next.js standalone server carries only the production packages its build traced
  (`/app/node_modules`); each is listed below with the license texts it ships.
- **Fonts.** Noto Sans (the Latin subset of the variable font, from `@fontsource-variable/noto-sans`
  5.3.0, unmodified) is under the SIL Open Font License 1.1; its copyright notice and license are under
  `/licenses/noto-sans/`.
- **Brand assets.** The Bancroftway and ratifyr names, logos and brand image files in this image are
  not part of the Licensed Work under ratifyr's license; `TRADEMARKS.md` in the ratifyr repository
  governs their use.
