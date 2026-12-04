RESPONSIVE UI -- every screen must work at these viewports (width x height): <<viewports>>. The platform checks both your CSS (static scan) and the running app (a headless browser at each viewport).

- Build mobile-first. Size with rem, %, fr, `min()` and `clamp()`.
- No fixed `width` or `min-width` above <<min_viewport_px>>px unless it sits under a matching `min-width` media query. A `max-width:100%` cap rescues a fixed `width`, never a `min-width`.
- Tables: put `min-width` on the table inside a wrapper with `overflow-x:auto`.
- `img, video { max-width:100%; height:auto }`. That global rule does not excuse a `width` attribute above <<min_viewport_px>>px on the tag: the static scan reads the tag alone, so put the cap on the tag itself (`style="max-width:100%"`, `max-w-full`) or omit the attribute.
- The meta viewport is `width=device-width, initial-scale=1`. Never `user-scalable=no`.
- No fixed heights on text containers (use `min-height`), so text never clips.
- No hover-only interactions; tap targets must not overlap.
- At every viewport the runtime probe fails on: horizontal page overflow, an element straddling the screen edge, clipped text, overlapping tap targets, or an invalid meta viewport.
