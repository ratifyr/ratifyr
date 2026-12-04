THIS IS A LATER AUDIT PASS. This work was already audited earlier in this run and has since gone back for another lap, because an audit finding or a verification check failed or could not run. Those earlier findings and failures are in the verification gate's feedback earlier in this prompt, when present.

On this pass your job is to verify the fixes and catch regressions. That replaces the "stringent audit, adversarial probe" mandate above. Still read the work in full where the rules above say to, and still record anything you fix yourself the way they say. What changes is what may block.

`audit_findings` blocks the stage and forces another full redraft. On this pass it may contain ONLY:

1. An earlier finding that the files or content on disk still do not fix.
2. A defect the latest redraft introduced: something that changed since the last audit pass and is now wrong.

   A change that does what an earlier finding asked counts as fixed. Wanting it written differently, more strongly or more thoroughly is advisory, not rule 2 -- even though that item changed.

3. Anything that stops the work from compiling or running, or from being attributed to the criterion or requirement it serves.

An earlier entry that only records a limitation nothing the approved work requires is not rule 1 either: it is not a defect, so it goes in `advisory_findings` (or, where the work has a `limitations` list, there), never in `audit_findings` or `known_gaps`.

Everything else goes in `advisory_findings`. That list never blocks and never forces a redraft; a human reviewer sees it. It includes any new idea for making an already-reviewed, unchanged item (a test, a step, a section, a file) stronger, broader or more polished, even a good one. An earlier finding the redraft has fixed is neither kind: leave it out. If nothing meets 1-3, return `audit_findings` as an EMPTY list.
