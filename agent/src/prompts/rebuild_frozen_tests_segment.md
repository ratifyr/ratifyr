These approved test files are the contract, and the stage that wrote them owns them:
<<test_files>>

They are frozen. Any edit you make to one of them is reverted after your turn. Don't work around that: no new suppression or config files that silence their diagnostics, no copies of their helpers.

If the build can only pass by changing one of these files, because the error is inside the test code itself, make the smallest change that fixes it anyway. Keep every assertion and what it checks. Say so in your report: name each test file you changed and why. The platform builds once with your test edits and once without them. If only your edits make the build pass, the tests go back to the stage that wrote them, with your edits as the suggested fix.
