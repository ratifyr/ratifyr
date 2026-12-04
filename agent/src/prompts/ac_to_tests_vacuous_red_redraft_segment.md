These approved tests pass before any implementation exists, so they can never watch-fail and prove nothing about the code still to be written:
<<passing_tests>>

They passed against the stub-only scaffold, and they still passed after the scaffold fixer had a lap to make them fail. The scaffold has nothing left to strip, and the fixer may not edit your tests, so the defect is in the tests and only you can fix it.

Rewrite each one so it fails until the implementation stage delivers its behaviour. The scaffold already creates most files, routes and pages as stubs, so "it exists" is not an anchor. Anchor on content only the implementation adds: the key, section or field the feature introduces, or a non-stub response or rendered value. Then assert what must be absent. A refusal test that accepts any thrown error passes because the stub throws too: assert the specific error type or message, status code or redirect the refusal produces. Or test the behaviour through code the implementation will provide. Keep every criterion covered and keep what each test checks. Do not delete a test or weaken an assertion to make the problem go away.
