---
trigger: glob
globs:
  - 'src/**'
  - 'worker/**'
  - 'scripts/**'
  - 'tests/**'
description: 'Never weaken, flip or delete an existing test assertion to make an unrelated diff pass.'
---

# Test Assertion Integrity

1. **Tests are contracts:** a refactor, migration or unrelated bug fix never weakens, flips or deletes an existing regression, soundness or activation assertion in `tests/**` to make its own diff pass. If one goes red, keep the contract by fixing your code. If you cannot, stop, leave the test unchanged and red, and report the test, the assertion and why it conflicts.
2. **Weakening includes:** loosening an exact check, count or threshold; widening an accepted set; narrowing the inputs or fixtures; adding a skip, retry, early return, longer timeout or `tests/QUARANTINE.json` entry; replacing a real process, Docker or loopback run with a stub.
3. **Allowed:** mechanical updates that keep every check equally strict (renames, moved imports, new fixture shapes), and replacing a mock-only test with an unmocked one that asserts the same behavior ([`test-ladder.md`](test-ladder.md)).
4. **Retiring an assertion** takes a PR whose stated purpose is deleting that feature, or an explicitly signed-off contract change named in the commit message. Kernel verdict assertions also need the R3-05 `Verdict-flip:` trailer ([`r3-05-kernel-review.md`](r3-05-kernel-review.md)).
5. **Enforced after landing:** the post-merge diff review reports a weakened assertion in any `tests/**` file as an R6 P0.
