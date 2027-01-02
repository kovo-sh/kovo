---
trigger: glob
globs:
  - 'src/**'
  - 'worker/**'
  - 'scripts/**'
  - 'tests/**'
description: 'Never weaken, flip or delete an existing test assertion to make an unrelated diff pass; prove open-work rules with real verdicts.'
---

# Test Assertion Integrity

1. **Tests are contracts:** a refactor, migration or unrelated bug fix never weakens, flips or deletes an existing regression, soundness or activation assertion in `tests/**` to make its own diff pass. If one goes red, fix your code. If you cannot, stop, leave the test unchanged and red, and report the test, the assertion and the conflict.
2. **Weakening includes:** loosening an exact check, count or threshold; widening an accepted set; narrowing the inputs or fixtures; adding a skip, retry, early return, longer timeout or `tests/QUARANTINE.json` entry; replacing a real process, Docker or loopback run with a stub.
3. **Allowed:** mechanical updates that keep every check equally strict (renames, moved imports, new fixture shapes), and replacing a mock-only test with an unmocked one that asserts the same behavior ([`test-ladder.md`](test-ladder.md)).
4. **Retiring an assertion** takes a PR whose stated purpose is deleting that feature, or an explicitly signed-off contract change named in the commit message. Kernel verdict assertions also need the R3-05 `Verdict-flip:` trailer ([`r3-05-kernel-review.md`](r3-05-kernel-review.md)).
5. **Deleting a useless test:** a PR that changes only tests may delete a passing test when its commit message names it and proves one case below. Never delete a failing, flaky or skipped test this way, or one that guards a kernel verdict or false positives (clean twins, decoys, parity pins).
   - **It cannot fail:** it still passes after you break the behavior it names.
   - **It checks only its own mock or fixture**, never our code.
   - **A named test covers it:** for each of its assertions, break the behavior and the named test goes red too.
6. **Prove that open work closes:** a change to an open-work, frontier or settlement rule (what still counts as unproved, and which verdict closes it) ships a test in which one verdict emitted by the real prover closes its operation and leaves less open work. Cover every settling verdict the change touches: `confirmed`, `policy_sealed`, or a refutation (`kernel_judged` with `enforced_control`). For a `policy_sealed` access-control verdict, also assert that the run counter `frontier.sealed_still_open` is recorded as `0` (example: `tests/frontier-convergence-invariant.test.ts`). A loop that hand-feeds made-up verdicts, such as one for every entry of `describeOracles()`, never counts.
7. **Enforced after landing:** the post-merge diff review reports a weakened assertion in any `tests/**` file as an R6 P0.
8. **Test both sides of a connection:** when one part of `src/**` or `worker/**` writes, registers or returns a value that another part reads, one test runs the real code of both, never a hand-built other side. Check it once: cut the connecting line, and the test must go red. Fakes at the [outer edges](test-ladder.md) stay allowed.
