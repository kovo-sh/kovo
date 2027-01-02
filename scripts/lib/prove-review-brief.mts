/** The brief of a review job (prove-review-job.mts): one question, each answer proven by a test, one JSON block back. */

export interface ReviewRange {
  /** The job's stream; also in the name of every proof file. */
  readonly stream: string
  /** Full shas; `base` is an ancestor of `head`. */
  readonly base: string
  readonly head: string
}

/** The start of every proof file's path; `.test.ts` or `.test.mjs` ends it. */
export const proofPrefix = (stream: string): string => `tests/${stream}-`

export function reviewBrief({ stream, base, head }: ReviewRange): string {
  const proofs = proofPrefix(stream)
  return `# Review one change and prove what is wrong with it

## Goal
Read the change \`git diff ${base} ${head}\` and find the realistic inputs, states or timings for which the changed code now does the wrong thing. Prove each with a test. Nothing else counts: no architecture, style, naming, duplication or missing tests.

## How
1. For every changed function, condition, pattern, type or constant: what did it do before, what does it do now, for which inputs do the two differ? Read the whole function, its callers and what its result decides.
2. Try to break each difference in both directions. LOST: something real and common that was accepted, found, kept or retried before and is now refused, dropped, narrowed or ended. GAINED: something harmless or unproven that is now accepted, confirmed, trusted or reported as done. SWAPPED: a value from the wrong step, run, account or lab copy that the types accept (headers as planned for headers as sent, one id for another, a fact seen in a copy for one seen in the real app), or a fact worked out again here although another file already decides it, where the two can differ. Take what real apps and machines produce: other status codes and content types, empty, partial, cut or repeated values, several items where one was expected, a second instance, a retry, a restart in the middle, an old stored record read by new code, an error taken for an answer. Look for the same mistake in sibling branches and callers.
3. Prove each candidate that survives your own attempt to refute it. Write a small test that goes in through a real caller (a public entry point, a real route, command or exported function with production callers), with input a real app or machine can produce. Calling an internal helper with a value its callers never pass proves nothing. Run it on a checkout of ${head} (HEAD below) and of ${base} (BASE below): \`git worktree add --detach <dir> <sha>\` inside this checkout's parent, link this checkout's \`node_modules\`; never install packages. The change may not be on main, so this branch itself proves nothing.
4. Say for each: \`regression\` (the test passes at BASE and fails at HEAD) \`old_gap\` (it fails at both) or \`not proven\` (and why). Then check: would a maintainer call this a bug, or is it intended? Read the comments and the commit message. Intended is \`not a bug\`.

## The proof tests
- Each test asserts the right behaviour, so it fails where the code is wrong. The host runs it again at both commits and believes only that, by the test's name.
- Put them in \`${proofs}<topic>.test.ts\` (or \`.test.mjs\`) and commit them on this branch, which never lands. Each file stands alone: no helper files of its own, and it writes only to a temporary directory.
- The test must load at both commits: reach something only one of them has through \`await import()\` inside the test. A file that does not load at one commit proves nothing, however often it runs. A \`regression\` must also pass at BASE, so go in through something both commits have; when there is nothing of that kind, the candidate is \`not proven\`. Bound a wait inside the test and assert on it; a test that its runner stops proves nothing.

## Limits
- Change no production code, and commit nothing but these files: one other file and the whole review is refused.
- Kernel files (\`scripts/kernel-manifest.json\`, \`src/server/kernel/\`): only a regression counts.
- Start no browser and no container, in your tests neither. No secrets in tests. Do not fix anything.
- Do not look for other people's reviews or tickets of this change.
- Do not run \`scripts/worker-self-check.sh\`: your proof tests are meant to fail.

## Answer
First a table with one row per candidate, the rejected ones too: file and line, the input -> wrong result, class (\`regression\`, \`old_gap\`, \`not proven\`, \`not a bug\`) and why.

Then every \`regression\` and \`old_gap\` of that table, in exactly one fenced \`json\` block of this shape; use no other \`json\` block in that message:

\`\`\`json
{
  "review": "${stream}",
  "findings": [
    {
      "kind": "regression",
      "file": "path/of/the/wrong/code.ts",
      "line": 1,
      "input": "one sentence: the input, state or timing",
      "wrongResult": "one sentence: what the code does wrong then",
      "severity": "P1",
      "whyBug": "why a maintainer would call it a bug",
      "proofFile": "${proofs}<topic>.test.ts",
      "testName": "the test's name; inside describe blocks: outer > inner > name"
    }
  ]
}
\`\`\`

- \`severity\`: P0: a safe app is confirmed as vulnerable, data is lost or a live path is broken for common input; P1: any other wrong result; P2: rare or cosmetic.
- An \`old_gap\` has one more field, \`lostFinding\`: the real finding of Kovo that is lost through it, in one sentence, or \`null\` when none is.
- \`"findings": []\` is a good answer when nothing survives. If you committed nothing, add the line \`NON_REPRO: no bug proven\` after the block.
`
}
