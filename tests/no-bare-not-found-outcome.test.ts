/**
 * scripts/static-invariants/no-bare-not-found-outcome.mts (c60-481b8fb72b): the decoded `not_found` outcome is read only
 * through `isNotFoundOutcome` (credit) / `mayBeNotFoundOutcome` (veto / gate) in the fact-graph predicates module.
 * Fixtures over a temp tree (violating fails, clean passes), shapes one by one, and the real runner over this checkout.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  type FixtureFiles,
  runInvariants,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-bare-not-found-outcome.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORACLE = 'src/server/kernel/oracles/readback.ts'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles) {
  const root = mkdtempSync(join(tmpdir(), 'no-bare-not-found-outcome-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

test('the violating fixture names every bare read by file and line; the clean fixture passes', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]),
    [`${ORACLE}:1`, `${ORACLE}:2`, `${ORACLE}:5`],
  )
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('each bare read shape is caught on its own', t => {
  for (const body of [
    "export const a = f => f.semanticOutcome === 'not_found'",
    "export const a = f => f.semanticOutcome == 'not_found'",
    "export const a = f => f.semanticOutcome !== 'not_found'",
    "export const a = f => f['semanticOutcome'] === 'not_found'",
    "export const a = f => f!.semanticOutcome === ('not_found')",
    "export const a = ({ semanticOutcome }) => semanticOutcome === 'not_found'",
    "export const a = f => `not_found` === f.semanticOutcome",
    "export const a = f => {\n  switch (f.semanticOutcome) {\n    case 'not_found':\n      return 1\n  }\n}",
  ]) {
    assert.equal(check(t, { [ORACLE]: `${body}\n` }).length, 1, body)
  }
})

test('the predicates module, other members and other literals are legal', t => {
  assert.deepEqual(
    check(t, {
      [PREDICATES]: "export const m = f => f.semanticOutcome === 'not_found'\n",
      [ORACLE]: [
        "export const a = f => f.semanticOutcome === 'denied'",
        "export const b = f => f.outcome.kind === 'not_found'",
        "export const c = (o: string) => o === 'not_found'",
        "// f.semanticOutcome === 'not_found'",
        '',
      ].join('\n'),
      'src/server/protocol/codecs/rest.md': "f.semanticOutcome === 'not_found'\n",
    }),
    [],
  )
})

test('the same bare read outside the kernel is flagged too', t => {
  const v = check(t, {
    'src/server/retest-health.ts': "export const a = f => f.semanticOutcome === 'not_found'\n",
  })
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]),
    ['src/server/retest-health.ts:1'],
  )
})

test('the checkout holds the rule', () => {
  const report = runInvariants([invariant], createRepoContext(ROOT))
  assert.deepEqual(report.rules[0]!.violations, [])
})
