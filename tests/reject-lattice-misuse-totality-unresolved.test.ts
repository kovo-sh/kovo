/**
 * `reject-lattice-misuse-totality` static invariant (QA bc0a9429d): an unresolvable identifier handed to a typed
 * subclass's `super(..)` or used as a forwarder's default value is reported, never silently dropped (the guard used to
 * ignore `resolve()` returning false at those two producer sites, so the totality check passed blind).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import {
  createRepoContext,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/reject-lattice-misuse-totality.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-misuse-totality-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let n = 0
function violationsOf(files: FixtureFiles): readonly string[] {
  const root = join(scratch, `t${(n += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
}

const SDK = 'src/server/verify/coding-prove/prove-sdk.ts'
const clean = invariant.fixtures.clean
const withExtra = (extra: string): FixtureFiles => ({ ...clean, [SDK]: `${clean[SDK]}${extra}` })
const unresolved = (v: readonly string[]): readonly string[] =>
  v.filter(m => m.startsWith('unresolvable misuse reason-code argument:'))

test('clean fixture holds; violating fixture fires', () => {
  assert.deepEqual(violationsOf(clean), [])
  const v = violationsOf(invariant.fixtures.violating)
  assert.ok(!v.some(m => m.startsWith('threw:')), v.join('\n'))
  assert.equal(unresolved(v).length, 1, v.join('\n'))
})

test('a subclass super(..) with an unresolvable identifier code is reported', () => {
  const v = violationsOf(
    withExtra(
      'class Typed extends ProveSandboxApiMisuseError { constructor() { super("m", 1, MYSTERY) } }\n',
    ),
  )
  assert.deepEqual(unresolved(v), [`unresolvable misuse reason-code argument: ${SDK}:14 MYSTERY`])
})

test('a forwarder whose default value is an unresolvable identifier is reported', () => {
  const v = violationsOf(
    withExtra(
      "function fwd(msg: string, code = MYSTERY) { return new ProveSandboxApiMisuseError(msg, 1, code) }\nfwd('x', 'code_1')\n",
    ),
  )
  assert.deepEqual(unresolved(v), [`unresolvable misuse reason-code argument: ${SDK}:14 MYSTERY`])
})

test('resolvable subclass and forwarder-default codes are counted, not reported', () => {
  const v = violationsOf(
    withExtra(
      "const KNOWN = 'code_2'\nclass Typed extends ProveSandboxApiMisuseError { constructor() { super('m', 1, KNOWN) } }\nfunction fwd(msg: string, code = KNOWN) { return new ProveSandboxApiMisuseError(msg, 1, code) }\nfwd('x')\n",
    ),
  )
  assert.deepEqual(v, [])
})
