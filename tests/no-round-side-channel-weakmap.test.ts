/**
 * Shape coverage of `scripts/static-invariants/no-round-side-channel-weakmap.mts` over temp trees: which `WeakMap` keys
 * count as round / exchange identity, which kept shapes do not, and the shrink-only pins.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-round-side-channel-weakmap.mts'

const SCOPE = 'src/server/verify/coding-prove'
const scratch = mkdtempSync(join(tmpdir(), 'kovo-round-weakmap-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
/** Violations of the clean fixture with `files` (scope-relative) laid over it. */
function violations(files: Readonly<Record<string, string>>): readonly string[] {
  const root = join(scratch, `t${(trees += 1)}`)
  const over = Object.fromEntries(Object.entries(files).map(([f, text]) => [`${SCOPE}/${f}`, text]))
  for (const [rel, text] of Object.entries({ ...invariant.fixtures.clean, ...over })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
}

test('every round / exchange identity key is rejected, however it is spelled', () => {
  const flagged = [
    'const M = new WeakMap<RoundState, string>()',
    'const M = new WeakMap<RecordedProveExchange, string>()',
    'const M = new WeakMap<Readonly<RecordedProveExchange>, string>()',
    'const M = new WeakMap<readonly RecordedProveExchange[], string>()',
    'const M = new WeakMap<ReadonlyArray<RecordedProveExchange>, string>()',
    "const M = new WeakMap<Pick<RoundState, 'fork'>, string>()",
    "const M = new WeakMap<RoundState['exchanges'], string>()",
    "const M = new WeakMap<RoundState['exchanges'][number], string>()",
    'const M: WeakMap<RoundState, string> = new WeakMap()',
    'class C { private readonly m = new WeakMap<RoundState, string>() }',
    "import type { RecordedProveExchange as Ex } from './x.ts'\nconst M = new WeakMap<Ex, string>()",
    'type A = B\ntype B = RoundState\nconst M = new WeakMap<A, string>()',
    'interface Sub extends RoundState {}\nconst M = new WeakMap<Sub, string>()',
    'const M = new WeakMap<object, string>()\nconst put = (ex: RecordedProveExchange) => M.set(ex, "x")',
    'const M = new WeakMap()\nfunction get<E extends RecordedProveExchange>(ex: E) { return M.get(ex) }',
    'const M = new WeakMap<object, string>()\nconst get = (all: readonly Ref[]) => M.get(all)',
  ]
  for (const src of flagged) {
    const found = violations({ 'fresh.ts': src })
    assert.equal(found.length, 1, `${src}\n${found.join('\n')}`)
    assert.match(found[0]!, /fresh\.ts:\d+ `\w+` is a WeakMap keyed on a round/)
  }
})

test('membrane, brand, cache and round-member keys are accepted', () => {
  const kept = [
    'const M = new WeakMap<object, URL>()\nconst urlOf = (shim: object) => M.get(shim)',
    'const M = new WeakMap<Readonly<HostExchangeFact>, string>()',
    'const M = new WeakMap<AbortSignal, number>()',
    "const M = new WeakMap<RoundState['deferred'], number>()",
    'const M = new WeakMap<object, string>()\nconst f = (state: RoundState) => M.get(state.signal)',
    'const M = new WeakMap<object, string>()\nconst S = new Map()\nconst f = (state: RoundState) => S.get(state)',
  ]
  for (const src of kept) assert.deepEqual(violations({ 'fresh.ts': src }), [], src)
})

test('a pin covers one declaration and must be dropped once its map is gone', () => {
  const pinned = 'const ROUND_AUTH_JARS = new WeakMap<RoundState, string>()\n'
  assert.deepEqual(violations({ 'prove-auth-jar-transition.ts': pinned }), [])
  const twice = violations({ 'prove-auth-jar-transition.ts': pinned + `{ ${pinned} }` })
  assert.equal(twice.length, 1, twice.join('\n'))
  assert.match(twice[0]!, /prove-auth-jar-transition\.ts:2 /)
  assert.deepEqual(violations({ 'prove-auth-jar-transition.ts': 'export {}\n' }), [
    `stale pin: ${SCOPE}/prove-auth-jar-transition.ts:ROUND_AUTH_JARS is no longer a WeakMap: ` +
      'drop it from RETIRING / ROUND_MEMOS (shrink-only)',
  ])
})
