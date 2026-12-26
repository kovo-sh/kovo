/**
 * `dead-witness-fields` static invariant: each of its three bug classes fires on its own planted site of the violating
 * fixture, the clean fixture (consumed witness, closed-union switch, required port) yields nothing. The checkout itself is
 * checked by `node scripts/check-repo-invariants.mts` (its legacy hits are pinned in LEGACY_DEBT).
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
import { invariant } from '../scripts/static-invariants/dead-witness-fields.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-dead-witness-'))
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

test('violating fixture fires each class exactly on its planted site', () => {
  const v = violationsOf(invariant.fixtures.violating)
  assert.ok(!v.some(m => m.startsWith('threw:')), v.join('\n'))
  const one = (prefix: string, needle: string): void =>
    assert.equal(v.filter(m => m.startsWith(prefix) && m.includes(needle)).length, 1, v.join('\n'))
  one('DEAD_WITNESS_FIELD: src/server/verify/grant-witness.ts', "'droppedLeg'")
  one('UNREACHABLE_LITERAL_BRANCH: src/server/verify/verdict.ts', "'skipped'")
  one('OPTIONAL_CONTROL_FIELD: src/server/core/ports/probe-port.ts', 'ProbeDeps.onCounter?')
  one('OPTIONAL_CONTROL_FIELD: src/server/core/ports/probe-port.ts', 'ProbeDeps.cache?')
  one('OPTIONAL_CONTROL_FIELD: src/server/kernel/oracles/anon-replay.ts', 'AnonReplayArm.graph?')
  one('HOLLOW_BRANCH_WRAPPER: src/server/verify/run-manifest.ts', 'runManifestOf()')
  one('HOLLOW_BRANCH_WRAPPER: src/server/verify/probe-tactics.ts', 'probeTacticTableOf()')
  one('BARE_BRANDED_ID: src/server/kernel/fact-graph/ids.ts', 'HopIndex.hopId')
  assert.equal(v.length, 8, v.join('\n'))
})

test('clean fixture (consumed witness, closed-union switch, required port) passes', () => {
  assert.deepEqual(violationsOf(invariant.fixtures.clean), [])
})

test('a shadowed name never inherits another scope literal union (no false positive)', () => {
  const v = violationsOf({
    'src/server/a.ts':
      "type Mode = 'on' | 'off'\nexport const f = (m: Mode) => m === 'on'\n" +
      "export const g = (m: string) => (m as string) === 'auto'\n",
  })
  assert.deepEqual(v, [])
})

const anonReplayArm = (graphField: string, dir = 'src/server/kernel/oracles'): FixtureFiles => ({
  [`${dir}/anon-replay.ts`]:
    "import type { EvidenceFactGraph } from '../fact-graph/types.ts'\n" +
    `export interface AnonReplayArm {\n  ${graphField}\n  readonly label?: string\n}\n`,
})

test('kernel arm: optional sealed EvidenceFactGraph flags, required passes', () => {
  const v = violationsOf(anonReplayArm('readonly graph?: EvidenceFactGraph'))
  assert.equal(v.length, 1, v.join('\n'))
  assert.match(
    v[0]!,
    /^OPTIONAL_CONTROL_FIELD: src\/server\/kernel\/oracles\/anon-replay\.ts:\d+ AnonReplayArm\.graph\?/,
  )
  assert.match(v[0]!, /sealed EvidenceFactGraph/)
  assert.deepEqual(violationsOf(anonReplayArm('readonly graph: EvidenceFactGraph')), [])
})

test('kernel input/context: optional sealed ledger/view/custody flags through Readonly<> and | null', () => {
  const v = violationsOf({
    'src/server/kernel/support/t.ts':
      'export interface ProbeInput {\n  readonly ledger?: Readonly<SealedHostBindingLedger> | null\n}\n' +
      'export type ProbeContext = {\n  readonly view?: ActorView\n  readonly custody?: WireAuthCustodyPlane\n' +
      '  readonly graph?: FactGraph\n}\n',
  })
  assert.equal(v.length, 4, v.join('\n'))
  for (const m of [
    'ProbeInput.ledger?',
    'ProbeContext.view?',
    'ProbeContext.custody?',
    'ProbeContext.graph?',
  ])
    assert.equal(v.filter(x => x.includes(m)).length, 1, v.join('\n'))
})

test('sealed-field scan stays kernel-only and host-name scoped (no false positive)', () => {
  assert.deepEqual(
    violationsOf(anonReplayArm('readonly graph?: EvidenceFactGraph', 'src/server/verify')),
    [],
  )
  assert.deepEqual(
    violationsOf({
      'src/server/kernel/support/t.ts':
        'export interface ProbeRecord {\n  readonly graph?: EvidenceFactGraph\n}\n' +
        'export interface ProbeArm {\n  readonly label?: string\n  readonly overview?: Reviewer\n}\n',
    }),
    [],
  )
})
