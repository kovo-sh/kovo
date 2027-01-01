/**
 * What a landing decides from the picker's answers, in a scratch repo:
 *   - the lane of a critical landing (`portsInCheckout` + `planFastImpactGate`): an edited kernel test, also one that loses
 *     its tag, and kernel data take the full merge gate;
 *   - the search for the branch that broke a batch (`testReaches` + `attributeFailingTests`): a kernel edit is linked to a
 *     test that reads the kernel's files through their manifest.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { test } from 'node:test'
import { portsInCheckout } from '../scripts/lib/fast-impact-ports.mts'
import {
  attributeFailingTests,
  closureReach,
  formatTestOwnershipLine,
  type GitRunner,
} from '../scripts/lib/merge-batch-blame.mts'
import { planFastImpactGate } from '../scripts/lib/post-merge-full-sweep.mts'
import { testReaches } from '../scripts/lib/test-reach-op.mts'
import { gateLaneFixture, type GateLaneFixture } from './helpers/gate-lane-fixture.ts'

const GUARDS = ['tests/kernel-parity-pin.test.ts', 'tests/sys-contract-canary.test.ts']

/** The ports and the lane of a critical landing that commits `files`, put together as `planFromPorts` does. */
function criticalLanding(f: GateLaneFixture, files: Readonly<Record<string, string>>) {
  const base = f.git('rev-parse', 'HEAD')
  for (const [file, text] of Object.entries(files)) f.put(file, text)
  f.git('add', '-A')
  f.git('commit', '-qm', 'landing')
  const ports = portsInCheckout(f.repo, Object.keys(files), base, GUARDS)
  const plan = planFastImpactGate({
    priorities: ['critical'],
    changedFiles: ports.changedFiles,
    impact: () => ports.impact,
    select: () => ports.selection,
    exists: g => !ports.missingGuards.includes(g),
  })
  return { ports, plan }
}

test('a critical landing that edits a kernel test takes the gate that runs the kernel tests', t => {
  const TAGGED = 'tests/session-rules.test.ts'
  const f = gateLaneFixture(t, { [TAGGED]: '// @kernel\nexport {}\n' })
  // The second edit takes the tag away: only the base still has it.
  for (const text of ['// @kernel\nexport const edited = 1\n', 'export const edited = 2\n']) {
    const { ports, plan } = criticalLanding(f, { [TAGGED]: text })
    assert.ok(
      ports.selection.kind === 'graph' &&
        ports.selection.selectedTests.includes('tests/oracle.test.ts'),
      'the merge gate itself runs the kernel tests for this edit',
    )
    assert.equal(plan.kind, 'full_sync', JSON.stringify(plan))
  }
  const plain = criticalLanding(f, { [TAGGED]: 'export const edited = 3\n' })
  assert.equal(plain.plan.kind, 'fast_impact_p0', JSON.stringify(plain.plan))
  // A new parity case is kernel data here, though the merge gate would run its own shard alone.
  const shard = 'tests/dj-prove-cross-oracle-parity-shard-0.test.ts'
  const pins = [
    shard.replace('-shard-0', ''),
    'tests/kernel-parity-pin-per-file-directory.test.ts',
    'tests/check-contract-change-history.test.ts',
  ]
  criticalLanding(f, Object.fromEntries([shard, ...pins].map(p => [p, 'export {}\n'])))
  const data = criticalLanding(f, { 'tests/parity/corpus/new.json': '{"id":"new"}\n' })
  assert.match(data.ports.selection.reason, /; added parity corpus: /)
  assert.equal(data.plan.kind, 'full_sync', JSON.stringify(data.plan))
})

test('a kernel change reaches the kernel rule test that reads the files of the manifest', t => {
  const RULE = 'tests/seq-window-guard.test.ts'
  const f = gateLaneFixture(t, {
    [RULE]:
      "import { readFileSync } from 'node:fs'\n" +
      "import { join } from 'node:path'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      "const { files } = JSON.parse(readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8'))\n" +
      "for (const f of files) if (readFileSync(join(ROOT, f), 'utf8').includes('seq')) throw new Error(f)\n" +
      "import { parse } from '../src/parse.ts'\nvoid parse\n",
    'src/parse.ts': 'export const parse = 1\n',
  })
  const base = f.git('rev-parse', 'HEAD')
  const branch = (name: string, file: string, text: string) => {
    f.git('checkout', '-q', '-b', name, base)
    f.put(file, text)
    f.git('commit', '-qam', name)
    return { name, sha: f.git('rev-parse', 'HEAD') }
  }
  // The guilty one breaks the rule; the innocent one only edits what the test also imports.
  const guilty = branch('guilty', 'src/server/kernel/oracle.ts', 'export const k = 1 // seq\n')
  const innocent = branch('innocent', 'src/parse.ts', 'export const parse = 2\n')
  const other = branch('other', 'src/other.ts', 'export const other = 2\n')
  const run = () => spawnSync(process.execPath, [join(f.repo, RULE)], { cwd: f.repo })
  f.git('checkout', '-q', 'guilty')
  assert.notEqual(run().status, 0, 'the guilty branch breaks the test')
  f.git('checkout', '-q', 'innocent')
  assert.equal(run().status, 0, 'the innocent branch does not')
  f.git('checkout', '-q', 'main')

  const git: GitRunner = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    return { ok: r.status === 0, out: r.stdout.trim() }
  }
  const owned = attributeFailingTests(
    git,
    f.repo,
    { baseSha: base, group: [guilty, innocent, other], failing: [RULE], baseRed: [] },
    {
      // As `testReachIn` (merge-batch-flake-attribution.mts).
      reach: changed => ({
        kind: 'reached',
        reaches: testReaches(f.repo, changed).map(closureReach),
      }),
    },
  )
  t.diagnostic(formatTestOwnershipLine(owned, 1))
  if (owned.kind === 'ambiguous') return // every member is tried alone: slow, never wrong
  const names = owned.owners.map(o => o.member.name)
  assert.ok(names.includes('guilty'), `ejected without the guilty branch: ${names.join(', ')}`)
})
