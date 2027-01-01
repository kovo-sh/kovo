/**
 * Review proofs for 2198e3579314 (never lands). The merge gate's plan (`worker-gate.sh --print-plan`) must run a changed
 * file's own test, and the search for the branch that broke a batch must not clear the guilty branch.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  attributeFailingTests,
  closureReach,
  type GitRunner,
} from '../scripts/lib/merge-batch-blame.mts'
import { testReaches } from '../scripts/lib/test-reach-op.mts'
import { gateLaneFixture, type GatePlan } from './helpers/gate-lane-fixture.ts'

const runs = (plan: GatePlan, file: string): void =>
  assert.ok(
    plan.mode === 'full' || plan.scopedTestFiles.includes(file),
    `${file} is not chosen (${plan.mode}): ${plan.reason}`,
  )

// As tests/stale-script-sweep.test.ts:24 and tests/coord-backlog-defect.test.ts start their program.
test('1a a program started as join(SCRIPTS, name): its own test runs', async t => {
  const OWN = 'tests/old-sweep.test.ts'
  const f = gateLaneFixture(t, {
    'scripts/old-sweep.mts': 'process.exitCode = 0\n',
    [OWN]:
      "import { spawnSync } from 'node:child_process'\nimport { join, resolve } from 'node:path'\n" +
      "const SCRIPTS = resolve(import.meta.dirname, '../scripts')\n" +
      "const SWEEP = join(SCRIPTS, 'old-sweep.mts')\n" +
      'if (spawnSync(process.execPath, [SWEEP]).status !== 0) throw new Error(SWEEP)\n',
  })
  f.put('scripts/old-sweep.mts', 'process.exitCode = 1\n')
  runs(await f.plan(), OWN)
})

// As tests/kernel-visibility-wire-refusals-structural-fp.test.ts:748 reads its case.
test('1b a fixture read through a template path: its own test runs', async t => {
  const OWN = 'tests/price-case.test.ts'
  const f = gateLaneFixture(t, {
    'tests/fixtures/price-case.json': '{"ok":true}\n',
    [OWN]:
      "import { readFileSync } from 'node:fs'\nconst id = 'price-case'\n" +
      'const c = JSON.parse(readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url), "utf8"))\n' +
      'if (!c.ok) throw new Error(id)\n',
  })
  f.put('tests/fixtures/price-case.json', '{"ok":false}\n')
  runs(await f.plan(), OWN)
})

// As tests/boundary-witness-pre-probe-seq.test.ts:212 reads a parity case; case and signature are edited together.
test('1c an edited parity case with its signature: the test that replays the case runs', async t => {
  const OWN = 'tests/refund-window.test.ts'
  const CASE = 'tests/parity/corpus/refund-window-fp.json'
  const SIG = 'tests/parity/pin-signatures/refund-window-fp.json'
  const f = gateLaneFixture(t, {
    [CASE]: '{"id":"refund-window-fp","confirmed":false}\n',
    [SIG]: '{"sig":1}\n',
    [OWN]:
      "import { readFileSync } from 'node:fs'\nimport { join } from 'node:path'\nconst id = 'refund-window-fp'\n" +
      "const c = JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'))\n" +
      'if (c.confirmed) throw new Error(id)\n',
  })
  f.put(CASE, '{"id":"refund-window-fp","confirmed":true}\n')
  f.put(SIG, '{"sig":2}\n')
  runs(await f.plan(), OWN)
})

// As merge-stream.sh -> lib/merge-stream-sweep.sh -> lib/merge-stream-sweep-mark.mts; tests name merge-stream.sh alone.
test('2 a program run by a shell part that another shell script sources: the test that starts the script runs', async t => {
  const OWN = 'tests/land.test.ts'
  const f = gateLaneFixture(t, {
    'scripts/lib/land-mark.mts': 'process.exitCode = 0\n',
    'scripts/lib/land-part.sh': 'mark() { node "${DIR}/lib/land-mark.mts"; }\n',
    'scripts/land.sh': 'DIR="$(dirname "$0")"\nsource "${DIR}/lib/land-part.sh"\nmark\n',
    [OWN]:
      "import { spawnSync } from 'node:child_process'\nimport { join } from 'node:path'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      "if (spawnSync('bash', [join(ROOT, 'scripts/land.sh')]).status !== 0) throw new Error('land')\n",
  })
  f.put('scripts/lib/land-mark.mts', 'process.exitCode = 1\n')
  runs(await f.plan(), OWN)
})

/** The members the real attribution ejects for `failing` (null: ambiguous, every member is tried alone). */
function blamed(
  f: ReturnType<typeof gateLaneFixture>,
  failing: string,
  edits: Readonly<Record<string, readonly [string, string]>>,
): string[] | null {
  const base = f.git('rev-parse', 'HEAD')
  const group = Object.entries(edits).map(([name, [file, text]]) => {
    f.git('checkout', '-q', '-b', name, base)
    f.put(file, text)
    f.git('commit', '-qam', name)
    const r = spawnSync(process.execPath, [`${f.repo}/${failing}`], { cwd: f.repo })
    assert.equal(r.status !== 0, name === 'guilty', `${name}: exit ${r.status} ${r.stderr}`)
    return { name, sha: f.git('rev-parse', 'HEAD') }
  })
  f.git('checkout', '-q', 'main')
  const git: GitRunner = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    return { ok: r.status === 0, out: r.stdout.trim() }
  }
  const owned = attributeFailingTests(
    git,
    f.repo,
    { baseSha: base, group, failing: [failing], baseRed: [] },
    {
      reach: changed => ({
        kind: 'reached',
        reaches: testReaches(f.repo, changed).map(closureReach),
      }),
    },
  )
  return owned.kind === 'ambiguous' ? null : owned.owners.map(o => o.member.name)
}

// As docker-prod-smoke.sh -> lib/docker-mount-contract-probe.mts -> src/.../mount-manifest.ts.
test('3 a module of a program that only a shell script runs: its branch is not cleared of a broken batch', t => {
  const OWN = 'tests/smoke.test.ts'
  const f = gateLaneFixture(t, {
    'src/mounts.ts': 'export const mounts = 0\n',
    'src/parse.ts': 'export const parse = 1\n',
    'scripts/lib/probe.mts':
      "import { mounts } from '../../src/mounts.ts'\nprocess.exitCode = mounts\n",
    'scripts/smoke.sh': 'node "$(dirname "$0")/lib/probe.mts"\n',
    [OWN]:
      "import { spawnSync } from 'node:child_process'\nimport { join } from 'node:path'\n" +
      "import { parse } from '../src/parse.ts'\nvoid parse\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      "if (spawnSync('bash', [join(ROOT, 'scripts/smoke.sh')]).status !== 0) throw new Error('smoke')\n",
  })
  const names = blamed(f, OWN, {
    guilty: ['src/mounts.ts', 'export const mounts = 1\n'],
    innocent: ['src/parse.ts', 'export const parse = 2\n'],
    other: ['src/other.ts', 'export const other = 2\n'],
  })
  assert.ok(names === null || names.includes('guilty'), `ejected without guilty: ${names}`)
})

test('4 a program among the documents: its own test runs', async t => {
  const OWN = 'tests/replay-doc.test.ts'
  const f = gateLaneFixture(t, {
    'docs/replay/run.mjs': 'export const ok = true\n',
    [OWN]: "import { ok } from '../docs/replay/run.mjs'\nif (!ok) throw new Error('doc')\n",
  })
  f.put('docs/replay/run.mjs', 'export const ok = false\n')
  runs(await f.plan(), OWN)
})

// The same two misses for real files of this repository, in a clone of the checkout the proof runs from.
for (const [file, own] of [
  ['scripts/stale-script-sweep.mts', 'tests/stale-script-sweep.test.ts'],
  ['scripts/lib/merge-stream-sweep-mark.mts', 'tests/r3-01-main-guard.test.ts'],
] as const)
  test(`5 real tree: an edit to ${file} runs ${own}`, t => {
    const root = resolve(import.meta.dirname, '..')
    const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
    mkdirSync(scratch, { recursive: true })
    const dir = mkdtempSync(join(scratch, 'rv-pilot-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const repo = join(dir, 'repo')
    execFileSync('git', ['clone', '-q', '--shared', root, repo])
    symlinkSync(join(root, 'node_modules'), join(repo, 'node_modules'))
    const base = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim()
    appendFileSync(join(repo, file), '\nprocess.exitCode = 1\n')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_GATE_FULL: '0',
      KOVO_GATE_SLICED: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_BASE_REF: base,
      KOVO_MERGE_STREAM_BASE: base,
    }
    delete env.NODE_TEST_CONTEXT
    const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
      cwd: repo,
      env,
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    assert.equal(r.status, 0, r.stderr)
    runs(JSON.parse(r.stdout) as GatePlan, own)
  })
