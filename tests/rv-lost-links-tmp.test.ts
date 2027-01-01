/**
 * Review proofs for fe53ec67260f (never lands). Each edits one file of a clone of this very checkout, shows that the
 * named test then fails, and asks the real merge gate plan (`worker-gate.sh --print-plan`) whether that test runs.
 *   D: the test reaches the file only by listing its folder in a helper (the repo rule scan bounds that folder);
 *   P: the file is a program that production code starts through a helper module of the repository.
 * B: the search for the branch that broke a batch, for the same folder link.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  attributeFailingTests,
  closureReach,
  type GitRunner,
} from '../scripts/lib/merge-batch-blame.mts'
import { testReaches } from '../scripts/lib/test-reach-op.mts'
import { gateLaneFixture, type GatePlan } from './helpers/gate-lane-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')

/** `file` edited in a clone of this checkout: `own` fails there, and the gate has to choose it. */
function gateRunsBroken(
  t: TestContext,
  file: string,
  own: string,
  edit: (text: string) => string,
): void {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'rv-pilot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  execFileSync('git', ['clone', '-q', '--shared', ROOT, repo])
  symlinkSync(join(ROOT, 'node_modules'), join(repo, 'node_modules'))
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_SESSION_TESTS: 'off' }
  delete env.NODE_TEST_CONTEXT
  const runOwn = () =>
    spawnSync(process.execPath, ['--test', own], { cwd: repo, env, encoding: 'utf8' })
  const before = runOwn()
  assert.equal(before.status, 0, `precondition: ${own} passes unedited\n${before.stdout}`)

  const text = readFileSync(join(repo, file), 'utf8')
  const edited = edit(text)
  assert.notEqual(edited, text, 'precondition: the edit changes the file')
  writeFileSync(join(repo, file), edited)
  assert.notEqual(runOwn().status, 0, `precondition: ${own} fails with the edit`)

  const base = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim()
  const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
    cwd: repo,
    env: {
      ...env,
      KOVO_GATE_FULL: '0',
      KOVO_GATE_SLICED: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_BASE_REF: base,
      KOVO_MERGE_STREAM_BASE: base,
    },
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout) as GatePlan
  t.diagnostic(`${plan.mode}: ${plan.reason}`)
  assert.ok(
    plan.mode === 'full' || plan.scopedTestFiles.includes(own),
    `${own} fails with this edit and is not chosen (${plan.mode}): ${plan.reason}`,
  )
}

test('D real tree: a case file that a test reads by listing its folder: the test runs', t => {
  gateRunsBroken(
    t,
    'tests/fixtures/c111-open-by-design/cases/billing-delete-invoice.json',
    'tests/tier2-wire-corroboration-gate.test.ts',
    text => text.slice(0, text.length >> 1), // a file cut in half, as a bad merge leaves it
  )
})

test('P1 real tree: the child program of the SQL query, started through a helper: its test runs', t => {
  gateRunsBroken(
    t,
    'src/server/discovery/code-graph/sql-child.ts',
    'tests/query-code-graph-sql-ceiling.test.ts',
    text => text.replace('process.exitCode = main()', 'process.exitCode = main() + 1'),
  )
})

test('P2 real tree: the worker of the script type check, started through a pool: its test runs', t => {
  gateRunsBroken(
    t,
    'src/server/verify/coding-prove/prove-ts-preflight-worker.ts',
    'tests/prove-ts-strip-and-leaf-preflight.test.ts',
    text => `throw new Error('broken worker')\n${text}`,
  )
})

test('B a branch that breaks a listed case file is not cleared of the broken batch', t => {
  const OWN = 'tests/price-cases.test.ts'
  const CASE = 'tests/fixtures/prices/cases/a.json'
  const f = gateLaneFixture(t, {
    [CASE]: '{"ok":true}\n',
    // Another suite names the file, so its readers are not "unknown".
    'tests/price-a.test.ts':
      "import { readFileSync } from 'node:fs'\nimport { join } from 'node:path'\n" +
      "const ROOT = join(import.meta.dirname, '..')\n" +
      `readFileSync(join(ROOT, '${CASE}'), 'utf8')\n`,
    // As tests/fixtures/c111-open-by-design/g4-corpus.mts loads its cases.
    'tests/fixtures/prices/load.mts':
      "import { readdirSync, readFileSync } from 'node:fs'\nimport { join, resolve } from 'node:path'\n" +
      'export const PRICES = resolve(import.meta.dirname)\n' +
      'export function load(root: string = PRICES): { ok: boolean }[] {\n' +
      "  const dir = join(root, 'cases')\n" +
      "  return readdirSync(dir).map(n => JSON.parse(readFileSync(join(dir, n), 'utf8')))\n}\n",
    'src/parse.ts': 'export const parse = 1\n',
    [OWN]:
      "import { load } from './fixtures/prices/load.mts'\nimport { parse } from '../src/parse.ts'\nvoid parse\n" +
      "if (load().some(c => !c.ok)) throw new Error('price case')\n",
  })
  const base = f.git('rev-parse', 'HEAD')
  const edits = {
    guilty: [CASE, '{"ok":false}\n'],
    innocent: ['src/parse.ts', 'export const parse = 2\n'],
    other: ['src/other.ts', 'export const other = 2\n'],
  } as const
  const group = Object.entries(edits).map(([name, [file, text]]) => {
    f.git('checkout', '-q', '-b', name, base)
    f.put(file, text)
    f.git('commit', '-qam', name)
    const r = spawnSync(process.execPath, [join(f.repo, OWN)], { cwd: f.repo, encoding: 'utf8' })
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
    { baseSha: base, group, failing: [OWN], baseRed: [] },
    {
      // As `testReachIn` (merge-batch-flake-attribution.mts).
      reach: changed => ({
        kind: 'reached',
        reaches: testReaches(f.repo, changed).map(closureReach),
      }),
    },
  )
  const names = owned.kind === 'ambiguous' ? null : owned.owners.map(o => o.member.name)
  assert.ok(names === null || names.includes('guilty'), `ejected without guilty: ${names}`)
})
