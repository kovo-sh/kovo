/**
 * `scripts/mutate-fp-guards.mts` end to end (real process, synthetic fixture repo in a scratch dir): an inverted guard
 * the suite pins is reported `killed`, an untested guard branch `survived` (exit 1), a module no test imports
 * `uncovered`, a red baseline fails closed (exit 2), the fixture working tree is never mutated in place, and a SIGTERM
 * mid-suite kills the detached `node --test` process group before the scratch copy is removed.
 */
import { after, before, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'mutate-fp-guards.mts',
)

const GUARD = `export function sameTenant(owner: string, caller: string): boolean {
  return owner === caller
}

export function untestedAbstain(score: number | null): string {
  if (score === null) return 'abstain'
  return 'judged'
}
`
const ORPHAN = `export const orphanGuard = (x: unknown): boolean => x !== undefined\n`
const GUARD_TEST = `import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sameTenant } from '../src/guard.ts'

test('a cross-tenant pair is never the same tenant', () => {
  assert.equal(sameTenant('tenant-a', 'tenant-b'), false)
  assert.equal(sameTenant('tenant-a', 'tenant-a'), true)
})
`
const RED_TEST = `import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sameTenant } from '../src/guard.ts'

test('red on the unmutated tree', () => assert.equal(sameTenant('a', 'a'), false))
`

/** A suite that records its pid and never settles: the baseline run has no timeout, so only a signal stops it. */
const HANG_TEST = `import { test } from 'node:test'
import { writeFileSync } from 'node:fs'
import { sameTenant } from '../src/guard.ts'

test('hangs', () => {
  sameTenant('a', 'b')
  writeFileSync(process.env.KOVO_TEST_HANG_PID_FILE, String(process.pid))
  return new Promise(() => setInterval(() => undefined, 1000))
})
`

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}

interface Report {
  summary: {
    generated: number
    selected: number
    killed: number
    survived: number
    uncovered: number
  }
  mutants: {
    id: string
    file: string
    operator: string
    tests: string[]
    outcome: { kind: string }
  }[]
}

let base = ''
let repo = ''

before(() => {
  base = mkdtempSync(join(tmpdir(), 'fp-guard-mutation-test-'))
  repo = join(base, 'repo')
  for (const d of ['src', 'tests', 'extra']) mkdirSync(join(repo, d), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{ "type": "module" }\n')
  writeFileSync(join(repo, 'src', 'guard.ts'), GUARD)
  writeFileSync(join(repo, 'src', 'orphan.ts'), ORPHAN)
  writeFileSync(join(repo, 'tests', 'guard.test.ts'), GUARD_TEST)
  writeFileSync(join(repo, 'extra', 'red.test.ts'), RED_TEST)
  writeFileSync(join(repo, 'extra', 'hang.test.ts'), HANG_TEST)
  execFileSync('git', ['init', '--quiet', repo])
})

after(() => rmSync(base, { recursive: true, force: true }))

/** Spawns the real script against the fixture; each run gets its own scratch dir (`scratch`) so cases run concurrently. */
interface Run {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
  readonly scratch: string
}

/** Spawns the real script against the fixture; each run gets its own scratch dir (`scratch`) so cases run concurrently. */
async function run(t: TestContext, ...args: string[]): Promise<Run> {
  const scratch = mkdtempSync(join(base, 'scratch-'))
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_TMPDIR: scratch }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_FAST_TEST_JOBS
  const r = await spawnAsync(t, process.execPath, [SCRIPT, '--root', repo, ...args], {
    cwd: base,
    env,
    signal: t.signal,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, scratch }
}

describe('mutate-fp-guards (real process)', { concurrency: true }, () => {
  it('kills the pinned guard mutant, reports the untested branch as a survivor and the orphan as uncovered', async t => {
    const r = await run(t, '--target', 'src/guard.ts', '--target', 'src/orphan.ts', '--json')
    assert.equal(r.status, 1, r.stderr)
    const report = JSON.parse(r.stdout) as Report
    const byId = new Map(report.mutants.map(m => [m.id, m]))
    const pinned = byId.get('src/guard.ts:2:16:equality-invert')
    assert.equal(pinned?.outcome.kind, 'killed', r.stdout)
    assert.deepEqual(
      pinned?.tests,
      ['tests/guard.test.ts'],
      'the suite is mapped from the import graph',
    )
    for (const id of [
      'src/guard.ts:6:7:if-negate',
      'src/guard.ts:6:13:equality-invert',
      'src/guard.ts:6:23:drop-guard-return',
    ])
      assert.equal(byId.get(id)?.outcome.kind, 'survived', id)
    assert.equal(byId.get('src/orphan.ts:1:55:equality-invert')?.outcome.kind, 'uncovered')
    assert.deepEqual(
      { ...report.summary },
      { generated: 5, selected: 5, killed: 1, timedOut: 0, survived: 3, uncovered: 1 },
    )
    assert.equal(
      readFileSync(join(repo, 'src', 'guard.ts'), 'utf8'),
      GUARD,
      'working tree never mutated',
    )
    assert.deepEqual(readdirSync(r.scratch), [], 'the isolated copy is removed')
  })

  it('exits 0 when every selected mutant is killed (--limit, explicit --test)', async t => {
    const r = await run(
      t,
      '--target',
      'src/guard.ts',
      '--test',
      'tests/guard.test.ts',
      '--limit',
      '1',
    )
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /KILLED\s+src\/guard\.ts:2:16:equality-invert/)
    assert.match(r.stdout, /--limit 1: running 1 of 4 generated mutants/)
    assert.match(r.stdout, /1 run, 1 killed, 0 timed out, 0 survived, 0 uncovered/)
  })

  it('fails closed on a red baseline suite', async t => {
    const r = await run(t, '--target', 'src/guard.ts', '--test', 'extra/red.test.ts')
    assert.equal(r.status, 2)
    assert.match(r.stderr, /baseline red for src\/guard\.ts/)
    assert.deepEqual(readdirSync(r.scratch), [])
  })

  it('SIGTERM mid-suite kills the detached node --test group and removes the scratch copy', async t => {
    const scratch = mkdtempSync(join(base, 'scratch-'))
    const pidFile = join(base, `hang-${process.pid}.pid`)
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_TMPDIR: scratch,
      KOVO_TEST_HANG_PID_FILE: pidFile,
    }
    delete env.NODE_TEST_CONTEXT
    delete env.KOVO_FAST_TEST_JOBS
    const args = [
      SCRIPT,
      '--root',
      repo,
      '--target',
      'src/guard.ts',
      '--test',
      'extra/hang.test.ts',
    ]
    // Only the runner's own pid is signaled below: its detached suite group must be killed by the runner itself.
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: base,
      env,
      stdio: 'ignore',
    })
    const exited = new Promise<number | null>(done => child.on('close', code => done(code)))
    while (!existsSync(pidFile) || readFileSync(pidFile, 'utf8') === '')
      await new Promise(r => setTimeout(r, 20))
    const suitePid = Number(readFileSync(pidFile, 'utf8'))
    assert.ok(alive(suitePid), 'the hung suite is running')
    child.kill('SIGTERM')
    assert.equal(await exited, 143)
    // SIGKILL delivery to the group is asynchronous: the reaped test process disappears within a few ticks.
    while (alive(suitePid)) await new Promise(r => setTimeout(r, 20))
    assert.deepEqual(readdirSync(scratch), [], 'the isolated copy is removed')
  })

  it('lists mutants without running anything on --dry-run', async t => {
    const r = await run(t, '--target', 'src/guard.ts', '--test', 'tests/guard.test.ts', '--dry-run')
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /src\/guard\.ts:6:23:drop-guard-return {2}return 'abstain' -> \{\}/)
    assert.match(r.stdout, /src\/guard\.ts:6:7:if-negate {2}score === null -> !\(score === null\)/)
  })
})
