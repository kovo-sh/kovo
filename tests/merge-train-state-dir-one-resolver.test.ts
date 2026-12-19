/**
 * MERGE-TRAIN-STATE-DIR-ONE-RESOLVER: every writer and reader of merge-train state resolves its dir through ONE
 * resolver (scripts/lib/kovo-state-dir.mts), whichever of `KOVO_GATE_STATE_DIR` / `KOVO_STATE_DIR` is set: the flaky
 * ledger (`flaky-tests.jsonl`) lives in the `gate` dir (`KOVO_GATE_STATE_DIR || ~/.config/kovo`, never
 * `KOVO_STATE_DIR`, the main-red.lock rule); the landing bus and the run-fast-tests flake ledger in the queue dir
 * (`resolveMergeTrainQueueDir`: `KOVO_STATE_DIR`, else the gate dir).
 *
 * Per env case (only the gate override, only the state root, both set to different dirs), in a temp root whose HOME is
 * a fake host:
 *   - the run-fast-tests flake-ledger writer (`flakeLedgerPath` + `appendFlakeLedger`) records FLAKY_PASS rows for
 *     one file on two base SHAs;
 *   - the real merge-batch CLI lands a branch: its flake sweep must report the recurring file (`FLAKY_RECURRING`),
 *     i.e. it read the rows run-fast-tests wrote;
 *   - the real landing-bus reader (`main-landing-bus.mts tail`, the default log path coord-postland-hook,
 *     sync-fleet-velocity and perf-telemetry-digest read) must list the landing merge-batch announced.
 * Each file lands only in its resolved dir: the fake host's `~/.config/kovo` holds gate files only when the gate
 * override is unset, and never a queue-dir file when a state env is set.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const flakeWriter = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'run-fast-tests.mjs')).href
)) as {
  flakeLedgerPath(env: NodeJS.ProcessEnv): string
  flakeLedgerEntries(
    flaky: { file: string; reason: string; first: { host: object } }[],
    o: { sha: string },
  ): unknown[]
  appendFlakeLedger(
    entries: unknown[],
    o: { sink: { kind: 'file'; path: string } },
  ): { written: number; error: string | null }
}

const GIT_ENV = {
  GIT_AUTHOR_NAME: 'resolver-test',
  GIT_AUTHOR_EMAIL: 'resolver@test.local',
  GIT_COMMITTER_NAME: 'resolver-test',
  GIT_COMMITTER_EMAIL: 'resolver@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const FLAKY_FILE = 'tests/one-resolver-fixture.test.ts'

type Dirs = { gate: string; state: string; host: string }
type Case = {
  name: string
  env: (d: Dirs) => Record<string, string>
  /** Where the resolver puts the gate files (flaky ledger) and the queue files (landing bus, flake ledger). */
  expect: (d: Dirs) => { gate: string; queue: string }
}
const CASES: Case[] = [
  {
    name: 'only KOVO_GATE_STATE_DIR',
    env: d => ({ KOVO_GATE_STATE_DIR: d.gate }),
    expect: d => ({ gate: d.gate, queue: d.gate }),
  },
  {
    name: 'only KOVO_STATE_DIR',
    env: d => ({ KOVO_STATE_DIR: d.state }),
    expect: d => ({ gate: d.host, queue: d.state }),
  },
  {
    name: 'both set to different dirs',
    env: d => ({ KOVO_GATE_STATE_DIR: d.gate, KOVO_STATE_DIR: d.state }),
    expect: d => ({ gate: d.gate, queue: d.state }),
  },
]

function fixtureRepo(repo: string): (...args: string[]) => string {
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, ...GIT_ENV },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const manifest = readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8')
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/b1')
  writeFileSync(join(repo, 'b1.txt'), '1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work on b1')
  git('checkout', '-q', 'main')
  return git
}

async function runCase(t: TestContext, c: Case): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-one-resolver-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, gate, state, home, scratch] = ['repo', 'gate', 'state', 'home', 'tmp'].map(d =>
    join(root, d),
  ) as [string, string, string, string, string]
  const hostState = join(home, '.config', 'kovo')
  for (const d of [gate, state, hostState, scratch]) seedThisHostTrainRecord(d)
  const git = fixtureRepo(repo)

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...GIT_ENV,
    HOME: home,
    KOVO_TMPDIR: scratch,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_BATCH_GATE_CMD: 'test -f b1.txt',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_POOL_OFF: '1',
    KOVO_FLAKY_AUTODISPATCH: '0',
  }
  delete env.KOVO_GATE_STATE_DIR
  delete env.KOVO_STATE_DIR
  delete env.KOVO_FLAKE_LEDGER
  const dirs: Dirs = { gate, state, host: hostState }
  Object.assign(env, c.env(dirs))
  const want = c.expect(dirs)

  // run-fast-tests' FLAKY_PASS writer: one file passing on isolated retry on two distinct base SHAs.
  const ledger = flakeWriter.flakeLedgerPath(env)
  assert.equal(
    ledger,
    join(want.queue, 'flake-ledger.jsonl'),
    `${c.name}: the flake ledger is queue-dir state`,
  )
  for (const sha of ['a'.repeat(40), 'b'.repeat(40)]) {
    const rows = flakeWriter.flakeLedgerEntries(
      [
        {
          file: FLAKY_FILE,
          reason: 'timed out after 30000ms',
          first: {
            host: { name: 'h1', cores: 8, load1: 7.5, slotWaitMs: 0, slotsHeld: 6, slotsTotal: 6 },
          },
        },
      ],
      { sha },
    )
    assert.deepEqual(
      flakeWriter.appendFlakeLedger(rows, { sink: { kind: 'file', path: ledger } }),
      {
        path: ledger,
        written: 1,
        error: null,
      },
    )
  }

  const merged = await spawnAsync(
    t,
    process.execPath,
    [join(ROOT, 'scripts', 'merge-batch.mjs'), 'agents/b1', '--remote-gate', 'off', '--json'],
    { cwd: repo, env, signal: t.signal },
  )
  assert.equal(merged.status, 0, merged.stderr)
  const tip = git('rev-parse', 'main')
  assert.ok(existsSync(join(repo, 'b1.txt')), 'agents/b1 landed on main')
  assert.match(
    merged.stderr,
    new RegExp(`FLAKY_RECURRING test=${FLAKY_FILE.replace(/\./g, '\\.')} `),
    `${c.name}: the merge-batch flake sweep must read the run-fast-tests flake rows (${ledger})`,
  )

  const tail = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'main-landing-bus.mts'), 'tail', '--json'],
    {
      cwd: repo,
      env,
      encoding: 'utf8',
    },
  )
  assert.equal(tail.status, 0, tail.stderr)
  assert.ok(
    tail.stdout.includes(tip) && tail.stdout.includes('agents/b1'),
    `${c.name}: the landing-bus reader must see merge-batch's landing row ${tip}:\n${tail.stdout}`,
  )
  const homes = {
    'main-landings.jsonl': want.queue,
    'flake-ledger.jsonl': want.queue,
    'flaky-tests.jsonl': want.gate,
  }
  for (const [file, home] of Object.entries(homes))
    for (const dir of [gate, state, hostState])
      assert.equal(
        existsSync(join(dir, file)),
        dir === home,
        `${c.name}: ${file} must live only in ${home} (checked ${dir})`,
      )
}

describe(
  'merge-train state: one resolver for landing bus + flake ledger writers and readers',
  { concurrency: true },
  () => {
    for (const c of CASES) test(c.name, t => runCase(t, c))
  },
)
