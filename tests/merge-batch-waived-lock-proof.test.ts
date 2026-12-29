/**
 * merge-batch clears a waived `main-red.lock` only once main passes what the lock names.
 *
 * Scenario: main is locked red on tests/t.test.ts. An emergency branch that never touches it passes its own gate (tests
 * are selected from the diff) and lands under `--clear-red-lock-if <id>` / `--clear-red-lock`. The lock used to be
 * cleared by that PASS alone, unlocking a main that still fails tests/t.test.ts.
 * Real runMergeBatch over a temp git repo (fake gate and re-run edges), plus the real CLI end to end with the repo's
 * own scoped-runner command line.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test, type TestContext } from 'node:test'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { deferRedLockProof, pendingRedLockProof } from '../scripts/lib/main-red-lock-proof.mts'
import { type RerunReq, writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'

const MERGE_BATCH = join(import.meta.dirname, '..', 'scripts', 'merge-batch.mjs')
const mb = await import(pathToFileURL(MERGE_BATCH).href)
const RED_TEST = 'tests/t.test.ts'
/** A real registry label: it holds a comma, the separator of the lock's `failed_jobs`. */
const COMMA_CHECK = 'static: semantic-regex & wordlist ban (monotonic ratchet, tombstones)'

const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** main holds a broken RED_TEST; `other` never touches it, `fix` repairs it. The scoped runner reads the file. */
function setup(t: TestContext, checks: readonly string[] = [], header = '') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lock-proof-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  for (const d of ['tests', 'scripts']) mkdirSync(join(repo, d), { recursive: true })
  mkdirSync(stateDir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    `if grep -q broken ${RED_TEST}; then echo "TEST_FAIL ${RED_TEST}: 1 of 1 test(s) failed: case"; exit 1; fi\n` +
      `echo "PASS ${RED_TEST}: 1 passed"\n`,
  )
  commit(RED_TEST, `${header}broken\n`)
  for (const [branch, file, body] of [
    ['other', 'other.md', 'unrelated\n'],
    ['fix', RED_TEST, `${header}fixed\n`],
  ] as const) {
    git('checkout', '-q', '-b', branch, 'main')
    commit(file, body)
    git('checkout', '-q', 'main')
  }
  const lockFile = join(stateDir, 'main-red.lock')
  const tests = checks.length ? [] : [RED_TEST]
  const at = '2026-12-26T00:00:00.000Z'
  writeMainRedLock(lockFile, { base: 'main', baseSha: git('rev-parse', 'main'), tests, checks, at })
  return { root, repo, stateDir, lockFile, git, token: readRedLock(lockFile)!.token }
}
type Env = ReturnType<typeof setup>

async function land(e: Env, branch: string, waiver: object, deps: object = {}) {
  const lines: string[] = []
  const realWrite = process.stderr.write
  process.stderr.write = ((s: string) => (lines.push(String(s)), true)) as typeof realWrite
  try {
    const s = await mb.runMergeBatch(
      {
        repo: e.repo,
        branches: [branch],
        base: 'main',
        remoteGate: 'off',
        stateDir: e.stateDir,
        opusReview: false,
        ...waiver,
      },
      {
        gate: async () => ({ ok: true }),
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async (r: RerunReq) =>
          conclusive(
            Object.fromEntries(
              r.files
                .filter(f => e.git('show', `${r.baseSha}:${f}`) === 'broken')
                .map(f => [f, ['case']]),
            ),
          ),
        rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
        ...deps,
      },
    )
    assert.deepEqual(s.merged, [branch], lines.join(''))
    return lines.join('')
  } finally {
    process.stderr.write = realWrite
  }
}

for (const mode of ['--clear-red-lock-if', '--clear-red-lock'] as const) {
  const waiver = (e: Env) =>
    mode === '--clear-red-lock' ? { clearRedLock: true } : { clearRedLockIf: e.token }

  test(`${mode}: an unrelated landing keeps the lock of a main that is still red`, async t => {
    const e = setup(t)
    const log = await land(e, 'other', waiver(e))
    assert.equal(readRedLock(e.lockFile)?.token, e.token)
    assert.match(log, /RED_LOCK_KEPT .*reason=still_red tests=tests\/t\.test\.ts/)
  })

  test(`${mode}: the landing that fixes the red clears the lock`, async t => {
    const e = setup(t)
    assert.match(await land(e, 'fix', waiver(e)), /RED_LOCK_CLEARED /)
    assert.equal(readRedLock(e.lockFile), null)
  })
}

test('no verdict keeps the lock; a fault that passes within the confirm runs does not', async t => {
  const down = setup(t)
  const rerunOnBase = async () => inconclusive('remote', 'no node')
  const log = await land(down, 'fix', { clearRedLockIf: down.token }, { rerunOnBase })
  assert.match(log, /RED_LOCK_KEPT .*reason=unproven .*remote: no node/)
  assert.equal(readRedLock(down.lockFile)?.token, down.token)
  // The landing's proof is owed to the train's next red-lock wake (merge-train-red-fix-forward.mts).
  const owed = pendingRedLockProof(down.lockFile, readRedLock(down.lockFile)!)
  assert.deepEqual([owed?.sha, owed?.attempt], [down.git('rev-parse', 'main'), 1])

  const blip = setup(t)
  let runs = 0
  const once = async () => (runs++ ? conclusive({}) : inconclusive('remote', 'no node'))
  await land(blip, 'fix', { clearRedLockIf: blip.token }, { rerunOnBase: once })
  assert.equal(readRedLock(blip.lockFile), null)
})

test('a kernel suite clears the lock only when it passes every confirm run', async t => {
  for (const second of ['pass', 'red', 'fault'] as const) {
    const e = setup(t, [], '// @kernel\n')
    let runs = 0
    const rerunOnBase = async (r: RerunReq) => {
      runs += 1
      if (runs !== 2 || second === 'pass') return conclusive({})
      if (second === 'fault') return inconclusive('remote', 'no node')
      return conclusive(Object.fromEntries(r.files.map(f => [f, ['case']])))
    }
    const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunOnBase })
    const kept = { pass: null, red: 'still_red', fault: 'unproven' }[second]
    assert.equal(readRedLock(e.lockFile) !== null, kept !== null, log)
    if (kept) assert.match(log, new RegExp(`RED_LOCK_KEPT .*reason=${kept} `))
    assert.equal(runs, second === 'red' ? 2 : 3, second)
  }
})

test('a lock re-stamped during the re-run stays, though its id is unchanged', async t => {
  const e = setup(t)
  const rerunOnBase = async () => {
    const body = 'source=merge_batch_main_red\nfailed_tests=tests/new.test.ts\n'
    assert.equal(stampRedLock(e.lockFile, body, 'refresh-own').outcome, 'rewritten')
    return conclusive({})
  }
  const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunOnBase })
  assert.match(log, /RED_LOCK_KEPT .*reason=lock_changed/)
  assert.match(readRedLock(e.lockFile)!.text, /tests\/new\.test\.ts/)
})

test('a verdict on one landing keeps the proof a later landing recorded meanwhile', async t => {
  const e = setup(t)
  const later = e.git('rev-parse', 'fix')
  const rerunOnBase = async (r: RerunReq) => {
    const io = { lockFile: e.lockFile, say: () => {}, now: () => '2026-12-29T00:00:00.000Z' }
    deferRedLockProof(io, later, cur => cur.token === e.token, 'ci_heal_landed')
    return conclusive(Object.fromEntries(r.files.map(f => [f, ['case']])))
  }
  const log = await land(e, 'other', { clearRedLockIf: e.token }, { rerunOnBase })
  assert.match(log, /RED_LOCK_KEPT .*reason=still_red/)
  assert.equal(pendingRedLockProof(e.lockFile, readRedLock(e.lockFile)!)?.sha, later)
})

test('a check-only lock is proven through its checks, also when a label holds a comma', async t => {
  for (const red of [true, false]) {
    const e = setup(t, ['static: a', COMMA_CHECK])
    const rerunChecksOnBase = async ({ phases }: { phases: readonly string[] }) =>
      conclusive({ failing: new Map(phases.filter(p => p === COMMA_CHECK).map(p => [p, red])) })
    const log = await land(e, 'other', { clearRedLockIf: e.token }, { rerunChecksOnBase })
    assert.equal(readRedLock(e.lockFile) !== null, red, log)
    if (red) assert.ok(log.includes(`reason=still_red checks=${COMMA_CHECK}`), log)
  }
})

test('real CLI: an unrelated landing keeps the lock, then the fix lands and clears it', t => {
  const e = setup(t)
  const pool = join(e.root, 'pool.json')
  writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  const run = (branch: string) =>
    spawnSync(
      process.execPath,
      [
        MERGE_BATCH,
        branch,
        ...['--remote-gate', 'off'],
        ...['--clear-red-lock-if', e.token, '--no-opus-review', '--json'],
      ],
      {
        cwd: e.repo,
        encoding: 'utf8',
        env: {
          ...ENV,
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_MERGE_NO_PUSH: '1',
          KOVO_STATE_DIR: e.stateDir,
          KOVO_GATE_STATE_DIR: e.stateDir,
          KOVO_TMPDIR: join(e.root, 'tmp'),
          KOVO_POOL_CONFIG: pool,
          KOVO_POOL_LEASES_PATH: join(e.root, 'leases.json'),
        },
      },
    )
  const other = run('other')
  assert.equal(other.status, 0, other.stderr)
  assert.match(other.stderr, /RED_LOCK_KEPT .*reason=still_red tests=tests\/t\.test\.ts/)
  assert.equal(readRedLock(e.lockFile)?.token, e.token)
  const fix = run('fix')
  assert.equal(fix.status, 0, fix.stderr)
  assert.match(fix.stderr, /RED_LOCK_CLEARED /)
  assert.equal(readRedLock(e.lockFile), null)
})
