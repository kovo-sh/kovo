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
import { lastRedLockProof, redLockProofDue } from '../scripts/lib/main-red-lock-proof.mts'
import { type RerunReq, writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { redMainHold } from '../scripts/lib/kovo-dispatch-red-main.mts'
import {
  describeRedLock,
  namedReds,
  parseRedLock,
  redCheckLabels,
} from '../scripts/lib/merge-train-red-lock.mts'
import { stampSweptRedLock } from '../scripts/lib/post-merge-full-sweep-red-lock.mts'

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
  // The train's red-lock wake runs it again after the backoff (merge-train-red-revert-landing.mts `proveOwedRedLock`).
  const owed = lastRedLockProof(down.lockFile, readRedLock(down.lockFile)!)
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

test('a verdict settles only the head it ran on: main moved, so the lock owes its proof again', async t => {
  const e = setup(t)
  const log = await land(
    e,
    'other',
    { clearRedLockIf: e.token },
    { rerunOnBase: redOn(e, ['h1', 'h2']) },
  )
  assert.match(log, /RED_LOCK_KEPT .*reason=still_red/)
  const [lock, landed] = [readRedLock(e.lockFile)!, e.git('rev-parse', 'main')]
  const due = (head: string, stamp: 'stands' | 'judged' = 'judged') =>
    redLockProofDue(e.lockFile, lock, head, '2099-01-01T00:00:00.000Z', stamp)
  assert.equal(due(landed), false, 'red there on two hosts: settled')
  assert.equal(due(e.git('rev-parse', 'fix')), true)

  // A lock with no proof: its stamp is the verdict on its own sha, until the red-revert lane judged it.
  const fresh = { ...lock, text: `${lock.text}#\n` }
  assert.equal(due(lock.sha, 'judged'), true)
  assert.equal(redLockProofDue(e.lockFile, fresh, lock.sha, '', 'stands'), false)
  assert.equal(redLockProofDue(e.lockFile, fresh, lock.sha, '', 'judged'), true)
  assert.equal(redLockProofDue(e.lockFile, fresh, landed, '', 'stands'), true)
})

test('a record written before proofs were derived still parses: owed on its landing once its backoff passed', t => {
  const e = setup(t)
  const lock = readRedLock(e.lockFile)!
  const sha = e.git('rev-parse', 'main')
  const old = {
    ...{ schema: 'kovo.merge-train.red-lock-proof/v1', ino: lock.ino, text: lock.text },
    ...{ sha, attempt: 2, retryAt: '2026-12-29T00:02:00.000Z' },
  }
  const file = join(e.stateDir, 'main-red-proof.json')
  writeFileSync(file, JSON.stringify(old))
  const due = (now: string) => redLockProofDue(e.lockFile, lock, sha, now, 'judged')
  assert.deepEqual(
    [due('2026-12-29T00:01:00.000Z'), due('2026-12-29T00:03:00.000Z')],
    [false, true],
  )
  writeFileSync(file, '{ torn')
  assert.equal(due('2026-12-29T00:01:00.000Z'), true, 'an unreadable record never settles the lock')
})

/** Re-runs of e's RED_TEST, each reporting its host: the first host for the confirm runs, the second for the re-check. */
const redOn =
  (e: Env, failing: readonly string[], hosts = ['h1', 'h2'], cases = ['case', 'case']) =>
  async (r: RerunReq) => {
    const i = r.scope.kind === 'any' ? 0 : 1
    const host = hosts[i]
    if (!host) return inconclusive('remote', 'no second node')
    r.ranOn(host)
    return conclusive(
      failing.includes(host) ? Object.fromEntries(r.files.map(f => [f, [cases[i]!]])) : {},
    )
  }

test('a test failing on one host only: a clean second host clears the lock', async t => {
  const e = setup(t)
  const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunOnBase: redOn(e, ['h1']) })
  assert.equal(readRedLock(e.lockFile), null, log)
})

test('no second host, or another failing case there: the lock stays; only the unconfirmed red is proven again', async t => {
  for (const [hosts, again] of [
    [['h1'], true],
    [['h1', 'h2'], false],
  ] as const) {
    const e = setup(t)
    const rerunOnBase = redOn(e, ['h1', 'h2'], [...hosts], ['case x', 'case y'])
    const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunOnBase })
    assert.match(log, /RED_LOCK_KEPT .*reason=still_red tests=tests\/t\.test\.ts/)
    const owed = lastRedLockProof(e.lockFile, readRedLock(e.lockFile)!)
    assert.equal(owed?.retryAt !== null, again, JSON.stringify(owed))
  }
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

/** One emergency run whose gate fails naming `gateFails`, as main does: MAIN_RED re-stamps the waived lock. */
async function gateRed(e: Env, branch: string, gateFails: string) {
  const logPath = join(e.stateDir, 'gate.log')
  writeFileSync(logPath, `TEST_FAIL ${gateFails}: 1 of 1 test(s) failed: case\n`)
  const s = await mb.runMergeBatch(
    {
      ...{ repo: e.repo, branches: [branch], base: 'main', remoteGate: 'off' },
      ...{ stateDir: e.stateDir, opusReview: false, clearRedLockIf: e.token },
    },
    {
      gate: async () => ({ ok: false, logPath }),
      kernelReview: () => ({ ok: true }),
      landingChecks: async () => ({ ok: true, reason: '' }),
      skipSync: true,
      rerunOnBase: redOn(e, ['h1', 'h2']),
      rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
    },
  )
  assert.equal(s.results[0]?.status, 'MAIN_RED')
}

test('a re-stamp by the gate that hit one red keeps the other: a landing that repairs only one keeps the lock', async t => {
  const e = setup(t)
  const B = 'tests/b.test.ts'
  const at = '2026-12-27T00:00:00.000Z'
  writeMainRedLock(e.lockFile, {
    ...{ base: 'main', baseSha: e.git('rev-parse', 'main'), tests: [B], checks: [], at },
  })
  await gateRed(e, 'other', RED_TEST)
  const lock = readRedLock(e.lockFile)!
  assert.equal(lock.token, e.token, 'the same lock, so the waiver still holds')
  assert.match(lock.text, /^failed_tests=tests\/t\.test\.ts\nheld_tests=tests\/b\.test\.ts$/m)

  const bRed = async (r: RerunReq) =>
    conclusive(Object.fromEntries(r.files.filter(f => f === B).map(f => [f, ['case']])))
  const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunOnBase: bRed })
  assert.match(log, /RED_LOCK_KEPT .*reason=still_red tests=tests\/b\.test\.ts/)
  assert.equal(readRedLock(e.lockFile)?.token, e.token, `main unlocked while ${B} is still red`)
  // Clean twin: once both pass, the same lock clears.
  await land(e, 'other', { clearRedLockIf: e.token }, { rerunOnBase: async () => conclusive({}) })
  assert.equal(readRedLock(e.lockFile), null)
})

test('a full-sweep re-stamp naming tests only keeps the red checks, each still re-runnable by its label', async t => {
  const e = setup(t, [COMMA_CHECK])
  const head = e.git('rev-parse', 'main')
  const sweep = (checks: readonly string[]) =>
    stampSweptRedLock({
      ...{ lockFile: e.lockFile, base: 'main', sha: head, tests: [RED_TEST], checks },
      ...{ heads: () => [head], say: () => {} },
    })
  assert.equal(sweep([]).kind, 'locked')
  sweep(['static: a'])
  sweep(['static: a']) // seen twice, still not held
  const { text } = readRedLock(e.lockFile)!
  assert.ok(
    text.includes('\nfailed_jobs=static: a\n') && text.includes(`\nheld_jobs=${COMMA_CHECK}\n`),
  )
  const rerunChecksOnBase = async ({ phases }: { phases: readonly string[] }) =>
    conclusive({ failing: new Map(phases.filter(p => p === COMMA_CHECK).map(p => [p, true])) })
  const log = await land(e, 'fix', { clearRedLockIf: e.token }, { rerunChecksOnBase })
  assert.ok(log.includes(`reason=still_red checks=${COMMA_CHECK}`), log)
  assert.ok(readRedLock(e.lockFile), 'main unlocked while a check it named is still red')
})

test('every reader picks red or held on purpose; a lock without the split names reds only', t => {
  const e = setup(t)
  const [A, B, C] = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts']
  const stamp = (tests: readonly string[], checks: readonly string[]) =>
    writeMainRedLock(e.lockFile, {
      ...{ base: 'main', baseSha: e.git('rev-parse', 'fix'), at: '2026-12-29T00:00:00.000Z' },
      ...{ tests, checks },
    })
  rmSync(e.lockFile)
  stamp([A, B], [COMMA_CHECK, 'static: a'])
  const before = readRedLock(e.lockFile)!.text
  assert.doesNotMatch(before, /held_/, 'a first stamp holds nothing')
  const old = parseRedLock(before)
  assert.deepEqual([old.failedTests, old.heldTests, old.heldJobs], [[A, B], [], []])

  stamp([B], ['static: a'])
  const { text } = readRedLock(e.lockFile)!
  const l = parseRedLock(text)
  assert.deepEqual([l.failedTests, l.heldTests, l.failedJobs], [[B], [A], ['static: a']])
  assert.ok(!l.heldJobs.includes('static: a'), 'a check seen red is not also shown as held')
  assert.deepEqual(namedReds(l).tests, [B, A])
  for (const c of [COMMA_CHECK, 'static: a']) assert.ok(redCheckLabels(text).includes(c), c) // the proof: both
  const line = describeRedLock(e.lockFile) // status, waiver refusals, queue waits: both, told apart
  assert.match(
    line,
    /; failed_tests=tests\/b\.test\.ts; held_jobs=.*; held_tests=tests\/a\.test\.ts$/,
  )
  const hold = (file: string) =>
    redMainHold(
      { preEnqueueReason: 'fast-test', preEnqueueFailedFiles: [file] },
      {
        ...{ stream: 's', lockFile: e.lockFile, branchFiles: () => null, say: () => {} },
        mainAlone: () => assert.fail('the lock decides'),
      },
    )
  assert.deepEqual(
    [A, B, C].map(hold),
    ['lock', 'lock', false],
    'a bounce on a held test waits for main',
  )

  stamp([A, B], [COMMA_CHECK, 'static: a'])
  assert.equal(readRedLock(e.lockFile)!.text, before, 'all red again: nothing is only held')
})

test('a proof re-stamps the lock only once a stamped test passed; an undecided test is never called red', async t => {
  for (const stamped of ['passes', 'undecided'] as const) {
    const e = setup(t, [], '// @kernel\n') // RED_TEST is kernel: red on any failure, which ends the runs
    const B = 'tests/b.test.ts'
    const base = { base: 'main', baseSha: e.git('rev-parse', 'main'), checks: [] }
    writeMainRedLock(e.lockFile, { ...base, tests: [B], at: '2026-12-29T00:00:00.000Z' })
    const rerunOnBase = async (r: RerunReq) =>
      conclusive(
        Object.fromEntries(
          r.files.filter(f => f === RED_TEST || stamped === 'undecided').map(f => [f, ['case']]),
        ),
      )
    const log = await land(e, 'other', { clearRedLockIf: e.token }, { rerunOnBase })
    const lock = parseRedLock(readRedLock(e.lockFile)!.text)
    const landed = e.git('rev-parse', 'main')
    assert.deepEqual(
      [lock.sha, lock.failedTests, lock.heldTests],
      stamped === 'passes' ? [landed, [RED_TEST], [B]] : [base.baseSha, [B], [RED_TEST]],
      log,
    )
    assert.equal(
      lock.locked_at,
      '2026-12-29T00:00:00.000Z',
      'how long main is locked stays readable',
    )
    const proof = lastRedLockProof(e.lockFile, readRedLock(e.lockFile)!)
    assert.deepEqual(
      [proof?.sha, proof?.retryAt],
      [landed, null],
      'settled on this head either way',
    )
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
