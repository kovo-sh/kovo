/**
 * A P0 fix-forward (`fix-p0-<id>`) never lands after its P0 is closed (or deferred) elsewhere
 * (scripts/lib/post-merge-p0-superseded.mts):
 *   - kovo-dispatch: the one landing gate (`landWithLeaseGate`, first enqueue + every auto-repair remerge) settles a
 *     closed P0's row SUPERSEDED (exit 0, `land` never runs); an open P0 lands unchanged;
 *   - merge train: a queued fix-p0 ticket whose P0 closed after enqueue is dropped SUPERSEDED, never claimed;
 *     an open P0's ticket is claimed; the dispatcher's wait settles a superseded ticket as a clean exit 0;
 *   - real processes: `merge-train-queue.mjs consume` drops the ticket, `merge-queue-daemon --status` reports it.
 * Hermetic: temp state dirs / queue files / git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as sup from '../scripts/lib/post-merge-p0-superseded.mts'
import { waitForTicket } from '../scripts/lib/merge-train-dag-wait.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const { landWithLeaseGate } = (await import(
  join(ROOT, 'scripts', 'lib', 'kovo-dispatch-dag-lease.mjs')
)) as {
  landWithLeaseGate(
    row: Record<string, unknown>,
    planJob: Record<string, unknown>,
    plan: Record<string, unknown>,
    gate: Record<string, unknown>,
    land: () => Promise<Record<string, unknown>>,
  ): Promise<Record<string, unknown>>
}
type Entry = { branch: string; state: string; status: string | null; reason: string }
const queueLib = (await import(QUEUE_CLI)) as {
  enqueueBranch(t: Record<string, unknown>, o: { file: string }): Entry
  dequeueReadyBatch(o: Record<string, unknown>): Entry[]
  readQueue(file: string): { entries: Entry[] }
}

const ID = 'pmr-f28f42ce5342'
const BRANCH = `agents/${sup.p0Stream(ID)}`
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const CLOSER = 'fb707961f'.padEnd(40, '0')
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)

function setup(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-sup-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const env = { ...HERMETIC, KOVO_GATE_STATE_DIR: stateDir, KOVO_STATE_DIR: stateDir }
  const file = ledger.ledgerPath(stateDir)
  const ts = new Date().toISOString()
  ledger.appendLedger(file, [
    {
      kind: 'finding',
      id: ID,
      reviewId: 'r1',
      severity: 'P0',
      ruleId: 'R1',
      file: 'src/server/x.ts',
      line: 387,
      edge: null,
      proof: 'p',
      branch: null,
      blame: '',
      landed: [],
      base: SHA_A,
      head: SHA_B,
      status: 'open',
      ts,
    },
  ])
  const close = () =>
    ledger.appendLedger(file, [{ kind: 'close', id: ID, by: CLOSER, verdict: { kind: 'fix' }, ts }])
  const defer = (ticket = 'T-1') =>
    ledger.appendLedger(file, [{ kind: 'p0_deferred', id: ID, ticket, reason: 'r', ts }])
  return { stateDir, env, close, defer, queueFile: join(stateDir, 'merge-train-queue.json') }
}

describe('dispatch landing gate', () => {
  const row = { stream: sup.p0Stream(ID), branch: BRANCH, exit: 1, detail: 'merge-failed' }
  const land = (calls: string[]) => async () => {
    calls.push('land')
    return { ...row, exit: 0, detail: null }
  }

  test('closed before (re-)enqueue -> never lands, clean SUPERSEDED exit', async t => {
    const s = setup(t)
    s.close()
    const said: string[] = []
    const calls: string[] = []
    const gate = { say: (l: string) => said.push(l), env: s.env }
    const r = await landWithLeaseGate(row, {}, {}, gate, land(calls))
    assert.deepEqual(calls, [], 'never enqueued')
    assert.equal(r.exit, 0)
    assert.equal(r.detail, 'superseded')
    assert.equal((r.merge as { status: string }).status, sup.SUPERSEDED_STATUS)
    assert.deepEqual(said, [
      `[kovo-dispatch] POST_MERGE_P0_REPAIR_SUPERSEDED id=${ID} closedBy=${CLOSER}`,
    ])
  })

  test('deferred P0 -> superseded; open P0 and non-P0 streams land unchanged', async t => {
    const s = setup(t)
    const calls: string[] = []
    const gate = { say: () => {}, env: s.env }
    await landWithLeaseGate(row, {}, {}, gate, land(calls))
    const other = { ...row, stream: 'feat', branch: 'agents/feat' }
    s.close()
    await landWithLeaseGate(other, {}, {}, gate, land(calls))
    assert.deepEqual(calls, ['land', 'land'])
    const d = setup(t)
    d.defer()
    assert.deepEqual(sup.p0RepairSuperseded({ branch: BRANCH }, d.env), {
      id: ID,
      closedBy: 'deferred:T-1',
    })
  })
})

describe('pause naming its owner stream', () => {
  const W = sup.p0WidenedStream(ID)
  test('pause ticket = own stream -> lands; other stream -> superseded; closed -> superseded', t => {
    const s = setup(t)
    s.defer(W)
    assert.equal(sup.p0RepairSuperseded({ branch: `agents/${W}` }, s.env), null)
    assert.equal(sup.p0RepairSuperseded({ branch: 'x', stream: W }, s.env), null)
    assert.deepEqual(sup.p0RepairSuperseded({ branch: BRANCH }, s.env), {
      id: ID,
      closedBy: `deferred:${W}`,
    })
    s.close()
    assert.deepEqual(sup.p0RepairSuperseded({ branch: `agents/${W}` }, s.env), {
      id: ID,
      closedBy: CLOSER,
    })
  })
})

describe('merge train consume-time check', () => {
  test('closed while queued -> ticket SUPERSEDED, never claimed; open -> claimed', async t => {
    const s = setup(t)
    queueLib.enqueueBranch({ branch: BRANCH, sha: SHA_A }, { file: s.queueFile })
    const open = queueLib.dequeueReadyBatch({ file: s.queueFile, env: s.env })
    assert.deepEqual(
      open.map(e => e.branch),
      [BRANCH],
      'open P0: unchanged behavior',
    )
    queueLib.enqueueBranch({ branch: BRANCH, sha: SHA_B }, { file: s.queueFile })
    queueLib.enqueueBranch({ branch: 'agents/feat', sha: SHA_A }, { file: s.queueFile })
    s.close()
    const claims = queueLib.dequeueReadyBatch({ file: s.queueFile, env: s.env })
    assert.deepEqual(
      claims.map(e => e.branch),
      ['agents/feat'],
    )
    const t0 = queueLib.readQueue(s.queueFile).entries.find(e => e.branch === BRANCH)!
    assert.deepEqual([t0.state, t0.status], ['superseded', 'SUPERSEDED'])
    assert.match(
      t0.reason,
      new RegExp(`POST_MERGE_P0_REPAIR_SUPERSEDED id=${ID} closedBy=${CLOSER}`),
    )
  })

  test('dispatcher wait settles a superseded ticket as a clean exit 0', async () => {
    const ticket = {
      sha: SHA_A,
      state: 'superseded',
      status: 'SUPERSEDED',
      reason: 'x',
      logPath: null,
    }
    const r = await waitForTicket(BRANCH, SHA_A, {
      readTicket: () => ticket,
      kick: async () => ({ status: 'IDLE' }),
      redLock: () => null,
      sweepDriver: () => null,
      backoffCapMs: 1,
      outcome: (_b, status, exit) => ({ status, exit }),
      say: () => {},
      checkCode: () => {},
      now: () => 0,
      sleep: async () => {},
      lockTimeoutMs: 1000,
      lockPollMs: 1,
    })
    assert.deepEqual(r, { status: 'SUPERSEDED', exit: 0 })
  })
})

describe('real processes', () => {
  test('merge-train-queue consume drops the ticket; merge-queue-daemon --status reports SUPERSEDED', t => {
    const s = setup(t)
    const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-sup-repo-'))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const git = (...a: string[]) =>
      spawnSync('git', a, {
        cwd: repo,
        encoding: 'utf8',
        env: { ...s.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
      })
    git('init', '-q', '-b', 'main')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'base')
    queueLib.enqueueBranch({ branch: BRANCH, sha: SHA_A }, { file: s.queueFile })
    s.close()
    const run = (args: string[]) =>
      spawnSync(process.execPath, args, {
        cwd: repo,
        encoding: 'utf8',
        env: s.env,
        timeout: 15_000,
      })
    const consume = run([QUEUE_CLI, 'consume', '--base', 'main'])
    assert.equal(consume.status, 0, consume.stderr)
    assert.match(consume.stderr, new RegExp(`POST_MERGE_P0_REPAIR_SUPERSEDED id=${ID}`))
    const status = run([DAEMON, '--status', '--json', '--repo', repo])
    assert.equal(status.status, 0, status.stderr)
    assert.deepEqual(
      JSON.parse(status.stdout).superseded.map((e: { branch: string; status: string }) => [
        e.branch,
        e.status,
      ]),
      [[BRANCH, 'SUPERSEDED']],
    )
    const text = run([DAEMON, '--status', '--repo', repo])
    assert.match(text.stdout, new RegExp(`superseded: +${BRANCH} \\[SUPERSEDED\\]`))
  })
})
