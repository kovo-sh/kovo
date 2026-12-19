/**
 * A transient ledger failure during `place` (scripts/lib/run-batch-leases.mjs) is one job's re-probed wait, never a
 * throw: run-batch's schedulePool turned a thrown place() into POOL-ERROR, which finished the WHOLE batch and killed
 * every running job. Like renew / re-record / bind / release, place goes through `ledgerOp`: the failure is logged,
 * nothing is recorded, and the decision is a `ledger_error` wait that run-batch parks (ADMISSION_WAIT_REASONS: never
 * failed as unplaceable) and re-probes on its poll interval. A PERMANENT fault (pool-leases isLedgerUnavailable:
 * an uncoded throw such as an unknown job kind) is never that transient wait: it is a `ledger_fault` refusal run-batch
 * fails as this one job's unplaceable verdict, instead of re-probing forever. Ledger: a real pool-leases memory store
 * whose ledger read throws the file lock's coded "lock busy" (or an uncoded bug) on chosen transactions. < 1s.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const lib = async (f: string) => import(pathToFileURL(join(LIB, f)).href)
const { createMemoryLeaseStore } = await lib('pool-leases.mjs')
const { LEDGER_ERROR_REASON, createInflightLedger } = await lib('run-batch-leases.mjs')
const { ADMISSION_WAIT_REASONS, admitPending, createAdmissionBoard } =
  await lib('run-batch-admission.mjs')

const BUSY = 'pool-leases: lock busy for 5000ms (leases.json.lock)'
const NODE = { name: 'box-a', host: 'box-a', local: false }

function busyLedger(
  fault: () => Error = () => Object.assign(new Error(BUSY), { code: 'ELEASELOCKBUSY' }),
) {
  const inner = createMemoryLeaseStore() as { ledger: { leases: unknown[] } }
  let busy = true
  const store = {
    kind: 'memory',
    get ledger() {
      if (busy) throw fault()
      return inner.ledger
    },
  }
  const lines: string[] = []
  const ledger = createInflightLedger({
    store,
    stderr: { write: (m: string) => void lines.push(m) },
  })
  return { ledger, lines, leases: () => inner.ledger.leases, clear: () => (busy = false) }
}

test('a busy ledger during place is a logged ledger_error wait, not a throw; the next probe places', () => {
  const f = busyLedger()
  const job = { name: 'job-a', kind: 'coding-worker' }
  const res = f.ledger.place(job, { force: NODE })
  assert.deepEqual(res.decision, { action: 'wait', reason: LEDGER_ERROR_REASON })
  assert.equal(res.lease, null)
  assert.equal(f.ledger.size, 0, 'nothing tracked for an unrecorded placement')
  assert.match(f.lines.join(''), /POOL_LEASE place failed job=job-a \(pool-leases: lock busy/)
  f.clear()
  const again = f.ledger.place(job, { force: NODE })
  assert.ok(again.lease, 're-probe records the lease once the ledger answers')
  assert.equal(f.leases().length, 1)
  f.ledger.remove(job)
})

test('run-batch admission parks a ledger_error decision (re-probed), never fails the job as unplaceable', t => {
  assert.ok(ADMISSION_WAIT_REASONS.includes(LEDGER_ERROR_REASON))
  const f = busyLedger()
  const board = createAdmissionBoard({ dir: null })
  t.after(() => board.close())
  const job = { name: 'job-b', kind: 'coding-worker' }
  const { decision } = admitPending(f.ledger, job, [NODE], board)
  assert.equal(decision.reason, LEDGER_ERROR_REASON)
})

test('a permanent ledger fault (uncoded throw) is a ledger_fault refusal, never a re-probed ledger_error wait', () => {
  const f = busyLedger(
    () => new TypeError("Cannot read properties of undefined (reading 'leases')"),
  )
  const job = { name: 'job-c', kind: 'coding-worker' }
  const res = f.ledger.place(job, { force: NODE })
  assert.equal(res.decision.action, 'wait')
  assert.notEqual(res.decision.reason, LEDGER_ERROR_REASON)
  assert.ok(
    !ADMISSION_WAIT_REASONS.includes(res.decision.reason),
    'run-batch fails it as unplaceable',
  )
  assert.equal(res.lease, null)
  assert.match(f.lines.join(''), /POOL_LEASE place failed job=job-c \(Cannot read properties/)
})

test('an unknown job kind is a permanent fault: the job is refused, not parked on the ledger forever', () => {
  const f = busyLedger()
  f.clear()
  const { decision } = admitPending(f.ledger, { name: 'job-d', kind: 'no-such-kind' }, [NODE], {
    contested: () => ({ kind: 'clear' }),
    wait: () => assert.fail('a permanent fault never parks the job on the admission board'),
    drop: () => {},
  })
  assert.ok(!ADMISSION_WAIT_REASONS.includes(decision.reason), String(decision.reason))
  assert.match(
    f.lines.join(''),
    /POOL_LEASE place failed job=job-d \(unknown job kind "no-such-kind"/,
  )
})
