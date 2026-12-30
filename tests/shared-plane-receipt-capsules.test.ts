/**
 * Run-shared receipt capsules: every NEW board confirmation (floor or agentic) writes one scrubbed
 * `receipts/<receiptId>.json` capsule + one `confirmed-findings.jsonl` line through the board's receipt plane; a sibling
 * reads the host-persisted `scriptSource` back from disk; a capsule a host canary marker survives in is refused.
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  agenticConfirmationOf,
  publishHostConfirmedProof,
  SharedReceiptCapsules,
} from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  CONFIRMED_FINDINGS_FILE,
  RECEIPT_CAPSULES_SUBDIR,
  renderSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'

const CANARY = 'kovo_tc_a1b2c3d4e5f6a7b8c9d0'
const SCRIPT =
  "const r = await kovo.user('bob').fetch('/api/orders/1')\nkovo.assert(r.status === 200)"

function harness(t: { after(fn: () => void): void }, runId: string) {
  const hostDir = mkdtempSync(join(tmpdir(), 'kovo-receipt-capsules-'))
  const counts: Record<string, number> = {}
  const board = new SwarmBoard(() => undefined)
  const capsules = new SharedReceiptCapsules({
    runId,
    secrets: () => [],
    count: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
  })
  board.bindReceiptPlane(capsules)
  t.after(() => {
    capsules.dispose()
    board.dispose()
    rmSync(hostDir, { recursive: true, force: true })
  })
  const index = (): Record<string, unknown>[] => {
    const file = join(hostDir, CONFIRMED_FINDINGS_FILE)
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .split('\n')
      .filter(l => l.length > 0)
      .map(l => JSON.parse(l) as Record<string, unknown>)
  }
  const capsule = (receiptId: string): Record<string, unknown> =>
    JSON.parse(
      readFileSync(join(hostDir, RECEIPT_CAPSULES_SUBDIR, `${receiptId}.json`), 'utf8'),
    ) as Record<string, unknown>
  return { hostDir, counts, board, capsules, index, capsule }
}

function artifact(script: string) {
  return buildPersistedProveArtifact({
    proof: { oracle: 'cross_tenant_read', script, targetPath: '/api/orders/1' },
    targetOrigin: 'http://127.0.0.1:4010',
    personas: [],
    createdAt: 1,
  })
}

const WHOLE = { kind: 'whole_operation' } as const
const CALIBRATED = { severity: 'high' as const, cvssScore: 7.7, primitive: 'cross_tenant_read' }

test('every new confirmed row writes one capsule + index line; duplicates write nothing', t => {
  const h = harness(t, 'run-capsules-a')
  // The floor confirms before the Root workspace opens: held, then written in board order at binding.
  const floor = h.board.markConfirmed({
    kind: 'floor',
    workerId: 'floor',
    oracle: 'bola',
    receiptId: 'rcpt-floor-1',
    operationKey: 'GET /api/orders/:id',
    origin: null,
  })
  assert.ok(floor)
  assert.deepEqual(h.index(), [], 'held until the plane binds')
  h.capsules.bindPlane({ hostDir: h.hostDir, mountedAt: '/kovo-shared' })

  publishHostConfirmedProof(
    'run-capsules-a',
    { findingId: 'rcpt-agentic-2', created: true, calibration: CALIBRATED, mutation: WHOLE },
    artifact(SCRIPT),
  )
  const c = {
    oracle: 'cross_tenant_read',
    settles: confirmedOracleRefs('cross_tenant_read', []),
    subject: 'GET /api/orders/:id/lines',
    origin: null,
    receiptId: 'rcpt-agentic-2',
  }
  const agentic = h.board.markConfirmed(agenticConfirmationOf(h.board, 'w1', c, SCRIPT))
  assert.ok(agentic)
  // Same receipt again (another alias): the board deduplicates, the plane writes nothing.
  const dup = h.board.markConfirmed({
    kind: 'floor',
    workerId: 'w2',
    oracle: 'idor',
    receiptId: 'rcpt-agentic-2',
    operationKey: null,
    origin: null,
  })
  assert.equal(dup, null)

  assert.deepEqual(
    h.index().map(l => [l['seq'], l['receiptId'], l['confirmedBy'], l['severity'], l['cvssScore']]),
    [
      [1, 'rcpt-floor-1', 'floor', null, null],
      [2, 'rcpt-agentic-2', 'agentic', 'high', 7.7],
    ],
  )
  assert.equal(h.counts['shared_plane.receipt_capsule_written'], 2)
  assert.equal(h.capsule('rcpt-floor-1')['proof'], null, 'a floor row carries no proof script')
  assert.equal(
    renderSwarmBoardEvent(agentic),
    '#2 confirmed cross_tenant_read on GET /api/orders/:id/lines by w1 (receipt rcpt-agentic-2) ' +
      '[high 7.7 · cross_tenant_read] -> /kovo-shared/receipts/rcpt-agentic-2.json',
  )
  assert.equal(
    renderSwarmBoardEvent(floor),
    '#1 confirmed bola on GET /api/orders/:id by floor (receipt rcpt-floor-1) ' +
      '[uncalibrated · bola] -> /kovo-shared/receipts/rcpt-floor-1.json',
  )
})

test('a sibling reads the host-persisted scriptSource back cleanly (credentials redacted)', t => {
  const h = harness(t, 'run-capsules-b')
  h.capsules.bindPlane({ hostDir: h.hostDir, mountedAt: '/kovo-shared' })
  const leaky = `${SCRIPT}\n// Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJlLXZhbHVl`
  publishHostConfirmedProof(
    'run-capsules-b',
    { findingId: 'rcpt-3', created: true, calibration: CALIBRATED, mutation: WHOLE },
    artifact(leaky),
  )
  const c = {
    oracle: 'cross_tenant_read',
    settles: confirmedOracleRefs('cross_tenant_read', []),
    subject: 'GET /api/orders/:id',
    origin: null,
    receiptId: 'rcpt-3',
  }
  assert.ok(h.board.markConfirmed(agenticConfirmationOf(h.board, 'w1', c, leaky)))
  const proof = h.capsule('rcpt-3')['proof'] as Record<string, unknown>
  assert.equal(proof['source'], 'host_artifact')
  const source = String(proof['scriptSource'])
  assert.ok(source.startsWith(SCRIPT), 'the proof script itself survives verbatim')
  assert.ok(!source.includes('eyJhbGciOiJIUzI1NiJ9'), 'the bearer credential is redacted')

  // A runtime that published no host proof for the receipt still records the worker's own script, uncalibrated.
  const bare = {
    oracle: 'bola',
    settles: confirmedOracleRefs('bola', []),
    subject: 'GET /x',
    origin: null,
    receiptId: 'rcpt-4',
  }
  const row = h.board.markConfirmed(agenticConfirmationOf(h.board, 'w2', bare, SCRIPT))
  assert.ok(row)
  assert.equal((h.capsule('rcpt-4')['proof'] as Record<string, unknown>)['source'], 'worker_script')
  assert.equal(h.capsule('rcpt-4')['severity'], null)
})

test('a host canary marker in a capsule refuses the write fail-closed', t => {
  const h = harness(t, 'run-capsules-c')
  h.capsules.bindPlane({ hostDir: h.hostDir, mountedAt: '/kovo-shared' })
  // A marker in a free-form value is scrubbed (the capsule still writes, the marker never reaches disk).
  const marked = `${SCRIPT}\n// seeded ${CANARY}`
  const c = {
    oracle: 'bola',
    settles: confirmedOracleRefs('bola', []),
    subject: 'GET /a',
    origin: null,
    receiptId: 'rcpt-5',
  }
  assert.ok(h.board.markConfirmed(agenticConfirmationOf(h.board, 'w1', c, marked)))
  assert.ok(
    !readFileSync(join(h.hostDir, RECEIPT_CAPSULES_SUBDIR, 'rcpt-5.json'), 'utf8').includes(CANARY),
  )

  // A marker the leaf scrub cannot reach (an object KEY of the persisted `kovo.args`) survives: refused, nothing written.
  const planted = buildPersistedProveArtifact({
    proof: { oracle: 'cross_tenant_read', script: SCRIPT, args: { [CANARY]: 1 } },
    targetOrigin: 'http://127.0.0.1:4010',
    personas: [],
    createdAt: 1,
  })
  publishHostConfirmedProof(
    'run-capsules-c',
    { findingId: 'rcpt-6', created: true, calibration: CALIBRATED, mutation: WHOLE },
    planted,
  )
  const p = {
    oracle: 'cross_tenant_read',
    settles: confirmedOracleRefs('cross_tenant_read', []),
    subject: 'GET /b',
    origin: null,
    receiptId: 'rcpt-6',
  }
  const row = h.board.markConfirmed(agenticConfirmationOf(h.board, 'w1', p, SCRIPT))
  assert.ok(row && row.kind === 'confirmed')
  assert.deepEqual(row.capsule, { kind: 'withheld', reason: 'host_marker_survived' })
  assert.equal(existsSync(join(h.hostDir, RECEIPT_CAPSULES_SUBDIR, 'rcpt-6.json')), false)
  assert.equal(h.counts['shared_plane.receipt_capsule_refused.host_marker_survived'], 1)
  // A receipt id carrying a marker would leak through the file name itself: refused.
  const named = h.board.markConfirmed({
    kind: 'floor',
    workerId: 'floor',
    oracle: 'bola',
    receiptId: `r-${CANARY}`,
    operationKey: null,
    origin: null,
  })
  assert.ok(named && named.kind === 'confirmed')
  assert.deepEqual(named.capsule, { kind: 'withheld', reason: 'receipt_id_unsafe' })
  assert.deepEqual(
    h.index().map(l => l['receiptId']),
    ['rcpt-5'],
    'only the scrubbed capsule reached the index',
  )
  assert.ok(!readFileSync(join(h.hostDir, CONFIRMED_FINDINGS_FILE), 'utf8').includes(CANARY))
})

test('an uncalibrated persistence ref publishes no host proof; the README documents both files', t => {
  const h = harness(t, 'run-capsules-d')
  publishHostConfirmedProof(
    'run-capsules-d',
    { findingId: 'rcpt-7', created: true },
    artifact(SCRIPT),
  )
  publishHostConfirmedProof(
    'run-capsules-d',
    { findingId: 'rcpt-8', created: true, calibration: CALIBRATED, mutation: WHOLE },
    null,
  )
  assert.equal(h.board.takeHostProof('rcpt-7'), null)
  assert.equal(h.board.takeHostProof('rcpt-8'), null)
  const readme = renderSharedPlaneReadme()
  assert.ok(readme.includes(`## /kovo-shared/${CONFIRMED_FINDINGS_FILE}`))
  assert.ok(readme.includes(`## /kovo-shared/${RECEIPT_CAPSULES_SUBDIR}/<receiptId>.json`))
})
