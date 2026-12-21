/**
 * P0-PROVE-HOST-PROBE-ATTRIBUTION: a multi-endpoint proof reads a baseline `GET /api/v1/ledgers/8` before it probes and
 * confirms `GET /api/v1/vaults/1`. The confirmed round's decisive probe is the confirming receipt's own probe exchange
 * (`receiptProbeExchangeIdOf`, prove-host's one derivation), and the seam kernel port never attributes a persisted
 * finding to an exchange the confirming receipt did not cite (real seam port -> `bindHostReceiptPersistence` -> sink).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  receiptProbeExchangeIdOf,
  withSettledProbe,
} from '../src/server/verify/coding-prove/prove-receipt-probe.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const origin = 'http://127.0.0.1:1'
const LEDGER = '/api/v1/ledgers/8'
const VAULT = '/api/v1/vaults/1'

/** One round's raw script exchanges: the baseline ledger read is tagged first; the vault pair is what the kernel cites. */
const roundExchanges = (r: string) => [
  { exchangeId: `${r}-baseline`, roleTag: 'probe', path: LEDGER },
  { exchangeId: `${r}-control`, roleTag: 'control', path: VAULT },
  { exchangeId: `${r}-probe`, path: VAULT },
]
const receiptOf = (r: string) => ({ exchangeIds: [`${r}-control`, `${r}-probe`] })

test('decisive probe of a confirmed round is always a member of the confirming receipt', () => {
  assert.equal(receiptProbeExchangeIdOf(roundExchanges('r2'), receiptOf('r2')), 'r2-probe')
  // A receipt-cited tagged probe stays the anchor.
  const tagged = [
    { exchangeId: 'a', path: LEDGER },
    { exchangeId: 'b', roleTag: 'probe', path: VAULT },
    { exchangeId: 'c', path: VAULT },
  ]
  assert.equal(receiptProbeExchangeIdOf(tagged, { exchangeIds: ['b', 'c'] }), 'b')
  // A receipt citing no exchange names no probe.
  assert.equal(receiptProbeExchangeIdOf(roundExchanges('r2'), { exchangeIds: [] }), null)
  assert.equal(receiptProbeExchangeIdOf(roundExchanges('r2'), undefined), null)
})

function harness() {
  const factLog = createHostFactLog()
  for (const r of ['r1', 'r2'])
    for (const e of roundExchanges(r))
      factLog.recordExchange({
        exchangeId: e.exchangeId,
        origin,
        method: 'GET',
        pathAndQuery: e.path,
        status: 200,
        actor: 'alice',
      })
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        onEvent: () => {},
        storage: { event: () => {}, run: id => ({ id, approvedPersonaIds: [] }) },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [origin],
    [],
  )
  return { kernel, confirms, counters, factLog }
}

const confirmed: ProofScriptOutcome = {
  confirmed: true,
  oracle: 'tenancy_canary',
  round: 2,
  reasonCode: 'kernel_confirmed',
  receiptId: 'run-1:r1-control+r1-probe+r2-control+r2-probe',
  receipt: { round1: receiptOf('r1'), round2: receiptOf('r2') },
}

function stubHost(t: TestContext, probeExchangeId: string | null): void {
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome: confirmed,
      probeExchangeId,
    }),
  )
}

const prove = (h: ReturnType<typeof harness>) =>
  h.kernel.runProofScript({ oracle: 'tenancy_canary', script: "await fetch(kovo.origin + '/')" })

test('multi-endpoint proof persists on the confirmed vault route, never the baseline ledger', async t => {
  const h = harness()
  stubHost(t, receiptProbeExchangeIdOf(roundExchanges('r2'), receiptOf('r2')))
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.path, VAULT)
  assert.equal(h.counters.get('kernel.script_probe_outside_receipt'), undefined)
})

test('defense in depth: a decisive probe outside the receipt never names the finding', async t => {
  const h = harness()
  stubHost(t, 'r2-baseline')
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  assert.equal(h.confirms.length, 1)
  assert.notEqual(h.confirms[0]!.path, LEDGER)
  assert.equal(h.confirms[0]!.path, VAULT)
  assert.equal(h.counters.get('kernel.script_probe_outside_receipt'), 1)
})

/**
 * Untagged 4-exchange receipt: the kernel settled `probe` on the item route, but the round's last cited exchange is a
 * trailing collection control. The settlement's stamped `probeExchangeId` names the item probe, never the control.
 */
const COLLECTION = '/api/v1/vaults'
const untagged = [
  { exchangeId: 'u-anchor', path: VAULT },
  { exchangeId: 'u-probe', path: VAULT },
  { exchangeId: 'u-anon-401', path: VAULT },
  { exchangeId: 'u-trailing-control', path: COLLECTION },
]
const untaggedExchangeIds = untagged.map(e => e.exchangeId)
const untaggedReceipt: Readonly<Record<string, unknown>> = { exchangeIds: untaggedExchangeIds }

test('kernel-settled probe stamp wins over the trailing cited control on an untagged receipt', () => {
  // Without a stamp the untagged round falls through to its last exchange: the trailing control.
  assert.equal(receiptProbeExchangeIdOf(untagged, untaggedReceipt), 'u-trailing-control')
  const settled = withSettledProbe({ confirmed: true, receipt: untaggedReceipt }, 'u-probe')
  assert.equal(settled.receipt['probeExchangeId'], 'u-probe')
  const probe = receiptProbeExchangeIdOf(untagged, settled.receipt)
  assert.equal(probe, 'u-probe')
  assert.equal(untagged.find(e => e.exchangeId === probe)!.path, VAULT)
  assert.deepEqual(hostReceiptTargetOf(settled.receipt, probe), {
    kind: 'probe_exchange',
    exchangeId: 'u-probe',
  })
})

test('clean twin: a probe stamp outside the receipt is never stamped nor honored (fail closed to cited)', () => {
  // The stamp helper refuses an uncited probe and leaves rejections untouched.
  const uncited = withSettledProbe({ confirmed: true, receipt: untaggedReceipt }, 'forged')
  assert.equal(Object.hasOwn(uncited.receipt, 'probeExchangeId'), false)
  const rejected = { confirmed: false, receipt: untaggedReceipt }
  assert.equal(withSettledProbe(rejected, 'u-probe'), rejected)
  // A forged stamp on the receipt itself is ignored: the answer stays a cited exchange.
  const forged = { ...untaggedReceipt, probeExchangeId: 'r2-baseline' }
  const probe = receiptProbeExchangeIdOf([...untagged, roundExchanges('r2')[0]!], forged)
  assert.notEqual(probe, 'r2-baseline')
  assert.ok(untaggedExchangeIds.includes(probe!))
})

test('seam port persists a stamped untagged receipt on the item probe route, never the trailing control', async t => {
  const h = harness()
  for (const e of untagged)
    h.factLog.recordExchange({
      exchangeId: e.exchangeId,
      origin,
      method: 'GET',
      pathAndQuery: e.path,
      status: e.exchangeId === 'u-anon-401' ? 401 : 200,
      actor: e.exchangeId === 'u-anon-401' ? 'anonymous' : 'alice',
    })
  const stamped = withSettledProbe({ confirmed: true, receipt: untaggedReceipt }, 'u-probe').receipt
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome: {
        ...confirmed,
        receiptId: `run-1:${untaggedExchangeIds.join('+')}`,
        receipt: { round1: stamped, round2: stamped },
      },
      probeExchangeId: receiptProbeExchangeIdOf(untagged, stamped),
    }),
  )
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.path, VAULT)
  assert.equal(h.counters.get('kernel.script_probe_outside_receipt'), undefined)
})
