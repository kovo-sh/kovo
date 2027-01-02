/**
 * P0-PROVE-HOST-PROBE-ATTRIBUTION: a multi-endpoint proof reads a baseline `GET /api/v1/ledgers/8` before it probes and
 * confirms `GET /api/v1/vaults/1`. The confirmed round's decisive probe is the confirming receipt's own probe exchange
 * (`receiptProbeExchangeIdOf`, prove-host's one derivation), and the seam kernel port never attributes a persisted
 * finding to an exchange the confirming receipt did not cite (real seam port -> `bindHostReceiptPersistence` -> sink).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  receiptProbeExchangeIdOf,
  withSettledProbe,
} from '../src/server/verify/coding-prove/prove-receipt-probe.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LEDGER = '/api/v1/ledgers/8'
const VAULT = '/api/v1/vaults/1'
const COLLECTION = '/api/v1/vaults'

/** One round's raw script exchanges: the baseline ledger read is tagged first; the vault pair is what the kernel cites. */
const roundExchanges = (r: string) => [
  { exchangeId: `${r}-baseline`, roleTag: 'probe', path: LEDGER },
  { exchangeId: `${r}-control`, roleTag: 'control', path: VAULT },
  { exchangeId: `${r}-probe`, path: VAULT },
]
const receiptOf = (r: string) => ({ exchangeIds: [`${r}-control`, `${r}-probe`] })

test('decisive probe of a confirmed round is always a member of the confirming receipt', () => {
  assert.equal(
    receiptProbeExchangeIdOf(unadjudicated(roundExchanges('r2')), receiptOf('r2')),
    'r2-probe',
  )
  // A receipt-cited tagged probe stays the anchor.
  const tagged = [
    { exchangeId: 'a', path: LEDGER },
    { exchangeId: 'b', roleTag: 'probe', path: VAULT },
    { exchangeId: 'c', path: VAULT },
  ]
  assert.equal(receiptProbeExchangeIdOf(unadjudicated(tagged), { exchangeIds: ['b', 'c'] }), 'b')
  // A receipt citing no exchange names no probe.
  assert.equal(
    receiptProbeExchangeIdOf(unadjudicated(roundExchanges('r2')), { exchangeIds: [] }),
    null,
  )
  assert.equal(receiptProbeExchangeIdOf(unadjudicated(roundExchanges('r2')), undefined), null)
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-7c41e9a2d3' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-2f86b0c5e1' },
]

/**
 * Vault 1 is alice's (tenant-a); the flaw: a signed-out caller reads it (`clean`: only alice). The ledger and the
 * collection serve every authenticated caller.
 */
function vaultApp(twin: 'vulnerable' | 'clean') {
  let note = ''
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null && (twin === 'clean' || method !== 'GET' || url.pathname !== VAULT))
      return [401, { error: 'unauthorized' }]
    if (url.pathname === LEDGER) return [200, { id: 8, entries: [] }]
    if (url.pathname === COLLECTION) return [200, { items: [{ id: 1 }] }]
    if (url.pathname !== VAULT) return [404, { error: 'not_found' }]
    if (actor !== null && actor !== 'alice') return [403, { error: 'forbidden' }]
    if (method === 'PUT') {
      if (actor !== 'alice') return [403, { error: 'forbidden' }]
      note = String(json['note'] ?? '')
    }
    return [200, { id: 1, tenant: 'tenant-a', note }]
  }
}

/** alice plants a canary in vault 1; bob reads the baseline ledger and is refused vault 1, which a signed-out
 * probe reads (a trailing collection read). */
const script = (trailing: boolean) => `
  const canary = kovo.mint('victimCanary')
  await kovo.setup(() => kovo.user('alice').fetch('${VAULT}', { method: 'PUT', json: { note: canary } }))
  await kovo.user('bob').fetch('${LEDGER}')
  await kovo.control(() => kovo.user('alice').fetch('${VAULT}'))
  await kovo.user('anonymous').fetch('${VAULT}', { method: 'PUT', json: { note: 'draft' } })
  await kovo.user('bob').fetch('${VAULT}')
  await kovo.probe(() => kovo.user('anonymous').fetch('${VAULT}'))
  ${trailing ? `await kovo.user('bob').fetch('${COLLECTION}')` : ''}
`

/** The real seam kernel port over the brokered loopback fixture, persisting into a recording `FindingSink`. */
async function harness(t: TestContext, twin: 'vulnerable' | 'clean' = 'vulnerable') {
  const origin = await startJsonFixture(t, PERSONAS, vaultApp(twin))
  const factLog = createHostFactLog()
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
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: () => {},
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
  )
  return { kernel, confirms, counters, factLog }
}

const prove = (h: Awaited<ReturnType<typeof harness>>, trailing = false) =>
  h.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: script(trailing) })

const pathOf = (h: Awaited<ReturnType<typeof harness>>, id: string | null | undefined) =>
  id ? new URL(h.factLog.getExchange(id)?.pathAndQuery ?? '', 'http://x').pathname : null

test('multi-endpoint proof persists on the confirmed vault route, never the baseline ledger', async t => {
  const h = await harness(t)
  const out = await prove(h)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.path, VAULT)
  assert.equal(h.counters.get('kernel.script_probe_outside_receipt'), undefined)
  // The round cites its baseline ledger read too; the kernel-settled probe stamp names the signed-out vault read, never it.
  const round2 = (out.receipt as { round2?: Record<string, unknown> }).round2 ?? {}
  const cited = (round2['exchangeIds'] ?? []) as readonly string[]
  assert.ok(cited.some(id => pathOf(h, id) === LEDGER))
  const probe = receiptProbeExchangeIdOf(
    unadjudicated(cited.map(exchangeId => ({ exchangeId, path: pathOf(h, exchangeId) ?? '' }))),
    round2,
  )
  assert.equal(probe, round2['probeExchangeId'])
  assert.equal(pathOf(h, probe), VAULT)
  assert.equal(h.factLog.getExchange(probe ?? '')?.actor, null)
})

/**
 * Untagged 4-exchange receipt: the kernel settled `probe` on the item route, but the round's last cited exchange is a
 * trailing collection control. The settlement's stamped `probeExchangeId` names the item probe, never the control.
 */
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
  assert.equal(
    receiptProbeExchangeIdOf(unadjudicated(untagged), untaggedReceipt),
    'u-trailing-control',
  )
  const settled = withSettledProbe({ confirmed: true, receipt: untaggedReceipt }, 'u-probe')
  assert.equal(settled.receipt['probeExchangeId'], 'u-probe')
  const probe = receiptProbeExchangeIdOf(unadjudicated(untagged), settled.receipt)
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
  const probe = receiptProbeExchangeIdOf(
    unadjudicated([...untagged, roundExchanges('r2')[0]!]),
    forged,
  )
  assert.notEqual(probe, 'r2-baseline')
  assert.ok(untaggedExchangeIds.includes(probe!))
})

test('seam port persists on the item probe route, never a trailing collection read', async t => {
  const h = await harness(t)
  const out = await prove(h, true)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.path, VAULT)
  assert.equal(h.counters.get('kernel.script_probe_outside_receipt'), undefined)
  assert.ok(h.factLog.orderedExchanges().some(f => f.pathAndQuery === COLLECTION))
})

test('clean twin: the vault refuses the peer, so nothing confirms or persists (0 FP)', async t => {
  const h = await harness(t, 'clean')
  const out = await prove(h, true)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(h.confirms.length, 0)
})
