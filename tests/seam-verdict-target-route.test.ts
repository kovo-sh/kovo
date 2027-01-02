/**
 * Target-route attribution on every final seam verdict (`seam-verdict-target-route.ts`): each
 * `v9.option7.verify_result` row (confirmed AND rejected agent `--prove` proofs)
 * carries `targetMethod` + query-stripped `targetPath` read from the run's sealed host fact log, never from a model
 * string; a verdict with no recorded exchange names its gap instead of a guessed route.
 * A static preflight refusal (0 requests) is no verdict row: it reports only `coding_prove.preflight_refused`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  routePathOf,
  verdictTargetRouteOf,
} from '../src/server/engine/coding-swarm/seam-verdict-target-route.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A synthetic sealed log for the pure attribution pins (lowercase method, query + fragment on the probe). */
function recordedLog() {
  const factLog = createHostFactLog()
  const ex = (exchangeId: string, method: string, pathAndQuery: string) =>
    factLog.recordExchange({
      exchangeId,
      origin: 'http://127.0.0.1:1',
      method,
      pathAndQuery,
      status: 200,
      actor: 'alice',
    })
  ex('r1-control', 'GET', '/files?name=report.txt')
  ex('r1-probe', 'get', '/files/7?token=abc#frag')
  ex('r2-control', 'GET', '/files?name=report.txt')
  ex('r2-probe', 'GET', '/files/7${query}')
  return factLog
}

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-41d8b6f2e0' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-c5a07e93b1' },
]
/** alice's host-planted seed marker (host marker grammar, `DbPlant` custody): file 7's initial note. */
const MARKER = 'kovo_tc_TgRtFl07Rw7q2wE9rT5yU1'

/** File 7 is alice's; `PUT` rewrites its note. The flaw: a signed-out caller reads it (`clean`: alice only, 403). */
function filesApp(twin: 'vulnerable' | 'clean') {
  let note = MARKER
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const isHole = actor === null && twin === 'vulnerable' && method === 'GET'
    if (actor === null && !isHole) return [401, { error: 'unauthorized' }]
    if (url.pathname !== '/files/7') return [404, { error: 'not_found' }]
    if (actor !== 'alice' && !isHole) return [403, { error: 'forbidden' }]
    if (method === 'PUT') note = String(json['note'] ?? '')
    return [200, { id: 7, owner: 'alice', note }]
  }
}

/** The real seam kernel port over the brokered `/files/7?token=` loopback fixture. */
async function harness(t: TestContext, twin: 'vulnerable' | 'clean') {
  const origin = await startJsonFixture(t, PERSONAS, filesApp(twin))
  const factLog = createHostFactLog()
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const verdicts: Array<Record<string, unknown>> = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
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
        onEvent: (kind, _message, detail) => {
          events.push({ kind, detail })
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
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
    attestedPersonas(
      PERSONAS.map(p => ({
        id: p.handle,
        tenant: p.tenant,
        role: p.role,
        authenticated: true,
        ...custodySeedsOf(p.handle === 'alice' ? [MARKER] : []),
        routingHeaders: {},
      })),
    ),
  )
  return { kernel, verdicts, events, counters, factLog }
}

/**
 * alice plants a canary on file 7 and reads it back; bob is refused it and a signed-out probe reads it (the model claims
 * another route). `query`: what every request to the file carries.
 */
const proofOf = (query: string): ProofScriptInput => ({
  oracle: 'tenancy_canary',
  mode: 'read',
  targetPath: '/model/claimed/route',
  script: `
    const canary = kovo.mint('victimCanary')
    await kovo.setup(() => kovo.user('alice').fetch('/files/7${query}', { method: 'PUT', json: { note: canary } }))
    await kovo.control(() => kovo.user('alice').fetch('/files/7${query}'))
    await kovo.user('anonymous').fetch('/files/7${query}', { method: 'PUT', json: { note: 'draft' } })
    await kovo.user('bob').fetch('/files/7${query}')
    await kovo.probe(() => kovo.user('anonymous').fetch('/files/7${query}'))
  `,
})
const proof = proofOf('?token=abc')

/** The sealed fact of a verdict's target exchange. */
const factOf = (h: Awaited<ReturnType<typeof harness>>, v: Record<string, unknown> | undefined) =>
  h.factLog.getExchange(String(v?.['targetExchangeId'] ?? ''))

describe('verdictTargetRouteOf: sealed fact-log route only', () => {
  it('attributes the decisive exchange, uppercases the method and strips query + fragment', () => {
    const route = verdictTargetRouteOf(recordedLog(), 'r1-probe')
    assert.deepEqual(route, {
      kind: 'attributed',
      source: 'decisive_exchange',
      method: 'GET',
      path: '/files/7',
      exchangeId: 'r1-probe',
    })
    assert.equal(routePathOf(''), '/')
  })

  it('names the gap when no exchange was recorded or the run has no fact log (never a guessed route)', () => {
    const log = recordedLog()
    assert.deepEqual(verdictTargetRouteOf(log, null), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(log, 'forged'), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(null, 'r1-probe'), {
      kind: 'unattributed',
      gap: 'fact_log_absent',
    })
  })
})

describe('seam verify_result rows carry target-route attribution', () => {
  it('a rejected agent proof names its decisive sealed route, never the model-claimed targetPath', async t => {
    const h = await harness(t, 'clean')
    const out = await h.kernel.runProofScript(proof)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(h.verdicts.length, 1)
    const [v] = h.verdicts
    assert.equal(v?.['outcome'], 'rejected')
    assert.equal(v?.['source'], 'agent_prove')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
    assert.equal(v?.['targetRouteSource'], 'decisive_exchange')
    // The route is the sealed exchange's own method and query-stripped path. The fact keeps the sent target, as the live
    // seam records it; the query value stays in the host fact log and never reaches the verdict row.
    assert.equal(factOf(h, v)?.method, 'GET')
    assert.equal(factOf(h, v)?.pathAndQuery, '/files/7?token=abc')
    assert.equal(JSON.stringify(h.verdicts).includes('token=abc'), false)
  })

  it('a confirmed agent proof names its round-2 probe route', async t => {
    const h = await harness(t, 'vulnerable')
    const out = await h.kernel.runProofScript(proofOf(''))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const [v] = h.verdicts
    assert.equal(v?.['outcome'], 'confirmed')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
    const fact = factOf(h, v)
    assert.equal(fact?.method, 'GET')
    assert.equal(fact?.pathAndQuery, '/files/7')
    assert.equal(fact?.actor, null)
    const signedOut = h.factLog
      .orderedExchanges()
      .filter(f => f.actor === null && f.method === 'GET' && f.status === 200)
    assert.ok(signedOut.length >= 2, 'one probe per round')
    const last = signedOut.findIndex(f => f.exchangeId === v?.['targetExchangeId'])
    assert.ok(last >= signedOut.length / 2, 'the target is a round-2 read')
  })

  it('a 0-send preflight refusal reports coding_prove.preflight_refused, never a verify_result row', async t => {
    const h = await harness(t, 'vulnerable')
    const out = await h.kernel.runProofScript({
      ...proof,
      script: "await kovo.user('bob').fetch('/files/7'",
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.preflightRefused, true, JSON.stringify(out))
    assert.equal(h.factLog.orderedExchanges().length, 0, 'a preflight refusal sends no wire')
    // The refusal is its own event + counter: no verdict row, linkage record or verdict tally counts it.
    assert.deepEqual(h.events, [
      {
        kind: 'coding_prove.preflight_refused',
        detail: {
          source: 'agent_prove',
          oracleId: 'tenancy_canary',
          failedStage: out.failedStage,
          reasonCode: out.reasonCode,
        },
      },
    ])
    assert.equal(h.counters.get('coding_prove.preflight_refused'), 1)
    assert.deepEqual(
      [...h.counters.keys()].filter(k => /verify_result/.test(k)),
      [],
    )
  })

  it('an sdk misuse refused before the wire never counts as a live round beside a real rejected proof', async t => {
    const h = await harness(t, 'clean')
    const misuse = await h.kernel.runProofScript({ ...proof, script: "kovo.log('observed')" })
    assert.equal(misuse.preflightRefused, true, JSON.stringify(misuse))
    assert.equal(misuse.reasonCode, 'sandbox_api_misuse')
    assert.equal(h.verdicts.length, 0)
    const live = await h.kernel.runProofScript(proof)
    assert.equal(live.preflightRefused, undefined, JSON.stringify(live))
    assert.deepEqual(
      h.verdicts.map(v => v['rejectedBy']),
      [live.reasonCode],
    )
    assert.equal(h.counters.get('coding_prove.preflight_refused'), 1)
  })
})
