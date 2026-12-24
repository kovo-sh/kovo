/**
 * Target-route attribution on every final seam verdict (`seam-verdict-target-route.ts`): each
 * `v9.option7.verify_result` row (confirmed AND rejected, agent `--prove` AND host-authored explore auto-matrix proofs)
 * carries `targetMethod` + query-stripped `targetPath` read from the run's sealed host fact log, never from a model
 * string; a verdict with no recorded exchange names its gap instead of a guessed route.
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
  ex('r2-probe', 'GET', '/files/7?token=abc')
  return factLog
}

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-41d8b6f2e0' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-c5a07e93b1' },
]
/** alice's host-planted seed marker (host marker grammar, `DbPlant` custody): file 7's initial note. */
const MARKER = 'kovo_tc_TgRtFl07Rw7q2wE9rT5yU1'

/** File 7 is alice's; `PUT` rewrites its note. The flaw: any signed-in caller reads it (`clean`: alice only, 403). */
function filesApp(twin: 'vulnerable' | 'clean') {
  let note = MARKER
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname !== '/files/7') return [404, { error: 'not_found' }]
    if (actor !== 'alice' && (twin === 'clean' || method !== 'GET'))
      return [403, { error: 'forbidden' }]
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
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      bump: () => {},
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
  return { kernel, verdicts, factLog }
}

/** alice plants a canary on file 7 and reads it back; bob probes `/files/7?token=` (the model claims another route). */
const proof: ProofScriptInput = {
  oracle: 'tenancy_canary',
  mode: 'read',
  targetPath: '/model/claimed/route',
  script: `
    const canary = kovo.mint('victimCanary')
    kovo.bind({ victimSetup: await kovo.http('alice', { method: 'PUT', url: '/files/7?token=abc', json: { note: canary } }) })
    kovo.bind({ control: await kovo.http('alice', '/files/7?token=abc') })
    await kovo.diff({ probe: () => kovo.http('bob', '/files/7?token=abc') })
  `,
}

/** The sealed fact of a verdict's target exchange. */
const factOf = (h: Awaited<ReturnType<typeof harness>>, v: Record<string, unknown> | undefined) =>
  h.factLog.getExchange(String(v?.['targetExchangeId'] ?? ''))

describe('verdictTargetRouteOf: sealed fact-log route only', () => {
  it('attributes the decisive exchange, uppercases the method and strips query + fragment', () => {
    const route = verdictTargetRouteOf(recordedLog(), {
      kind: 'two_round',
      probeExchangeId: 'r1-probe',
    })
    assert.deepEqual(route, {
      kind: 'attributed',
      source: 'decisive_exchange',
      method: 'GET',
      path: '/files/7',
      exchangeId: 'r1-probe',
    })
    assert.equal(routePathOf(''), '/')
  })

  it('single-hop attributes the last ordered cited exchange', () => {
    const route = verdictTargetRouteOf(recordedLog(), {
      kind: 'single_hop',
      evidenceRefs: ['r2-probe', 'r1-control'],
    })
    assert.equal(route.kind === 'attributed' && route.exchangeId, 'r2-probe')
    assert.equal(route.kind === 'attributed' && route.source, 'evidence_ref')
  })

  it('names the gap when no exchange was recorded or the run has no fact log (never a guessed route)', () => {
    const log = recordedLog()
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'two_round', probeExchangeId: null }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'two_round', probeExchangeId: 'forged' }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'single_hop', evidenceRefs: ['forged'] }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(
      verdictTargetRouteOf(null, { kind: 'two_round', probeExchangeId: 'r1-probe' }),
      {
        kind: 'unattributed',
        gap: 'fact_log_absent',
      },
    )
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
    // The route is the sealed exchange's own method and query-stripped path (the broker seals a redacted query).
    assert.equal(factOf(h, v)?.method, 'GET')
    assert.equal(factOf(h, v)?.pathAndQuery, '/files/7?[redacted]')
  })

  it('a confirmed agent proof names its round-2 probe route', async t => {
    const h = await harness(t, 'vulnerable')
    const out = await h.kernel.runProofScript(proof)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const [v] = h.verdicts
    assert.equal(v?.['outcome'], 'confirmed')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
    const fact = factOf(h, v)
    assert.equal(fact?.method, 'GET')
    assert.equal(fact?.pathAndQuery, '/files/7?[redacted]')
    assert.equal(fact?.actor, 'bob')
    // The round-2 probe: the last bob read of file 7 with the probe's query (the host then reads it as bob without the
    // owner-sent query, the query scope witness, and bob's own `/files` listing).
    const bobReads = h.factLog
      .orderedExchanges()
      .filter(
        f => f.actor === 'bob' && f.method === 'GET' && f.pathAndQuery === '/files/7?[redacted]',
      )
    assert.equal(bobReads.length, 2, 'one probe per round')
    assert.equal(v?.['targetExchangeId'], bobReads.at(-1)?.exchangeId)
  })

  it('a preflight refusal with no wire names its gap instead of a route', async t => {
    const h = await harness(t, 'vulnerable')
    const out = await h.kernel.runProofScript({
      ...proof,
      script: "await kovo.http('bob', '/files/7?token=abc'",
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.preflightRefused, true, JSON.stringify(out))
    assert.equal(h.factLog.orderedExchanges().length, 0, 'a preflight refusal sends no wire')
    const [v] = h.verdicts
    assert.equal(v?.['targetMethod'], undefined)
    assert.equal(v?.['targetPath'], undefined)
    assert.equal(v?.['targetRouteSource'], 'unattributed')
    assert.equal(v?.['targetRouteGap'], 'no_recorded_exchange')
  })

  it('an explore auto-matrix row settles as source explore_auto_matrix with its sealed route', async t => {
    const h = await harness(t, 'clean')
    const out = await h.kernel.runExploreScript({
      script: "await kovo.http('alice', '/files/7?token=abc')",
      autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
    })
    assert.equal(out.autoMatrix?.[0]?.verdict.kind, 'rejected', JSON.stringify(out.autoMatrix))
    assert.equal(h.verdicts.length, 1)
    const [v] = h.verdicts
    assert.equal(v?.['source'], 'explore_auto_matrix')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
  })
})
