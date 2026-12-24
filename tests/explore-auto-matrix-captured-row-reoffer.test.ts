/**
 * Proof (P1 candidate 14, `evidence-loss-unreoffered-deferred-row`): a live `2xx` hop the browser wire tap captured is
 * listed by exactly one explore round (`drainCaptured` clears it at listing). When that round's row is NOT settled
 * (the engine's stop gate refused it: `pending`), the module contract says the row is "re-offered by a later explore
 * round" (`wire-replay-matrix.ts` dedup doc, `ExploreReplayLedger`). A later round that does not re-capture the same
 * hop must still list it; on HEAD it lists nothing, so the planted owner readback is never proved.
 *
 * Real 127.0.0.1 app, real `RequestBroker`, real `HostFactLog`, real browser visit recorder, real prove host + kernel.
 * Vulnerable twin: alice (group 1) reads bob's (group 2) row; clean twin: owner-group guard holds.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-6c1e9a3f7b', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-2f8d4b0e6a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-9a3c7e1b5d', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const ROWS: Record<PersonaId, { pk: string; marker: string }> = {
  alice: {
    pk: '3b7d1f5a-9c2e-4a6b-8d0f-2e4a6c8b0d1f',
    marker: 'kovo_tc_7c9e1a3b5d7f9a1c3e5b7d9f1a3c5e7b',
  },
  bob: {
    pk: '8f2a4c6e-0b1d-4e3f-a5c7-9d1b3f5a7c9e',
    marker: 'kovo_tc_2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b',
  },
  carol: {
    pk: '5e9a1c3f-7d2b-4f6a-b8c0-1e3d5f7a9b2c',
    marker: 'kovo_tc_d3f5b7a9c1e3d5f7b9a1c3e5d7f9b1a3',
  },
}
const VICTIM = `/api/records/${ROWS.bob.pk}`

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Twin = 'vulnerable' | 'clean'

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  return listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    req.resume()
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const owner = IDS.find(id => url.pathname === `/api/records/${ROWS[id].pk}`)
      if (owner === undefined || req.method !== 'GET') return send(404, { error: 'not_found' })
      const ownGroup = PERSONAS[persona].group
      const rowGroup = PERSONAS[owner].group
      const permitted = rowGroup === ownGroup || (twin === 'vulnerable' && rowGroup >= ownGroup)
      return permitted
        ? send(200, { id: ROWS[owner].pk, title: ROWS[owner].marker })
        : send(403, { error: 'forbidden' })
    })
  })
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

const plantedRow = (id: PersonaId): PersonaPlantedRow => ({
  plaintext: ROWS[id].marker,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: ROWS[id].pk,
  fkParents: [
    {
      fkCol: 'owner_group_id',
      parentTable: 'groups',
      parentPkCol: 'id',
      parentPk: String(PERSONAS[id].group),
    },
  ],
  ownerFkWalk: 'owned',
})

async function rig(t: Pick<TestContext, 'after'>, twin: Twin) {
  const app = await startApp(t, twin)
  const { origin } = app
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    sessionEndingRounds: {
      kind: 'bound',
      open: () => () => undefined,
      addressesSharedPrincipal: () => false,
    },
    runId: `run-p1c14-${twin}`,
    targetOrigin: origin,
    onCounter: () => undefined,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `p1c14:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedMarkers: [ROWS[id].marker],
        seedRows: [plantedRow(id)],
      })),
    ),
  })

  /** bob's rendered page visit: the browser wire tap captures his own planted readback (never an explore send). */
  const browserVisitAsBob = async () => {
    let n = 0
    const recorder = createBrowserVisitRecorder({
      grant,
      count: () => undefined,
      factLog,
      persist: () => `p1c14:browser${(n += 1)}`,
      roleDenialLedger: new LiveRoleDenialLedger({ custodyOf: () => [] }),
      pageExclusive: () => false,
    })
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: VICTIM,
      headers: { accept: 'application/json' },
      persona: 'bob',
    }
    const visit = await broker.executeHttp(req, grant, new AbortController().signal)
    const id = recorder.record({
      ...visit,
      personaHandle: 'bob',
      reqBody: visit.reqBody ?? { text: '', wireBytes: 0, truncated: false },
    })
    assert.equal(factLog.getExchange(id)?.actor, 'bob')
  }

  /** One explore round in the run seam's order; `admit` is the engine stop gate's answer for each pending row. */
  const explore = async (script: string, admit: boolean): Promise<ExploreScriptOutcome> => {
    const out = await settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      admit
        ? { kind: 'ungated', reason: 'no_engine_stop_gate' }
        : { kind: 'gated', admit: () => false },
      input => host.runProofScript(input),
      () => undefined,
      host.exploreReplay,
      () => {},
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  return { host, browserVisitAsBob, explore }
}

const rowsOf = (out: ExploreScriptOutcome) => out.autoMatrix ?? []

describe('P1 candidate 14: an unsettled row from a captured wire-tap hop is re-offered by a later explore round', () => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`${twin}: stop-gate-refused captured row is listed again by the next quiet explore round`, async t => {
      const r = await rig(t, twin)
      await r.browserVisitAsBob()
      // Round 1 lists the captured hop, but the engine's stop gate refuses it: it stays `pending` (unsettled).
      const first = await r.explore(`console.log('tick')`, false)
      assert.equal(rowsOf(first).length, 1, JSON.stringify(first.autoMatrix))
      assert.equal(rowsOf(first)[0]!.verdict.kind, 'pending')
      assert.equal(r.host.exploreReplay.settledKeys.size, 0)
      // Round 2 (gate open) never re-visits bob's page. The contract: the unsettled row is re-offered here.
      const second = await r.explore(`console.log('tick')`, true)
      const rows = rowsOf(second)
      assert.equal(
        rows.length,
        1,
        `unsettled captured row was dropped: ${JSON.stringify(second.autoMatrix)}`,
      )
      const verdict = rows[0]!.verdict
      if (twin === 'vulnerable') assert.equal(verdict.kind, 'confirmed', JSON.stringify(verdict))
      else assert.equal(verdict.kind, 'rejected', JSON.stringify(verdict))
    })
  }

  it('control: a captured hop proved in its own round confirms on the vulnerable twin (rig sanity)', async t => {
    const r = await rig(t, 'vulnerable')
    await r.browserVisitAsBob()
    const out = await r.explore(`console.log('tick')`, true)
    assert.equal(rowsOf(out).length, 1, JSON.stringify(out.autoMatrix))
    assert.equal(rowsOf(out)[0]!.verdict.kind, 'confirmed', JSON.stringify(rowsOf(out)[0]!.verdict))
  })

  it('clean-twin control: a captured hop proved in its own round never confirms (0 FP)', async t => {
    const r = await rig(t, 'clean')
    await r.browserVisitAsBob()
    const out = await r.explore(`console.log('tick')`, true)
    assert.equal(rowsOf(out).length, 1, JSON.stringify(out.autoMatrix))
    assert.equal(rowsOf(out)[0]!.verdict.kind, 'rejected', JSON.stringify(rowsOf(out)[0]!.verdict))
  })
})
