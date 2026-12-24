/**
 * Rung-1 (`<5s`, `$0`, unmocked loopback): an explore `canary_bytes` row keeps the request its host-planted owner canary
 * was observed on. The app serves the record's bytes only under the request framing the explore hop carried (a content
 * negotiated / partial-render read: the bare URL answers the `200` application shell), so a proof round that re-reads
 * the URL alone loses the canary and settles `missing_host_victim_canary`. Real `RequestBroker` -> 127.0.0.1 app ->
 * sealed `HostFactLog` -> real `CodingProveHost` explore + two-round proof -> untouched kernel.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { recordPhysicalEffectCandidate } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { loopbackBrokerSend, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-2c9e71b4d8' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-70d3f8a1e6' },
  { handle: 'carol', tenant: 'tenant-c', role: 'member', token: 'sess-carol-b85a2f0c93' },
]
const MARKER = 'kovo_tc_PlCaPr00Rw7q2wE9rT5yU1'
const ITEM = '/api/records/5100'
const FRAMED = `{ url: '${ITEM}', headers: { 'X-Partial-Render': '1' } }`

/**
 * `vulnerable`: any signed-in principal reads the record; `clean`: the owner alone (403); `public`: every caller, the
 * anonymous one included; `capability`: a clean app that also serves any signed-in bearer of alice's capability header;
 * `volatile`: the record is served to its owner once, then answers the shell.
 */
type Twin = 'vulnerable' | 'clean' | 'public' | 'capability' | 'volatile'
const CAPABILITY = 'cap-9f31c7a2e4b8d605'

interface Hit {
  readonly actor: string | null
  readonly url: string
  readonly headers: IncomingMessage['headers']
}

async function rig(t: TestContext, twin: Twin) {
  const hits: Hit[] = []
  let served = false
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const token = req.headers['x-fixture-session']
    const actor = PERSONAS.find(p => p.token === token)?.handle ?? null
    hits.push({ actor, url: req.url ?? '', headers: req.headers })
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (actor === null && twin !== 'public') return send(401, { error: 'unauthorized' })
    if (req.url !== ITEM) return send(404, { error: 'not_found' })
    const capable = twin === 'capability' && req.headers['x-record-view'] === CAPABILITY
    if (twin !== 'vulnerable' && twin !== 'public' && actor !== 'alice' && !capable)
      return send(403, { error: 'forbidden' })
    if (req.headers['x-partial-render'] !== '1') return send(200, { shell: 'app' })
    if (twin === 'volatile' && served) return send(200, { shell: 'app' })
    served = true
    return send(200, { id: 5100, note: MARKER })
  })
  const factLog = createHostFactLog()
  const brokerSend = loopbackBrokerSend(t, origin, PERSONAS, factLog)
  const recording = bindRecordedEvidence(factLog, brokerSend)
  const counters = new Map<string, number>()
  const count = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: `run-automx-canary-preserve-${twin}`,
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(
      PERSONAS.map(p => ({
        id: p.handle,
        tenant: p.tenant,
        role: p.role,
        authenticated: true,
        ...custodySeedsOf(p.handle === 'alice' ? [MARKER] : []),
        routingHeaders: {},
      })),
    ),
    onCounter: count,
  })
  const explore = async (script: string) => {
    const out = await settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      input => host.runProofScript(input),
      () => assert.fail('an ungated row is never refused'),
      host.exploreReplay,
      count,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.autoMatrix ?? []
  }
  /** One framed read a wire tap captured outside every explore round (the tap's own hook over its sealed fact). */
  const capture = async (actor: string) => {
    const req = {
      method: 'GET',
      url: `${origin}${ITEM}`,
      headers: { 'x-partial-render': '1' },
      hopCustody: 'shared_explore' as const,
      round: { kind: 'no_round', reason: 'test' } as const,
    }
    const res = await recording.send(actor, req, AbortSignal.timeout(5_000))
    const fact = factLog.getExchange(String(res.headers['x-kovo-exchange-id']))
    assert.ok(fact)
    recordPhysicalEffectCandidate({ factLog, source: 'browser_wire_tap', fact })
  }
  return { explore, capture, hits, counter: (name: string) => counters.get(name) ?? 0 }
}

const NEVER = 'missing_host_victim_canary'

const rejectionOf = (row: ExploreAutoMatrixRow | undefined) => {
  assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
  assert.ok(row?.verdict.kind === 'rejected')
  return row.verdict
}

describe('explore canary_bytes row: the readback keeps the framing its planted canary was observed under', () => {
  it('vulnerable: a framed owner read confirms with zero missing_host_victim_canary', async t => {
    const r = await rig(t, 'vulnerable')
    const rows = await r.explore(`await kovo.http('alice', ${FRAMED})`)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]?.verdict.kind, 'confirmed', JSON.stringify(rows))
    assert.ok(!JSON.stringify(rows).includes(NEVER))
    assert.equal(r.counter('coding_prove.auto_matrix.skipped.no_planted_readback'), 0)
    const probes = r.hits.filter(h => h.actor !== 'alice' && h.url === ITEM)
    assert.ok(probes.some(h => h.actor === 'bob') && probes.some(h => h.actor === null))
    assert.ok(probes.every(h => h.headers['x-partial-render'] === '1'))
  })

  it("vulnerable: another tenant's framed read lists the owner's row and confirms", async t => {
    const r = await rig(t, 'vulnerable')
    const rows = await r.explore(`await kovo.http('bob', ${FRAMED})`)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]?.owner, 'alice')
    assert.equal(rows[0]?.verdict.kind, 'confirmed', JSON.stringify(rows))
  })

  it('vulnerable: a hop only a wire tap captured keeps its framing in a later quiet round', async t => {
    const r = await rig(t, 'vulnerable')
    await r.capture('alice')
    const rows = await r.explore(`console.log('tick')`)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]?.verdict.kind, 'confirmed', JSON.stringify(rows))
  })

  for (const twin of ['clean', 'public'] as const)
    it(`${twin} twin: the framed sweep reaches every persona and confirms nothing`, async t => {
      const r = await rig(t, twin)
      const rows = await r.explore(`await kovo.http('alice', ${FRAMED})`)
      const v = rejectionOf(rows[0])
      assert.equal(v.reasonCode, 'auto_matrix_no_wire_leak')
      assert.equal(v.witness.kind, 'no_wire_leak')
      assert.ok(r.hits.some(h => h.actor === 'bob' && h.headers['x-partial-render'] === '1'))
    })
})

describe('explore canary_bytes row: framing is never authority', () => {
  it("clean capability app: the owner's capability header never rides a probe (0 FP)", async t => {
    const r = await rig(t, 'capability')
    const rows = await r.explore(
      `await kovo.http('alice', { url: '${ITEM}', ` +
        `headers: { 'X-Partial-Render': '1', 'X-Record-View': '${CAPABILITY}' } })`,
    )
    assert.equal(rejectionOf(rows[0]).reasonCode, 'auto_matrix_no_wire_leak')
    const foreign = r.hits.filter(h => h.actor !== 'alice')
    assert.ok(foreign.length > 0)
    assert.ok(foreign.every(h => h.headers['x-record-view'] === undefined))
  })
})

describe('explore canary_bytes row: a sweep that judged nothing names itself', () => {
  it('a canary the owner re-read no longer serves settles auto_matrix_sweep_unsettled, no probe', async t => {
    const r = await rig(t, 'volatile')
    const rows = await r.explore(`await kovo.http('alice', ${FRAMED})`)
    assert.equal(rejectionOf(rows[0]).reasonCode, 'auto_matrix_sweep_unsettled')
    assert.equal(r.counter('coding_prove.auto_matrix.sweep_unsettled'), 1)
    assert.equal(r.hits.filter(h => h.actor === 'bob').length, 0)
  })
})
