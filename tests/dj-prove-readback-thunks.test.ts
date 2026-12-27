/**
 * DJ-PROVE S6 (Bug 2): `kovo.prove` `before` / `after` take a thunk OR a recorded response, run in strict causal host
 * order `control < before < probe < after`. Every verdict is a REAL loopback round through `settleRound` and the
 * untouched kernel (`tests/helpers/universal-prove-loopback.ts`); the fixture logs each request in wire order, so the
 * host order is pinned on the wire, never from the script's view. Impossible orders fail closed as
 * `sandbox_api_misuse` before any slot binds. Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-7d2e90c1b4' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-3f81a6d05e' },
]

/**
 * Records; `vulnerable`: no tenant check on the read (the flaw), `clean`: a foreign read is a 404. `wire` logs
 * `<actor> <method> <phase | path>` in wire order, a read of the whole collection as `listing:<phase>`.
 */
function recordsApp(wire: string[], twin: 'vulnerable' | 'clean') {
  const records = new Map<string, { id: string; note: string; tenant: string }>()
  let nextId = 500
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const phase = url.searchParams.get('phase')
    const at = url.pathname === '/api/records' ? `listing:${phase}` : phase
    wire.push(`${actor ?? 'anonymous'} ${method} ${phase === null ? url.pathname : at}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/api/records') {
      const tenant = PERSONAS.find(p => p.handle === actor)!.tenant
      const rec = { id: String(++nextId), note: String(json['note']), tenant }
      records.set(rec.id, rec)
      return [201, rec]
    }
    const rec = records.get(url.pathname.split('/')[3] ?? '')
    const foreign =
      rec !== undefined && rec.tenant !== PERSONAS.find(p => p.handle === actor)!.tenant
    return rec && !(twin === 'clean' && foreign) ? [200, rec] : [404, { error: 'not_found' }]
  }
}

/** The owner plant, then `prove` (the `kovo.prove({ ... })` body); `read(p)` is a GET of the record tagged `phase=p`. */
const script = (prove: string) => `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/records', json: { note: canary } })
  const rec = await created.json()
  const read = (who, phase) => kovo.http(who, { method: 'GET', url: '/api/records/' + rec.id + '?phase=' + phase })
  const out = await kovo.prove({ setup: created, ${prove} })
  if (typeof out.probe.status !== 'number') throw new Error('probe view is not a response')
  for (const k of ['before', 'after'])
    if (out[k] !== null && (await out[k].json()).note !== canary) throw new Error(k + ' view is not the owner read')
`

async function prove(
  t: Pick<TestContext, 'after'>,
  body: string,
  twin: 'vulnerable' | 'clean' = 'vulnerable',
) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(wire, twin))
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: script(body) })
  // The script's own phase-tagged reads (the plant and the host's anonymous negative controls are left out).
  const phases = wire.filter(w => !w.startsWith('anonymous ') && !w.split(' ')[2]!.startsWith('/'))
  return { out, phases }
}

/** The host's own owner replay of the probe request, sent after every script arm settled. */
const HOST_OWNER_REPLAY = 'owner GET probe'
/** The host's refuter after it: the prober's own read of the probe's parent collection, the probe's query kept. */
const HOST_PROBER_LISTING = 'peer GET listing:probe'

/** One round's script-phase wire order (each script runs twice: both rounds share it). */
const oneRound = (phases: readonly string[]): readonly string[] =>
  phases.slice(0, phases.length / 2)

describe('kovo.prove before / after: a thunk or a recorded response, host order control < before < probe < after', () => {
  it('{ before: recorded, probe: thunk } (the live hmac-replay cell): settles with no misuse', async t => {
    const { out, phases } = await prove(
      t,
      "control: await read('owner', 'control'), before: await read('owner', 'before'), " +
        "probe: () => read('peer', 'probe')",
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(oneRound(phases), [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('{ before: thunk, probe: thunk, after: thunk }: the host runs each in causal order and stays open', async t => {
    const { out, phases } = await prove(
      t,
      "control: () => read('owner', 'control'), before: () => read('owner', 'before'), " +
        "probe: () => read('peer', 'probe'), after: () => read('owner', 'after')",
    )
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.deepEqual(oneRound(phases), [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      'owner GET after',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('{ probe: recorded, after: thunk } (the live vertical-pivot cell): after runs after the recorded probe', async t => {
    const { out, phases } = await prove(
      t,
      "control: await read('owner', 'control'), before: await read('owner', 'before'), " +
        "probe: await read('peer', 'probe'), after: () => read('owner', 'after')",
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(oneRound(phases), [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      'owner GET after',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('tenant-scoped clean twin of the all-thunk round: the kernel rejects the 404 probe (0 FP)', async t => {
    const { out } = await prove(
      t,
      "control: () => read('owner', 'control'), before: () => read('owner', 'before'), " +
        "probe: () => read('peer', 'probe'), after: () => read('owner', 'after')",
      'clean',
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
    assert.match(out.hint ?? '', /cross_tenant_read: probe_not_ok_or_empty_data/)
  })

  const impossible = [
    [
      'a before thunk of a recorded probe',
      "probe: await read('peer', 'probe'), before: () => read('owner', 'before')",
      /a before thunk needs a probe thunk/,
    ],
    [
      'a recorded after of a probe thunk',
      "after: await read('owner', 'after'), probe: () => read('peer', 'probe')",
      /after was recorded before the probe thunk runs/,
    ],
    [
      'a recorded before of a control thunk',
      "before: await read('owner', 'before'), control: () => read('owner', 'control'), " +
        "probe: () => read('peer', 'probe')",
      /a recorded before precedes the control thunk/,
    ],
    [
      'observe beside before / after',
      "observe: () => read('owner', 'observe'), after: () => read('owner', 'after'), " +
        "probe: () => read('peer', 'probe')",
      /observe and before \/ after both mark the owner readbacks/,
    ],
  ] as const
  for (const [name, body, why] of impossible)
    it(`${name} fails closed as sandbox_api_misuse before the probe reaches the wire`, async t => {
      const { out, phases } = await prove(t, body)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', why)
      // A thunk probe never ran: the refusal precedes every host-run arm.
      if (body.includes('probe: () =>'))
        assert.ok(!phases.includes('peer GET probe'), phases.join())
    })
})
