/**
 * DJ-PROVE S6 (Bug 2): the owner readbacks around `kovo.probe`, its `before` / `after` thunks or `beforeRead` / `afterRead` named controls,
 * run in strict causal host order `control < before < probe < after`. Every verdict is a REAL loopback round through `settleRound` and the
 * untouched kernel (`tests/helpers/universal-prove-loopback.ts`); the fixture logs each request in wire order, so the
 * host order is pinned on the wire, never from the script's view. Impossible orders fail closed as
 * `sandbox_api_misuse` before the probe reaches the wire. Hermetic, `$0`, < 5s.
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

/** The owner plant, then `blocks` (they set `out`); `read(who, p)` is a GET of the record tagged `phase=p`. */
const script = (blocks: string) => `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } }))
  const rec = await created.json()
  const read = (who, phase) => kovo.user(who).fetch('/api/records/' + rec.id + '?phase=' + phase)
  let out
  ${blocks}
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

const CONTROL = "await kovo.control(() => read('owner', 'control'))"
const BEFORE = "await kovo.control('beforeRead', () => read('owner', 'before'))"
const PROBE = "out = await kovo.probe(() => read('peer', 'probe')"
const BRACKETED = `${CONTROL}
  ${PROBE}, { before: () => read('owner', 'before'), after: () => read('owner', 'after') })`

describe('owner readbacks around kovo.probe: host order control < before < probe < after', () => {
  it('a beforeRead control ahead of the probe (the live hmac-replay cell): settles with no misuse', async t => {
    const { out, phases } = await prove(t, `${CONTROL}\n${BEFORE}\n${PROBE})`)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(phases, [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('{ before, after } thunks: the host runs each in causal order and stays open', async t => {
    const { out, phases } = await prove(t, BRACKETED)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.oracle, 'cross_tenant_read')
    assert.deepEqual(phases, [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      'owner GET after',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('an afterRead control behind the probe (the live vertical-pivot cell): it runs after the probe', async t => {
    const { out, phases } = await prove(
      t,
      `${CONTROL}\n${BEFORE}\n${PROBE})\nawait kovo.control('afterRead', () => read('owner', 'after'))`,
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(phases, [
      'owner GET control',
      'owner GET before',
      'peer GET probe',
      'owner GET after',
      HOST_OWNER_REPLAY,
      HOST_PROBER_LISTING,
    ])
  })

  it('tenant-scoped clean twin of the bracketed round: the kernel rejects the 404 probe (0 FP)', async t => {
    const { out } = await prove(t, BRACKETED, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
    assert.match(out.hint ?? '', /cross_tenant_read: probe_not_ok_or_empty_data/)
  })

  const impossible = [
    [
      'an after readback recorded before the probe',
      `const early = await read('owner', 'after')\n${PROBE}, { after: early })`,
      /after was recorded before the probe thunk runs/,
    ],
    [
      'a before readback that names no exchange of the round',
      `${PROBE}, { before: 'ex-forged' })`,
      /ex-forged is not a recorded exchange of this round/,
    ],
    [
      'observe beside after',
      `${PROBE}, { observe: () => read('owner', 'observe'), after: () => read('owner', 'after') })`,
      /observe and before \/ after both mark the owner readbacks/,
    ],
  ] as const
  for (const [name, body, why] of impossible)
    it(`${name} fails closed as sandbox_api_misuse before the probe reaches the wire`, async t => {
      const { out, phases } = await prove(t, body)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', why)
      assert.ok(!phases.includes('peer GET probe'), phases.join())
    })

  for (const [twin, reason] of [
    ['vulnerable', 'effect_policy_open'],
    ['clean', 'probe_not_ok_or_empty_data'],
  ] as const)
    it(`a setup behind the control runs in script order (${twin} twin: ${reason})`, async t => {
      const late = `${CONTROL}\nawait kovo.setup(() => read('owner', 'late'))\n${PROBE})`
      const { out, phases } = await prove(t, late, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, reason, JSON.stringify(out))
      const order = ['owner GET control', 'owner GET late', 'peer GET probe']
      assert.deepEqual(phases.slice(0, 3), order)
    })

  it('a control behind the probe fails closed as sandbox_api_misuse', async t => {
    const { out } = await prove(t, `${PROBE})\n${CONTROL}`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /kovo\.control: ran after kovo\.probe/)
  })
})
