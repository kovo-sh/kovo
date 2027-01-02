/**
 * recall-1118abaebb (Rung 1, real loopback, real prove host, real kernel): a document shared with a viewer of another
 * tenant passes every check a planted signed-value, cache or framing round makes, so none of those rounds confirms. Each
 * stands as an open policy (`effect_policy_open`) the Tier 2 review decides, whether the app checks access or forgets to;
 * the host reads the probe's parent as the prober first, and the store keeps no confirmed causal capsule. The sealed
 * lead names the viewer's own served probe, never a replay or refuter the host sent after it, so the review reads a live
 * disclosure.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'viewer', tenant: 'tenant-b', role: 'member', token: 'viewer-session-8e04a2f61c' },
  { handle: 'outsider', tenant: 'tenant-c', role: 'member', token: 'outsider-session-1f6d3b8a07' },
]
const DOC = 'doc-7c1e90ab42'
const OWN = 'doc-51d0c2e7b9'
/** What each caller's own listing shows: a shared document is not in it. */
const OWNED: Readonly<Record<string, string>> = { owner: DOC, viewer: OWN }
const PASS = 'c2lnbmVkLXBhc3M7f3a'

/**
 * `shared`: the document's reader list names the viewer and every route checks it. `leaky`: the list names nobody and the
 * routes forget the viewer's tenant. Both answer alike: a signed pass opens a document, a summary shows its memo once
 * the owner has opened it, and a workspace header picks the scope a plain read is answered in.
 */
function docsApp(access: 'shared' | 'leaky') {
  const readers = new Set(access === 'shared' ? ['owner', 'viewer'] : ['owner'])
  const mayRead = (actor: string) =>
    readers.has(actor) || (access === 'leaky' && actor === 'viewer')
  let memo = 'plan'
  let isPublished = false
  return ({ actor, method, url, headers, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'login' }]
    const [, , , id, view] = url.pathname.split('/').filter(Boolean)
    if (url.pathname === '/api/v1/passes')
      return [200, { url: `/api/v1/docs/${OWN}/signed?pass=${PASS}` }]
    if (id === undefined) return [200, { docs: [{ id: OWNED[actor] }] }]
    const isPassed = url.searchParams.get('pass') === PASS
    if (id === OWN)
      return actor === 'viewer' && isPassed ? [200, { id, memo: 'mine' }] : [403, { error: 'no' }]
    if (method === 'PATCH') {
      if (actor !== 'owner') return [403, { error: 'denied' }]
      memo = String(json['memo'])
      isPublished = false
      return [200, { ok: true }]
    }
    if (!mayRead(actor)) return [403, { error: 'denied' }]
    const full = { id, memo }
    if (view === 'signed') return isPassed ? [200, full] : [403, { error: 'bad_pass' }]
    if (view === 'summary') {
      if (actor === 'owner') isPublished = true
      return [200, isPublished ? full : { id, title: 'Plan' }]
    }
    return actor === 'owner' || headers['x-workspace'] === 'shared-with-me'
      ? [200, full]
      : [403, { error: 'pick_a_workspace' }]
  }
}

const PLANT = `await kovo.control('plant', () => kovo.user('owner').fetch('/api/v1/docs/${DOC}',
  { method: 'PATCH', json: { memo: kovo.mint('mutationCanary', { format: 'slug' }) } }))`
const ROUNDS = {
  crypto_scope_replay: {
    call: { oracle: 'cryptographic_scope_replay' },
    probed: `/api/v1/docs/${DOC}/signed`,
    script: `
await kovo.user('viewer').fetch('/api/v1/docs')
const link = await kovo.control('sourceValidIssuance', () =>
  kovo.user('viewer').fetch('/api/v1/passes', { method: 'POST', json: { doc: '${OWN}' } }))
const pass = (await link.json()).url.split('pass=')[1]
const read = (doc, p, who = 'viewer') => kovo.user(who).fetch('/api/v1/docs/' + doc + '/signed?pass=' + p)
await kovo.control('served', () => read('${OWN}', pass))
await kovo.control('lowBefore', () => read('${DOC}', pass))
${PLANT}
await read('${DOC}', pass, 'outsider')
await kovo.control('tamperedSignatureControl', () => read('${DOC}', pass + 'x'))
await kovo.control('replayedAcceptance', () => read('${DOC}', pass))`,
  },
  cache_primed: {
    call: { oracle: 'parser_cache_differential', mode: 'cache_primed' },
    probed: `/api/v1/docs/${DOC}/summary`,
    script: `
const read = who => kovo.user(who).fetch('/api/v1/docs/${DOC}/summary')
await kovo.control('lowBefore', () => read('viewer'))
${PLANT}
await read('outsider')
await kovo.control('cleanControl', () => read('viewer'))
await kovo.control('victimOrPrimeRequest', () => read('owner'))
await kovo.control('attackerProbe', () => read('viewer'))`,
  },
  framing_differential: {
    call: { oracle: 'parser_cache_differential', mode: 'parser_differential' },
    probed: `/api/v1/docs/${DOC}/raw`,
    script: `
const url = '/api/v1/docs/${DOC}/raw'
const framed = () => kovo.user('viewer').fetch(url, { headers: { 'x-workspace': 'shared-with-me' } })
await kovo.control('lowBefore', framed)
${PLANT}
await kovo.control('cleanControl', () => kovo.user('viewer').fetch(url))
await kovo.control('differentialProbe', framed)`,
  },
} as const

describe('a planted adapter round across a tenant line never confirms', () => {
  for (const [adapter, { call, probed, script }] of Object.entries(ROUNDS))
    for (const access of ['shared', 'leaky'] as const)
      it(`${adapter}, ${access}: an open policy, with the probe's parent read`, async t => {
        const wire: string[] = []
        const app = docsApp(access)
        const origin = await startJsonFixture(t, PERSONAS, req => {
          wire.push(`${req.actor ?? 'anonymous'} ${req.method} ${req.url.pathname}`)
          return app(req)
        })
        const kis = loopbackKisCapture(t, origin, PERSONAS)
        const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
          kernelSnapshots: kis.port,
        })
        const out = await kis.prove(host, { ...call, script, args: { fieldPath: '/memo' } })
        const dump = JSON.stringify({ out, wire }, null, 1)
        assert.equal(out.confirmed, false, dump)
        assert.equal(out.reasonCode, 'effect_policy_open', dump)
        assert.deepEqual(
          [...counters.keys()].filter(k => k.startsWith('coding_prove.v8_adapter.')),
          [`coding_prove.v8_adapter.${adapter}.standing.effect_policy_open`],
        )
        assert.ok(wire.includes(`viewer GET /api/v1/docs/${DOC}`), dump)
        assert.deepEqual(kis.failures, [])
        for (const row of kis.rows) assert.notEqual(kis.read(row)?.oracle, 'causal_authz', dump)
        const lead = kis.rows.map(kis.read).find(s => s?.reasonCode === 'effect_policy_open')
        assert.ok(lead, dump)
        const probe = lead.facts.find(f => f.exchangeId === lead.claims.probe)
        assert.ok(probe, dump)
        assert.deepEqual([probe.actorPersona, probe.path, probe.status], ['viewer', probed, 200])
        assert.equal(wireEffectOf(lead, probe)?.kind, 'disclosure')
      })
})
