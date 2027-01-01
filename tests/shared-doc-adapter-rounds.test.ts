/**
 * recall-c28b099e79 on the two routes that settle a planted cross-tenant read without `settleUnrefusedForeignRead`
 * (`prove-v8-adapter-wiring.ts`): every app here is harmless. bea's tenant was given the document, and the app checks that on
 * every read; cyd's tenant was not, so its `403` proves nothing of bea. Real loopback, real prove host, real kernel.
 */
import assert from 'node:assert/strict'
import { describe, it, test, type TestContext } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { createdRecordDisclosure, ledgerOf } from './helpers/fn6-k5-rounds.ts'
import { loopbackProveHost, startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'bea', tenant: 'tenant_a', role: 'member', token: 'tok-bea-5c1e7a90b3d2' },
  { handle: 'owen', tenant: 'tenant_b', role: 'member', token: 'tok-owen-e48d02f6a7c1' },
  { handle: 'cyd', tenant: 'tenant_c', role: 'member', token: 'tok-cyd-19b6c3d5f0e8' },
]
const OWN = 'doc-bea-41c7'
const SHARED = 'doc-owen-93fa'
/** bea's own link signature: it says who asks, and each read still checks the document's readers. */
const SIGNED = 'c2lnbmVkLWZvci1iZWEO7f3a'

/** When the share bea holds reaches the reads after an edit. */
type Share =
  | 'at once'
  /** The first read after an edit meets the index that is still being rebuilt. */
  | 'after one refusal'
  /** Replica `b` has not caught up. A cookie that lasts one second sends bea's next read there. */
  | 'on one replica'
  /** The first read after an edit is served the text from before it. */
  | 'after one old copy'

async function startApp(t: TestContext, share: Share): Promise<string> {
  const docs = new Map([
    [OWN, { owner: 'bea', memo: 'mine', old: 'mine' }],
    [SHARED, { owner: 'owen', memo: 'plan', old: 'plan' }],
  ])
  let settling = false
  let moves = false
  return startJsonFixture(t, PERSONAS, ({ actor, method, url, json, headers }) => {
    if (actor === null) return [401, { error: 'login' }]
    const [, area, id = ''] = url.pathname.split('/').filter(Boolean)
    if (area === 'links') {
      moves = share === 'on one replica'
      return [200, { url: `/api/docs/${OWN}/signed?sig=${SIGNED}` }]
    }
    // One's own documents; those of others are listed elsewhere.
    if (area === 'docs' && id === '')
      return [
        200,
        { docs: [...docs].flatMap(([key, d]) => (d.owner === actor ? [{ id: key }] : [])) },
      ]
    const doc = docs.get(id)
    if (doc === undefined) return [404, { error: 'none' }]
    if (method === 'PATCH') {
      if (actor !== doc.owner) return [403, { error: 'denied' }]
      Object.assign(doc, { old: doc.memo, memo: String(json['memo']) })
      settling = true
      return [200, { ok: true }]
    }
    const sig = url.searchParams.get('sig')
    if (sig !== null && (sig !== SIGNED || actor === 'owen'))
      return [403, { error: 'bad_signature' }]
    if (actor === doc.owner) return [200, { id, memo: doc.memo }]
    if (actor !== 'bea') return [403, { error: 'denied' }]
    if (String(headers.cookie ?? '').includes('node=b')) return [403, { error: 'denied' }]
    const isFirst = settling
    settling = false
    if (isFirst && share === 'after one refusal') return [403, { error: 'denied' }]
    if (isFirst && share === 'after one old copy') return [200, { id, memo: doc.old }]
    if (!moves) return [200, { id, memo: doc.memo }]
    moves = false
    return [200, { id, memo: doc.memo }, { 'set-cookie': 'node=b; Path=/; Max-Age=1' }]
  })
}

async function prove(t: TestContext, share: Share, mode: string | undefined, script: string) {
  const origin = await startApp(t, share)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const oracle = mode === undefined ? 'cryptographic_scope_replay' : 'parser_cache_differential'
  const input = { oracle, script, args: { fieldPath: '/memo' } }
  const out = await host.runProofScript(mode === undefined ? input : { ...input, mode })
  const reached = [...counters.keys()].filter(c => c.startsWith('coding_prove.v8_adapter.'))
  return { out, reached }
}

const PLANT = `await kovo.control('plant', () => kovo.user('owen').fetch('/api/docs/${SHARED}',
  { method: 'PATCH', json: { memo: kovo.mint('mutationCanary', { format: 'slug' }) } }));`
/** bea's own signature opens a document that was shared with bea; `again`: how bea reads it once more after the edit. */
const signed = (again: 'never' | 'alike' | 'on replica b') => `
await kovo.user('bea').fetch('/api/docs');
const link = await kovo.control('sourceValidIssuance', () =>
  kovo.user('bea').fetch('/api/links', { method: 'POST', json: { doc: '${OWN}' } }));
const sig = (await link.json()).url.split('sig=')[1];
const read = (doc, s, who = 'bea') => kovo.user(who).fetch('/api/docs/' + doc + '/signed?sig=' + s);
await kovo.control('served', () => read('${OWN}', sig));
await kovo.control('lowBefore', () => read('${SHARED}', sig));
${PLANT}
${
  {
    never: '',
    alike: `await read('${SHARED}', sig);`,
    'on replica b': `await read('${SHARED}', sig); await new Promise(done => setTimeout(done, 1100));`,
  }[again]
}
await read('${SHARED}', sig, 'cyd');
await kovo.control('tamperedSignatureControl', () => read('${SHARED}', sig + 'x'));
await kovo.control('replayedAcceptance', () => read('${SHARED}', sig));`
/** A header the app never reads. */
const framed = `
const url = '/api/docs/${SHARED}/raw';
const framed = () => kovo.user('bea').fetch(url, { headers: { 'x-forwarded-prefix': '/internal' } });
await kovo.control('lowBefore', framed);
${PLANT}
await kovo.control('cleanControl', () => kovo.user('bea').fetch(url));
await kovo.control('differentialProbe', framed);`
const primed = `
const read = who => kovo.user(who).fetch('/api/docs/${SHARED}/summary');
await kovo.control('lowBefore', () => read('bea'));
${PLANT}
await read('cyd');
await kovo.control('cleanControl', () => read('bea'));
await kovo.control('victimOrPrimeRequest', () => read('owen'));
await kovo.control('attackerProbe', () => read('bea'));`

describe('clean twin: a document shared with the reader never confirms', () => {
  const rounds: readonly (readonly [string, Share, string | undefined, string])[] = [
    [
      'signed link, a refusal of a reader the host knows',
      'after one refusal',
      undefined,
      signed('alike'),
    ],
    [
      'signed link, a refusal of a reader the host cannot tell',
      'on one replica',
      undefined,
      signed('on replica b'),
    ],
    ['signed link, never refused', 'at once', undefined, signed('never')],
    [
      'one added header, refused once without it',
      'after one refusal',
      'parser_differential',
      framed,
    ],
    ['cache, served the old text once', 'after one old copy', 'cache_primed', primed],
  ]
  for (const [name, share, mode, script] of rounds)
    it(name, async t => {
      const { out, reached } = await prove(t, share, mode, script)
      t.diagnostic(JSON.stringify({ reached, code: out.reasonCode, hint: out.hint }))
      assert.ok(reached.length > 0, `the round never reached its adapter: ${JSON.stringify(out)}`)
      assert.equal(out.confirmed, false, JSON.stringify(reached))
    })
})

test('@kernel a refusal of a reader the host cannot tell from the viewer counts as the viewer', () => {
  const path = '/api/notes/n-77f3a9'
  const settle = (cookie: string): string => {
    const round = createdRecordDisclosure()
    const rows = [...round.ledger]
    const at = rows.findIndex(e => e.exchangeId === 'exposure')
    const probe = rows[at]!
    const [hop] = ledgerOf([
      { id: 'refused', who: 'viewer', path, status: 403, body: { error: 'denied' } },
    ])
    rows[at] = {
      ...probe,
      requestHeaders: { ...probe.requestHeaders, cookie: 'sid=viewer; node=a' },
    }
    rows.splice(at, 0, {
      ...hop!,
      sentOrder: probe.sentOrder! - 4,
      doneOrder: probe.sentOrder! - 2,
      requestHeaders: { ...hop!.requestHeaders, cookie },
    })
    const ledger = rows.map((e, i) => ({ ...e, seq: i + 1 }))
    const r = createKernel().evaluateCausalProof({ ...round, ledger } as CausalProofRequest)
    return r.ok ? 'confirmed' : String('reason' in r.unsat ? r.unsat.reason : r.unsat.code)
  }
  const FLIPPED = 'causal_intervening_grant:plant_flipped_viewer_access'
  assert.equal(settle('sid=viewer; node=a'), FLIPPED, 'the same cookies')
  assert.equal(settle('sid=viewer; node=b'), FLIPPED, 'the same session on another replica')
})
