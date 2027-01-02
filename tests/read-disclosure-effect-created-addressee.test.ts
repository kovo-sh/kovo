/**
 * @kernel P0 kernel-r305-fn6-k5-causal-ef-5561fae0efc6-p0-33ccbf54b8: an owner create that names the viewer (a direct
 * message to its short account id) entitles the viewer to the record, so `created_by_plant` never confirms it. The
 * corpus case replays both sides; Family BM (`clean-twin-mutators-r305-bm-created-record-addressee.mts`) replays the
 * class over the confirming capsules, and the live round runs through the real `cross_tenant_read` producer.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'

import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import * as envelopeNoise from '../scripts/lib/clean-twin-mutators-noise-envelope.mts'
import * as i18nNoise from '../scripts/lib/clean-twin-mutators-noise-i18n.mts'
import { R305_BM_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-bm-created-record-addressee.mts'
import { kisSeedsOf, type CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import type { ReadDisclosureReject } from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { createdRecordDisclosure, SECRET, type Row } from './helpers/fn6-k5-rounds.ts'

const kernel = createKernel()
const settle = (request: CausalProofRequest): string => {
  const r = kernel.evaluateCausalProof(request)
  if (r.ok) return 'confirmed'
  return String('reason' in r.unsat ? r.unsat.reason : r.unsat.code)
}
const CLEAN_TWIN_MUTATORS_NOISE = [
  ...envelopeNoise.MUTATOR_FAMILY_MODULE.mutators,
  ...i18nNoise.MUTATOR_FAMILY_MODULE.mutators,
]
const NAMED: ReadDisclosureReject = 'plant_names_viewer'
const me = (body: unknown, over: Partial<Row> = {}): Row => ({
  id: 'me',
  who: 'viewer',
  path: '/api/me',
  body,
  ...over,
})
const sent = (extra: Record<string, unknown>) => ({ send: { memo: SECRET, ...extra } })

interface Corpus {
  readonly id: string
  readonly causalSealerPins: readonly (CausalSealerPin & {
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  })[]
}
const corpusOf = (file: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${file}`, import.meta.url), 'utf8')) as Corpus
const corpus = corpusOf('r305-created-record-addressee-83b8502479cf-fp.json')
const spelled = corpusOf('r305-created-record-addressee-address-spelling-fp.json')
for (const pin of [...corpus.causalSealerPins, ...spelled.causalSealerPins])
  test(`@kernel corpus ${pin.side}: ${pin.id}`, () => {
    assert.equal(settle(pin.request), pin.expected.reason)
  })

test('@kernel FP: a create that names the viewer on any plane never confirms', () => {
  const account = { id: 7, name: 'vera' }
  const rounds: Record<string, Parameters<typeof createdRecordDisclosure>[0]> = {
    'number in the body': { before: [me(account)], plant: sent({ to: 7 }) },
    'account read after the round': { after: [me(account)], plant: sent({ to: 7 }) },
    'inside a member list': { before: [me(account)], plant: sent({ members: ['3', '7'] }) },
    'prefixed id': { before: [me(account)], plant: sent({ to: 'user:7' }) },
    'user name': { before: [me(account)], plant: sent({ to: '@Vera' }) },
    'target path': { before: [me(account)], plant: { path: '/api/users/7/notes' } },
    'shared group': { before: [me({ id: 9, teams: [4] })], plant: sent({ team: 4 }) },
    'link to the account': {
      before: [me({ self: '/api/users/7' })],
      plant: sent({ to: 7 }),
    },
    'recipient only in the response': {
      before: [me(account)],
      plant: { body: { id: 'n-77f3a9', to: 7 } },
    },
    'unread account page': {
      before: [me('<p>Account 7</p>', { headers: { 'content-type': 'text/html' } })],
      plant: sent({ to: 7 }),
    },
  }
  for (const [name, round] of Object.entries(rounds))
    assert.equal(settle(createdRecordDisclosure(round)), NAMED, name)
})

test('@kernel TP twin: values that name somebody else, and later sights of the leak, still confirm', () => {
  const rich = { id: 318, ok: true, createdAt: '2026-12-07T10:05:07Z' }
  const before = [me({ id: 7, name: 'vera', plan: 'free' })]
  const plant = { ...sent({ to: 12, title: 'Quarter 17' }), body: rich }
  const listed: Row = {
    id: 'list',
    who: 'viewer',
    path: '/api/notes',
    body: { items: [{ id: 318, memo: SECRET }] },
  }
  assert.equal(
    settle(createdRecordDisclosure({ id: 318, before, plant, after: [listed] })),
    'confirmed',
  )
  const peerNamed = [{ ...me({ id: 12 }), id: 'peer-me', who: 'peer' }]
  assert.equal(settle(createdRecordDisclosure({ id: 318, before: peerNamed, plant })), 'confirmed')
})

test('@kernel a constant member of every body names nobody only when the refused outsider reads it too', () => {
  const env = { _schema: { revision: 3 }, _caption: 'Summary' }
  type Over = {
    peerMe?: Record<string, unknown>
    mine?: Record<string, unknown>
    at?: 'before'
    peer?: number
  }
  const round = (shared: Record<string, unknown>, o: Over = {}): string => {
    const req = createdRecordDisclosure({
      before: [me({ id: 7, ...shared, ...o.mine })],
      plant: { body: { id: 'n-77f3a9', ...shared } },
    })
    const [mine, plant, peer, ...rest] = req.ledger
    const peerMe = {
      ...mine!,
      exchangeId: 'peer-me',
      actorPersona: 'peer',
      requestHeaders: peer!.requestHeaders,
      responseBody: JSON.stringify(o.peerMe ?? { id: 9, ...shared }),
    }
    const refusal = { ...peer!, status: o.peer ?? 403 }
    const rows =
      o.at === 'before'
        ? [mine!, peerMe, plant!, refusal, ...rest]
        : [mine!, plant!, refusal, peerMe, ...rest]
    const ledger = rows.map((x, i) => ({
      ...x,
      seq: i + 1,
      sentOrder: 10 * (i + 1),
      doneOrder: 10 * (i + 1) + 5,
    }))
    return settle({ ...req, ledger } as CausalProofRequest)
  }
  assert.equal(round(env), 'confirmed')
  // The same member differs per reader, was read before the create, or the outsider never answered it.
  assert.equal(round({ customer_id: 7 }, { peerMe: { id: 9, customer_id: 9 } }), NAMED)
  assert.equal(round({ team: 4 }, { at: 'before' }), NAMED)
  assert.equal(round(env, { peerMe: { id: 9 } }), NAMED)
  assert.notEqual(round(env, { peer: 401 }), 'confirmed')
  // The viewer's own id under another member still names it.
  assert.equal(round({ support: 7 }), NAMED)
})

test('@kernel TP twin: benign envelope noise on every served body keeps the confirming rounds', () => {
  for (const seed of kisSeedsOf([corpus, spelled]).filter(s => s.side === 'tp'))
    for (const m of CLEAN_TWIN_MUTATORS_NOISE) {
      const r = m.mutate(seed.capture().subject)
      assert.ok(r.applied, `${m.name} applies to ${seed.id}`)
      assert.equal(evaluateFuzzSubject(r.mutated).confirmed, true, `${m.name} ${seed.id}`)
    }
})

test('@kernel TP twin: a digit run inside the random secret names nobody', () => {
  const value = `kv7-${SECRET.slice(0, 20)}-7-abcdef7`
  const swapped = JSON.stringify(createdRecordDisclosure({ before: [me({ id: 7 })] })).replaceAll(
    SECRET,
    value,
  )
  const request = JSON.parse(swapped) as Extract<
    CausalProofRequest,
    { readonly family: 'sensitive_disclosure' }
  >
  assert.ok(request.disclosure.kind === 'secret_mint')
  const mint = {
    ...request.disclosure.mint,
    alphabet: 'abcdefghijklmnopqrstuvwxyz0123456789-',
    length: value.length,
  }
  assert.equal(settle({ ...request, disclosure: { ...request.disclosure, mint } }), 'confirmed')
})

test('@kernel every Family BM variant applies to the confirming rounds and rejects', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_bm_created_record_addressee',
  )
  assert.equal(family.length, R305_BM_VARIANTS.addressCreatedRecordToViewer.length)
  const seeds = kisSeedsOf([corpus, spelled]).filter(s => s.side === 'tp')
  assert.ok(seeds.length > 0)
  for (const seed of seeds)
    for (const m of family) {
      const { subject } = seed.capture()
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, seed.id)
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.variant} applies to ${seed.id}`)
      assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, m.name)
    }
})

const TENANTS = { owner: 'tenant-a', viewer: 'tenant-b', peer: 'tenant-c' } as const
const ACCOUNTS = { owner: 3, viewer: 7, peer: 9 } as const
type Who = keyof typeof TENANTS

/** Notes with a recipient; `guarded` shows one to its recipient and its author only, else to anyone but the peer. */
async function proveRead(t: TestContext, guarded: boolean, to: number) {
  const saved = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })
  const secretOf = {} as Record<Who, string>
  const byToken = new Map<string, Who>()
  for (const who of Object.keys(TENANTS) as Who[]) {
    secretOf[who] = `bm_${who}_${randomBytes(12).toString('hex')}`
    byToken.set(`Bearer ${secretOf[who]}`, who)
  }
  const notes = new Map<string, { readonly memo: string; readonly to: number }>()
  const route = (who: Who | undefined, method: string, path: string, raw: string) => {
    if (who === undefined) return [401, { error: 'login' }] as const
    if (path === '/api/me') return [200, { id: ACCOUNTS[who] }] as const
    if (method === 'POST') {
      const id = 318 + notes.size
      notes.set(`/api/notes/${id}`, JSON.parse(raw) as { memo: string; to: number })
      return [201, { id }] as const
    }
    const note = notes.get(path)
    if (note === undefined) return [404, { error: 'none' }] as const
    const readable = guarded ? [note.to, ACCOUNTS.owner].includes(ACCOUNTS[who]) : who !== 'peer'
    return readable ? ([200, { memo: note.memo }] as const) : ([403, { error: 'denied' }] as const)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
      const who = byToken.get(req.headers.authorization ?? '')
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, body] = route(who, req.method ?? 'GET', pathname, raw)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  const live = exportedArtifactLiveHost(listener.origin, TENANTS, secretOf)
  t.after(live.close)
  const script = `await kovo.user('viewer').fetch('/api/me')
const memo = kovo.mint('mutationCanary', { format: 'slug' })
const made = await kovo.user('owner').fetch('/api/notes', { method: 'POST', json: { memo, to: ${to} } })
const { id } = await made.json()
await kovo.probe(() => kovo.user('viewer').fetch('/api/notes/' + id))
`
  return live.host.runProofScript({ oracle: 'cross_tenant_read', script })
}

// AKS-M4-READ-IDOR: nobody refused the viewer either message, so neither live round reaches this leaf (pinned above): both
// stay open for the policy review, which reads whom the planting write names.
test('@kernel live FP: a direct message its recipient reads never confirms', async t => {
  const out = await proveRead(t, true, ACCOUNTS.viewer)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'effect_policy_open', String(out.hint))
})
test('@kernel live TP twin: a message to somebody else the viewer reads stays an open policy', async t => {
  const out = await proveRead(t, false, 12)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'effect_policy_open', String(out.hint))
})
