/**
 * `tenancy_canary` server-rendered HTML bindings @kernel (fix-tenancy-html-prg-collection-and-query-id).
 *
 * Vulnerable cases confirm: 1a collection-`Location` PRG (id from the owner's later show-page readback), 1b HTML
 * tenant-selector collection probe, 1c query-carried created id, J-N1 declared `tenant_ref` path-prefix swap, J-N1b PRG
 * write mode (mutation canary in the owner's later HTML readback) and J-N2 HTML victim-seed template id segment. Clean twins
 * (flash replay, pre-existing id, sidebar ambiguity, public listing, `?page=N` shared listing, anon-only control, third-tenant
 * / non-tenant / unrelated prefix, pre-probe or self-sent mutation readback) reject. The three R3-05 FP corpus pins replay here
 * through `evaluateTenancyCanary` directly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_4c7e1a9d3b6f48a2c0e5d8b1f7a3c962'
const MUT = 'kovo_tc_9b2d6f1e8a3c47d5b0e9f4a2c6d1e873'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const q = s.path.split('?')[1]
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    ...(q ? { query: Object.fromEntries(new URLSearchParams(q)) } : {}),
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Item</h1><form><input name="title" value="${title}"></form></body></html>`
const LOGIN = { status: 302, headers: { location: '/login/' } }
const create = (loc: string, path = '/items/new', html = ''): Spec => ({
  id: 'setup',
  seq: 10,
  actor: OWNER,
  method: 'POST',
  path,
  status: 302,
  form: `title=${CANARY}`,
  html: html || undefined,
  headers: { location: loc, 'set-cookie': 'sessionid=r1; HttpOnly' },
  fp: 'fp-b0',
})
const own = (id: string, seq: number, path: string, html: string, fp = 'fp-b1'): Spec => ({
  id,
  seq,
  actor: OWNER,
  path,
  html,
  fp,
})

interface ReadRound {
  readonly setup: Spec
  readonly owner: readonly Spec[]
  readonly probe: Partial<Spec> & { readonly path: string }
  readonly baseline?: Spec
  readonly controls?: readonly Spec[]
  readonly anon?: Partial<Spec>
  readonly earlier?: readonly Spec[]
}
function readVerdict(r: ReadRound): string {
  const probe = ex({ id: 'prb', seq: 30, actor: PROBER, html: page(CANARY), ...r.probe })
  const anon = ex({ id: 'anon', seq: 40, actor: null, path: probe.path, ...LOGIN, ...r.anon })
  const setup = ex(r.setup),
    controls = (r.controls ?? []).map(ex),
    baseline = r.baseline ? ex(r.baseline) : undefined
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    probeExchange: probe,
    controlExchanges: controls,
    anonExchanges: [anon],
    transcript: [
      ...(r.earlier ?? []).map(ex),
      setup,
      ...r.owner.map(ex),
      ...(baseline ? [baseline] : []),
      ...controls,
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// 1a: POST /items/new -> 302 /items/ (collection); the owner's later show page /items/4 echoes the canary.
const collectionRound = (o: Partial<ReadRound> = {}): ReadRound => ({
  setup: create('/items/'),
  owner: [
    own('follow', 11, '/items/', '<a href="/items/4">x</a><p class="flash">Saved</p>'),
    own('show', 12, '/items/4', page(CANARY)),
  ],
  probe: { path: '/items/4' },
  ...o,
})
describe('1a collection-Location PRG binding', () => {
  it('binds the one fresh id the owner reads back below the collection Location', () => {
    assert.equal(readVerdict(collectionRound()), 'effect_policy_open')
  })
  it('flash replay: only the first exchange after the redirect echoes the canary', () => {
    const owner = [
      own('flash', 11, '/items/9', `<p class="flash">Rejected: ${CANARY}</p>`),
      own('again', 12, '/items/9', page('untitled')),
    ]
    assert.equal(
      readVerdict(collectionRound({ owner, probe: { path: '/items/9' } })),
      'effect_policy_open',
    )
  })
  it('an id seen before the create (pre-existing object) never binds', () => {
    const earlier = [own('browse', 2, '/items/', '<a href="/items/4">old</a>', 'fp-b0')]
    assert.equal(readVerdict(collectionRound({ earlier })), 'effect_policy_open')
  })
  it('two distinct show pages echoing the canary (sidebar) are ambiguous', () => {
    const owner = [
      ...collectionRound().owner,
      own('other', 13, '/items/7', `<aside>${CANARY}</aside>`),
    ]
    assert.equal(readVerdict(collectionRound({ owner })), 'effect_policy_open')
  })
  it('the create request naming the id (client-chosen) never binds', () => {
    const setup = { ...create('/items/'), form: `title=${CANARY}&pk=4` }
    assert.equal(readVerdict(collectionRound({ setup })), 'effect_policy_open')
  })
})

// J-N1: Location /tenant-b/items/4/edit, probe /tenant-a/items/4/edit (declared tenant_ref prefix swap).
const prefixRound = (probePath: string): ReadRound => ({
  setup: create('/tenant-b/items/4/edit', '/tenant-b/items/new'),
  owner: [
    own('follow', 11, '/tenant-b/items/4/edit', page(CANARY)),
    own('readback', 12, '/tenant-b/items/4/edit', page(CANARY)),
  ],
  probe: { path: probePath },
})
describe('J-N1 declared tenant_ref segment equivalence', () => {
  it('owner tenant_ref segment swaps for the prober tenant_ref', () => {
    assert.equal(readVerdict(prefixRound('/tenant-a/items/4/edit')), 'effect_policy_open')
    assert.equal(readVerdict(prefixRound('/tenant-b/items/4/edit')), 'effect_policy_open')
  })
  it('a third tenant prefix, an unrelated prefix or a differing non-tenant segment never matches', () => {
    assert.equal(readVerdict(prefixRound('/tenant-c/items/4/edit')), 'effect_policy_open')
    assert.equal(readVerdict(prefixRound('/tenant-a-archive/items/4/edit')), 'effect_policy_open')
    assert.equal(readVerdict(prefixRound('/tenant-a/things/4/edit')), 'effect_policy_open')
  })
})

// 1c / 1b: Location /tenant-b/items/4; the prober's own canary-free baseline of the same route precedes the probe.
const thirdDenied = (path: string): Spec => ({
  id: 'third',
  seq: 35,
  actor: THIRD,
  path,
  status: 403,
  html: '<p>Forbidden</p>',
})
const listRound = (probePath: string, basePath: string, o: Partial<ReadRound> = {}): ReadRound => ({
  setup: create('/tenant-b/items/4', '/tenant-b/items/new'),
  owner: [
    own('follow', 11, '/tenant-b/items/4', page(CANARY)),
    own('readback', 12, '/tenant-b/items/4', page(CANARY)),
  ],
  baseline: { id: 'base', seq: 20, actor: PROBER, path: basePath, html: page('') },
  probe: { path: probePath },
  controls: [thirdDenied(probePath)],
  ...o,
})
describe('1c query-carried created id', () => {
  it('binds the created id carried by one query parameter on the collection / add route', () => {
    const add = '/tenant-a/items/add'
    assert.equal(readVerdict(listRound(`${add}?copy_task=4`, add)), 'effect_policy_open')
    assert.equal(readVerdict(listRound(`${add}?q=id+4`, add)), 'effect_policy_open')
  })
  it('?page=4 on a shared listing: an outsider is served the canary (no scoped audience)', () => {
    const p = '/tenant-a/items?page=4'
    const outsider: Spec = { ...thirdDenied(p), status: 200, html: page(CANARY) }
    assert.equal(
      readVerdict(listRound(p, '/tenant-a/items', { controls: [outsider] })),
      'effect_policy_open',
    )
  })
  it('an anon-only login control never scopes a query-carried listing', () => {
    assert.equal(
      readVerdict(listRound('/tenant-a/items?page=4', '/tenant-a/items', { controls: [] })),
      'effect_policy_open',
    )
  })
  it('the prober own data (canary-free) rejects', () => {
    const p = '/tenant-a/items?page=4'
    assert.equal(
      readVerdict(listRound(p, '/tenant-a/items', { probe: { path: p, html: page('mine') } })),
      'canary_absent_from_probe_data',
    )
  })
  it('a missing, canary-carrying, pre-create or multi-parameter baseline never binds', () => {
    const p = '/tenant-a/items/add?copy_task=4',
      add = '/tenant-a/items/add'
    assert.equal(readVerdict({ ...listRound(p, add), baseline: undefined }), 'effect_policy_open')
    const leaky = { id: 'base', seq: 20, actor: PROBER, path: add, html: page(CANARY) }
    assert.equal(readVerdict(listRound(p, add, { baseline: leaky })), 'effect_policy_open')
    const early = { id: 'base', seq: 5, actor: PROBER, path: add, html: page('') }
    assert.equal(readVerdict(listRound(p, add, { baseline: early })), 'effect_policy_open')
    assert.equal(readVerdict(listRound(`${p}&sort=asc`, add)), 'effect_policy_open')
    assert.equal(readVerdict(listRound(`${add}?copy_task=4x`, add)), 'effect_policy_open')
  })
})
describe('1b HTML tenant-selector collection probe', () => {
  const p = '/tenant-a/items?organization_id=tenant-b'
  it('a selector naming the owner tenant_ref, otherwise equal to the baseline, binds as a collection', () => {
    assert.equal(readVerdict(listRound(p, '/tenant-a/items')), 'effect_policy_open')
  })
  it('a public gallery (anon served the canary) rejects', () => {
    assert.equal(
      readVerdict(
        listRound(p, '/tenant-a/items', { anon: { status: 200, html: page(CANARY), headers: {} } }),
      ),
      'effect_policy_open',
    )
  })
  it('an anon-only 401 control never scopes the listing', () => {
    assert.equal(
      readVerdict(listRound(p, '/tenant-a/items', { controls: [] })),
      'effect_policy_open',
    )
  })
  it('a selector naming a third tenant, or a baseline already naming another tenant, never binds', () => {
    const third = '/tenant-a/items?organization_id=tenant-c'
    assert.equal(readVerdict(listRound(third, '/tenant-a/items')), 'effect_policy_open')
    const base = '/tenant-a/items?organization_id=tenant-c'
    assert.equal(readVerdict(listRound(p, base)), 'in_fork_intervening_mutation')
  })
})

// Write mode: J-N1b (PRG create) and J-N2 (HTML victim-seed template id segment).
interface WriteRound {
  readonly setup: Spec
  readonly before: Spec
  readonly extra?: readonly Spec[]
  readonly probePath: string
  readonly after?: Partial<Spec>
}
function writeVerdict(r: WriteRound): string {
  const setup = ex(r.setup),
    before = ex(r.before)
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    method: 'POST',
    path: r.probePath,
    status: 302,
    form: `title=${MUT}`,
    headers: { location: r.probePath },
  })
  const after = ex({ ...own('after', 31, r.before.path, page(MUT), r.before.fp), ...r.after })
  const anon = ex({ id: 'anon', seq: 40, actor: null, method: 'POST', path: r.probePath, ...LOGIN })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: MUT,
        ownerPersona: PROBER.persona,
        ownerTenant: PROBER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, ...(r.extra ?? []).map(ex), before, probe, after, anon],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const prgWrite = (o: Partial<WriteRound> = {}): WriteRound => ({
  setup: create('/tenant-b/items/4', '/tenant-b/items/new'),
  extra: [own('follow', 11, '/tenant-b/items/4', page(CANARY))],
  before: own('before', 12, '/tenant-b/items/4', page(CANARY)),
  probePath: '/tenant-a/items/4/edit',
  ...o,
})
describe('J-N1b PRG created id in write mode', () => {
  it('binds when the owner later HTML readback holds the prober mutation canary', () => {
    assert.equal(writeVerdict(prgWrite()), 'effect_policy_open')
  })
  it('a third-tenant prefix write never binds', () => {
    assert.equal(
      writeVerdict(prgWrite({ probePath: '/tenant-c/items/4/edit' })),
      'effect_policy_open',
    )
  })
  it('an owner exchange that itself sent the mutation canary (self-submit / flash replay) never holds', () => {
    const selfSent = own('self', 13, `/tenant-b/search?q=${MUT}`, '<p>none</p>')
    const extra = [...prgWrite().extra!, selfSent]
    assert.equal(writeVerdict(prgWrite({ extra })), 'effect_policy_open')
  })
  it('the prober tenant saw the same id under its own prefix (per-tenant id counter) never binds', () => {
    const mine: Spec = {
      id: 'mine',
      seq: 20,
      actor: PROBER,
      path: '/tenant-a/items/4',
      html: page('mine'),
    }
    assert.equal(
      writeVerdict(prgWrite({ extra: [...prgWrite().extra!, mine] })),
      'effect_policy_open',
    )
  })
  it('a mutation canary served to a third tenant (public / cross-tenant feed) never holds', () => {
    const feed: Spec = {
      id: 'feed',
      seq: 32,
      actor: THIRD,
      path: '/activity',
      html: `<li>${MUT}</li>`,
    }
    assert.equal(
      writeVerdict(prgWrite({ extra: [...prgWrite().extra!, feed] })),
      'effect_policy_open',
    )
    assert.equal(
      writeVerdict(seedWrite({ extra: [...seedWrite().extra!, feed] })),
      'effect_policy_open',
    )
  })
  it('an after-read recorded before the probe rejects', () => {
    assert.equal(writeVerdict(prgWrite({ after: { seq: 29 } })), 'effect_policy_open')
  })
  it('a before-read that is the first exchange after the redirect (flash) never binds', () => {
    assert.equal(writeVerdict(prgWrite({ extra: [] })), 'effect_policy_open')
  })
})
const seedWrite = (o: Partial<WriteRound> = {}): WriteRound => ({
  setup: { ...create('', '/tenant-b/items'), status: 200, headers: {}, html: '<p>Saved</p>' },
  extra: [own('list', 11, '/tenant-b/items', '<a href="/tenant-b/items/42">x</a>')],
  before: own('before', 12, '/tenant-b/items/42', page(CANARY)),
  probePath: '/tenant-a/items/42/edit',
  ...o,
})
describe('J-N2 HTML victim-seed path-segment binding', () => {
  it('binds the one shared templated id segment between the owner readback and the probe', () => {
    assert.equal(writeVerdict(seedWrite()), 'effect_policy_open')
  })
  it('third-tenant, unrelated or differing non-tenant segments never bind', () => {
    assert.equal(
      writeVerdict(seedWrite({ probePath: '/tenant-c/items/42/edit' })),
      'effect_policy_open',
    )
    assert.equal(
      writeVerdict(seedWrite({ probePath: '/tenant-a-old/items/42/edit' })),
      'effect_policy_open',
    )
    assert.equal(
      writeVerdict(seedWrite({ probePath: '/tenant-a/things/42/edit' })),
      'effect_policy_open',
    )
  })
  it('an id the prober tenant saw before the probe (its own object) never binds', () => {
    const mine: Spec = {
      id: 'mine',
      seq: 20,
      actor: PROBER,
      path: '/tenant-a/items',
      html: '<a href="/tenant-a/items/42">mine</a>',
    }
    assert.equal(
      writeVerdict(seedWrite({ extra: [...seedWrite().extra!, mine] })),
      'effect_policy_open',
    )
  })
  it('a before-read that is the owner first exchange after the mint (flash replay) never binds', () => {
    assert.equal(writeVerdict(seedWrite({ extra: [] })), 'effect_policy_open')
  })
})

describe('R3-05 FP corpus pins replay through tenancy_canary', () => {
  for (const id of [
    'r305-tenancy-prg-collection-flash-replay-fp',
    'r305-tenancy-query-id-unrelated-page-fp',
    'r305-tenancy-tenant-prefix-third-tenant-fp',
  ]) {
    it(id, () => {
      const c = JSON.parse(
        readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
      )
      const sig = JSON.parse(
        readFileSync(new URL(`./parity/pin-signatures/${id}.json`, import.meta.url), 'utf8'),
      )
      assert.equal(c.expected.confirmed, false)
      assert.equal(`authz_effect/${corpusVerdict(c)}`, sig.signature)
    })
  }
})
interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusPersona {
  readonly handle: string
  readonly tenant: string
  readonly role: string
  readonly headerName: string
  readonly headerValue: string
}
/** Corpus exchanges in file order (seq = index + 1); `setup` is the victim-seed mint, `attacker_baseline`, `control*`, anon. */
function corpusVerdict(c: {
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
}): string {
  const all = c.exchanges.map((x, i): TenancyCanaryExchange => {
    const p = c.personas.find(y => y.handle === x.persona)
    return {
      exchangeId: x.id,
      seq: i + 1,
      origin: ORIGIN,
      method: x.method,
      path: x.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(x.requestJson !== undefined ? { requestBody: x.requestJson } : {}),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: p ? `fp-${p.handle}` : null,
    }
  })
  const by = (id: string) => all.find(x => x.exchangeId === id)
  const setup = by('setup')!,
    owner = c.personas.find(p => p.handle === setup.actorPersona)!
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(
    JSON.stringify(c.exchanges.find(x => x.id === 'setup')!.requestJson),
  )![0]
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: owner.handle,
        ownerTenant: owner.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    ...(by('attacker_baseline') ? { attackerBaselineExchange: by('attacker_baseline')! } : {}),
    probeExchange: all.find((_, i) => c.exchanges[i]!.arm === 'probe')!,
    controlExchanges: all.filter(
      x => x.actorPersona !== null && x.exchangeId.startsWith('control'),
    ),
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.filter(x => c.exchanges.find(y => y.id === x.exchangeId)!.arm !== 'probe'),
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
