/**
 * `tenancy_canary` created-object binding: short-id sightings, unsent generic ids, chained PRG fills @kernel
 * (C10V4-HTML-MULTI-ID-BINDING).
 *
 * 1. A short decimal id (`8`) is a foreign sighting only on its URL / id-key planes: a prober page counting "8 accounts" or a
 *    `{"count": 8}` body never vetoes, while the prober's earlier `/savingsaccounts/8` link or request, a `{"id": 8}` record,
 *    an id-keyed array or an `account_id=8` form still veto (a long id keeps the whole-token veto on every plane).
 * 2. A bare JSON create answering disagreeing generic ids binds the ONE id its request never sent (`{entityId: 1,
 *    resourceId: 8}` after sending `clientId: 1`); both unsent, or both sent, still never bind.
 * 3. A canary-free PRG create (`POST /articles -> 302 /articles/42/edit`) filled by the same principal with the canary
 *    (`POST /articles/42`) binds `42` for a cross-tenant write once the owner's later read echoes the canary; a fill by the
 *    prober, another principal's create, a prober sighting before the readback, another id or a broken lineage never bind.
 * 4. Host coaching names the J-N2 HTML write recipe when an HTML write prove misses the owner readback binding.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createdObjectIdForProbe } from '../src/server/kernel/oracles/tenancy-created-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { anchorNonJsonBindingFacts } from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const CANARY = 'kovo_tc_3b7e1d9a5c2f48e6a0d4c8b1f7e3a925'
const MUT = 'kovo_tc_8a2d6f0c4e1b47d9a3c5e7b9d1f2a648'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
const OTHER = { persona: 'principal_c', tenant: 'tenant-c' }
type Actor = typeof OWNER | null

interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly reqJson?: unknown
  readonly html?: string
  readonly json?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Step): TenancyCanaryExchange {
  const json = s.json !== undefined
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...(s.reqJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    ...(s.reqJson !== undefined ? { requestBody: JSON.stringify(s.reqJson) } : {}),
    status: s.status ?? 200,
    responseHeaders: {
      ...(json ? { 'content-type': 'application/json' } : {}),
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: json ? JSON.stringify(s.json) : (s.html ?? ''),
    ...(json ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const victimSeed = (mintedIn: string) => ({
  canary: CANARY,
  ownerPersona: OWNER.persona,
  ownerTenant: OWNER.tenant,
  purpose: 'victim_seed' as const,
  mintedInExchangeId: mintedIn,
})
const attackerMutation = {
  canary: MUT,
  ownerPersona: PROBER.persona,
  ownerTenant: PROBER.tenant,
  purpose: 'attacker_mutation' as const,
  mintedInExchangeId: 'prb',
}
const verdictOf = (i: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const page = (body: string): string => `<html><body><h1>Account</h1><p>${body}</p></body></html>`

/** A PRG write round: `setup` mints the object, `before` / `after` are owner reads of `owned`, and `extra` joins the transcript. */
interface WriteRound {
  readonly setup: readonly TenancyCanaryExchange[]
  readonly mintedIn: string
  readonly owned: string
  readonly probePath?: string
  readonly extra?: readonly TenancyCanaryExchange[]
}
function writeInput(r: WriteRound): TenancyCanaryInput {
  const probePath = r.probePath ?? r.owned
  const owner = (id: string, seq: number, body: string) =>
    ex({ id, seq, actor: OWNER, path: r.owned, html: page(body), fp: 'fp-b1' })
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    method: 'POST',
    path: probePath,
    status: 302,
    headers: { location: '/login/' },
  })
  return {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [victimSeed(r.mintedIn), attackerMutation],
    beforeReadExchange: owner('before', 20, CANARY),
    probeExchange: ex({
      id: 'prb',
      seq: 30,
      actor: PROBER,
      method: 'POST',
      path: probePath,
      status: 302,
      form: `note=${MUT}`,
      headers: { location: probePath },
    }),
    afterReadExchange: owner('after', 31, MUT),
    anonExchanges: [anon],
    transcript: [...r.setup, ...(r.extra ?? []), anon],
  }
}

// --- 1. Short-id foreign sightings ------------------------------------------------------------------------------------
const ACCOUNT = '/savingsaccounts/8'
function prgCreate(loc: string, path = '/savingsaccounts'): TenancyCanaryExchange[] {
  return [
    ex({
      id: 'setup',
      seq: 10,
      actor: OWNER,
      method: 'POST',
      path,
      status: 302,
      form: `externalId=${CANARY}`,
      headers: { location: loc, 'set-cookie': 'sessionid=b1; HttpOnly' },
      fp: 'fp-b0',
    }),
    ex({ id: 'flash', seq: 11, actor: OWNER, path: loc, html: page(CANARY), fp: 'fp-b1' }),
    ex({ id: 'again', seq: 12, actor: OWNER, path: loc, html: page(CANARY), fp: 'fp-b1' }),
  ]
}
const proberSaw = (s: Partial<Step>): TenancyCanaryExchange =>
  ex({ id: 'seen', seq: 15, actor: PROBER, path: '/dashboard', ...s })
const shortIdRound = (seen?: TenancyCanaryExchange, loc = ACCOUNT): TenancyCanaryInput =>
  writeInput({
    setup: prgCreate(loc),
    mintedIn: 'setup',
    owned: loc,
    ...(seen ? { extra: [seen] } : {}),
  })

describe('1. short-id foreign sightings stay on URL / id-key planes', () => {
  it('TP: a prober page counting "8 accounts" or a {"count": 8} body never vetoes id 8', () => {
    assert.equal(verdictOf(shortIdRound()), 'confirmed')
    assert.equal(
      verdictOf(shortIdRound(proberSaw({ html: page('You have 8 open accounts') }))),
      'confirmed',
    )
    const counts = { count: 8, page: 8, total: 8, label: 'Page 8 of 8' }
    assert.equal(verdictOf(shortIdRound(proberSaw({ json: counts }))), 'confirmed')
    // An 8-byte page: `Content-Length: 8` is a size, never object 8.
    const sized = proberSaw({ html: 'all good', headers: { 'content-length': '8', 'x-page': '8' } })
    assert.equal(verdictOf(shortIdRound(sized)), 'confirmed')
  })
  it('FP: real prior exposure of /savingsaccounts/8 or {id: 8} to the prober still vetoes', () => {
    const exposures: readonly [string, TenancyCanaryExchange][] = [
      ['link', proberSaw({ html: '<a href="/savingsaccounts/8">Account</a>' })],
      ['request', proberSaw({ path: ACCOUNT, html: page('Account') })],
      ['record', proberSaw({ json: { items: [{ id: 8, accountNo: 'SA-0008' }] } })],
      ['keyed', proberSaw({ json: { savingsId: '8' } })],
      ['array', proberSaw({ json: { accountIds: [3, 8] } })],
      [
        'form',
        proberSaw({
          method: 'POST',
          path: '/transfers',
          form: 'account_id=8',
          status: 302,
          headers: { location: '/transfers' },
        }),
      ],
      ['json-url', proberSaw({ json: { next: '/savingsaccounts/8' } })],
      // R3-05 review: a form control value, a query / form pair, a `pk` record or an id-named header also names object 8.
      [
        'option',
        proberSaw({ html: '<select name="account"><option value="8">Joint</option></select>' }),
      ],
      ['hidden', proberSaw({ html: '<input type="hidden" name="account_id" value="8">' })],
      ['query', proberSaw({ path: '/statements?account=8', html: page('Statement') })],
      ['pk', proberSaw({ json: { pk: 8, name: 'Joint' } })],
      ['header', proberSaw({ html: page('ok'), headers: { 'x-account-id': '8' } })],
    ]
    for (const [label, seen] of exposures)
      assert.equal(verdictOf(shortIdRound(seen)), UNBOUND, label)
  })
  it('a long id keeps the whole-token veto on every plane', () => {
    const loc = '/savingsaccounts/4821'
    assert.equal(verdictOf(shortIdRound(undefined, loc)), 'confirmed')
    const count = proberSaw({ html: page('4821 accounts') })
    assert.equal(verdictOf(shortIdRound(count, loc)), UNBOUND)
  })
})

// --- 2. Unsent generic id preference (read mode: the create is the anchor) ----------------------------------------------
const TARGET = '/api/savingsaccounts/8'
const account = (id: number) => ({ id, accountNo: `SA-000${id}`, externalId: CANARY })
interface JsonRound {
  readonly created: unknown
  readonly createReq?: unknown
}
function jsonInput(r: JsonRound): TenancyCanaryInput {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/api/savingsaccounts',
    reqJson: r.createReq ?? { clientId: 1, productId: 2, externalId: CANARY },
    json: r.created,
  })
  const readback = ex({ id: 'readback', seq: 12, actor: OWNER, path: TARGET, json: account(8) })
  const probe = ex({ id: 'prb', seq: 20, actor: PROBER, path: TARGET, json: account(8) })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: TARGET,
    status: 401,
    json: { error: 'unauthorized' },
  })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [victimSeed('setup')],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [setup, readback, probe, anon],
  }
}
const CONTEXT = { officeId: 3, clientId: 1, entityId: 1, resourceId: 8 }

describe('2. a disagreeing bare create binds the ONE unsent generic id', () => {
  it('TP: {entityId: 1 (sent as clientId), resourceId: 8} extracts 8 and confirms through the owner readback', () => {
    const i = jsonInput({ created: CONTEXT })
    const g = buildOracleFactGraph([i.victimSetupExchange!, i.probeExchange])
    const mf = g.exchangesById.get(oracleFactId(i.victimSetupExchange!))!
    const pf = g.exchangesById.get(oracleFactId(i.probeExchange))!
    assert.equal(createdObjectIdForProbe(mf, i.probeExchange, pf, CANARY, g.exchanges, true), '8')
    assert.equal(verdictOf(i), 'confirmed')
    // The parent id sent in the request path is not fresh either.
    assert.equal(
      verdictOf(
        jsonInput({
          created: { entityId: 3, resourceId: 8 },
          createReq: { officeId: 3, externalId: CANARY },
        }),
      ),
      'confirmed',
    )
  })
  it('FP: a request-echoed resourceId, or two unsent ids, still reject', () => {
    const echoed = { clientId: 1, productId: 8, externalId: CANARY }
    assert.equal(verdictOf(jsonInput({ created: CONTEXT, createReq: echoed })), UNBOUND)
    assert.equal(verdictOf(jsonInput({ created: { entityId: 9, resourceId: 8 } })), UNBOUND)
    const keySent = { resourceId: 8, clientId: 1, externalId: CANARY }
    assert.equal(verdictOf(jsonInput({ created: CONTEXT, createReq: keySent })), UNBOUND)
  })
})

// --- 3. Chained canary-free PRG create -> canary-carrying fill ------------------------------------------------------------
const ARTICLE = '/articles/42'
interface ChainRound {
  readonly fillActor?: typeof OWNER
  readonly createActor?: typeof OWNER
  readonly fillPath?: string
  readonly fillFp?: string
  readonly between?: readonly TenancyCanaryExchange[]
  /** The fill's own `302` landing read: it renders the canary first (its flash slot), so `before` is the durable read. */
  readonly landing?: boolean
}
function chainSteps(r: ChainRound = {}): TenancyCanaryExchange[] {
  const fillPath = r.fillPath ?? ARTICLE
  return [
    ex({
      id: 'create',
      seq: 10,
      actor: r.createActor ?? OWNER,
      method: 'POST',
      path: '/articles',
      status: 302,
      form: 'title=draft',
      headers: { location: `${ARTICLE}/edit`, 'set-cookie': 'sessionid=b1; HttpOnly' },
      fp: 'fp-b0',
    }),
    ex({
      id: 'edit',
      seq: 11,
      actor: r.createActor ?? OWNER,
      path: `${ARTICLE}/edit`,
      html: page('<form></form>'),
      fp: 'fp-b1',
    }),
    ...(r.between ?? []),
    ex({
      id: 'fill',
      seq: 13,
      actor: r.fillActor ?? OWNER,
      method: 'POST',
      path: fillPath,
      status: 302,
      form: `_method=patch&body=${CANARY}`,
      headers: { location: fillPath },
      fp: r.fillFp ?? 'fp-b1',
    }),
    // The fill's own `302` landing renders the canary first (its flash slot); the later `before` read is the durable one.
    ...(!r.landing
      ? []
      : [
          ex({
            id: 'landing',
            seq: 14,
            actor: r.fillActor ?? OWNER,
            path: fillPath,
            html: page(CANARY),
            fp: r.fillFp ?? 'fp-b1',
          }),
        ]),
  ]
}
const chainInput = (r: ChainRound = {}, probePath = ARTICLE): TenancyCanaryInput =>
  writeInput({ setup: chainSteps(r), mintedIn: 'fill', owned: ARTICLE, probePath })

describe('3. a canary-free PRG create chains onto the same principal canary fill', () => {
  it('TP: POST /articles -> 302 /articles/42/edit, then POST /articles/42 with the canary, binds 42', () => {
    assert.equal(verdictOf(chainInput({ landing: true })), 'confirmed')
    assert.equal(
      verdictOf(chainInput({ fillPath: `${ARTICLE}/update`, landing: true })),
      'confirmed',
    )
  })
  it("FP: the fill's own landing as the only canary readback never binds (its flash slot)", () => {
    assert.equal(verdictOf(chainInput()), UNBOUND)
  })
  it('FP: the fill by principal_a instead of principal_b still rejects', () => {
    assert.notEqual(verdictOf(chainInput({ fillActor: PROBER })), 'confirmed')
  })
  it('another principal create, a prober sighting before the readback, another id or a broken lineage never bind', () => {
    assert.equal(verdictOf(chainInput({ createActor: OTHER })), UNBOUND)
    const peek = ex({
      id: 'peek',
      seq: 12,
      actor: PROBER,
      path: `${ARTICLE}/edit`,
      status: 403,
      html: page('denied'),
    })
    assert.equal(verdictOf(chainInput({ between: [peek] })), UNBOUND)
    const anonPeek = ex({
      id: 'anonpeek',
      seq: 12,
      actor: null,
      path: ARTICLE,
      status: 302,
      headers: { location: '/login/' },
    })
    assert.equal(verdictOf(chainInput({ between: [anonPeek] })), UNBOUND)
    assert.equal(verdictOf(chainInput({ fillPath: '/articles/43' })), UNBOUND)
    assert.equal(verdictOf(chainInput({ fillPath: '/drafts/42' })), UNBOUND)
    assert.equal(verdictOf(chainInput({ fillFp: 'fp-b9' })), UNBOUND)
    assert.notEqual(verdictOf(chainInput({}, '/articles/43')), 'confirmed')
  })
})

// --- 4. Host coaching: J-N2 HTML write recipe ----------------------------------------------------------------------------
const rec = (s: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'seq' | 'path'>) =>
  ({
    method: 'GET',
    pathAndQuery: s.path,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html></html>',
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    credentialFingerprint: 'fp-b',
    roleTag: 'transcript',
    ...s,
  }) as RecordedProveExchange

describe('4. host coaching names the J-N2 HTML write recipe', () => {
  it('an HTML write probe missing the owner readback binding is coached; a read probe is not', () => {
    const anchor = rec({
      seq: 1,
      method: 'POST',
      path: '/articles/42',
      status: 302,
      responseBody: '',
      requestBody: `body=${CANARY}`,
      responseHeaders: { location: '/articles/42' },
      roleTag: 'victimSetup',
    })
    const write = rec({
      seq: 5,
      method: 'POST',
      path: '/articles/42',
      status: 302,
      responseBody: '',
      actorPersona: PROBER.persona,
      actorTenant: PROBER.tenant,
      roleTag: 'probe',
    })
    const note = anchorNonJsonBindingFacts([anchor, write], anchor, write, CANARY)
    assert.match(note, /htmlWriteRecipe=J-N2/)
    assert.match(note, /role:'beforeRead'/)
    assert.match(note, /role:'afterRead'/)
    const read = { ...write, method: 'GET', status: 200 }
    assert.doesNotMatch(
      anchorNonJsonBindingFacts([anchor, read], anchor, read, CANARY),
      /htmlWriteRecipe/,
    )
  })
})

// --- Rejecting FP parity pins replayed through tenancy_canary (and their TP twins) ----------------------------------------
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    handle: string
    tenant: string
    role: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
}
const readPin = (dir: string, id: string): unknown =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
/** Write-mode replay: `mintedIn` holds the victim canary; each principal keeps one session lineage (`fp-<handle>`). */
function replay(c: CorpusCase, mintedIn: string): string {
  const all = c.exchanges.map((x, i): TenancyCanaryExchange => {
    const p = c.personas.find(y => y.handle === x.persona)
    const json = x.body.startsWith('{') ? (JSON.parse(x.body) as unknown) : undefined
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
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: p ? `fp-${p.handle}` : null,
    }
  })
  const by = (k: string) => all.find(x => x.exchangeId === k)!
  const canary = (k: string) => /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(by(k).requestBody))![0]
  const owner = by('before'), // the parity harness: the anchor's principal owns the victim seed
    prober = by('prb')
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: canary(mintedIn),
    mutationCanary: canary('prb'),
    hostMintLedger: [
      {
        canary: canary(mintedIn),
        ownerPersona: owner.actorPersona!,
        ownerTenant: owner.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: mintedIn,
      },
      {
        canary: canary('prb'),
        ownerPersona: prober.actorPersona!,
        ownerTenant: prober.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: by('before'),
    probeExchange: prober,
    afterReadExchange: by('after'),
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}
type Edits = Readonly<Record<string, Partial<CorpusExchange>>>
/** `landingAfter`: the twin's owner also reads the canary on the landing of that mutation (its flash slot) before `before`. */
const twin = (c: CorpusCase, edits: Edits, landingAfter?: string): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.flatMap(x => {
    const e = { ...x, ...edits[x.id] },
      before = c.exchanges.find(y => y.id === 'before')!
    return x.id === landingAfter ? [e, { ...before, id: `${x.id}_landing` }] : [e]
  }),
})
describe('R3-05 rejecting FP corpus pins', () => {
  const cases: readonly [string, string, Edits, string?][] = [
    // The prober's earlier page LINKED /savingsaccounts/8; its twin only counts "8 accounts".
    [
      'r305-c10v4-small-int-url-prior-sighting-fp',
      'setup',
      { seen: { body: '<html><body><p>You have 8 open accounts</p></body></html>' } },
    ],
    // A same-tenant co-worker sent the canary fill on its own session; its twin is the creating owner's own fill.
    ['r305-c10v4-prg-fill-wrong-principal-fp', 'fill', { fill: { persona: 'owner_b' } }, 'fill'],
  ]
  for (const [id, mintedIn, edits, landingAfter] of cases) {
    it(`${id} rejects; its TP twin confirms`, () => {
      const c = readPin('corpus', id) as CorpusCase,
        sig = readPin('pin-signatures', id) as { signature: string }
      assert.equal(c.expected.confirmed, false)
      assert.equal(replay(c, mintedIn), sig.signature)
      assert.equal(replay(twin(c, edits, landingAfter), mintedIn), 'confirmed')
    })
  }
})
