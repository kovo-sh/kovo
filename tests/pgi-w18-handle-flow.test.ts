/**
 * @kernel
 * PGI W1.8 Stream A (R3-05 confirmation kernel): the bearer handle-flow cone (`causal/handle-flow.ts`) and its cone
 * membership / readings (`causal/handle-flow-cone.ts`) on real sealed fact projections. Each ruling item pins its
 * rejecting FP counterexample beside a clean twin that differs in one wire fact: a clean denial body leaking a handle,
 * a refused third-tenant request tying that tenant to the prober (fixed point, any order, controls excluded), exact
 * host-minted canaries, GraphQL document `Name`s read as schema keys, same-target cone hop `path` ids, and the
 * 1-3 digit request-target exemption. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type {
  IsolationScope,
  ProberIdentityAttestation,
} from '../src/server/kernel/causal/authority-edge.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowVerdict,
  type PreRunVaultCustody,
} from '../src/server/kernel/causal/handle-flow.ts'
import {
  evaluateRunGrantIsolation,
  type RunGrantIsolationVerdict,
} from '../src/server/kernel/causal/run-grant-isolation.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4180'
const JSON_HEADERS = { 'content-type': 'application/json' }
const DOC = 'doc_4Tm8Qx2Rk'
const DOC_PATH = `/api/docs/${DOC}`
/** A victim-held handle (an invite code) the issuers below may leak. */
const INVITE = 'inv_Wd7Jp3Xs9QbN5kR'
/** A client-chosen reference typed by both sides of a tie. */
const REF = 'Rf7Kq2Wm9XbT'
const CANARY = 'kovo_tc_9b3e7a1d5c2f48e6a0d4c8b2e6f1a7d3'
const FORBIDDEN = '{"error":"forbidden"}'

const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})

type Over = Partial<RawFactExchangeInput>

/** One exchange at tick `seq` (host span `[4*seq, 4*seq + 1]`). */
const hop = (exchangeId: string, seq: number, over: Over = {}): RawFactExchangeInput => ({
  exchangeId,
  seq,
  sentOrder: seq * 4,
  doneOrder: seq * 4 + 1,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: DOC_PATH,
  status: 200,
  requestHeaders: {},
  responseHeaders: JSON_HEADERS,
  responseBody: '{"ok":true}',
  ...over,
})

/** A hop of `persona` (tenant `tenant`) whose sole cookie is its own pre-run vault atom `h-<cookie>`. */
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (id: string, seq: number, over: Over = {}): RawFactExchangeInput =>
    hop(id, seq, {
      actorPersona: persona,
      tenant,
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
      requestHeaders: { cookie: `sid=${cookie}`, ...over.requestHeaders },
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')
const outsider = personaHop('outsider_c', 'tenant-c', 'ccc')
const fourth = personaHop('outsider_d', 'tenant-d', 'ddd')

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
    ['outsider_c', [hmac('h-ccc')]],
    ['outsider_d', [hmac('h-ddd')]],
  ]),
}

/** The victim's create (the R2 subject anchor: it issues the probed id). */
const anchor = victim('anchor', 1, {
  method: 'POST',
  pathAndQuery: '/api/docs',
  status: 201,
  responseBody: `{"id":"${DOC}","title":"${CANARY}"}`,
})
const probe = (seq: number, over: Over = {}) =>
  prober('probe', seq, { responseBody: `{"id":"${DOC}","title":"${CANARY}"}`, ...over })

interface FlowOpts {
  readonly hostMinted?: readonly string[]
  readonly probedObjectIds?: readonly string[]
}

const facts = (raw: readonly RawFactExchangeInput[]): FactExchange[] => [
  ...buildEvidenceFactGraph({ exchanges: raw }).exchanges,
]

/** The cone of exchange `probe` over the rest of `raw`, with `anchor` (when present) as the R2 subject. */
function flow(raw: readonly RawFactExchangeInput[], opts: FlowOpts = {}): HandleFlowVerdict {
  const all = facts(raw)
  const p = all.find(f => f.exchangeId === 'probe')!
  return traceCausalHandleFlow({
    probe: p,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== p),
    vault: VAULT,
    unstampedAxis: 'none',
    subject: {
      anchor: all.find(f => f.exchangeId === 'anchor') ?? p,
      probedObjectIds: new Set(opts.probedObjectIds ?? [DOC]),
    },
    hostMinted: new Set(opts.hostMinted ?? [CANARY]),
  })
}
const kind = (v: HandleFlowVerdict): string => (v.kind === 'clear' ? 'clear' : v.veto.kind)
const cited = (v: HandleFlowVerdict): string | null =>
  v.kind === 'veto' && (v.veto.kind === 'issued_handle' || v.veto.kind === 'blind_issuer')
    ? `${v.veto.issuer}>${v.veto.hop}:${v.veto.token.plane}:${v.veto.token.key}:${v.veto.token.token}`
    : null

describe('W1.8 item 1: a clean denial body still issues its handle-shaped values', () => {
  /** The victim's refused multipart upload carrying the client-typed `REF` (kernel-clean-wire-refusal.test.ts:241). */
  const refusedUpload = (body: string, over: Over = {}) =>
    victim('upload', 2, {
      method: 'POST',
      pathAndQuery: '/clients/1/documents',
      status: 403,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: `{"client_ref":"${REF}"}`,
      responseBody: body,
      ...over,
    })
  const carrier = (token: string) =>
    prober('carrier', 3, { pathAndQuery: `/api/lookup?ref=${token}`, responseBody: '{"ok":true}' })

  it('clean-wire-refusal:241 FP: a handle leaked in a complete 403 body vetoes the hop presenting it', () => {
    const leak = refusedUpload(`{"error":"forbidden","invite":"${INVITE}"}`)
    const v = flow([anchor, leak, carrier(INVITE), probe(4)])
    assert.equal(cited(v), `upload>carrier:query:ref:${INVITE}`)
    // A response header of the denial leaks it as well.
    const header = refusedUpload(FORBIDDEN, {
      responseHeaders: { ...JSON_HEADERS, 'x-invite-token': INVITE },
    })
    assert.equal(kind(flow([anchor, header, carrier(INVITE), probe(4)])), 'issued_handle')
  })

  it('clean twins: a denial body without the handle, or the refused request arguments, issue nothing', () => {
    assert.equal(kind(flow([anchor, refusedUpload(FORBIDDEN), carrier(INVITE), probe(4)])), 'clear')
    // A refused request issues none of its request arguments (only its response is an issuer haystack).
    assert.equal(kind(flow([anchor, refusedUpload(FORBIDDEN), carrier(REF), probe(4)])), 'clear')
  })

  it('a denial issues handle-shaped values only: a plain word its body shares stays discharged', () => {
    const v = flow([anchor, refusedUpload(FORBIDDEN), carrier('forbidden'), probe(4)])
    assert.equal(kind(v), 'clear')
    // The same word served by a fulfilled response still issues (the denial rule only narrows the denial).
    const served = refusedUpload(FORBIDDEN, { status: 200 })
    assert.equal(kind(flow([anchor, served, carrier('forbidden'), probe(4)])), 'issued_handle')
  })
})

describe('W1.8 item 2: a refused third-tenant request ties that tenant to the prober', () => {
  /** The victim's read issuing its invite code (kernel-clean-wire-refusal.test.ts:304). */
  const ownerRead = victim('owner_read', 2, {
    responseBody: `{"id":"${DOC}","invite":{"code":"${INVITE}"}}`,
  })
  const thirdRefused = (seq: number, tag: string) =>
    outsider('third_refused', seq, {
      pathAndQuery: `/api/notes?tag=${tag}`,
      status: 403,
      responseBody: FORBIDDEN,
    })
  const proberSend = prober('prober_send', 4, {
    pathAndQuery: `/api/notes?tag=${REF}`,
    status: 404,
    responseBody: '{"error":"not_found"}',
  })
  const thirdRedeem = (seq: number) =>
    outsider('third_redeem', seq, { pathAndQuery: `/s/${INVITE}`, responseBody: '{"joined":true}' })

  it('clean-wire-refusal:304 FP: the tied tenant redeeming the victim invite vetoes the probe', () => {
    const v = flow([anchor, ownerRead, thirdRefused(3, REF), proberSend, thirdRedeem(5), probe(6)])
    assert.equal(cited(v), `owner_read>third_redeem:path:2:${INVITE}`)
  })

  it('clean twin: an untied third tenant redeeming for itself never rides the cone', () => {
    const run = [anchor, ownerRead, thirdRefused(3, 'Zq4Lm8Vn2Pw'), proberSend, thirdRedeem(5)]
    assert.deepEqual(flow([...run, probe(6)]), { kind: 'clear', cone: ['probe'] })
  })

  it('ties in any order: the tying refusal recorded after the redeem and after the probe still ties', () => {
    const v = flow([anchor, ownerRead, proberSend, thirdRedeem(5), probe(6), thirdRefused(7, REF)])
    assert.equal(kind(v), 'issued_handle')
  })

  it('a redeem provably after the probe never rides the cone, even for a tied tenant', () => {
    const v = flow([anchor, ownerRead, thirdRefused(3, REF), proberSend, probe(5), thirdRedeem(6)])
    assert.equal(kind(v), 'clear')
  })

  it('ties close to a fixed point: a tenant tied through a tied tenant rides the cone too', () => {
    const relay = outsider('third_relay', 5, {
      pathAndQuery: '/api/notes?tag=Hq3Vn8Kd2Lp',
      status: 403,
      responseBody: FORBIDDEN,
    })
    const fourthTie = fourth('fourth_tie', 6, {
      pathAndQuery: '/api/notes?tag=Hq3Vn8Kd2Lp',
      status: 403,
      responseBody: FORBIDDEN,
    })
    const fourthRedeem = fourth('fourth_redeem', 7, {
      pathAndQuery: `/s/${INVITE}`,
      responseBody: '{"joined":true}',
    })
    const base = [anchor, ownerRead, proberSend, relay, fourthTie, fourthRedeem]
    assert.equal(
      cited(flow([...base, thirdRefused(3, REF), probe(8)])),
      `owner_read>fourth_redeem:path:2:${INVITE}`,
    )
    // Clean twin: tenant-c never ties to the prober, so tenant-d's link to tenant-c ties nothing.
    assert.equal(kind(flow([...base, thirdRefused(3, 'Zq4Lm8Vn2Pw'), probe(8)])), 'clear')
  })

  it('a host-minted canary or the probed id shared with the prober never ties', () => {
    for (const shared of [CANARY, DOC]) {
      const run = [anchor, ownerRead, thirdRefused(3, shared), thirdRedeem(5)]
      const send = prober('prober_send', 4, {
        pathAndQuery: `/api/notes?tag=${shared}`,
        status: 404,
        responseBody: '{"error":"not_found"}',
      })
      assert.equal(kind(flow([...run, send, probe(6)])), 'clear', shared)
    }
  })

  it('a blind third-tenant request fails closed: it ties its tenant', () => {
    const lossy = outsider('third_refused', 3, {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"a":1,"a":2}',
      status: 403,
      responseBody: FORBIDDEN,
    })
    assert.equal(kind(flow([anchor, ownerRead, lossy, thirdRedeem(5), probe(6)])), 'issued_handle')
  })

  it('a tied tenant never serves as a third-tenant control', () => {
    const SHARE = 'shr_Pz6Wq2Lm8Xc'
    const issuer = victim('issuer', 2, {
      pathAndQuery: '/api/shares',
      responseBody: `{"s":"${SHARE}"}`,
    })
    const sharedProbe = probe(6, { requestHeaders: { 'x-share': SHARE } })
    const control = (over: Over = {}) =>
      outsider('control', 5, {
        requestHeaders: { 'x-share': SHARE },
        status: 403,
        responseBody: FORBIDDEN,
        ...over,
      })
    // Clean twin: the untied control replays the share on a header (never a tie plane) and ablates it.
    assert.equal(kind(flow([anchor, issuer, control(), sharedProbe])), 'clear')
    // The same tenant tied by a refused request sharing the prober's reference: its denial ablates nothing.
    const v = flow([anchor, issuer, control(), thirdRefused(3, REF), proberSend, sharedProbe])
    assert.equal(cited(v), `issuer>probe:request_header:x-share:${SHARE}`)
    // A control replaying a handle-shaped request-target value the probe presents ties its own tenant.
    const onQuery = probe(6, { pathAndQuery: `${DOC_PATH}?share=${SHARE}` })
    const replay = control({ pathAndQuery: `${DOC_PATH}?share=${SHARE}`, requestHeaders: {} })
    assert.equal(
      cited(flow([anchor, issuer, replay, onQuery])),
      `issuer>probe:query:share:${SHARE}`,
    )
  })
})

describe('W1.8 item 3: exact host-minted canaries leave every hop', () => {
  const issuer = victim('issuer', 2, {
    pathAndQuery: '/api/docs',
    responseBody: `{"t":"${CANARY}"}`,
  })
  const writer = (query: string) =>
    prober('writer', 3, { method: 'POST', pathAndQuery: `/api/notes?${query}`, status: 201 })

  it('a prober write presenting the host-minted canary is no relay; without the mint it vetoes', () => {
    assert.equal(kind(flow([anchor, issuer, writer(`q=${CANARY}`), probe(4)])), 'clear')
    assert.equal(
      cited(flow([anchor, issuer, writer(`q=${CANARY}`), probe(4)], { hostMinted: [] })),
      `anchor>writer:query:q:${CANARY}`,
    )
  })

  it('a host-minted canary never hides a handle presented beside it', () => {
    const both = victim('issuer', 2, {
      pathAndQuery: '/api/docs',
      responseBody: `{"t":"${CANARY}","code":"${INVITE}"}`,
    })
    const v = flow([anchor, both, writer(`q=${CANARY}&code=${INVITE}`), probe(4)])
    assert.equal(cited(v), `issuer>writer:query:code:${INVITE}`)
  })

  it('evaluateRunGrantIsolation wires the mint ledger into the cone', () => {
    const CROSS: IsolationScope = { kind: 'cross_tenant' }
    const IDENTITY: ProberIdentityAttestation = {
      kind: 'attested',
      persona: 'principal_a',
      identities: new Set(['11']),
    }
    const run = facts([
      anchor,
      outsider('control', 2, { status: 403, responseBody: FORBIDDEN }),
      probe(3, { pathAndQuery: `${DOC_PATH}?q=${CANARY}` }),
    ])
    const at = (id: string) => run.find(f => f.exchangeId === id)!
    const isolate = (hostMinted: ReadonlySet<string>): RunGrantIsolationVerdict =>
      evaluateRunGrantIsolation({
        scope: CROSS,
        victimTenant: 'tenant-b',
        runGrantCustody: { vault: VAULT, identity: IDENTITY },
        hostMinted,
        probedObjectIds: new Set([DOC]),
        grantShapeOf: () => ({
          isEffectiveGrant: 'non_grant',
          bareObjectActionGet: 'not_bare_action_get',
          inertGrantObjectRead: 'not_inert_grant_object_read',
          thirdPartyReach: 'may_reach',
        }),
        unstampedAxis: 'none',
        priorRunExchangeIds: new Set(),
        probe: at('probe'),
        anchor: at('anchor'),
        exchanges: [at('control')],
      })
    const minted = isolate(new Set([CANARY]))
    assert.equal(minted.kind, 'isolated')
    const unminted = isolate(new Set())
    assert.equal(unminted.kind === 'vetoed' && unminted.code, 'handle_flow_issued_handle')
  })
})

describe('W1.8 item 4: GraphQL document Names read as schema keys', () => {
  const gqlIssuer = victim('gql_issuer', 2, {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: 'mutation { createDoc(title: "q3") { id } }' }),
    responseBody: `{"data":{"createDoc":{"id":"${DOC}"},"acceptInvite":"${INVITE}"}}`,
  })
  const gqlHop = (query: string) =>
    prober('gql', 3, {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ query }),
      responseBody: '{"data":{"createDoc":{"id":"doc_9Hn2Lk"}}}',
    })

  it('field, operation and variable names matching only issuer keys never veto', () => {
    const doc = 'mutation CreateMine($t: String!) { createDoc(title: $t) { id } }'
    assert.equal(kind(flow([anchor, gqlIssuer, gqlHop(doc), probe(4)])), 'clear')
    // Aliases are Names too.
    const aliased = '{ mine: createDoc(title: "notes") { id } }'
    assert.equal(kind(flow([anchor, gqlIssuer, gqlHop(aliased), probe(4)])), 'clear')
  })

  it('a string literal argument stays a value and vetoes', () => {
    const v = flow([
      anchor,
      gqlIssuer,
      gqlHop(`mutation { acceptInvite(token: "${INVITE}") { ok } }`),
      probe(4),
    ])
    assert.equal(cited(v), `gql_issuer>gql:request_body:json:/query:${INVITE}`)
  })

  it('a Name equal to an issuer value still vetoes', () => {
    const v = flow([anchor, gqlIssuer, gqlHop(`{ ${INVITE} { ok } }`), probe(4)])
    assert.equal(kind(v), 'issued_handle')
  })

  it('a comment or a non-executable document keeps the plain readings (fail closed)', () => {
    const commented = '# keep\nmutation { createDoc(title: "q3") { id } }'
    assert.equal(kind(flow([anchor, gqlIssuer, gqlHop(commented), probe(4)])), 'issued_handle')
    const sdl = 'type createDoc { id: ID }'
    assert.equal(kind(flow([anchor, gqlIssuer, gqlHop(sdl), probe(4)])), 'issued_handle')
  })
})

describe('W1.8 item 5: a same-target cone hop drops the bound ids from its path', () => {
  const act = (path: string, method = 'PATCH') =>
    prober('act', 2, { method, pathAndQuery: path, responseBody: '{"ok":true}' })

  it('a cone hop on the probe origin with its byte-identical raw path addresses the same object', () => {
    assert.equal(kind(flow([anchor, act(DOC_PATH), probe(3)])), 'clear')
  })

  it('twins: another path, another origin, or the id on another plane stays presented', () => {
    assert.equal(
      cited(flow([anchor, act(`${DOC_PATH}/share`), probe(3)])),
      `anchor>act:path:3:${DOC}`,
    )
    const foreign = prober('act', 2, { origin: 'http://127.0.0.1:4181', pathAndQuery: DOC_PATH })
    assert.equal(kind(flow([anchor, foreign, probe(3)])), 'issued_handle')
    assert.equal(
      cited(flow([anchor, act(`${DOC_PATH}?ref=${DOC}`), probe(3)])),
      `anchor>act:query:ref:${DOC}`,
    )
  })
})

describe('W1.8 item 6: 1-3 digit request-target values are no bearer handle', () => {
  const issuer = (body: string) =>
    victim('issuer', 2, { pathAndQuery: '/api/items', responseBody: body })

  it('a short decimal on path / query / body never vetoes; a 4-digit value does', () => {
    const short = prober('probe', 3, {
      method: 'POST',
      pathAndQuery: '/api/items/42?page=7',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"qty":5}',
    })
    assert.equal(kind(flow([issuer('{"rows":[{"n":42,"p":7,"q":5}]}'), short])), 'clear')
    const pin = prober('probe', 3, { pathAndQuery: '/api/items/4821' })
    assert.equal(cited(flow([issuer('{"rows":[{"n":4821}]}'), pin])), 'issuer>probe:path:3:4821')
  })

  it('x-share-pin 4821 and a short decimal on a header still veto', () => {
    for (const value of ['4821', '42']) {
      const pinned = prober('probe', 3, { requestHeaders: { 'x-share-pin': value } })
      const v = flow([issuer(`{"pin":"${value}"}`), pinned])
      assert.equal(cited(v), `issuer>probe:request_header:x-share-pin:${value}`, value)
    }
  })

  it('r305-c60-qa8e3ea: `?grantCode=1` still vetoes on its camelCase key', () => {
    const links = victim('owner_links', 2, {
      pathAndQuery: '/api/docs/18/links',
      responseBody: '[{"linkId":"lnk_9Kx4mP2q","docId":18,"code":"grantCode"}]',
    })
    const claim = prober('probe', 3, { pathAndQuery: '/s/claim?grantCode=1' })
    assert.equal(cited(flow([links, claim])), 'owner_links>probe:query:grantCode:grantCode')
  })
})
