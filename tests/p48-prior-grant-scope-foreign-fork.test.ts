// @kernel
/**
 * P48: the prior-grant scope vetoes read the fork a hop ran on. A bare `GET` action, a grant or an upload the host only
 * hashed that changed state on one disposed lab fork authorizes nothing for a proof on another; a value it relayed, the
 * round's own fork and any unattested universe still veto. Real kernel entry points, no network, no LLM.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { preControlGrantVetoes } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { pinnedCase, pinnedVerdict, pinSignature } from './helpers/pinned-case-variant.ts'

type Hop = TenancyCanaryExchange & HostUniverseStamp
type Universe = Hop['stateUniverse']
type Who = keyof typeof WHO
const CANARY = 'kovo_tc_5b1e8d3f7a2c9046e8b1d7f3a5c20e64'
const DOC = '/api/docs/doc_Wm7KsRtYa'
const CODE = 'acc9Lx4Tq2Zn'
const FORK_A: EgressUniverse = { kind: 'fork', forkId: 'fork-a-1' }
const FORK_B: EgressUniverse = { kind: 'fork', forkId: 'fork-b-2' }
const LIVE: EgressUniverse = { kind: 'canonical' }
const UNATTESTED: Universe = { kind: 'unattested' }
const WHO = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
const JSON_TYPE = { 'content-type': 'application/json' }
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=kovoPgsBoundary' }
const HASHED = recordedRequestBody(
  {
    multipartParts: [
      { name: 'note', value: 'quarterly' },
      { name: 'file', contentBase64: Buffer.from([0x89, 0x50, 0xff, 0x00]).toString('base64') },
    ],
  },
  MULTIPART,
)!

function hop(
  n: number,
  who: Who | null,
  path: string,
  json: unknown,
  at: Universe,
  o: Partial<Hop> = {},
): Hop {
  return {
    exchangeId: `h${n}`,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n,
    doneOrder: 2 * n + 1,
    origin: 'http://127.0.0.1:4489',
    method: 'GET',
    path,
    status: 200,
    responseHeaders: JSON_TYPE,
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who,
    actorTenant: who ? WHO[who].tenant : null,
    actorRole: who ? WHO[who].role : null,
    stateUniverse: at,
    ...o,
    requestHeaders: {
      ...(who ? { authorization: `kovo-credential:persona:${who}` } : {}),
      ...o.requestHeaders,
    },
  }
}

interface Round {
  readonly prior?: readonly Hop[]
  readonly transcript?: readonly Hop[]
  readonly probe?: Partial<Hop>
  readonly setup?: object
  readonly at?: Universe
}
/** principal_b creates the record (hop 20) and principal_a reads it (hop 30), wholly on `at` (fork B by default). */
function round({ prior = [], transcript = [], probe, setup, at = FORK_B }: Round) {
  const doc = { id: 'doc_Wm7KsRtYa', title: CANARY }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_b', '/api/docs', doc, at, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY, ...setup },
    }),
    probeExchange: hop(30, 'member_a', DOC, doc, at, probe),
    anonExchanges: [hop(31, null, DOC, { error: 'authentication_required' }, at, { status: 401 })],
    transcript,
    priorRunGrants: prior,
  } satisfies TenancyCanaryInput
}
const confirms = (label: string, r: Round): void => {
  const v = evaluateTenancyCanary(round(r))
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
const vetoes = (label: string, r: Round, reason = /./): void => {
  const v = evaluateTenancyCanary(round(r))
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason, reason, label)
}
const sent = (code: string): Partial<Hop> => ({ requestHeaders: { 'x-access-code': code } })

/** `GET /api/docs/<id>/addmember` answered `{"ok":true}`: an undeclared action on the proof object. */
const action = (at: Universe, o: Partial<Hop> = {}, n = 5) =>
  hop(n, 'owner_b', `${DOC}/addmember`, { ok: true }, at, o)
/** A declared principal_b share of the proof object. */
const share = (at: Universe, json: unknown = { ok: true }, n = 6) =>
  hop(n, 'owner_b', `${DOC}/shares`, json, at, {
    method: 'POST',
    status: 201,
    isShareOrGrantMutation: true,
    requestBody: { member: 'member_a' },
  })

describe('P48 prior-grant scope corpus pins', () => {
  for (const id of [
    'r305-p48pgs-bare-get-relayed-code-fp',
    'r305-p48pgs-hashed-upload-redeems-minted-id-fp',
  ])
    it(`${id} rejects with its signed signature`, () => {
      const v = pinnedVerdict(pinnedCase(id))
      assert.equal(v.confirmed, false)
      assert.equal(`tenancy_canary/${v.rejectedBy}`, pinSignature(id).signature)
    })
  it('the readable twin confirms', () => {
    const v = pinnedVerdict(pinnedCase('r305-p48pgs-comment-read-and-readable-upload-tp'))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('scopeBareGet: a bare GET action on a foreign fork', () => {
  it('TP: run-wide, pre-anchor and in-window actions on fork A leave the fork B proof', () => {
    confirms('run-wide', { prior: [action(FORK_A)] })
    confirms('run-wide, live round', { prior: [action(FORK_A)], at: LIVE })
    confirms('by principal_a', {
      prior: [action(FORK_A, { actorPersona: 'member_a', actorTenant: 'tenant-a' })],
    })
    confirms('pre-anchor', { transcript: [action(FORK_A)] })
    confirms('in-window', { transcript: [action(FORK_A, {}, 25)] })
  })
  it('FP: the same fork, the live target and an unattested hop or round veto', () => {
    for (const n of [5, 25])
      for (const at of [FORK_B, LIVE, UNATTESTED])
        vetoes(`transcript ${n} ${at.kind}`, { transcript: [action(at, {}, n)] })
    for (const at of [FORK_B, LIVE, UNATTESTED])
      vetoes(`run-wide ${at.kind}`, { prior: [action(at)] }, /run-wide grant h5/)
    vetoes('unattested round', { prior: [action(FORK_A)], at: UNATTESTED })
  })
  it('FP: a relayed code, a session or a redirect on fork A vetoes', () => {
    const shows = (h: Record<string, string>) =>
      action(FORK_A, { responseHeaders: { ...JSON_TYPE, ...h } })
    const code = shows({ 'x-access-code': CODE })
    vetoes('run-wide code', { prior: [code], probe: sent(CODE) })
    vetoes('pre-anchor code', { transcript: [code], probe: sent(CODE) })
    vetoes('cookie', { prior: [shows({ 'set-cookie': 'sid=q8W2e7R4t1; Path=/' })] })
    vetoes('redirect', { prior: [action(FORK_A, { status: 302 })] })
    confirms('unused code', { prior: [code] })
  })
  it('FP: a code shown to principal_a that the principal_b create names vetoes', () => {
    const own = {
      actorPersona: 'member_a',
      actorTenant: 'tenant-a',
      responseHeaders: { ...JSON_TYPE, 'x-access-code': CODE },
    }
    vetoes('addressed', { prior: [action(FORK_A, own)], setup: { recipient: CODE } })
    confirms('addressed elsewhere', {
      prior: [action(FORK_A, own)],
      setup: { recipient: 'oth3Vb8Mk5Pd' },
    })
  })
})

describe('outsideGrantOf: a declared grant on a foreign fork', () => {
  it('TP: a pre-anchor or in-window share on fork A leaves the fork B proof', () => {
    confirms('run-wide', { prior: [share(FORK_A)] })
    confirms('pre-anchor', { transcript: [share(FORK_A)] })
  })
  it('FP: the same fork, the live target, an unattested hop or a relayed code vetoes', () => {
    for (const at of [FORK_B, LIVE, UNATTESTED]) {
      vetoes(`run-wide ${at.kind}`, { prior: [share(at)] })
      vetoes(`pre-anchor ${at.kind}`, { transcript: [share(at)] })
      vetoes(`in-window ${at.kind}`, { transcript: [share(at, undefined, 25)] })
    }
    const code = share(FORK_A, { code: CODE })
    vetoes('run-wide code', { prior: [code], probe: sent(CODE) })
    vetoes('pre-anchor code', { transcript: [code], probe: sent(CODE) })
  })
  it('a pre-control grant follows the same rule', () => {
    const veto = (at: Universe, json?: unknown, probe?: Partial<Hop>): boolean => {
      const i = round({ transcript: [share(at, json)], probe })
      return preControlGrantVetoes(
        i,
        oracleFactId(i.transcript[0]!),
        i.victimSetupExchange,
        'tenant-b',
      )
    }
    assert.equal(veto(FORK_A), false)
    for (const at of [FORK_B, LIVE, UNATTESTED]) assert.equal(veto(at), true, at.kind)
    assert.equal(veto(FORK_A, { code: CODE }, sent(CODE)), true)
  })
})

describe('causalVeto: an upload the host only hashed on a foreign fork', () => {
  /** principal_b comments on the record inside the window: the server mints a comment id. */
  const comment = hop(22, 'owner_b', `${DOC}/comments`, { id: 'cmt_Jd6Pw3Xe8' }, FORK_B, {
    method: 'POST',
    status: 201,
    requestBody: { text: 'noted' },
  })
  const upload = (at: Universe, json: unknown = { ok: true }, o: Partial<Hop> = {}) =>
    hop(24, 'member_a', '/api/files', json, at, {
      method: 'POST',
      status: 201,
      requestHeaders: MULTIPART,
      requestBody: HASHED,
      ...o,
    })
  it('TP: it redeemed no handle for the fork B proof', () => {
    confirms('fork A upload', { prior: [comment, upload(FORK_A)] })
  })
  it('FP: the same fork, the live target, an unattested hop or a relayed value vetoes', () => {
    for (const at of [FORK_B, LIVE, UNATTESTED]) vetoes(at.kind, { prior: [comment, upload(at)] })
    vetoes('relayed', { prior: [comment, upload(FORK_A, { pass: CODE })], probe: sent(CODE) })
    const cookie = { responseHeaders: { ...JSON_TYPE, 'set-cookie': 'sid=q8W2e7R4t1; Path=/' } }
    vetoes('session', { prior: [comment, upload(FORK_A, { ok: true }, cookie)] })
  })
  it('FP: a minted id the upload visibly carries vetoes', () => {
    const o = { path: '/api/files/cmt_Jd6Pw3Xe8' }
    vetoes('path', { prior: [comment, upload(FORK_A, { ok: true }, o)] })
    const field = { requestBody: HASHED.replace('quarterly', 'cmt_Jd6Pw3Xe8') }
    vetoes('text part beside a hashed part', {
      prior: [comment, upload(FORK_A, { ok: true }, field)],
    })
  })
  it('FP: a served public read keeps the unread body blind', () => {
    const pub = hop(26, null, '/api/news', { items: [] }, FORK_B)
    const anon = { ...pub, actorPersona: 'anon', actorTenant: 'anon', actorRole: 'anon' }
    vetoes('public read', { prior: [comment, upload(FORK_A), anon] }, /causal grant provenance/)
  })
  it('FP: an id both forks start with that principal_b also carries stays a tenant link', () => {
    const workspace = 'ws_Hn5Bv9Qk2'
    const mine = hop(7, 'member_a', '/api/me', { workspace }, FORK_A)
    vetoes('shared workspace', { prior: [mine], setup: { workspace } }, /causal grant provenance/)
  })
})
