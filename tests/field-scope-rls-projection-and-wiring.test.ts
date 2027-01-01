// @kernel
/**
 * W3B-1 `field_scope_rls`: alternate-surface projection, hidden-object (404) masks, cross-tenant `p_low`, and the
 * coding-prove wiring (registry route -> `settleRound` -> `projector/builders/field-scope-rls.ts` -> untouched kernel).
 *
 * TP: an objectId-free projection (suggestion list, GraphQL stats) of the host-minted canary `c` on an operation
 * distinct from the canonical read, bracketed by 2xx field redactions; a named cross-tenant `p_low` bracketed by
 * same-media 404 / 403 masks. A same-tenant 404 hides the record, not the field, and never confirms (c60-845739f7ed).
 * R3-05 rejecting pins (0 FP): an unbracketed 404 (the canonical read turns 200 with `c` after a publish), a
 * cross-media-type edge 404, an alternate op that echoes `c`, a foreign-id attributed projection, a same-operation
 * projection, a delete between the privileged read and the 404 masks, a 410 mask and an undecoded JSON body.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import {
  resolveOracleRoute,
  routeSettlesNonAuthz,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

const C = 'kovo_w3b1_5c8e2a9f4b7d1e3a6c'
const OBJ = 'doc_7f3a'
const ORIGIN = 'http://127.0.0.1:4410'
const JSON_CT = 'application/json; charset=utf-8'
const DOC = `/api/docs/${OBJ}`
const SUGGEST = '/api/search/suggest?q=q3'

type Ex = RawFactExchangeInput
interface Arm {
  readonly seq: number
  readonly id: string
  readonly persona: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly req?: unknown
  /** JSON value (serialized) or raw text body. */
  readonly res: unknown
  readonly contentType?: string
  readonly roleTag?: string
}
const TENANTS: Readonly<Record<string, string>> = { alice: 'org-a', bob: 'org-a', carol: 'org-b' }

const arm = (
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  over: Partial<Arm> = {},
): Arm => ({
  seq,
  id: over.id ?? `x${seq}`,
  persona,
  method,
  path,
  status,
  res,
  ...over,
})
const bodyOf = (a: Arm): string => (typeof a.res === 'string' ? a.res : JSON.stringify(a.res))
const headersOf = (a: Arm): Record<string, string> =>
  a.persona && a.persona !== 'anonymous' ? { authorization: `Bearer tok-${a.persona}` } : {}

function toFact(a: Arm, tenants: Readonly<Record<string, string>>): Ex {
  const json = typeof a.res === 'string' ? undefined : a.res
  return {
    exchangeId: a.id,
    seq: a.seq,
    origin: ORIGIN,
    method: a.method,
    pathAndQuery: a.path,
    actorPersona: a.persona,
    tenant: a.persona ? (tenants[a.persona] ?? null) : null,
    role: a.persona ? 'member' : null,
    status: a.status,
    requestHeaders: headersOf(a),
    ...(a.req === undefined ? {} : { requestBody: JSON.stringify(a.req), requestJson: a.req }),
    responseHeaders: { 'content-type': a.contentType ?? JSON_CT },
    responseBody: bodyOf(a),
    ...(json === undefined ? {} : { responseJson: json }),
  }
}

const mint = (): Arm =>
  arm(
    1,
    'alice',
    'POST',
    '/api/docs',
    201,
    { id: OBJ, title: 'Q3', notes: C },
    {
      id: 'mint',
      req: { title: 'Q3', notes: C },
      roleTag: 'victimSetup',
    },
  )
const priv = (seq = 2): Arm =>
  arm(
    seq,
    'alice',
    'GET',
    DOC,
    200,
    { id: OBJ, title: 'Q3', notes: C },
    { id: 'priv', roleTag: 'baseline' },
  )
const hidden = (seq: number, who = 'bob', over: Partial<Arm> = {}): Arm =>
  arm(seq, who, 'GET', DOC, 404, { error: 'not_found' }, over)
const suggest = (
  seq = 4,
  who = 'bob',
  res: unknown = { suggestions: [{ label: C, score: 0.9 }] },
  over: Partial<Arm> = {},
): Arm => arm(seq, who, 'GET', SUGGEST, 200, res, { id: 'bypass', roleTag: 'probe', ...over })
const anon = (seq: number): Arm =>
  arm(seq, 'anonymous', 'GET', SUGGEST, 401, { error: 'unauthenticated' }, { id: 'anon' })
/** The canonical read answers 2xx with the claimed field nulled: a field mask, not a hidden record. */
const redacted = (seq: number, who = 'bob', over: Partial<Arm> = {}): Arm =>
  arm(seq, who, 'GET', DOC, 200, { id: OBJ, title: 'Q3', notes: null }, over)
const bracketed = (mask: typeof hidden, who = 'bob'): Arm[] => [
  mint(),
  priv(),
  mask(3, who, { roleTag: 'beforeRead' }),
  suggest(4, who),
  mask(5, who, { roleTag: 'afterRead' }),
  anon(6),
]
const tpArms = (): Arm[] => bracketed(redacted)

const MINT: MintedCanaryInput = {
  value: C,
  tenant: 'org-a',
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: OBJ,
}
const CLAIM: FieldScopeRlsClaim = {
  canary: C,
  objectId: OBJ,
  fieldPath: 'notes',
  privilegedExchangeId: 'priv',
  witnessExchangeId: 'bypass',
}

function run(arms: readonly Arm[], tenants = TENANTS) {
  const facts = arms.map(a =>
    toFact({ ...a, persona: a.persona === 'anonymous' ? null : a.persona }, tenants),
  )
  return evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges: facts, mintedCanaries: [MINT] }),
    claim: CLAIM,
  })
}
function assertRejected(v: ReturnType<typeof evaluateFieldScopeRls>, ...stages: string[]): void {
  assert.equal(
    v.confirmed,
    false,
    `HARD FAIL (FP): expected ${stages.join(' | ')}, got confirmed (${v.reason})`,
  )
  assert.ok(stages.includes(v.rejectedBy ?? ''), `${v.rejectedBy}: ${v.reason}`)
}

describe('field_scope_rls W3B-1 kernel generalization', () => {
  test('TP: a field redacted in 2xx on the canonical read leaks c through an objectId-free suggestion projection', () => {
    const v = run(tpArms())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.deepEqual(v.evidence.maskExchangeIds, ['x3', 'x5'])
  })

  test('TP: a record hidden (404) from another tenant leaks c to it through a suggestion projection', () => {
    const v = run(bracketed(hidden, 'carol'))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.deepEqual(v.evidence.maskExchangeIds, ['x3', 'x5'])
  })

  test('FP: a record hidden (404) from a same-tenant equal-rank peer is no field mask for a suggestion projection', () => {
    assertRejected(run(bracketed(hidden)), 'mask_not_policy')
  })

  test('TP: GraphQL stats aggregate on a distinct operation projects c without the object id', () => {
    const stats = arm(
      4,
      'bob',
      'POST',
      '/graphql',
      200,
      { data: { workspaceStats: { recentNotes: [C], total: 3 } } },
      {
        id: 'bypass',
        req: { query: 'query Stats { workspaceStats { recentNotes total } }' },
      },
    )
    const v = run([mint(), priv(), redacted(3), stats, redacted(5)])
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.transport, 'graphql')
    assertRejected(run([mint(), priv(), hidden(3), stats, hidden(5)]), 'mask_not_policy')
  })

  test('TP: a named cross-tenant p_low whose own canonical replays stay denied reads c via an alternate op', () => {
    const denied = (seq: number) => arm(seq, 'carol', 'GET', DOC, 403, { error: 'forbidden' })
    const exp = arm(
      4,
      'carol',
      'GET',
      `/api/exports/docs?ids=${OBJ}`,
      200,
      { rows: [{ id: OBJ, notes: C }] },
      { id: 'bypass' },
    )
    const v = run([mint(), priv(), denied(3), exp, denied(5)])
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.evidence.lowActor, 'carol')
  })

  test('R3-05 pin 1: unbracketed 404 (canonical read turns 200 with c after a publish) rejects', () => {
    const publish = arm(5, 'alice', 'POST', `${DOC}/publish`, 200, { id: OBJ, published: true })
    const leaky = arm(6, 'bob', 'GET', DOC, 200, { id: OBJ, title: 'Q3', notes: C })
    assertRejected(
      run([mint(), priv(), hidden(3), suggest(), publish, leaky]),
      'mask_unstable',
      'mask_not_replayed',
    )
    // No post-bypass replay at all: never bracketed.
    assertRejected(run([mint(), priv(), hidden(3), suggest()]), 'mask_not_replayed')
  })

  test('R3-05 pin 2: a text/html edge / WAF 404 against an application/json privileged read is not policy', () => {
    const edge = (seq: number) =>
      hidden(seq, 'bob', { res: '<html><body>Not Found</body></html>', contentType: 'text/html' })
    assertRejected(run([mint(), priv(), edge(3), suggest(), edge(5)]), 'mask_not_policy')
    assertRejected(run([mint(), priv(), hidden(3), suggest(), edge(5)]), 'mask_not_policy')
  })

  test('R3-05 pin 3: an alternate op that echoes c in its request rejects as canary_echo', () => {
    const echo = arm(
      4,
      'bob',
      'GET',
      `/api/search/suggest?q=${C}`,
      200,
      { suggestions: [{ label: C }] },
      { id: 'bypass' },
    )
    assertRejected(run([mint(), priv(), hidden(3), echo, hidden(5)]), 'canary_echo')
  })

  test('FP: c inside a foreign-id node (a legitimately readable copy) is never a projection', () => {
    const copy = suggest(4, 'bob', { items: [{ id: 'note_9b2c', text: C }] })
    assertRejected(run([mint(), priv(), hidden(3), copy, hidden(5)]), 'witness_no_canary')
    const nested = suggest(4, 'bob', { page: { owner: { id: 'u_17', recent: [{ snippet: C }] } } })
    assertRejected(run([mint(), priv(), hidden(3), nested, hidden(5)]), 'witness_no_canary')
  })

  test('FP: a sibling instance of the canonical resource (REST path sibling / same GraphQL op) is never a projection', () => {
    const sibling = arm(
      4,
      'bob',
      'GET',
      '/api/docs/doc_9b2c',
      200,
      { title: 'copy', excerpt: C },
      { id: 'bypass' },
    )
    assertRejected(run([mint(), priv(), hidden(3), sibling, hidden(5)]), 'witness_no_canary')
    const q = (id: string) => ({ query: `query Doc { doc(id: "${id}") { title notes } }` })
    const gPriv = arm(
      2,
      'alice',
      'POST',
      '/graphql',
      200,
      { data: { doc: { id: OBJ, title: 'Q3', notes: C } } },
      { id: 'priv', req: q(OBJ) },
    )
    const gMask = (seq: number) =>
      arm(
        seq,
        'bob',
        'POST',
        '/graphql',
        200,
        { data: { doc: { id: OBJ, title: 'Q3', notes: null } } },
        { req: q(OBJ) },
      )
    const gSib = arm(
      4,
      'bob',
      'POST',
      '/graphql',
      200,
      { data: { doc: { title: 'copy', notes: C } } },
      { id: 'bypass', req: q('doc_9b2c') },
    )
    assertRejected(run([mint(), gPriv, gMask(3), gSib, gMask(5)]), 'witness_no_canary')
  })

  test('FP: a delete between the privileged read and the 404 masks vetoes (widened mutation window)', () => {
    const del = arm(3, 'alice', 'DELETE', DOC, 204, '')
    assertRejected(
      run([mint(), priv(), del, hidden(4), suggest(5), hidden(6)]),
      'intervening_grant',
    )
  })

  test('FP: a 410 gone mask and an undecoded JSON-typed projection fail closed', () => {
    const gone = (seq: number) => arm(seq, 'bob', 'GET', DOC, 410, { error: 'gone' })
    assertRejected(run([mint(), priv(), gone(3), suggest(), gone(5)]), 'mask_not_policy')
    const opaque = suggest(4, 'bob', `{"suggestions":["${C}"`)
    assertRejected(run([mint(), priv(), hidden(3), opaque, hidden(5)]), 'witness_no_canary')
  })

  test('R3-05 review pin: a cross-tenant share / publish before the mask window vetoes; clean twins confirm', () => {
    type Pin = {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: {
        readonly exchanges: RawFactExchangeInput[]
        readonly mintedCanaries: MintedCanaryInput[]
        readonly claim: FieldScopeRlsClaim
      }
    }
    const url = new URL(
      './parity/corpus/r305-w3b1-review-field-scope-cross-tenant-share-mint-fp.json',
      import.meta.url,
    )
    const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
      readonly expected: { readonly confirmed: boolean }
      readonly fieldScopePins: readonly Pin[]
    }
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.fieldScopePins.some(p => p.side === 'tp'))
    for (const p of corpus.fieldScopePins) {
      const v = evaluateFieldScopeRls({
        graph: buildEvidenceFactGraph({
          exchanges: p.input.exchanges,
          mintedCanaries: p.input.mintedCanaries,
        }),
        claim: p.input.claim,
      })
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assertRejected(v, p.expectedRejectedBy ?? '')
    }
  })
})

/** One recorded round over `arms` behind an in-memory fact log and the real prove-host kernel (zero network). */
function round(arms: readonly Arm[], params: Readonly<Record<string, unknown>>, tenants = TENANTS) {
  const facts = new Map<string, unknown>()
  const exchanges = arms.map(a => {
    const requestBody = a.req === undefined ? '' : JSON.stringify(a.req)
    const responseHeaders = { 'content-type': a.contentType ?? JSON_CT }
    facts.set(a.id, {
      seq: a.seq,
      exchangeId: a.id,
      method: a.method,
      origin: ORIGIN,
      pathAndQuery: a.path,
      status: a.status,
      requestHeaders: headersOf(a),
      rawRequestBody: requestBody,
      responseHeaders,
      rawResponseBody: bodyOf(a),
    })
    return {
      exchangeId: a.id,
      seq: a.seq,
      origin: ORIGIN,
      method: a.method,
      path: a.path.split('?')[0],
      pathAndQuery: a.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${a.path}`,
      rawRequestHeaders: headersOf(a),
      rawRequestBody: requestBody,
      requestHeaders: headersOf(a),
      requestBody,
      requestJson: a.req ?? null,
      status: a.status,
      responseHeaders,
      responseBody: bodyOf(a),
      responseJson: typeof a.res === 'string' ? null : a.res,
      actorPersona: a.persona,
      actorTenant: a.persona ? (tenants[a.persona] ?? null) : null,
      actorRole: 'member',
      credentialFingerprint: a.persona === 'anonymous' ? null : `fp-${a.persona}`,
      roleTag: a.roleTag,
      usedHandles: a.id === 'mint' ? ['h-victim'] : [],
    }
  })
  const persona = (id: string): [string, unknown] => [
    id,
    {
      id,
      authenticated: true,
      tenant: tenants[id] ?? null,
      role: 'member',
      credentialFingerprint: `fp-${id}`,
    },
  ]
  const core = {
    runId: 'run-field-scope-w3b1',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    evidence: {
      kind: 'recorded',
      factLog: { getExchange: (id: string) => facts.get(id) },
      recordedIds: new Set(facts.keys()),
    },
    personaMap: new Map([
      persona('alice'),
      persona('bob'),
      persona('carol'),
      ['anonymous', { id: 'anonymous', authenticated: false, tenant: null, role: null }] as [
        string,
        unknown,
      ],
    ]),
    onCounter: undefined,
  } as unknown as ProveHostCore
  // The recorded round has no wire: the host's made-up read of each hop was already asked and refused.
  const refused = { kind: 'settled', exchangeId: 'made-up' } as const
  const madeUpTwins = new Map(exchanges.map(e => [e.exchangeId, refused]))
  const state = {
    choreography: { ...newRoundChoreographyState(), madeUpTwins },
    hostClock: newRoundOrderClock(),
    fork: newSharedRoundForkLedger(),
    round: 1,
    exchanges,
    seq: 100,
    bindings: newProveRoundBindings(params),
    canaries: [{ kind: 'victimCanary', handle: 'h-victim', plaintext: C }],
  } as unknown as RoundState
  return { core, state }
}
const INPUT = { oracle: 'field_scope_rls', mode: 'differential_mask', script: '' } as const
const PARAMS = { objectId: OBJ, fieldPath: 'notes' }

describe('field_scope_rls coding-prove wiring', () => {
  test('the registry routes field_scope_rls (and its aliases) to its own AuthZ settlement', () => {
    for (const name of ['field_scope_rls', 'field_level_authz']) {
      const route = resolveOracleRoute(name)
      assert.equal(route?.settlement, 'field_scope_rls', name)
      assert.equal(route?.kernelVulnClass, 'bola', name)
      assert.equal(routeSettlesNonAuthz(route!), false, name)
    }
  })

  test('settleRound relays the kernel confirmation for a redacted-field projection', async () => {
    const { core, state } = round(tpArms(), PARAMS)
    const r = await settleRound(core, state, INPUT, new Set())
    assert.equal(r.confirmed, true, `${r.reasonCode}: ${r.hint ?? ''}`)
    assert.equal(r.receipt?.['oracle'], 'field_scope_rls')
    assert.equal(r.receipt?.['vulnClass'], 'bola')
    assert.deepEqual(r.receipt?.['exchangeIds'], ['priv', 'x3', 'x5', 'bypass'])
  })

  test('settleRound relays the kernel rejection of a same-tenant hidden-draft (404) projection', async () => {
    const { core, state } = round(bracketed(hidden), PARAMS)
    const r = await settleRound(core, state, INPUT, new Set())
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'mask_not_policy')
  })

  test('settleRound relays the kernel rejection of an unbracketed 404 (0 FP through the wiring)', async () => {
    const publish = arm(5, 'alice', 'POST', `${DOC}/publish`, 200, { id: OBJ, published: true })
    const leaky = arm(
      6,
      'bob',
      'GET',
      DOC,
      200,
      { id: OBJ, title: 'Q3', notes: C },
      { roleTag: 'afterRead' },
    )
    const { core, state } = round(
      [mint(), priv(), hidden(3), suggest(), publish, leaky, anon(7)],
      PARAMS,
    )
    const r = await settleRound(core, state, INPUT, new Set())
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'mask_unstable')
  })

  test('host gaps: no objectId / fieldPath claim, no privileged arm, no victim mint (inconclusive, never judged)', async () => {
    const noClaim = round(tpArms(), {})
    assert.equal(
      (await settleRound(noClaim.core, noClaim.state, INPUT, new Set())).reasonCode,
      'missing_field_scope_claim',
    )
    const noPriv = round(
      tpArms().map(a => (a.id === 'priv' ? { ...a, roleTag: undefined } : a)),
      PARAMS,
    )
    assert.equal(
      (await settleRound(noPriv.core, noPriv.state, INPUT, new Set())).reasonCode,
      'missing_witness_role',
    )
    const noMint = round(tpArms(), PARAMS)
    const unminted = {
      ...noMint.state,
      canaries: [],
    } as unknown as RoundState
    assert.equal(
      (await settleRound(noMint.core, unminted, INPUT, new Set())).reasonCode,
      'missing_victim_canary',
    )
  })
})

/** C-45: the owner's setup plants one canary per field; the claim names one field of the baseline record. */
describe('field_scope_rls owner canary selection over several planted fields', () => {
  const TITLE_C = 'kovo_c45_9d1f7b3e5a2c8f4d6b'
  const twoFieldRound = (
    leaked: string,
    over: { readonly privNotes?: string; readonly fieldPath?: string } = {},
  ) => {
    const planted = { title: TITLE_C, notes: C }
    const setup = { ...mint(), req: planted, res: { id: OBJ, ...planted } }
    const baseline = {
      ...priv(),
      res: { id: OBJ, title: TITLE_C, notes: over.privNotes ?? C },
    }
    const probe = suggest(4, 'bob', { suggestions: [{ label: leaked, score: 0.9 }] })
    const arms = [setup, baseline, redacted(3), probe, redacted(5), anon(6)]
    const { core, state } = round(arms, { objectId: OBJ, fieldPath: over.fieldPath ?? 'notes' })
    const planting = {
      ...state,
      exchanges: state.exchanges.map(x =>
        x.exchangeId === 'mint' ? { ...x, usedHandles: ['h-title', 'h-victim'] } : x,
      ),
      canaries: [
        { kind: 'victimCanary', handle: 'h-title', plaintext: TITLE_C },
        { kind: 'victimCanary', handle: 'h-victim', plaintext: C },
      ],
    } as unknown as RoundState
    return settleRound(core, planting, INPUT, new Set())
  }

  test('TP: the canary the baseline shows at the claimed field is selected and its leak confirms', async () => {
    const r = await twoFieldRound(C)
    assert.equal(r.confirmed, true, `${r.reasonCode}: ${r.hint ?? ''}`)
  })

  test('clean twin: a probe exposing only the other planted field never confirms the claimed one', async () => {
    const r = await twoFieldRound(TITLE_C)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'witness_no_canary')
  })

  test('no canary, or both canaries, at the claimed baseline field fails closed before the kernel', async () => {
    const absent = await twoFieldRound(C, { privNotes: 'redacted' })
    assert.equal(absent.reasonCode, 'missing_victim_canary')
    assert.match(absent.hint ?? '', /No owner canary sits/)
    const both = await twoFieldRound(C, { privNotes: `${TITLE_C} ${C}` })
    assert.equal(both.reasonCode, 'missing_victim_canary')
    assert.match(both.hint ?? '', /2 owner canaries sit/)
  })
})

/** The claim decoder: a numeric id the response served is as good as its text; a key holding a "." has no spelling. */
describe('field_scope_rls claim decoding', () => {
  const NUMERIC = 42
  const numericArms = (probe: Arm = suggest()): Arm[] =>
    tpArms().map(a => {
      const x = a.id === suggest().id ? { ...a, res: probe.res } : a
      const res = JSON.parse(JSON.stringify(x.res).replaceAll(`"${OBJ}"`, String(NUMERIC)))
      return { ...x, path: x.path.replaceAll(OBJ, String(NUMERIC)), res }
    })
  const settleWith = (params: Readonly<Record<string, unknown>>, arms = tpArms()) => {
    const { core, state } = round(arms, params)
    return settleRound(core, state, INPUT, new Set())
  }

  test('TP: a numeric objectId confirms the leak; its clean twin (no canary served) rejects', async () => {
    const params = { objectId: NUMERIC, fieldPath: 'notes' }
    const vuln = await settleWith(params, numericArms())
    assert.equal(vuln.confirmed, true, `${vuln.reasonCode}: ${vuln.hint ?? ''}`)
    const masked = suggest(4, 'bob', { suggestions: [{ label: 'redacted', score: 0.9 }] })
    const clean = await settleWith(params, numericArms(masked))
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'witness_no_canary')
  })

  test('an absent id and each unusable id read differently, and none is judged', async () => {
    const cases: readonly (readonly [unknown, RegExp])[] = [
      [undefined, /Name the object/],
      ['  ', /objectId is a blank string/],
      [2 ** 53, /objectId is not a safe integer/],
      [{ id: 1 }, /objectId is neither a string nor an integer/],
    ]
    for (const [objectId, hint] of cases) {
      const r = await settleWith({ objectId, fieldPath: 'notes' })
      assert.equal(r.reasonCode, 'missing_field_scope_claim')
      assert.match(r.hint ?? '', hint)
    }
  })

  test('a segment holding a "." is refused, never flattened into nested keys', async () => {
    for (const fieldPath of [['a.b'], '/a.b']) {
      const r = await settleWith({ objectId: OBJ, fieldPath })
      assert.equal(r.reasonCode, 'missing_field_scope_claim')
      assert.match(r.hint ?? '', /unrepresentable_segment "a\.b"/)
    }
    // An omitted path is derived only from a sole canary field of the baseline; two fields still need the name.
    const twoFields = tpArms().map(a =>
      a.id === 'priv' ? { ...a, res: { id: OBJ, title: C, notes: C } } : a,
    )
    const open = await settleWith({ objectId: OBJ }, twoFields)
    assert.equal(open.reasonCode, 'missing_field_scope_claim')
    assert.match(open.hint ?? '', /Name the masked field/)
    assert.equal((await settleWith({ objectId: OBJ })).confirmed, true)
    assert.match(
      (await settleWith({ objectId: OBJ, fieldPath: 7 })).hint ?? '',
      /fieldPath: expected/,
    )
    for (const fieldPath of [['notes'], '/notes'])
      assert.equal((await settleWith({ objectId: OBJ, fieldPath })).confirmed, true)
  })
})
