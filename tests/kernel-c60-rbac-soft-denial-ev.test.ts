/**
 * C60 1-file hotspot (@kernel): the soft-200 refusal differential (`intra-tenant-rbac-soft-denial.ts`) reads response
 * bodies, request bodies and host order only through a sealed `EvidenceView`. A body the view cannot show whole (cut,
 * pre-parsed-only, unsealed) never credits a template, replay or liveness read, and an unseen owner / anonymous 2xx
 * vetoes (it may carry the template). Whole-wire soft-200 refusals still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  assessFactSoftDenial,
  assessSoftDenial,
  softTemplateOf,
  type SoftDenialSample,
} from '../src/server/kernel/support/rbac-wire-soft-denial.ts'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'

const O = 'http://127.0.0.1'
type Who = 'owner' | 'member' | 'anon'
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
const ME = { id: 'u_member3', email: 'member@example.test' }
const bytes = (s: string): number => new TextEncoder().encode(s).length

interface Hop {
  readonly method?: string
  readonly requestBody?: string
  /** Wire text as captured (defaults to the full JSON encoding of `res`). */
  readonly body?: string
  /** Declared `Content-Length` (defaults to none). */
  readonly declared?: number
  /** Keep only the pre-parsed record (no raw text). */
  readonly preParsedOnly?: boolean
  readonly seq?: number
}
let n = 0
function sample(who: Who, path: string, res: unknown, h: Hop = {}): SoftDenialSample {
  n += 1
  const text = h.body ?? (typeof res === 'string' ? res : JSON.stringify(res))
  return {
    principal: who === 'anon' ? '' : who,
    outranks: who === 'owner',
    ok2xx: true,
    substantive: true,
    exchange: {
      exchangeId: `ev${n}`,
      seq: h.seq ?? n,
      origin: O,
      method: h.method ?? 'GET',
      pathAndQuery: path,
      status: 200,
      ...(h.declared !== undefined
        ? { responseHeaders: { 'content-length': String(h.declared) } }
        : {}),
      ...(h.requestBody !== undefined ? { requestBody: h.requestBody } : {}),
      ...(h.preParsedOnly ? {} : { responseBody: text }),
      ...(typeof res === 'string' ? {} : { responseJson: res }),
    },
  }
}
const idOf = (s: SoftDenialSample): string => s.exchange.exchangeId
/** Owner replay + member refusal receipt on two operations, extra hops, then a live member read. */
function run(extra: readonly SoftDenialSample[] = [], cand?: SoftDenialSample) {
  const first = cand ?? sample('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'))
  const samples = [
    sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform', budget: 1200 }),
    sample('member', '/api/teams/t_7', REFUSAL('r-2222bbbb')),
    ...extra,
    sample('member', '/api/me', ME),
  ]
  return assessSoftDenial(idOf(first), samples)
}

test('@kernel C60 soft-200: a whole-wire refusal template the owner never receives still confirms', () => {
  const v = run()
  assert.equal(v.ok, true, JSON.stringify(v))
  if (v.ok) assert.equal(v.corroboratingIds.length, 5)
  const whole = JSON.stringify({ items: [{ id: 'inv_1' }], total: 1 })
  const delivered = sample('owner', '/api/invoices', JSON.parse(whole), { declared: bytes(whole) })
  assert.equal(run([delivered]).ok, true, 'a complete owner response off the template never vetoes')
})

test('@kernel C60 soft-200: a cut or pre-parsed-only owner / anonymous 2xx vetoes (it may carry the template)', () => {
  const full = JSON.stringify(REFUSAL('r-3333cccc'))
  const cut = full.slice(0, full.length - 6)
  assert.deepEqual(
    run([sample('owner', '/api/invoices', cut, { declared: bytes(full) })]),
    { ok: false, code: 'soft_denial_template_seen_by_owner' },
    'cut owner capture',
  )
  assert.deepEqual(
    run([sample('anon', '/api/public', cut, { declared: bytes(full) })]),
    { ok: false, code: 'soft_denial_template_seen_anonymously' },
    'cut anonymous capture',
  )
})

test('@kernel C60 soft-200: a cut candidate body is undecodable; a cut liveness read never proves the session', () => {
  const full = JSON.stringify(REFUSAL('r-1111aaaa'))
  const cutCand = sample('member', '/api/projects/p_9', full.slice(0, 20), {
    declared: bytes(full),
  })
  assert.deepEqual(run([], cutCand), { ok: false, code: 'soft_denial_skeleton_undecodable' })
  const first = sample('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'))
  const me = JSON.stringify(ME)
  const v = assessSoftDenial(idOf(first), [
    sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform' }),
    sample('member', '/api/teams/t_7', REFUSAL('r-2222bbbb')),
    sample('member', '/api/me', me.slice(0, 12), { declared: bytes(me) }),
  ])
  assert.deepEqual(v, { ok: false, code: 'soft_denial_session_unproven' })
})

test('@kernel C60 soft-200: liveness is host-ordered by the view (a concurrent read is not after the receipts)', () => {
  const first = sample('member', '/api/projects/p_9', REFUSAL('r-1111aaaa'))
  const second = sample('member', '/api/teams/t_7', REFUSAL('r-2222bbbb'))
  const samples = (aliveSeq: number) => [
    sample('owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    first,
    sample('owner', '/api/teams/t_7', { id: 't_7', name: 'Platform' }),
    second,
    sample('member', '/api/me', ME, { seq: aliveSeq }),
  ]
  assert.deepEqual(assessSoftDenial(idOf(first), samples(second.exchange.seq)), {
    ok: false,
    code: 'soft_denial_session_unproven',
  })
  assert.equal(assessSoftDenial(idOf(first), samples(second.exchange.seq + 1)).ok, true)
})

test('@kernel C60 soft-200: a request the wire reads two ways (repeated JSON key) is never an exact owner replay', () => {
  const twoWay = '{"scope":"all","scope":"own"}'
  const post = (who: Who, path: string, res: unknown, requestBody: string) =>
    sample(who, path, res, { method: 'POST', requestBody })
  const run2 = (body: string) => {
    const first = post('member', '/api/projects/p_9/view', REFUSAL('r-1111aaaa'), body)
    return assessSoftDenial(idOf(first), [
      post('owner', '/api/projects/p_9/view', { id: 'p_9', title: 'Roadmap' }, body),
      first,
      post('owner', '/api/teams/t_7/view', { id: 't_7', name: 'Platform' }, body),
      post('member', '/api/teams/t_7/view', REFUSAL('r-2222bbbb'), body),
      sample('member', '/api/me', ME),
    ])
  }
  assert.equal(run2('{"scope":"own"}').ok, true, 'single-reading body: exact replay')
  assert.deepEqual(run2(twoWay), { ok: false, code: 'soft_denial_owner_replay_missing' })
})

// Fact path (`assessFactSoftDenial` / `softTemplateOf`): the same view reads the kernel's own transcript facts.
const COOKIE = { owner: 'sid=c60-owner', member: 'sid=c60-member', anon: '' } as const
const fx = (
  id: string,
  seq: number,
  who: Who,
  path: string,
  res: unknown,
  o: Partial<OracleExchangeLike> = {},
): OracleExchangeLike => ({
  exchangeId: id,
  seq,
  origin: O,
  method: 'GET',
  path,
  ...(who === 'anon' ? {} : { requestHeaders: { cookie: COOKIE[who] } }),
  status: 200,
  responseBody: JSON.stringify(res),
  responseJson: res,
  actorPersona: who === 'anon' ? null : `org-a:${who}`,
  actorTenant: who === 'anon' ? null : 'org-a',
  actorRole: who === 'anon' ? null : who,
  ...o,
})
function factRun(
  extra: readonly OracleExchangeLike[] = [],
  cand: Partial<OracleExchangeLike> = {},
) {
  const graph = buildOracleFactGraph([
    fx('o1', 1, 'owner', '/api/projects/p_9', { id: 'p_9', title: 'Roadmap' }),
    fx('m1', 2, 'member', '/api/projects/p_9', REFUSAL('r-1111aaaa'), cand),
    fx('o2', 3, 'owner', '/api/teams/t_7', { id: 't_7', name: 'Platform', budget: 1200 }),
    fx('m2', 4, 'member', '/api/teams/t_7', REFUSAL('r-2222bbbb')),
    ...extra,
    fx('m3', 20, 'member', '/api/me', ME),
  ])
  const facts = graph.exchanges
  const denied = facts.find(f => f.exchangeId.startsWith('m1#'))!
  const v = assessFactSoftDenial(
    denied,
    facts,
    f => f.actorPersona ?? '',
    f => f.role === 'owner',
  )
  return { v, facts }
}

test('@kernel C60 soft-200 fact path: whole-wire facts confirm; a pre-parsed-only candidate is undecodable', () => {
  assert.equal(factRun().v.ok, true, JSON.stringify(factRun().v))
  const lossy = factRun([], { responseBody: undefined })
  assert.deepEqual(lossy.v, { ok: false, code: 'soft_denial_skeleton_undecodable' })
})

test('@kernel C60 soft-200 fact path: a pre-parsed-only or cut owner 2xx vetoes; host stamps on one arm only never order', () => {
  const lossyOwner = fx(
    'o9',
    9,
    'owner',
    '/api/invoices',
    { items: [{ id: 'inv_1' }] },
    {
      responseBody: undefined,
    },
  )
  assert.deepEqual(factRun([lossyOwner]).v, {
    ok: false,
    code: 'soft_denial_template_seen_by_owner',
  })
  const full = JSON.stringify(REFUSAL('r-3333cccc'))
  const cutOwner = fx('o9', 9, 'owner', '/api/invoices', null, {
    responseBody: full.slice(0, 18),
    responseJson: undefined,
    responseHeaders: { 'content-length': String(bytes(full)) },
  })
  assert.deepEqual(factRun([cutOwner]).v, {
    ok: false,
    code: 'soft_denial_template_seen_by_owner',
  })
  // Mixed custody (the candidate stamped, the liveness read not): unordered, so the session is never proven.
  const stamped = factRun([], { sentOrder: 2, doneOrder: 3 })
  assert.deepEqual(stamped.v, { ok: false, code: 'soft_denial_session_unproven' })
})

test('@kernel C60 softTemplateOf: a body the view cannot show whole is never the template (it still contradicts)', () => {
  const { facts } = factRun()
  const m2: FactExchange = facts.find(f => f.exchangeId.startsWith('m2#'))!
  assert.equal(typeof softTemplateOf(m2), 'string')
  const full = JSON.stringify(REFUSAL('r-2222bbbb'))
  const cut = buildOracleFactGraph([
    fx('mx', 1, 'member', '/api/teams/t_7', null, {
      responseBody: full,
      responseJson: undefined,
      responseHeaders: { 'content-length': String(bytes(full) + 9) },
    }),
  ]).exchanges[0]!
  assert.equal(softTemplateOf(cut), null)
})

// R3-05 independent review: the cut-anonymous-2xx twin pins the anonymous arm of the unseen-body veto.
for (const CORPUS of [
  'r305-c60-rbac-soft-denial-lossy-body-fp.json',
  'r305-c60-review-rbac-soft-denial-anon-cut-fp.json',
])
  test(`@kernel parity corpus c32Pins: ${CORPUS} FP rejects and its clean twin confirms`, () => {
    const doc = JSON.parse(readFileSync(join('tests/parity/corpus', CORPUS), 'utf8')) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly c32Pins: readonly {
        readonly id: string
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: IntraTenantRbacInput
      }[]
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.deepEqual(
      doc.c32Pins.map(p => p.side),
      ['fp', 'tp'],
    )
    for (const pin of doc.c32Pins) {
      const v = evaluateIntraTenantRbac(pin.input)
      if (pin.side === 'fp') {
        assert.equal(v.confirmed, false, `${pin.id}: FP pin must reject`)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${v.reason}`)
      } else assert.equal(v.confirmed, true, `${pin.id}: ${v.rejectedBy}: ${v.reason}`)
    }
  })
