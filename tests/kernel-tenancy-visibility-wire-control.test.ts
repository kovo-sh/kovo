/**
 * TENANCY-VISIBILITY-WIRE-CONTROL (R3-05 kernel): anchor privacy is decided first from the round's own PRE-probe wire
 * controls (credential-free anon 401/403 AND the attacker itself denied 403/404 on the probe's concrete target), and only
 * then from the lexical visibility read. Without those wire controls no audience value is ever read as private by an
 * English wordlist (pmr-f2a0102aa030, R2): draft / review / pending anchors keep the lexical veto. Genuinely public or
 * shared anchors (a pre-probe 2xx, public-ish tokens, booleans, share keys, no pre-probe denial) keep
 * `victim_anchor_public_or_shared` (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5d1e8a3c7b9f2e4a6c0d8b1f3a5e7c9d'
const ORIGIN = 'http://127.0.0.1:4410'
const TARGET = '/api/v1/threads/thr_w1c9'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
interface Ex {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
  readonly headers?: Record<string, string>
}
function ex(e: Ex): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  const auth: Record<string, string> = e.persona ? { authorization: `Bearer ${e.persona}` } : {}
  return {
    exchangeId: e.id,
    seq: e.seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: { ...auth, ...e.headers },
    ...(e.requestBody !== undefined ? { requestBody: e.requestBody } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
const DENIED = { error: 'forbidden' }
interface Scenario {
  /** Caller-sent audience entries (echoed in the anchor + probe objects). */
  readonly audience?: Record<string, unknown>
  /** Pre-probe anon control status (`null` = none). */
  readonly preAnon?: number | null
  /** Pre-probe attacker self-control (`null` = none). */
  readonly preSelf?: { status?: number; headers?: Record<string, string>; persona?: string } | null
  /** Exchanges between the pre-probe controls and the probe. */
  readonly between?: readonly Ex[]
  readonly probeStatus?: number
}
function run(s: Scenario = {}): Verdict {
  const audience = s.audience ?? { visibility: 'draft' }
  const obj = { id: 'thr_w1c9', title: 'Q3 plan', ...audience, body: CANARY }
  const setup = ex({
    id: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/v1/threads',
    persona: 'owner_a',
    status: 201,
    body: obj,
    requestBody: { title: 'Q3 plan', ...audience, body: CANARY },
  })
  const pre: TenancyCanaryExchange[] = []
  if (s.preAnon !== null)
    pre.push(ex({ id: 'pre_anon', seq: 2, persona: null, status: s.preAnon ?? 401, body: DENIED }))
  const self = s.preSelf === null ? null : { status: 403, ...s.preSelf }
  if (self)
    pre.push(
      ex({
        id: 'pre_self',
        seq: 3,
        persona: self.persona ?? 'member_b',
        status: self.status,
        body: self.status === 200 ? obj : DENIED,
        headers: self.headers ?? { 'x-team-id': '9' },
      }),
    )
  const between = (s.between ?? []).map(ex)
  const probeSeq = 4 + between.length
  const probeStatus = s.probeStatus ?? 200
  const probe = ex({
    id: 'prb',
    seq: probeSeq,
    persona: 'member_b',
    status: probeStatus,
    body: probeStatus === 200 ? obj : DENIED,
    headers: { 'x-team-id': '7' },
  })
  // Post-probe controls the downstream denied-control / publicness gates read in every scenario.
  const post = [
    ex({ id: 'post_anon', seq: probeSeq + 1, persona: null, status: 401, body: DENIED }),
    ex({
      id: 'post_self',
      seq: probeSeq + 2,
      persona: 'member_b',
      status: 403,
      body: DENIED,
      headers: { 'x-team-id': '9' },
    }),
  ]
  const anon = [...pre, ...post].filter(e => e.actorPersona === null)
  const controls = [...pre, ...post].filter(e => e.actorPersona !== null)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: controls,
    transcript: [...pre, ...between, ...post],
  })
}
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const SHARED = 'victim_anchor_public_or_shared'
const UNPUBLISHED = ['draft', 'review', 'pending', 'unpublished', 'in_review', 'Pending-Approval']

test('TP (a): unpublished anchor + pre-probe attacker 403 + anon 401/403 confirms (now an open policy, Tier 2)', () => {
  for (const visibility of UNPUBLISHED) {
    for (const preAnon of [401, 403]) {
      const v = run({ audience: { visibility }, preAnon })
      assert.equal(v.rejectedBy, 'effect_policy_open', `${visibility}/anon ${preAnon}: ${why(v)}`)
    }
  }
  assert.equal(run({ preSelf: { status: 404 } }).rejectedBy, 'effect_policy_open')
})

test('TP: pre-probe wire denials refute an unlisted lexical audience enum (no wordlist needed) (now an open policy, Tier 2)', () => {
  for (const audience of [{ visibility: 'moderation' }, { publishState: 'staged' }]) {
    const v = run({ audience })
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(audience)}: ${why(v)}`)
  }
})

test('FP (pmr-f2a0102aa030): with no pre-probe wire control, no audience wordlist lifts the veto', () => {
  for (const visibility of UNPUBLISHED) {
    for (const s of [
      { preAnon: null, preSelf: null },
      { preAnon: null },
      { preSelf: null },
    ] satisfies Scenario[]) {
      const v = run({ audience: { visibility }, ...s })
      assert.equal(v.confirmed, false, `${visibility} ${JSON.stringify(s)}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${visibility}: ${why(v)}`)
    }
  }
})

test('FP (b): a genuinely public anchor (pre-probe 2xx) rejects fail-closed', () => {
  const publicNoun = { visibility: 'community' }
  for (const s of [
    { audience: publicNoun, preSelf: { status: 200 } },
    { audience: publicNoun, preAnon: 200 },
    { audience: { visibility: 'public' }, preAnon: 200 },
  ] satisfies Scenario[]) {
    const v = run(s)
    assert.equal(v.confirmed, false, JSON.stringify(s))
    assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
  }
})

test('FP (c): public-marked anchor with no pre-probe denial control rejects fail-closed', () => {
  for (const s of [
    { audience: { visibility: 'community' }, preAnon: null, preSelf: null },
    { audience: { visibility: 'community' }, preAnon: null },
    { audience: { visibility: 'community' }, preSelf: null },
    { audience: { visibility: 'public' }, preAnon: null, preSelf: null },
  ] satisfies Scenario[]) {
    const v = run(s)
    assert.equal(v.confirmed, false, JSON.stringify(s))
    assert.equal(v.rejectedBy, 'effect_policy_open', why(v))
  }
})

test('FP: wire denials never lift public-ish tokens, booleans, share keys, or an attacker-naming audience', () => {
  for (const audience of [
    { visibility: 'public' },
    { visibility: 'everyone' },
    { isPublic: true },
    { visibility: 'true' },
    { sharing: 'pending' },
    { sharedWith: ['b@tenant-b.test'] },
    { visibility: 'tenant-b' },
    { audience: 'member_b' },
  ]) {
    const v = run({ audience })
    assert.equal(v.confirmed, false, JSON.stringify(audience))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(audience)}: ${why(v)}`)
  }
})

test('FP: a degraded or non-attacker self-control, an identical request, or a victim mutation keeps the veto', () => {
  const community = { visibility: 'community' }
  const cases: readonly Scenario[] = [
    { preSelf: { status: 401 } },
    { preSelf: { status: 500 } },
    { preSelf: { headers: { 'x-team-id': '7' } } },
    { preSelf: { headers: { 'x-team-id': '9', authorization: 'Bearer stale' } } },
    { preSelf: { persona: 'owner_a' } },
    {
      between: [
        {
          id: 'victim_patch',
          seq: 4,
          method: 'PATCH',
          path: '/api/v1/settings',
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
          requestBody: { theme: 'dark' },
        },
      ],
    },
  ]
  for (const s of cases) {
    const v = run({ audience: community, ...s })
    assert.equal(v.confirmed, false, JSON.stringify(s))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(s)}: ${why(v)}`)
  }
})

test('a denied probe on a public anchor reports the honest probe denial, not the anchor veto', () => {
  const v = run({ audience: { visibility: 'public' }, probeStatus: 403 })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_ok_or_empty_data', why(v))
})

test('R3-05 review: a write-override self-control or an attacker-side mutation never refutes the audience', () => {
  const community = { visibility: 'community' }
  const cases: readonly Scenario[] = [
    { preSelf: { headers: { 'x-http-method-override': 'DELETE' } } },
    { preSelf: { headers: { 'x-team-id': '9', 'x-method-override': 'PATCH' } } },
    {
      between: [
        {
          id: 'attacker_ctx',
          seq: 4,
          method: 'PATCH',
          path: '/api/v1/me',
          persona: 'member_b',
          status: 200,
          body: { ok: true },
          requestBody: { teamId: 7 },
        },
      ],
    },
  ]
  for (const s of cases) {
    const v = run({ audience: community, ...s })
    assert.equal(v.confirmed, false, JSON.stringify(s))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(s)}: ${why(v)}`)
  }
})
