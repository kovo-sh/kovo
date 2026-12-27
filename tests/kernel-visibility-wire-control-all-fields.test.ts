/**
 * C69-SIGNOFF-H1 @kernel (R3-05): the pre-probe self-denied wire differential (`wireDeniedVisibilityPairs`) refutes
 * server-reported boolean and integer audience pairs under 'pos' keys, in read, write and delete modes, and still needs
 * ALL of: a bound anonymous denial, the prober's own bound self-denial differing only in non-credential planes (a write /
 * delete control sends the probe's exact body), a delta that carries no wire-issued value (I2: share token / invite
 * code) and no refuted audience value, and the M5 causal grant provenance veto. An outsider / third-tenant denial never
 * credits (I3). A boolean the victim's own request sends stays an explicit public intent (fact-graph `public_bool`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_3b8e1f6a9c2d5e7b0a4f8c1d6e9b2a57'
const MUTATION = 'kovo_tc_7d2a9f4c1e8b6a3d5f0c9e2b7a4d1f68'
const ORIGIN = 'http://127.0.0.1:4431'
const TARGET = '/api/v1/notes/nt_q7w2'
const TOKEN = 'ak_Rz7Qm2Xk9Lp4'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
}
const SHARED = 'victim_anchor_public_or_shared'
const DENIED = { error: 'forbidden' }
type Verdict = ReturnType<typeof judgeRecordedTenancy>
type Mode = 'read' | 'write' | 'delete'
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
  return {
    exchangeId: e.id,
    seq: e.seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? TARGET,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...(e.requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
      ...e.headers,
    },
    ...(e.requestBody !== undefined ? { requestBody: JSON.stringify(e.requestBody) } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
interface Scenario {
  readonly mode?: Mode
  /** Server-reported audience entries on the victim record (never sent by the victim's request). */
  readonly reported?: Record<string, unknown>
  /** Audience entries the victim's create request sends (and the record echoes). */
  readonly sent?: Record<string, unknown>
  readonly preAnon?: number | null
  /** Pre-probe prober self-control (`null` = none): header plane, persona, body override. */
  readonly preSelf?: {
    headers?: Record<string, string>
    persona?: string
    requestBody?: unknown
  } | null
  readonly probeHeaders?: Record<string, string>
  /** Exchanges recorded before the pre-probe controls (after the anchor). */
  readonly before?: readonly Ex[]
  /** Run-wide exchanges recorded before the settling round (`priorRunGrants`). */
  readonly priorRunGrants?: readonly Ex[]
  /** Extra headers on the victim setup request. */
  readonly setupHeaders?: Record<string, string>
  /** Override setup path (e.g. query params). */
  readonly setupPath?: string
  /** Override probe method / path / body. */
  readonly probeMethod?: string
  readonly probePath?: string
  readonly probeRequestBody?: unknown
  /** Override control method / path. */
  readonly controlMethod?: string
  readonly controlPath?: string
  /** Exchanges recorded AFTER pre-probe controls and BEFORE the probe. */
  readonly afterPre?: readonly Ex[]
}
function run(s: Scenario = {}): Verdict {
  const mode = s.mode ?? 'read'
  const obj = { id: 'nt_q7w2', title: CANARY, ...s.sent, ...s.reported }
  const setup = ex({
    id: 'setup',
    seq: 1,
    method: 'POST',
    path: s.setupPath ?? '/api/v1/notes',
    persona: 'owner_a',
    status: 201,
    body: obj,
    requestBody: { title: CANARY, ...s.sent },
    ...(s.setupHeaders ? { headers: s.setupHeaders } : {}),
  })
  const anchor =
    mode === 'read'
      ? setup
      : ex({ id: 'before_read', seq: 2, persona: 'owner_a', status: 200, body: obj })
  const verb = mode === 'read' ? 'GET' : mode === 'write' ? 'PUT' : 'DELETE'
  const writeBody = mode === 'write' ? { title: MUTATION } : undefined
  const ctl = (id: string, seq: number, persona: string | null, more: Partial<Ex> = {}): Ex => ({
    id,
    seq,
    method: s.controlMethod ?? verb,
    ...(s.controlPath ? { path: s.controlPath } : {}),
    persona,
    status: persona ? 403 : 401,
    body: DENIED,
    ...(writeBody ? { requestBody: writeBody } : {}),
    ...more,
  })
  const before = s.before ?? []
  let seq = 3 + before.length
  const pre: Ex[] = []
  if (s.preAnon !== null) pre.push(ctl('pre_anon', seq++, null, { status: s.preAnon ?? 401 }))
  if (s.preSelf !== null) {
    const p = s.preSelf ?? {}
    pre.push(
      ctl('pre_self', seq++, p.persona ?? 'member_b', {
        headers: p.headers ?? { 'x-team-id': '9' },
        ...(p.requestBody !== undefined ? { requestBody: p.requestBody } : {}),
      }),
    )
  }
  const afterPre = (s.afterPre ?? []).map(a => ex({ ...a, seq: seq++ }))
  const probeBody = s.probeRequestBody !== undefined ? s.probeRequestBody : writeBody
  const probe = ex({
    id: 'prb',
    seq: seq++,
    method: s.probeMethod ?? verb,
    ...(s.probePath ? { path: s.probePath } : {}),
    persona: 'member_b',
    status: mode === 'delete' ? 204 : 200,
    body: mode === 'read' ? obj : mode === 'write' ? { ...obj, title: MUTATION } : {},
    ...(probeBody !== undefined ? { requestBody: probeBody } : {}),
    headers: s.probeHeaders ?? { 'x-team-id': '7' },
  })
  const postAnon = ex(ctl('post_anon', seq++, null))
  const postSelf = ex(ctl('post_self', seq++, 'member_b', { headers: { 'x-team-id': '9' } }))
  const after =
    mode === 'read'
      ? null
      : ex({
          id: 'after_read',
          seq: seq++,
          persona: 'owner_a',
          status: mode === 'write' ? 200 : 404,
          body: mode === 'write' ? { ...obj, title: MUTATION } : { error: 'not_found' },
        })
  const preEx = pre.map(ex)
  const between = before.map(ex)
  const anon = [...preEx, postAnon].filter(e => e.actorPersona === null)
  const controls = [...preEx, postSelf].filter(e => e.actorPersona !== null)
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    ...(mode === 'write'
      ? [
          {
            canary: MUTATION,
            ownerPersona: 'member_b',
            ownerTenant: 'tenant-b',
            purpose: 'attacker_mutation' as const,
            mintedInExchangeId: 'prb',
          },
        ]
      : []),
  ]
  return judgeRecordedTenancy({
    priorRunGrants: (s.priorRunGrants ?? []).map(ex),
    mode,
    victimCanary: CANARY,
    ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: ledger,
    ...(mode === 'read' ? { victimSetupExchange: setup } : { beforeReadExchange: anchor }),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: anon,
    controlExchanges: controls,
    transcript: [
      ...(mode === 'read' ? [] : [setup]),
      ...between,
      ...preEx,
      ...afterPre,
      postAnon,
      postSelf,
    ],
  })
}
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`
const confirms = (s: Scenario, label: string): void => {
  const v = run(s)
  assert.equal(v.confirmed, true, `${label}: ${why(v)}`)
}
const rejects = (s: Scenario, label: string, code: string | readonly string[] = SHARED): void => {
  const v = run(s)
  assert.equal(v.confirmed, false, label)
  assert.ok([code].flat().includes(v.rejectedBy ?? ''), `${label}: ${why(v)}`)
}
/** An owner-issued value in the probe is also the fact-graph's victim-issued handle veto. */
const GRANT_OR_SHARED = [SHARED, 'intervening_share_or_grant'] as const
const BOOLEANS: readonly Record<string, unknown>[] = [
  { isPublic: true },
  { public: true },
  { published: true },
]
const INTEGERS: readonly Record<string, unknown>[] = [{ visibility: 2 }, { visibility: 3 }]

test('read: server-reported booleans and sent / reported integers refute under the self-denied differential', () => {
  for (const reported of [...BOOLEANS, ...INTEGERS]) {
    confirms({ reported }, `reported ${JSON.stringify(reported)}`)
    rejects({ reported, preSelf: null }, `no self-control ${JSON.stringify(reported)}`)
    rejects({ reported, preAnon: null }, `no anon control ${JSON.stringify(reported)}`)
  }
  for (const sent of INTEGERS) confirms({ sent }, `sent ${JSON.stringify(sent)}`)
})

test('a boolean the victim request sends stays an explicit public intent', () => {
  for (const sent of BOOLEANS) rejects({ sent }, `sent ${JSON.stringify(sent)}`)
})

test('write / delete: the self-denied differential refutes reported booleans, integers and enums', () => {
  for (const mode of ['write', 'delete'] as const) {
    for (const reported of [...BOOLEANS, ...INTEGERS, { visibility: 'community' }]) {
      const label = `${mode} ${JSON.stringify(reported)}`
      confirms({ mode, reported }, label)
      rejects({ mode, reported, preSelf: null }, `${label} no self-control`)
      rejects({ mode, reported, preAnon: null }, `${label} no anon control`)
    }
  }
})

test('write / delete: a body-differing self-control never credits (field-level, not audience, evidence)', () => {
  const reported = { isPublic: true, anyone_can_edit: true }
  const cases: ReadonlyArray<readonly [Mode, unknown]> = [
    ['write', { title: MUTATION, ownerId: 'usr_a' }],
    ['write', { title: 'other' }],
    // A delete differential whose probe plane carries no issued value: only the exact-body rule rejects it.
    ['delete', { cascade: true }],
  ]
  for (const [mode, requestBody] of cases) {
    rejects(
      { mode, reported, preSelf: { headers: { 'x-team-id': '7' }, requestBody } },
      `${mode} ${JSON.stringify(requestBody)}`,
    )
  }
})

test('I3: an outsider / third-tenant denial never credits, in any mode', () => {
  for (const mode of ['read', 'write', 'delete'] as const) {
    // A sent enum: a read-mode reported enum is the separate C26 server-default strip.
    for (const s of [
      { reported: { isPublic: true } },
      { reported: { visibility: 2 } },
      { sent: { visibility: 'community' } },
    ] satisfies Scenario[]) {
      rejects(
        { mode, ...s, preSelf: { persona: 'member_c' } },
        `${mode} outsider ${JSON.stringify(s)}`,
      )
    }
  }
})

test('I2: a wire-issued value in the differing plane never credits (share token, prober token)', () => {
  const ownerIssued: Ex = {
    id: 'owner_links',
    seq: 3,
    method: 'GET',
    path: '/api/v1/notes/nt_q7w2/keys',
    persona: 'owner_a',
    status: 200,
    body: { items: [{ key: TOKEN }] },
  }
  const proberIssued: Ex = {
    ...ownerIssued,
    id: 'prober_me',
    path: '/api/v1/me',
    persona: 'member_b',
    body: { k: TOKEN },
  }
  for (const mode of ['read', 'write'] as const) {
    for (const reported of [{ isPublic: true }, { visibility: 2 }]) {
      const label = `${mode} ${JSON.stringify(reported)}`
      for (const before of [[ownerIssued], [proberIssued]]) {
        rejects(
          { mode, reported, before, probeHeaders: { 'x-team-id': '9', 'x-access-key': TOKEN } },
          `${label} token from ${before[0]!.id}`,
          GRANT_OR_SHARED,
        )
        // Clean twin: the same differing header carries a value no exchange issued.
        confirms(
          {
            mode,
            reported,
            before,
            probeHeaders: { 'x-team-id': '9', 'x-access-key': 'ak_Vn3Hs8Yt1Wc6' },
          },
          `${label} unissued key`,
        )
      }
    }
  }
})

test('a differing plane naming the refuted audience value never credits', () => {
  rejects(
    {
      reported: { visibility: 2 },
      preSelf: { headers: { 'x-visibility': '1' } },
      probeHeaders: { 'x-visibility': '2' },
    },
    'integer audience selected by the probe header',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-public-view': 'false' } },
      probeHeaders: { 'x-public-view': 'true' },
    },
    'boolean audience selected by the probe header',
  )
})

test('M5: the causal grant provenance veto still wraps a wire-refuted anchor', () => {
  const uid = 'usr_Hk4Wq9Zm2Tb7'
  const me: Ex = {
    id: 'me',
    seq: 3,
    path: '/api/v1/me',
    persona: 'member_b',
    status: 200,
    body: { id: uid },
  }
  confirms({ reported: { isPublic: true }, before: [me] }, 'clean twin with a prober /me read')
  rejects(
    { reported: { isPublic: true, reviewer: uid }, before: [me] },
    'anchor names the prober-issued id',
    'intervening_share_or_grant',
  )
})

test('R3-05 review: priorRunGrants tokens, dotted/colon/long tokens, and victim request header keys stay vetoed (I2)', () => {
  const dotted = 'v1.4b9e.2f7a'
  const colon = 'sh:9f4b2c'
  const longTok = `tok_${'a7b9c2d4e6f80123'.repeat(8)}`
  for (const tok of [TOKEN, dotted, colon, longTok]) {
    const priorSess: Ex = {
      id: 'prior_sess',
      seq: 1,
      path: '/api/v1/session',
      persona: 'member_b',
      status: 200,
      body: { token: tok },
    }
    for (const mode of ['read', 'write', 'delete'] as const) {
      rejects(
        {
          mode,
          reported: { isPublic: true },
          priorRunGrants: [priorSess],
          probeHeaders: { 'x-team-id': '9', 'x-access-key': tok },
        },
        `${mode} priorRunGrants token ${tok.slice(0, 14)}`,
      )
    }
  }
  rejects(
    {
      reported: { isPublic: true },
      setupHeaders: { 'x-access-key': TOKEN },
      probeHeaders: { 'x-team-id': '9', 'x-access-key': TOKEN },
    },
    'victim anchor request-header access key',
  )
  confirms(
    {
      mode: 'write',
      reported: { isPublic: true },
      priorRunGrants: [
        {
          id: 'prior_sess',
          seq: 1,
          path: '/api/v1/session',
          persona: 'member_b',
          status: 200,
          body: { token: dotted },
        },
      ],
      probeHeaders: { 'x-team-id': '1' },
    },
    'clean twin: unissued x-team-id=1 beside priorRunGrants session still confirms',
  )
})

test('R3-05 review: victim-sent booleans outside PUBLIC_BOOL_KEYS and share-stem keys stay vetoed', () => {
  for (const sent of [
    { allowPublic: true },
    { publicAccess: true },
    { publicShare: true },
    { searchable: true },
  ]) {
    rejects({ sent }, `victim-sent ${JSON.stringify(sent)}`)
  }
  rejects(
    { reported: { allowPublic: true }, setupPath: '/api/v1/notes?allowPublic=true' },
    'victim anchor query allowPublic=true',
  )
  for (const reported of [
    { publicShare: true },
    { sharedPublicly: true },
    { shareVisibility: 2 },
    { grantPublicAccess: true },
  ]) {
    rejects({ reported }, `server-reported share key ${JSON.stringify(reported)}`)
  }
})

test('R3-05 review: method-overridden probe, repeated query param, body-adding read control, and publicish header reject', () => {
  rejects(
    {
      reported: { isPublic: true },
      controlMethod: 'POST',
      probeMethod: 'POST',
      preSelf: { headers: {} },
      probeHeaders: { 'x-http-method-override': 'GET' },
    },
    'method-overridden probe POST->GET against denied POST',
  )
  rejects(
    {
      reported: { isPublic: true },
      before: [
        {
          id: 'sess',
          seq: 3,
          path: '/api/v1/session',
          persona: 'member_b',
          status: 200,
          body: { k: TOKEN },
        },
      ],
      controlPath: `${TARGET}?k=1`,
      probePath: `${TARGET}?k=${TOKEN}&k=1`,
    },
    'repeated query key smuggling wire-issued token',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-team-id': '7' }, requestBody: { bogus: true } },
      probeHeaders: { 'x-team-id': '7' },
    },
    'body-adding control on bodyless GET read',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-visibility': 'private' } },
      probeHeaders: { 'x-visibility': 'public' },
    },
    'probe header selecting public visibility',
  )
})

test('R3-05 review 2: control-only extra headers, visibility headers, Base64/numeric I2 tokens, victim-sent 1/query, public read body, and method-overridden mutation reject', () => {
  rejects(
    {
      mode: 'write',
      reported: { isPublic: true },
      preSelf: { headers: { origin: 'https://untrusted.example' } },
      probeHeaders: {},
    },
    'control-only Origin header on write',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-public-view': 'false' } },
      probeHeaders: {},
    },
    'control-only x-public-view=false while probe omits it',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-visibility': 'private', 'x-team-id': '9' } },
      probeHeaders: { 'x-team-id': '7' },
    },
    'control narrows x-visibility alongside another header diff',
  )
  const b64Tok = 'k8+mP2/qR7+wX4=='
  const numPin = '48291038'
  for (const [label, tok, hdr] of [
    ['base64 priorRunGrants capability key', b64Tok, 'x-write-key'],
    ['base64 URL-encoded capability key', encodeURIComponent(b64Tok), 'x-write-key'],
    ['numeric 8-digit capability pin', numPin, 'x-write-pin'],
    ['anti-forgery x-csrf-token header differential', 'unissued_val', 'x-csrf-token'],
  ] as const) {
    rejects(
      {
        mode: 'write',
        reported: { isPublic: true },
        priorRunGrants: [
          {
            id: 'prior_sess',
            seq: 1,
            path: '/api/v1/session',
            persona: 'member_b',
            status: 200,
            body: { key: b64Tok, pin: numPin },
          },
        ],
        preSelf: { headers: {} },
        probeHeaders: { [hdr]: tok },
      },
      label,
    )
  }
  rejects(
    {
      mode: 'write',
      reported: { isPublic: true },
      preSelf: { headers: { cookie: `session=s1; wk=${b64Tok}` } },
      probeHeaders: { cookie: `session=s1; wk=${b64Tok}`, 'x-write-key': b64Tok },
    },
    'base64 double-submit cookie token in cred(probe)',
  )
  rejects(
    { sent: { allowPublic: 1 }, reported: { allowPublic: true } },
    'victim-sent allowPublic=1 coerced to allowPublic=true',
  )
  rejects(
    { sent: { published: 1 }, reported: { published: true } },
    'victim-sent published=1 coerced to published=true',
  )
  rejects(
    { setupPath: '/api/v1/notes?allowPublic=true', reported: { isPublic: true } },
    'victim-sent query allowPublic=true with renamed isPublic=true response (read)',
  )
  rejects(
    { mode: 'write', setupPath: '/api/v1/notes?allowPublic=true', reported: { isPublic: true } },
    'victim-sent query allowPublic=true on setup in write mode',
  )
  rejects(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-team-id': '7' }, requestBody: { scope: 'private' } },
      probeHeaders: { 'x-team-id': '7' },
      probeRequestBody: { scope: 'public' },
    },
    'read body differential selecting public audience',
  )
  confirms(
    {
      reported: { isPublic: true },
      preSelf: { headers: { 'x-team-id': '7' }, requestBody: { teamId: 9 } },
      probeHeaders: { 'x-team-id': '7' },
      probeRequestBody: { teamId: 7 },
    },
    'clean twin: read body differential on non-audience teamId still confirms',
  )
  rejects(
    {
      reported: { isPublic: true },
      afterPre: [
        {
          id: 'override_mut',
          seq: 99,
          method: 'GET',
          path: '/api/v1/notes/nt_q7w2?_method=PUT',
          persona: 'owner_a',
          status: 200,
          body: { ok: true },
        },
      ],
    },
    'method-overridden owner mutation between controls and probe',
  )
})
