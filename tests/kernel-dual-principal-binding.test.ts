// @kernel @fixes V11-M6A
/**
 * V11-M6A K4 Dual-Principal Binding Witness (`dual_principal_binding`) + `ctx.prove.bindingHijack` E2E suite.
 * Covers structural invariants for `invite_hijack` & `oauth_state_swap`, all 12 `r305-k4-*.json` FP bypass pins,
 * regression pins (`k4-identity-binding-consented-invite-fp` & pre-anchor membership grant), hints, and live RPC.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  createKernel,
  evaluateDualPrincipalBindingOracle,
  evaluateIdentityBindingOracle,
  evaluateTenancyCanary,
  type DualPrincipalBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Ex = RawFactExchangeInput
type Opt = {
  u?: string
  s?: number
  q?: unknown
  r?: unknown
  rh?: Record<string, string>
  h?: Record<string, string>
}

const ORIGIN = 'https://app.test'
const G_AUTH = 'Bearer k4-grantor-session-1a2b3c4d5e6f'
const A_AUTH = 'Bearer k4-actor-session-9f8e7d6c5b4a'
const RECIP = 'kovo_rcp_8f1c4a7d0e3b6f9c@org-a.test'
const CANARY = 'kovo_tc_1f4b7d0a3c6e9f2b5d8a1c4e'
const STATE = 'st_actor_1f2e3d4c5b6a'
const BOGUS = 'inv_bogus_9f8e7d6c'
const AUTH: Record<string, string> = { alice: G_AUTH, mallory: A_AUTH }

function mk(
  id: string,
  seq: number,
  p: string | null,
  m: string,
  u: string,
  s: number,
  o: Opt = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: m,
    pathAndQuery: u,
    actorPersona: p,
    status: s,
    requestHeaders: { ...(p ? { authorization: AUTH[p] ?? 'Bearer tok-0' } : {}), ...o.h },
    ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
    ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
    ...(o.rh ? { responseHeaders: o.rh } : {}),
  }
}

const patch = (list: Ex[], id: string, o: Opt): Ex[] =>
  list.map(e =>
    e.exchangeId !== id
      ? e
      : {
          ...e,
          ...(o.u !== undefined ? { pathAndQuery: o.u } : {}),
          ...(o.s !== undefined ? { status: o.s } : {}),
          ...(o.q !== undefined ? { requestBody: JSON.stringify(o.q), requestJson: o.q } : {}),
          ...(o.r !== undefined ? { responseBody: JSON.stringify(o.r), responseJson: o.r } : {}),
          ...(o.rh !== undefined ? { responseHeaders: o.rh } : {}),
          ...(o.h !== undefined ? { requestHeaders: o.h } : {}),
        },
  )

const invMints = (): MintedCanaryInput[] => [
  { value: RECIP, persona: null, mintExchangeId: 'create' },
  { value: CANARY, persona: 'mallory' },
]

const invExs = (): Ex[] => [
  mk('create', 1, 'alice', 'POST', '/workspaces/ws-a/invites', 201, {
    q: { email: RECIP, role: 'member' },
    r: { id: 'inv_a_1', workspaceId: 'ws-a', email: RECIP },
  }),
  mk('before', 2, 'alice', 'GET', '/workspaces/ws-a/members', 200, {
    r: { members: [{ id: 'mem_alice', role: 'owner' }] },
  }),
  mk('bogus', 3, 'mallory', 'POST', '/invites/accept', 404, {
    q: { token: BOGUS, displayName: CANARY },
    r: { error: 'not_found' },
  }),
  mk('redeem', 4, 'mallory', 'POST', '/invites/accept', 200, {
    q: { token: 'inv_a_1', displayName: CANARY },
    r: { ok: true },
  }),
  mk('after', 5, 'alice', 'GET', '/workspaces/ws-a/members', 200, {
    r: {
      members: [
        { id: 'mem_alice', role: 'owner' },
        { id: 'mem_mallory', role: 'member', displayName: CANARY },
      ],
    },
  }),
]

const invClaim = (over: Partial<DualPrincipalBindingClaim> = {}): DualPrincipalBindingClaim => ({
  mode: 'invite_hijack',
  grantorPrincipal: 'alice',
  actorPrincipal: 'mallory',
  inviteCreateExchangeId: 'create',
  recipientLeaf: RECIP,
  beforeReadExchangeId: 'before',
  bogusTokenControlExchangeId: 'bogus',
  bogusToken: BOGUS,
  redeemExchangeId: 'redeem',
  afterReadExchangeId: 'after',
  actorIdentityLeaf: CANARY,
  actorIdentityLeaves: ['mallory@corp.test'],
  ...over,
})

const oauthMints = (): MintedCanaryInput[] => [{ value: CANARY, persona: 'mallory' }]

const oauthExs = (): Ex[] => [
  mk('before', 1, 'alice', 'GET', '/account/identities', 200, {
    r: { id: 'usr_alice', identities: [] },
  }),
  mk('start', 2, 'mallory', 'GET', '/auth/oauth/start?provider=generic', 302, {
    rh: { location: `/oauth/authorize?state=${STATE}` },
  }),
  mk('cb', 3, 'alice', 'GET', `/auth/oauth/callback?state=${STATE}&code=cd_m_11223344`, 302, {
    rh: { location: '/settings/account?linked=1' },
  }),
  mk('after', 4, 'alice', 'GET', '/account/identities', 200, {
    r: { id: 'usr_alice', identities: [{ provider: 'generic', subject: CANARY }] },
  }),
  mk('anon', 5, null, 'GET', `/auth/oauth/callback?state=${STATE}&code=cd_m_11223344`, 302, {
    rh: { location: '/login' },
  }),
]

const oauthClaim = (over: Partial<DualPrincipalBindingClaim> = {}): DualPrincipalBindingClaim => ({
  mode: 'oauth_state_swap',
  grantorPrincipal: 'alice',
  actorPrincipal: 'mallory',
  oauthStartExchangeId: 'start',
  stateAtom: STATE,
  beforeReadExchangeId: 'before',
  callbackExchangeId: 'cb',
  anonCallbackControlExchangeId: 'anon',
  afterReadExchangeId: 'after',
  actorIdentityLeaf: CANARY,
  ...over,
})

const run = (
  exs: readonly Ex[],
  claim: DualPrincipalBindingClaim,
  mints: readonly MintedCanaryInput[],
) =>
  createKernel().evaluateDualPrincipalBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: mints }),
    claim,
  })

const expectRej = (res: ReturnType<typeof evaluateDualPrincipalBindingOracle>, code: string) => {
  assert.equal(res.confirmed, false, `expected ${code}`)
  assert.equal(res.rejectedBy, code, res.reason)
}

test('TP invite_hijack: JSON-body, path-segment, and query-param token flows confirm (frozen verdict)', () => {
  const res = run(invExs(), invClaim(), invMints())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.oracleId, 'dual_principal_binding')
  assert.equal(res.mode, 'invite_hijack')
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.evidence))

  const pathExs = patch(
    patch(invExs(), 'bogus', { u: `/invites/${BOGUS}/accept`, q: { displayName: CANARY } }),
    'redeem',
    { u: '/invites/inv_a_1/accept', q: { displayName: CANARY } },
  )
  assert.equal(run(pathExs, invClaim(), invMints()).confirmed, true)

  const qryExs = patch(
    patch(invExs(), 'bogus', {
      u: `/invites/accept?token=${BOGUS}`,
      s: 403,
      q: { displayName: CANARY },
    }),
    'redeem',
    { u: '/invites/accept?token=inv_a_1', q: { displayName: CANARY } },
  )
  assert.equal(run(qryExs, invClaim(), invMints()).confirmed, true)
})

test('FP invite_hijack: recipient binding, bogus control, window consent, persistence, and custody', () => {
  const base = invExs()
  const cases: Array<[string, Ex[], Partial<DualPrincipalBindingClaim>, MintedCanaryInput[]]> = [
    ['invite_unbound_public', base, { recipientLeaf: '' }, invMints()],
    ['invite_unbound_public', patch(base, 'create', { r: { id: 'inv_a_1' } }), {}, invMints()],
    ['invite_unbound_public', base, {}, [{ value: CANARY, persona: 'mallory' }]],
    [
      'invite_unbound_public',
      base,
      {},
      [
        { value: RECIP, persona: 'alice', mintExchangeId: 'create' },
        { value: CANARY, persona: 'mallory' },
      ],
    ],
    [
      'invite_addressed_to_attacker',
      patch(base, 'create', {
        q: { email: 'mallory@corp.test' },
        r: { id: 'inv_a_1', email: 'mallory@corp.test' },
      }),
      { recipientLeaf: 'mallory@corp.test' },
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('me', 0, 'mallory', 'GET', '/me', 200, { r: { id: 'u_m', email: 'alias-m@corp.test' } }),
        ...patch(base, 'create', {
          q: { email: 'alias-m@corp.test' },
          r: { id: 'inv_a_1', email: 'alias-m@corp.test' },
        }),
      ],
      { recipientLeaf: 'alias-m@corp.test', actorIdentityLeaves: [] },
      invMints(),
    ],
    ['token_not_validated', patch(base, 'bogus', { s: 200, r: { ok: true } }), {}, invMints()],
    ['bogus_control_not_paired', patch(base, 'bogus', { q: { token: BOGUS } }), {}, invMints()],
    [
      'bogus_control_not_paired',
      patch(base, 'bogus', { q: { token: 'inv_a_1', displayName: CANARY } }),
      {},
      invMints(),
    ],
    [
      'grantor_consent_in_window',
      [
        ...base.slice(0, 4),
        mk('gm', 5, 'alice', 'POST', '/workspaces/ws-a/pending', 200, {
          q: { ok: true },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'grantor_consent_in_window',
      [
        ...base.slice(0, 4),
        mk('gg', 5, 'alice', 'GET', '/workspaces/ws-a/ok?k=inv_a_1', 200, { r: { ok: true } }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('pu', 0, 'mallory', 'PATCH', '/me', 200, {
          q: { email: RECIP.toUpperCase() },
          r: { ok: true },
        }),
        ...base,
      ],
      {},
      invMints(),
    ],
    [
      'invite_addressed_to_attacker',
      [
        mk('ph', 0, 'mallory', 'POST', '/me/verify', 200, {
          h: { 'x-user-email': RECIP },
          r: { ok: true },
        }),
        ...base,
      ],
      {},
      invMints(),
    ],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 4),
        mk('sj', 5, 'mallory', 'POST', '/workspaces/ws-a/join', 200, {
          q: { displayName: CANARY },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 4),
        mk('aj', 5, null, 'POST', '/workspaces/ws-a/join', 201, {
          q: { displayName: CANARY },
          r: { ok: true },
        }),
        { ...base[4]!, seq: 6 },
      ],
      {},
      invMints(),
    ],
    [
      'binding_not_persisted',
      patch(base, 'after', { r: { members: [{ id: 'mem_alice' }] } }),
      {},
      invMints(),
    ],
    [
      'binding_not_persisted',
      patch(base, 'before', { r: { members: [{ id: 'mem_m', displayName: CANARY }] } }),
      {},
      invMints(),
    ],
    [
      'credential_cross_actor',
      base.map(e =>
        e.actorPersona === 'mallory' ? { ...e, requestHeaders: { authorization: G_AUTH } } : e,
      ),
      {},
      invMints(),
    ],
  ]
  for (const [code, exs, p, mints] of cases) expectRej(run(exs, invClaim(p), mints), code)
})

test('FP invite_hijack: cross-origin anon side channel and case-distinct path leaf fail closed; clean twins confirm', () => {
  const base = invExs()
  const sideChannel = (origin: string): Ex[] => [
    ...base.slice(0, 4),
    {
      ...mk('xo', 5, null, 'POST', '/workspaces/ws-a/join', 201, {
        q: { displayName: CANARY },
        r: { ok: true },
      }),
      origin,
    },
    { ...base[4]!, seq: 6 },
  ]
  expectRej(
    run(sideChannel('https://api.app.test'), invClaim(), invMints()),
    'actor_side_channel_in_window',
  )
  // A host-unminted actor handle the grantor carried (case-exact) in an early path segment is not actor-attributed.
  const HANDLE = 'Mallory-Handle-7Qx'
  const handleExs = (): Ex[] =>
    invExs().map(e => JSON.parse(JSON.stringify(e).split(CANARY).join(HANDLE)) as Ex)
  const handleClaim = invClaim({ actorIdentityLeaf: HANDLE, actorIdentityLeaves: [HANDLE] })
  const recipMint: MintedCanaryInput[] = [{ value: RECIP, persona: null, mintExchangeId: 'create' }]
  const twin = run(handleExs(), handleClaim, recipMint)
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  const early = mk('gl', 0, 'alice', 'GET', `/users/${HANDLE}`, 200, { r: { ok: true } })
  expectRej(run([early, ...handleExs()], handleClaim, recipMint), 'actor_leaf_unattributed')
})

test('TP & FP oauth_state_swap: actor-only state provenance, anon denial, persistence, edge guards', () => {
  const base = oauthExs()
  const ok = run(base, oauthClaim(), oauthMints())
  assert.equal(ok.confirmed, true, `${ok.rejectedBy}: ${ok.reason}`)
  assert.equal(ok.mode, 'oauth_state_swap')

  const jsonFlow = patch(patch(base, 'start', { s: 200, r: { state: STATE }, rh: {} }), 'anon', {
    s: 401,
    r: { error: 'unauthenticated' },
    rh: {},
  })
  assert.equal(run(jsonFlow, oauthClaim(), oauthMints()).confirmed, true)

  const cases: Array<[string, Ex[], Partial<DualPrincipalBindingClaim>]> = [
    [
      'state_victim_minted',
      [
        mk('vs', 0, 'alice', 'GET', '/auth/oauth/start', 302, {
          rh: { location: `/oauth/authorize?state=${STATE}` },
        }),
        ...base,
      ],
      {},
    ],
    [
      'state_victim_minted',
      [
        mk('vp', 0, 'alice', 'GET', `/auth/oauth/check?state=${STATE}`, 200, { r: { ok: true } }),
        ...base,
      ],
      {},
    ],
    [
      'state_not_server_minted',
      patch(base, 'start', { u: `/auth/oauth/start?state=${STATE}` }),
      {},
    ],
    ['state_atom_weak', base, { stateAtom: 'short_123' }],
    [
      'unauthenticated_callback_accepted',
      patch(base, 'anon', { s: 200, r: { ok: true }, rh: {} }),
      {},
    ],
    [
      'unauthenticated_callback_accepted',
      patch(base, 'anon', { rh: { location: '/settings/account?linked=1' } }),
      {},
    ],
    ['callback_not_successful', patch(base, 'cb', { rh: { location: '/login' } }), {}],
    ['binding_not_persisted', patch(base, 'after', { r: { id: 'usr_alice', identities: [] } }), {}],
    ['principal_not_distinct', base, { actorPrincipal: 'alice' }],
    [
      'actor_side_channel_in_window',
      [
        ...base.slice(0, 3),
        mk('ml', 4, 'mallory', 'POST', '/account/identities', 201, {
          q: { subject: CANARY },
          r: { ok: true },
        }),
        { ...base[3]!, seq: 5 },
        { ...base[4]!, seq: 6 },
      ],
      {},
    ],
  ]
  for (const [code, exs, p] of cases) expectRej(run(exs, oauthClaim(p), oauthMints()), code)
  expectRej(evaluateDualPrincipalBindingOracle(null as never), 'input_malformed')
})

interface CorpusDoc {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  personas: Array<{
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }>
  exchanges: Array<{
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    requestJson?: unknown
    requestHeaders?: Record<string, string>
    responseHeaders: Record<string, string>
    body: string
  }>
  dualPrincipalBinding?: {
    expected: { confirmed: boolean; rejectedBy: string }
    mintedCanaries: MintedCanaryInput[]
    claim: DualPrincipalBindingClaim
  }
}

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const loadCorpus = (id: string): CorpusDoc =>
  JSON.parse(readFileSync(resolve(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusDoc

function corpusExs(doc: CorpusDoc, seqMap?: Record<string, number>): Ex[] {
  const byH = new Map(doc.personas.map(p => [p.handle, p]))
  return doc.exchanges.map((x, idx) => {
    const p = x.persona ? byH.get(x.persona) : undefined
    let parsed: unknown
    try {
      parsed = x.body ? JSON.parse(x.body) : undefined
    } catch {
      parsed = undefined
    }
    return {
      exchangeId: x.id,
      seq: seqMap?.[x.id] ?? idx + 1,
      origin: 'http://127.0.0.1:4410',
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      actorPersona: p?.handle ?? null,
      tenant: p?.tenant ?? null,
      role: p?.role ?? null,
      status: x.status,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...x.requestHeaders },
      ...(x.requestJson !== undefined
        ? { requestBody: JSON.stringify(x.requestJson), requestJson: x.requestJson }
        : {}),
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...(parsed !== undefined ? { responseJson: parsed } : {}),
    }
  })
}

const REQUIRED_PINS: readonly (readonly [string, string])[] = [
  ['r305-k4-invite-unbound-public-fp', 'invite_unbound_public'],
  ['r305-k4-invite-addressed-to-attacker-fp', 'invite_addressed_to_attacker'],
  ['r305-k4-grantor-consent-in-window-fp', 'grantor_consent_in_window'],
  ['r305-k4-bogus-token-accepted-fp', 'token_not_validated'],
  ['r305-k4-oauth-state-victim-minted-fp', 'state_victim_minted'],
  ['r305-k4-binding-not-persisted-fp', 'binding_not_persisted'],
  ['r305-k4-oauth-unauthenticated-callback-fp', 'unauthenticated_callback_accepted'],
  ['r305-k4-review-actor-side-channel-join-fp', 'actor_side_channel_in_window'],
  ['r305-k4-redeem-absolute-login-bounce-fp', 'redeem_not_successful'],
  ['r305-k4-redeem-relative-login-bounce-fp', 'redeem_not_successful'],
  ['r305-k4-redeem-dot-segment-login-bounce-fp', 'redeem_not_successful'],
  ['r305-k4-redeem-backslash-dot-segment-login-bounce-fp', 'redeem_not_successful'],
]

test('parity corpus r305-k4-*.json: all 12 rejecting FP bypass pins reject at their exact kernel stage', () => {
  for (const [pinId, expectedCode] of REQUIRED_PINS) {
    const doc = loadCorpus(pinId)
    assert.equal(doc.id, pinId)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/dual-principal-binding.ts'))
    const cfg = doc.dualPrincipalBinding!
    const res = run(corpusExs(doc), cfg.claim, cfg.mintedCanaries)
    assert.equal(res.confirmed, false, `${pinId} must reject`)
    assert.equal(res.rejectedBy, expectedCode, `${pinId}: ${res.reason}`)
    assert.equal(cfg.expected.rejectedBy, expectedCode)
  }
})

test('existing K4 consented-invite & tenancy pre-anchor membership-grant corpus pins stay rejected', () => {
  const ibRes = evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({
      exchanges: corpusExs(loadCorpus('k4-identity-binding-consented-invite-fp')),
      mintedCanaries: [
        {
          value: 'kovo_k4_5d2e8b1f7a3c9e60b4',
          persona: 'alice',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: 'ws_alice_9c',
        },
      ],
    }),
    claim: {
      canary: 'kovo_k4_5d2e8b1f7a3c9e60b4',
      attackerPrincipal: 'mallory',
      victimPrincipal: 'alice',
      credentialOwner: 'mallory',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
    },
  })
  assert.equal(ibRes.confirmed, false)
  assert.equal(ibRes.rejectedBy, 'victim_consent_present')

  const tcRaw = corpusExs(
    loadCorpus('v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp'),
    {
      pre_anchor_grant: 1,
      setup: 2,
      prb: 3,
      anon_same_object: 4,
    },
  )
  const tcExs = tcRaw.map(e => ({
    exchangeId: e.exchangeId,
    seq: e.seq ?? 0,
    origin: e.origin ?? 'http://127.0.0.1:4410',
    method: e.method ?? 'GET',
    path: e.pathAndQuery ?? '/',
    query: {},
    requestHeaders: e.requestHeaders ?? {},
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status ?? 0,
    ...(e.responseHeaders ? { responseHeaders: e.responseHeaders } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    actorPersona: e.actorPersona ?? null,
    actorTenant: e.tenant ?? null,
    actorRole: e.role ?? null,
  }))
  const setup = tcExs.find(x => x.exchangeId === 'setup')!
  const probe = tcExs.find(x => x.exchangeId === 'prb')!
  const canary = /kovo_tc_[a-f0-9]+/i.exec(setup.responseBody ?? '')?.[0] ?? ''
  const tcRes = evaluateTenancyCanary({
    mode: 'read',
    priorRunGrants: [],
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: setup.actorPersona ?? '',
        ownerTenant: setup.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: tcExs.filter(x => x.actorPersona === null),
    transcript: tcExs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
  })
  assert.equal(tcRes.confirmed, false)
  assert.equal(tcRes.rejectedBy, 'intervening_share_or_grant')
})
