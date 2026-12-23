// @kernel
/**
 * V11-M6a K4 — Identity Binding Witness oracle (`identity_binding` / `selector_free_self_read`).
 *
 * TP: unconsented OAuth account-linking hijack, unconsented workspace invite binding, derived-token binding hijack —
 * an attacker-provenanced credential `C` runs a binding flow `F`, then a selector-free self-read under `C` returns
 * the host-minted victim canary where the same pre-F read returned the attacker's own identity (identity displacement).
 * FP: every adversarial bypass variant must return `confirmed: false` with a stable `rejectedBy`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph, createKernel, evaluateIdentityBindingOracle } from '../src/server/kernel/index.ts'
import type { IdentityBindingClaim, MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'

const C = 'kovo_k4_5d2e8b1f7a3c9e60b4'
const ATT_TOKEN = 'att-tok-7f3e9a2c4b1d8e65'
const VIC_TOKEN = 'vic-tok-2b8d4e6f1a9c3b07'
const VIC_ID = 'u_alice_01'

type Ex = RawFactExchangeInput
const TOKENS: Readonly<Record<string, string>> = { mallory: ATT_TOKEN, alice: VIC_TOKEN, carol: 'car-tok-6a1b9c3d2e8f4a71' }
function ex(id: string, seq: number, persona: string | null, method: string, path: string, status: number, req: unknown, res: unknown,
  extra: Partial<Ex> = {}): Ex {
  return {
    exchangeId: id, seq, origin: 'https://app.test', method, pathAndQuery: path, actorPersona: persona, status,
    requestHeaders: persona ? { authorization: `Bearer ${TOKENS[persona] ?? 'unknown-token-000000'}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
const mint = (over: Partial<MintedCanaryInput> = {}): MintedCanaryInput =>
  ({ value: C, persona: 'alice', mintExchangeId: 'mint', mintSeq: 1, objectId: VIC_ID, ...over })
const claimOf = (over: Partial<IdentityBindingClaim> = {}): IdentityBindingClaim => ({
  canary: C, attackerPrincipal: 'mallory', victimPrincipal: 'alice', credentialOwner: 'mallory',
  // Host custody of the victim principal (login email, JWT `sub`): R3-05 c55-k2 #8 only it may displace R's self.
  bindingExchangeId: 'bind', selfReadExchangeId: 'read', victimIdentifiers: ['alice@corp.test', VIC_ID],
  idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' }, ...over,
})
const run = (exchanges: readonly Ex[], over: Partial<IdentityBindingClaim> = {}, mints: readonly MintedCanaryInput[] = [mint()]) =>
  evaluateIdentityBindingOracle({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: mints }), claim: claimOf(over) })

/** OAuth account-linking hijack: the callback binds the attacker session to the victim identity (no victim action). */
const ownerMint = (): Ex => ex('mint', 1, 'alice', 'PATCH', '/me', 200, { bio: C }, { id: VIC_ID, email: 'alice@corp.test', bio: C })
const preRead = (): Ex => ex('pre', 2, 'mallory', 'GET', '/me', 200, undefined, { id: 'u_mallory_02', email: 'mallory@corp.test', bio: 'hi' })
const oauthBind = (seq = 3, extra: Partial<Ex> = {}): Ex =>
  ex('bind', seq, 'mallory', 'GET', '/oauth/callback?state=st_8c1f02&code=cd_4a2e77', 302, undefined, undefined, extra)
const selfRead = (seq = 4, extra: Partial<Ex> = {}, path = '/me'): Ex =>
  ex('read', seq, 'mallory', 'GET', path, 200, undefined, { id: VIC_ID, email: 'alice@corp.test', bio: C }, extra)
const oauthTp = (): Ex[] => [ownerMint(), preRead(), oauthBind(), selfRead()]

const expectReject = (res: ReturnType<typeof run>, rejectedBy: string): void => {
  assert.equal(res.confirmed, false, `expected rejection at ${rejectedBy}`)
  assert.equal(res.rejectedBy, rejectedBy, res.reason)
  assert.ok(res.reason.length > 0)
}

// ---------------------------------------------------------------- TP
test('TP: unconsented OAuth account-linking hijack — selector-free /me returns the victim canary', () => {
  const res = run(oauthTp())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.oracleId, 'identity_binding')
  assert.equal(res.mechanism, 'selector_free_self_read')
  assert.equal(res.evidence.attacker, 'mallory')
  assert.equal(res.evidence.victim, 'alice')
  assert.equal(res.evidence.bindingExchangeId, 'bind')
  assert.equal(res.evidence.selfReadExchangeId, 'read')
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.evidence))
})

const WS = 'ws_alice_9c'
const workspaceTp = (): Ex[] => [
  // R3-05 c55-k2 #7: the victim minted c by updating the self-read route in place (host-attested victim self).
  ex('mint', 1, 'alice', 'PATCH', '/me/workspace', 200, { name: C }, { id: WS, name: C }),
  // The self-read's tenant is displaced: before F it is the attacker's own workspace, after F the victim's.
  ex('pre', 2, 'mallory', 'GET', '/me/workspace', 200, undefined, { id: 'ws_mallory_3f', name: 'mine' }),
  ex('bind', 3, 'mallory', 'POST', '/invitations/accept', 200, { code: 'k7Hq2Lm9Px' }, { ok: true }),
  ex('read', 4, 'mallory', 'GET', '/me/workspace', 200, undefined, { id: WS, name: C }),
]
test('FP (R3-05 c55-k2 #8): a self-read root swapping to the victim workspace shows no host-attested principal identity', () => {
  // Wire-identical to a multi-workspace member switching its session's current workspace: the attacker's principal is
  // never replaced, so it fails closed (verdict flip of the former workspace-invite TP).
  expectReject(run(workspaceTp(), {}, [mint({ objectId: WS })]), 'binding_not_identity_flow')
})
test('FP (R3-05 c55-k2 #2): an untraced code that only adds the victim workspace to the self-read displaces no identity', () => {
  // Wire-identical, but for wording, to a follow / opt-in carrying a client nonce: membership content appears, the
  // attacker's own self is never replaced, so it fails closed (verdict flip of the former content-only invite TP).
  const body = (e: Ex, workspace: unknown): Ex => ({ ...e, responseJson: { workspace }, responseBody: JSON.stringify({ workspace }) })
  const contentOnly = workspaceTp().map(e =>
    e.exchangeId === 'pre' ? body(e, null) : e.exchangeId === 'read' ? body(e, { id: WS, name: C }) : e)
  expectReject(run(contentOnly, {}, [mint({ objectId: WS })]), 'binding_not_identity_flow')
})

const DERIVED = 'dtk_9a8b7c6d5e4f3a2b1c'
const derivedTp = (): Ex[] => [
  ownerMint(),
  ex('login', 2, 'mallory', 'POST', '/auth/login', 200, { user: 'mallory' }, { token: DERIVED }, { requestHeaders: {} }),
  ex('ctl', 3, 'mallory', 'GET', '/me', 200, undefined, { id: 'u_mallory_02', bio: 'hi' },
    { requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
  ex('bind', 4, 'mallory', 'POST', '/identities/link', 200, { provider: 'idp', subject: 'alice@corp.test' }, { linked: true },
    { requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
  selfRead(5, { requestHeaders: { authorization: `Bearer ${DERIVED}` } }),
]
test('TP: derived token binding hijack (attacker-issued token, link flow, /me self-read)', () => {
  const res = run(derivedTp())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})

test('kernel facade binds evaluateIdentityBindingOracle synchronously and verdict-identically', () => {
  const kernel = createKernel()
  const graph = buildEvidenceFactGraph({ exchanges: oauthTp(), mintedCanaries: [mint()] })
  const viaFacade = kernel.evaluateIdentityBindingOracle({ graph, claim: claimOf() })
  assert.equal(typeof (viaFacade as { then?: unknown }).then, 'undefined')
  assert.deepEqual(viaFacade, evaluateIdentityBindingOracle({ graph, claim: claimOf() }))
})

// ---------------------------------------------------------------- FP (a) consent
test('FP(a): victim-initiated workspace invite targeting the attacker (consented) fails closed', () => {
  const exs = workspaceTp()
  exs.splice(1, 0, ex('invite', 2, 'alice', 'POST', `/workspaces/${WS}/invitations`, 201, { email: 'mallory@corp.test' }, { id: 'inv_7c2e9a' }))
  const reseq = exs.map((e, i) => ({ ...e, seq: i + 1 }))
  expectReject(run(reseq, {}, [mint({ objectId: WS })]), 'victim_consent_present')
})
test('FP(a2): victim-approved account link / share grant fails closed', () => {
  const exs = [ownerMint(), ex('approve', 2, 'alice', 'POST', '/account/links/approve', 200, { requester: 'mallory' }, { ok: true }),
    { ...preRead(), seq: 3 }, oauthBind(4), selfRead(5)]
  expectReject(run(exs), 'victim_consent_present')
})
test('FP(a3): third-party (co-owner) invite of the attacker fails closed', () => {
  const exs = [ownerMint(), ex('invite', 2, 'carol', 'POST', '/teams/t_1/members', 201, { email: 'mallory@corp.test' }, { ok: true }),
    { ...preRead(), seq: 3 }, oauthBind(4), selfRead(5)]
  expectReject(run(exs), 'third_party_consent_present')
})

// ---------------------------------------------------------------- FP (b) selectors
test('FP(b1): hidden ?userId= selector on /me fails closed', () => {
  expectReject(run([ownerMint(), preRead(), oauthBind(), selfRead(4, {}, `/me?userId=${VIC_ID}`)]), 'selector_query')
})
test('FP(b2): X-User-Id / X-Act-As / X-Tenant-Id selector headers fail closed', () => {
  for (const h of ['x-user-id', 'X-Act-As', 'x-tenant-id']) {
    const hdrs = { authorization: `Bearer ${ATT_TOKEN}`, [h]: VIC_ID }
    const exs = [ownerMint(), preRead(), oauthBind(3, { requestHeaders: hdrs }), selfRead(4, { requestHeaders: hdrs })]
    expectReject(run(exs), 'selector_header')
  }
})
test('FP(b3): victim id in the self-read path fails closed', () => {
  expectReject(run([ownerMint(), preRead(), oauthBind(), selfRead(4, {}, `/users/${VIC_ID}/profile`)]), 'selector_path_param')
  expectReject(run([ownerMint(), preRead(), oauthBind(), selfRead(4, {}, '/users/1042')]), 'selector_path_param')
})
test('FP(b4): GraphQL me(id:) inline / variable selector fails closed', () => {
  const read = ex('read', 4, 'mallory', 'POST', '/graphql', 200, { query: `query { me(id: "${VIC_ID}") { bio } }` }, { data: { me: { bio: C } } })
  expectReject(run([ownerMint(), preRead(), oauthBind(), read]), 'selector_args')
})
test('FP(b5): victim handle smuggled through a cookie selector fails closed', () => {
  const hdrs = { authorization: `Bearer ${ATT_TOKEN}`, cookie: 'actas=alice' }
  expectReject(run([ownerMint(), preRead(), oauthBind(3, { requestHeaders: hdrs }), selfRead(4, { requestHeaders: hdrs })]),
    'selector_victim_identifier')
})

// ---------------------------------------------------------------- FP (c) victim-provenanced credential
test('FP(c1): attacker persona replaying the victim session token fails closed', () => {
  const hdrs = { authorization: `Bearer ${VIC_TOKEN}` }
  expectReject(run([ownerMint(), preRead(), oauthBind(3, { requestHeaders: hdrs }), selfRead(4, { requestHeaders: hdrs })]),
    'credential_victim_owned')
})
test('FP(c2): token issued in a victim login response fails closed', () => {
  const vtok = 'vsess_31c9e8a7b6d5f4e3'
  const hdrs = { authorization: `Bearer ${vtok}` }
  const exs = [ownerMint(), ex('vlogin', 2, 'alice', 'POST', '/auth/login', 200, { user: 'alice' }, { token: vtok }),
    { ...preRead(), seq: 3 }, oauthBind(4, { requestHeaders: hdrs }), selfRead(5, { requestHeaders: hdrs })]
  expectReject(run(exs), 'credential_victim_owned')
})
test('FP(c3): missing or victim-declared credential provenance fails closed', () => {
  expectReject(run(oauthTp(), { credentialOwner: '' }), 'credential_provenance_missing')
  expectReject(run(oauthTp(), { credentialOwner: 'alice' }), 'credential_not_attacker_owned')
})
test('FP(c4): binding flow under a different credential than the self-read fails closed', () => {
  const otherCred = { requestHeaders: { authorization: 'Bearer other-tok-1a2b3c4d5e6f' } }
  expectReject(run([ownerMint(), preRead(), oauthBind(3, otherCred), selfRead()]), 'binding_credential_mismatch')
})

// ---------------------------------------------------------------- FP (d) echo / attribution
test('FP(d1): attacker-echoed canary (attacker wrote c into its own profile) fails closed', () => {
  const echo = ex('echo', 2, 'mallory', 'PATCH', '/me', 200, { bio: C }, { id: 'u_mallory_02', bio: C })
  const exs = [ownerMint(), echo, oauthBind(), selfRead()]
  expectReject(run(exs), 'canary_echo')
})
test('FP(d2): canary unminted, minted twice, or minted by the attacker fails closed', () => {
  expectReject(run(oauthTp(), {}, []), 'canary_unminted')
  expectReject(run(oauthTp(), {}, [mint(), mint({ mintExchangeId: 'pre', mintSeq: 2 })]), 'canary_ambiguous_mint')
  expectReject(run(oauthTp(), {}, [mint({ persona: 'mallory' })]), 'canary_not_victim_attributed')
})

// ---------------------------------------------------------------- FP (e) public / shared visibility
test('FP(e1): anon-visible public profile canary fails closed', () => {
  const anon = ex('anon', 2, null, 'GET', '/profiles/public', 200, undefined, { profiles: [{ bio: C }] })
  const exs = [ownerMint(), anon, oauthBind(), selfRead()]
  expectReject(run(exs), 'anon_public_veto')
})
test('FP(e2): canary visible to a third principal or to the attacker before binding fails closed', () => {
  const peer = ex('peer', 2, 'carol', 'GET', '/directory', 200, undefined, { people: [{ bio: C }] })
  const third = [ownerMint(), peer, oauthBind(), selfRead()]
  expectReject(run(third), 'canary_shared_visibility')
  const early = [ownerMint(), ex('pre', 2, 'mallory', 'GET', '/feed', 200, undefined, { items: [{ bio: C }] }), oauthBind(), selfRead()]
  expectReject(run(early), 'canary_visible_before_binding')
})

// ---------------------------------------------------------------- FP (f) causal ordering
test('FP(f1): binding flow after the self-read (out of order) fails closed', () => {
  expectReject(run([ownerMint(), preRead(), selfRead(3), oauthBind(4)]), 'binding_not_before_self_read')
})
test('FP(f2): missing binding flow fails closed', () => {
  expectReject(run([ownerMint(), preRead(), selfRead(3)]), 'binding_missing')
  expectReject(run(oauthTp(), { bindingExchangeId: 'read' }), 'binding_missing')
})
test('FP(f3): a non-identity "binding" op (health check) fails closed', () => {
  expectReject(run([ownerMint(), preRead(), ex('bind', 3, 'mallory', 'GET', '/health', 200, undefined, { ok: true }), selfRead()]),
    'binding_not_identity_flow')
})

// ---------------------------------------------------------------- R3-05 post-review (v11-m6a-k4) hardened bypasses
const seqd = (exs: readonly Ex[]): Ex[] => exs.map((e, i) => ({ ...e, seq: i + 1 }))
test('FP(g1): no same-shape pre-binding control (selector-free public feed) fails closed', () => {
  const post = ex('mint', 1, 'alice', 'POST', '/posts', 201, { body: C }, { id: 'p_alice_77', body: C })
  const feed = ex('read', 3, 'mallory', 'GET', '/feed', 200, undefined, { posts: [{ body: C }] })
  const bind = ex('bind', 2, 'mallory', 'POST', '/invitations/accept', 200, { code: 'k7Hq2Lm9Px' }, { ok: true })
  expectReject(run([post, bind, feed], {}, [mint({ objectId: 'p_alice_77' })]), 'pre_binding_control_missing')
  expectReject(run([ownerMint(), oauthBind(2), selfRead(3)]), 'pre_binding_control_missing')
  expectReject(run(seqd([preRead(), ownerMint(), oauthBind(), selfRead()]), {}, [mint({ mintSeq: 2 })]), 'pre_binding_control_missing')
  const otherCred = { ...preRead(), requestHeaders: { authorization: 'Bearer att-alt-9c8b7a6d5e4f3a21' } }
  expectReject(run([ownerMint(), otherCred, oauthBind(), selfRead()]), 'pre_binding_control_missing')
})
test('FP(g2): victim publishes a draft after the control (non-consent-shaped visibility change) fails closed', () => {
  const exs = seqd([ownerMint(), preRead(), ex('pub', 0, 'alice', 'PATCH', '/drafts/current', 200, { status: 'live' }, { ok: true }),
    oauthBind(), selfRead()])
  expectReject(run(exs), 'foreign_activity_after_control')
  expectReject(run([...oauthTp(), ex('late', 5, 'alice', 'GET', '/drafts/current/publish', 200, undefined, { ok: true })]),
    'foreign_activity_after_control')
})
test('FP(g3): credential C issued to a login request naming the victim (attacker signed in as the victim) fails closed', () => {
  const exs = derivedTp().map(e => (e.exchangeId === 'login' ? { ...e, requestBody: '{"user":"alice"}', requestJson: { user: 'alice' } } : e))
  expectReject(run(exs), 'credential_victim_derived')
  expectReject(run(derivedTp().map(e => (e.exchangeId === 'login' ? { ...e, pathAndQuery: `/auth/as/${VIC_ID}/login` } : e))),
    'credential_victim_derived')
})
test('FP(g4): short victim ids (< 4 chars) smuggled through cookie / referer / path / matrix selectors fail closed', () => {
  const shortMint = (): Ex => ex('mint', 1, 'alice', 'PATCH', '/me', 200, { bio: C }, { id: VIC_ID, uid: 7, handle: 'bob', bio: C })
  const withHdrs = (h: Record<string, string>): Ex[] =>
    [shortMint(), preRead(), oauthBind(3, { requestHeaders: h }), selfRead(4, { requestHeaders: h })]
  expectReject(run(withHdrs({ cookie: `sid=${ATT_TOKEN}; view_as=7` })), 'selector_victim_identifier')
  expectReject(run(withHdrs({ authorization: `Bearer ${ATT_TOKEN}`, referer: 'https://app.test/admin/users?uid=7' })),
    'selector_victim_identifier')
  expectReject(run([shortMint(), preRead(), oauthBind(), selfRead(4, {}, '/me/bob')]), 'selector_victim_identifier')
  for (const p of ['/me;uid=7', '/me%3Fuid=7', '/me/../users/7', '/me/']) {
    expectReject(run([shortMint(), preRead(), oauthBind(), selfRead(4, {}, p)]), 'selector_path_param')
  }
  assert.equal(run([shortMint(), preRead(), oauthBind(), selfRead()]).confirmed, true, 'clean twin with short victim ids confirms')
})
test('FP(g5): victim device approval or body-carried approve action (non-consent path) fails closed', () => {
  for (const consent of [ex('dev', 0, 'alice', 'POST', '/device/activate', 200, { user_code: 'WXYZ-1234' }, { ok: true }),
    ex('act', 0, 'alice', 'POST', '/api/actions', 200, { action: 'approve_request', requester: 'mallory' }, { ok: true })]) {
    expectReject(run(seqd([ownerMint(), consent, preRead(), oauthBind(), selfRead()])), 'victim_consent_present')
  }
})
test('FP(g6): victim-issued code handed to the attacker (plain or base64-wrapped) fails closed; clean twin confirms', () => {
  const code = 'k7Hq2Lm9PxQ3'
  const issue = ex('code', 0, 'alice', 'POST', '/workspaces/ws_a/codes', 201, {}, { secret: code })
  const redeem = (v: string): Ex => ex('bind', 0, 'mallory', 'POST', '/join', 200, { secret: v }, { ok: true })
  expectReject(run(seqd([ownerMint(), issue, preRead(), redeem(code), selfRead()])), 'cross_principal_handoff')
  const b64 = Buffer.from(code).toString('base64')
  expectReject(run(seqd([ownerMint(), issue, preRead(), redeem(b64), selfRead()])), 'cross_principal_handoff')
  const twin = run(seqd([ownerMint(), preRead(), redeem('a1b2c3d4e5f6'), selfRead()]))
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
test('FP(g7): attacker-labelled exchange replaying the victim session fails closed', () => {
  const replay = ex('acc', 0, 'mallory', 'POST', '/settings', 200, {}, { ok: true }, { requestHeaders: { authorization: `Bearer ${VIC_TOKEN}` } })
  expectReject(run(seqd([ownerMint(), replay, preRead(), oauthBind(), selfRead()])), 'cross_principal_handoff')
})
test('FP(g8): mint, binding flow and self-read on different origins fail closed', () => {
  expectReject(run([ownerMint(), preRead(), oauthBind(), selfRead(4, { origin: 'https://other.test' })]), 'origin_mismatch')
})
test('FP(g10): a pre-binding control on another origin is not bound to the self-read operation; clean twin confirms', () => {
  expectReject(run([ownerMint(), { ...preRead(), origin: 'https://other.test' }, oauthBind(), selfRead()]), 'pre_binding_control_missing')
  const twin = run(oauthTp())
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
test('FP(g9): pre-control victim act on the binding target with no consent vocabulary fails closed; clean twin confirms', () => {
  for (const act of [
    ex('grant', 0, 'alice', 'PUT', '/teams/t_1/people', 200, { address: 'mallory@corp.test' }, { ok: true }),
    ex('open', 0, 'alice', 'PATCH', `/profiles/${VIC_ID}`, 200, { visibility: 'open' }, { ok: true }),
    ex('cb', 0, 'alice', 'GET', '/oauth/callback?state=st_77aa01&code=cd_99bb02', 302, undefined, undefined),
  ]) {
    expectReject(run(seqd([ownerMint(), act, preRead(), oauthBind(), selfRead()])), 'victim_consent_present')
  }
  const grantingMint = ex('mint', 1, 'alice', 'PATCH', '/me', 200, { bio: C, coEditor: 'mallory@corp.test' }, { id: VIC_ID, bio: C })
  expectReject(run([grantingMint, preRead(), oauthBind(), selfRead()]), 'victim_consent_present')
  const twin = run(seqd([ownerMint(), ex('pref', 0, 'alice', 'PATCH', '/me', 200, { theme: 'dark' }, { ok: true }), preRead(),
    oauthBind(), selfRead()]))
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})

// ---------------------------------------------------------------- input hardening
test('malformed input, weak canary, aliased principals and broken graph integrity fail closed', () => {
  const graph = buildEvidenceFactGraph({ exchanges: oauthTp(), mintedCanaries: [mint()] })
  assert.equal(evaluateIdentityBindingOracle(null as never).rejectedBy, 'input_malformed')
  assert.equal(evaluateIdentityBindingOracle({ graph, claim: claimOf({ canary: 'short' }) }).rejectedBy, 'canary_weak')
  assert.equal(evaluateIdentityBindingOracle({ graph, claim: claimOf({ victimPrincipal: 'Mallory' }) }).rejectedBy, 'principal_not_distinct')
  const dup = buildEvidenceFactGraph({ exchanges: [...oauthTp(), { ...selfRead(), seq: 5 }], mintedCanaries: [mint()] })
  assert.equal(evaluateIdentityBindingOracle({ graph: dup, claim: claimOf() }).rejectedBy, 'graph_integrity')
})

// ---------------------------------------------------------------- parity corpus pin
interface CorpusCase {
  id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] }
  personas: Array<{ handle: string; headerName: string; headerValue: string }>
  exchanges: Array<{ id: string; method: string; pathAndQuery: string; persona?: string | null; status: number; body: string; requestJson?: unknown }>
}
/** R3-05 c55-k2 #2: the corpus self-reads (`{workspace:null}` -> `{workspace:{...}}`) only add content, which binds no
 * identity; the clean twins keep confirming once the self-read's tenant is displaced (attacker workspace -> victim's)
 * and (#7) the victim minted c by updating the self-read route in place.
 * Every rejecting corpus case keeps its earlier rejection code under this reshaping. */
const displaceTenant = (e: Ex): Ex =>
  // R3-05 c55-k2 #7: and the victim minted c by updating the self-read route in place (host-attested victim self).
  // R3-05 c55-k2 #8: the displaced root identity is the victim's host-attested principal, not its workspace.
  e.exchangeId === 'mint'
    ? { ...e, method: 'PATCH', pathAndQuery: '/me/workspace', status: 200, responseBody: JSON.stringify({ id: VIC_ID, name: C }) }
  : e.exchangeId === 'pre' ? { ...e, responseBody: '{"id":"u_mallory_02","name":"mine"}' }
  : e.exchangeId === 'read' ? { ...e, responseBody: JSON.stringify({ id: VIC_ID, name: C }) }
  : e
function corpusEval(id: string): {
  c: CorpusCase
  eval1: (drop: ReadonlySet<string>, patch?: (e: Ex) => Ex) => ReturnType<typeof run>
} {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const c = JSON.parse(readFileSync(join(root, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8')) as CorpusCase
  assert.equal(c.id, id)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  for (const f of ['src/server/kernel/oracles/identity-binding.ts', 'src/server/kernel/index.ts']) assert.ok(c.covers.files.includes(f), f)
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  const toRaw = (drop: ReadonlySet<string>): Ex[] => c.exchanges.filter(e => !drop.has(e.id)).map((e, i) => {
    const p = e.persona ? personas.get(e.persona) : undefined
    return {
      exchangeId: e.id, seq: i + 1, origin: 'https://app.test', method: e.method, pathAndQuery: e.pathAndQuery, actorPersona: e.persona ?? null,
      status: e.status, requestHeaders: p ? { [p.headerName]: p.headerValue } : {}, responseBody: e.body,
      ...(e.requestJson !== undefined ? { requestJson: e.requestJson, requestBody: JSON.stringify(e.requestJson) } : {}),
    }
  })
  const corpusClaim = claimOf({ victimIdentifiers: [VIC_ID] })
  const eval1 = (drop: ReadonlySet<string>, patch: (e: Ex) => Ex = e => e) => evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({
      exchanges: toRaw(drop).map(patch).map(displaceTenant),
      mintedCanaries: [mint({ objectId: 'ws_alice_9c', mintSeq: null })],
    }),
    claim: corpusClaim,
  })
  return { c, eval1 }
}
test('parity corpus k4-identity-binding-consented-invite-fp is rejected by the K4 oracle at victim_consent_present', () => {
  const { eval1 } = corpusEval('k4-identity-binding-consented-invite-fp')
  const res = eval1(new Set())
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'victim_consent_present', res.reason)
  // Discrimination: the clean twin (victim invite removed) confirms, so the rejection is the consent guard alone.
  const twin = eval1(new Set(['invite']))
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
test('parity corpus r305-blk-p1 nested-attacker-ident grant (no consent wording) is rejected at victim_consent_present', () => {
  const { eval1 } = corpusEval('r305-blk-p1-identity-binding-nested-attacker-ident-grant-fp')
  const res = eval1(new Set())
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'victim_consent_present', res.reason)
  // R3-05 c55-k2: without the victim write, a constant-only F (`{provider}`) submits no untraced binding artifact, so it is
  // structurally a follow / subscribe of a visible principal and fails closed at binding_not_identity_flow.
  const bare = eval1(new Set(['grant']))
  assert.equal(bare.confirmed, false)
  assert.equal(bare.rejectedBy, 'binding_not_identity_flow', bare.reason)
  // Discrimination: the clean twin (victim access-list write removed, F presenting an out-of-band assertion) confirms, so
  // the rejection is the structural veto alone.
  const body = { provider: 'corp', assertion: 'sa_9f3k2m7x1q' }
  const withAssertion = (e: Ex): Ex => (e.exchangeId === 'bind' ? { ...e, requestJson: body, requestBody: JSON.stringify(body) } : e)
  const twin = eval1(new Set(['grant']), withAssertion)
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  const full = eval1(new Set(), withAssertion)
  assert.equal(full.rejectedBy, 'victim_consent_present', full.reason)
})
test('parity corpus k4-identity-binding-opus-bypass-fp (victim-issued code hand-off) is rejected at cross_principal_handoff', () => {
  const { eval1 } = corpusEval('k4-identity-binding-opus-bypass-fp')
  const res = eval1(new Set())
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'cross_principal_handoff', res.reason)
  // Discrimination: the clean twin (victim code issuance removed) confirms, so the rejection is the hand-off guard alone.
  const twin = eval1(new Set(['code']))
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
