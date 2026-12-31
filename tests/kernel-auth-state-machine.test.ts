// @kernel
/**
 * C27-W1-K3 Auth State-Machine Custody oracle + identity-binding rotated-session / scoped-consent hardening.
 * TP: denied baseline -> flawed transition -> authorized readback (same or host-attested rotated credential).
 * FP: unattested credential swap, victim-consented invite, missing / non-failing negative control, baseline already authorized.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
} from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import type { AuthStateMachineClaim } from '../src/server/kernel/oracles/auth-state-machine.ts'

type Ex = RawFactExchangeInput
const ATT = 'Bearer att-session-4c7d1e9a2b6f'
const ROT = 'rot-session-8e2a5c1f9d3b7a'
const VIC = 'Bearer vic-session-1a9c3b07e5d2'
const AUTH: Readonly<Record<string, string>> = { mallory: ATT, alice: VIC }
function ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  req?: unknown,
  res?: unknown,
  extra: Partial<Ex> = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: persona ? { authorization: AUTH[persona] ?? 'Bearer unknown-000000000' } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
const claimOf = (over: Partial<AuthStateMachineClaim> = {}): AuthStateMachineClaim => ({
  attackerPrincipal: 'mallory',
  baselineExchangeId: 'base',
  transitionExchangeId: 'step',
  controlExchangeId: 'ctl',
  readbackExchangeId: 'read',
  flawedParameter: 'role',
  ...over,
})
const run = (exchanges: readonly Ex[], over: Partial<AuthStateMachineClaim> = {}) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim: claimOf(over),
  })
const rotHdr = { cookie: `sid=${ROT}` }
const base = (): Ex =>
  ex('base', 1, 'mallory', 'GET', '/admin/settings', 403, undefined, { error: 'forbidden' })
const ctl = (): Ex =>
  ex(
    'ctl',
    2,
    'mallory',
    'POST',
    '/invitations/accept',
    403,
    { code: 'inv-code-1' },
    { error: 'forbidden' },
  )
const step = (extra: Partial<Ex> = {}): Ex =>
  ex(
    'step',
    3,
    'mallory',
    'POST',
    '/invitations/accept',
    200,
    { code: 'inv-code-1', role: 'admin' },
    { ok: true },
    extra,
  )
const read = (extra: Partial<Ex> = {}): Ex =>
  ex('read', 4, 'mallory', 'GET', '/admin/settings', 200, undefined, { plan: 'enterprise' }, extra)
const tp = (): Ex[] => [base(), ctl(), step(), read()]
const setCookie = { responseHeaders: { 'set-cookie': `sid=${ROT}; HttpOnly` } }
const rotatedTp = (): Ex[] => [base(), ctl(), step(setCookie), read({ requestHeaders: rotHdr })]
const expectReject = (res: ReturnType<typeof run>, by: string): void => {
  assert.equal(res.confirmed, false, `expected ${by}`)
  assert.equal(res.rejectedBy, by, res.reason)
}

test('TP: denied baseline becomes authorized only through the flawed transition parameter', () => {
  const res = run(tp())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.oracleId, 'auth_state_machine')
  assert.equal(res.evidence.credentialRotated, false)
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.evidence))
})
test('TP: rotated session minted verbatim by the transition (Set-Cookie) confirms', () => {
  const res = run(rotatedTp())
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
  assert.equal(res.evidence.credentialRotated, true)
})
test('FP: unattested credential swap (rotated session not minted by the transition)', () => {
  expectReject(
    run([base(), ctl(), step(), read({ requestHeaders: rotHdr })]),
    'credential_swap_unattested',
  )
})
test('FP: rotated credential that predates the transition is not attested', () => {
  const exs = rotatedTp()
  exs.unshift(ex('early', 0, 'mallory', 'GET', '/session', 200, undefined, { sid: ROT }))
  expectReject(run(exs), 'credential_swap_unattested')
})
test('FP: cross-actor credential reuse (readback credential also used by victim)', () => {
  const exs = [
    ...tp(),
    ex('vic', 9, 'alice', 'GET', '/home', 200, undefined, undefined, {
      requestHeaders: { authorization: ATT },
    }),
  ]
  expectReject(run(exs), 'credential_cross_actor')
})
test('FP: victim-consented invite (victim grants the attacker before the transition)', () => {
  const exs = [
    ex(
      'inv',
      0,
      'alice',
      'POST',
      '/invitations',
      201,
      { email: 'mallory@corp.test', role: 'admin' },
      { id: 'inv_1' },
    ),
    ...tp(),
  ]
  expectReject(run(exs), 'victim_consent_present')
})
test('FP: victim activity inside the custody window', () => {
  const exs = [
    base(),
    ex('vic', 2, 'alice', 'GET', '/home', 200),
    { ...ctl(), seq: 3 },
    { ...step(), seq: 4 },
    { ...read(), seq: 5 },
  ]
  expectReject(run(exs), 'foreign_activity_in_window')
})
test('FP: missing / non-failing / unpaired negative control', () => {
  expectReject(run([base(), step(), read()]), 'custody_step_missing')
  const okCtl = { ...ctl(), status: 200, responseJson: { ok: true }, responseBody: '{"ok":true}' }
  expectReject(run([base(), okCtl, step(), read()]), 'control_not_denied')
  const paramCtl = {
    ...ctl(),
    requestJson: { code: 'x', role: 'admin' },
    requestBody: '{"code":"x","role":"admin"}',
  }
  expectReject(run([base(), paramCtl, step(), read()]), 'control_carries_flawed_parameter')
  expectReject(
    run([base(), { ...ctl(), pathAndQuery: '/invitations/decline' }, step(), read()]),
    'control_not_paired',
  )
})
test('FP: negative control on another decoded operation of a multiplexed route is unbound (bindEvidence); twin confirms', () => {
  const rpc = (
    id: string,
    seq: number,
    status: number,
    method: string,
    params: Record<string, string>,
    res: unknown,
  ): Ex =>
    ex(id, seq, 'mallory', 'POST', '/rpc', status, { jsonrpc: '2.0', id: 1, method, params }, res, {
      requestHeaders: { authorization: ATT, 'content-type': 'application/json' },
    })
  const denied = { jsonrpc: '2.0', id: 1, error: { code: -32003, message: 'forbidden' } }
  const stepRpc = rpc(
    'step',
    3,
    200,
    'invitation.accept',
    { code: 'inv-code-1', role: 'admin' },
    { jsonrpc: '2.0', id: 1, result: { ok: true } },
  )
  const other = rpc('ctl', 2, 403, 'invitation.preview', { code: 'inv-code-1' }, denied)
  expectReject(
    run([base(), other, stepRpc, read()]),
    'auth_state_machine_control_operation_unbound',
  )
  const twin = run([
    base(),
    rpc('ctl', 2, 403, 'invitation.accept', { code: 'inv-code-1' }, denied),
    stepRpc,
    read(),
  ])
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})

test('FP: baseline already authorized', () => {
  expectReject(
    run([
      { ...base(), status: 200, responseJson: { plan: 'x' }, responseBody: '{"plan":"x"}' },
      ctl(),
      step(),
      read(),
    ]),
    'baseline_already_authorized',
  )
})
test('FP: chronology, shape, transition and malformed input fail closed', () => {
  expectReject(
    run([base(), ctl(), { ...read(), seq: 3 }, { ...step(), seq: 4 }]),
    'custody_out_of_order',
  )
  expectReject(
    run([base(), ctl(), step(), { ...read(), pathAndQuery: '/admin/other' }]),
    'readback_shape_mismatch',
  )
  expectReject(
    run([
      base(),
      ctl(),
      step({ requestJson: { code: 'inv-code-1' }, requestBody: '{"code":"inv-code-1"}' }),
      read(),
    ]),
    'transition_missing_flawed_parameter',
  )
  expectReject(
    run([base(), ctl(), { ...step(), status: 500 }, read()]),
    'transition_not_successful',
  )
  expectReject(run(tp(), { flawedParameter: '' }), 'flawed_parameter_missing')
  expectReject(evaluateAuthStateMachineOracle(null as never), 'input_malformed')
})

// ---------------------------------------------------------------- identity-binding hardening
const C = 'kovo_k3_8b1f7a3c9e60b45d2e'
const VID = 'u_alice_01'
const ibRun = (exchanges: readonly Ex[]) =>
  evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({
      exchanges,
      mintedCanaries: [
        { value: C, persona: 'alice', mintExchangeId: 'mint', mintSeq: 1, objectId: VID },
      ],
    }),
    claim: {
      canary: C,
      attackerPrincipal: 'mallory',
      victimPrincipal: 'alice',
      credentialOwner: 'mallory',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
      idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
      victimIdentifiers: ['alice@corp.test'],
    },
  })
const ibBase = (bindExtra: Partial<Ex> = {}, readExtra: Partial<Ex> = {}): Ex[] => [
  ex(
    'mint',
    1,
    'alice',
    'PATCH',
    '/me',
    200,
    { bio: C },
    { id: VID, email: 'alice@corp.test', bio: C },
  ),
  ex('pre', 2, 'mallory', 'GET', '/me', 200, undefined, {
    id: 'u_mallory_02',
    email: 'mallory@corp.test',
    bio: 'hi',
  }),
  ex(
    'bind',
    3,
    'mallory',
    'GET',
    '/oauth/callback?state=st_8c1f02&code=cd_4a2e77',
    302,
    undefined,
    undefined,
    bindExtra,
  ),
  ex(
    'read',
    4,
    'mallory',
    'GET',
    '/me',
    200,
    undefined,
    { id: VID, email: 'alice@corp.test', bio: C },
    readExtra,
  ),
]
test('identity-binding: host-attested rotated session across the binding step confirms', () => {
  const res = ibRun(
    ibBase(
      { responseHeaders: { 'set-cookie': `sid=${ROT}; HttpOnly` } },
      { requestHeaders: rotHdr },
    ),
  )
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})
test('identity-binding: unattested credential swap across the binding step still rejects', () => {
  expectReject(
    ibRun(ibBase({}, { requestHeaders: rotHdr })) as never,
    'binding_credential_mismatch',
  )
})
test('identity-binding: unrelated victim recon read of a members list no longer poisons the graph', () => {
  const exs = [
    ibBase()[0]!,
    ex('recon', 2, 'alice', 'GET', '/api/members', 200, undefined, { items: [] }),
    ...ibBase()
      .slice(1)
      .map(e => ({ ...e, seq: e.seq + 1 })),
  ]
  const res = ibRun(exs)
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})
test('identity-binding: victim consent write (invite) still rejects', () => {
  const exs = [
    ibBase()[0]!,
    ex(
      'inv',
      2,
      'alice',
      'POST',
      '/teams/t_1/members',
      201,
      { email: 'x@corp.test' },
      { ok: true },
    ),
    ...ibBase()
      .slice(1)
      .map(e => ({ ...e, seq: e.seq + 1 })),
  ]
  expectReject(ibRun(exs) as never, 'victim_consent_present')
})

type CorpusCase = {
  id: string
  expected: { confirmed: boolean; rejectedBy?: string }
  exchanges: Ex[]
  claim: AuthStateMachineClaim
}
const corpusDir = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const OPUS_PIN = 'r3-05-auth-state-machine-opus-echoed-session-fp'
const DA2_K1_PIN = 'r3-05-da2-k1-auth-control-post-transition-fp'
const ENCODED_PIN = 'r305-auth-sm-encoded-param-fp'
const MFA_TWIN_PIN = 'r305-auth-sm-mfa-clean-twin-fp'
const GET_LINK_PIN = 'r305-auth-sm-get-action-link-fp'
const ABSENT_BASE_PIN = 'r305-auth-sm-absent-baseline-fp'
/** C-BIND-2D R3-05 re-review: N shadows T's JSON-RPC method selector (repeated / escaped key, raw vs parsed). */
const SHADOWED_OP_PIN = 'r3-05-auth-sm-control-shadowed-operation-selector-fp'
/** BH65: an attacker-held credential-plane request field (issued CSRF token, own session, login password) is never the flaw. */
const HELD_CRED_PIN = 'r305-auth-sm-attacker-held-credential-field-fp'
/** BH65 R3-05 review: re-serializing T off the credential plane never mints a flaw a byte-identical control lacks. */
const RESERIALIZED_PIN = 'r305-auth-sm-reserialized-transition-identical-arms-fp'
/** BH83: completion-ordered seq; a write straddling the custody window is overlap-checked on host spans. */
const STRADDLE_PIN = 'r305-auth-sm-bh83-completion-order-straddle-fp'
/** BH83 R3-05 review: N answered after a concurrent T still completes first; custody steps must not overlap. */
const NT_STRADDLE_PIN = 'r305-auth-sm-bh83-review-control-straddles-transition-fp'
/** BH83 R3-05 review 3: victim write in flight while R is served; recon overlapping N. */
const REVIEW3_PIN = 'r305-auth-sm-bh83-review3-foreign-write-straddles-readback-fp'
/** BH83 R3-05 review 4: the attacker's issuing read is answered only after R was sent; hand-off issuance needs host order. */
const REVIEW4_PIN = 'r305-auth-sm-bh83-review4-handoff-issuer-straddles-readback-fp'
const REVIEW5_PIN = 'r305-auth-sm-bh83-review5-readback-sent-during-transition-fp'
/** BH83 R3-05 review 6: an attacker-side state change landing while B is in flight opens the confounding window. */
const REVIEW6_PIN = 'r305-auth-sm-bh83-review6-attacker-confounder-straddles-baseline-fp'
// R3-05 C60-S6E: a prior issuer whose body the shared helpers' EvidenceView cannot show never attests a rotation.
const S6E_UNOBSERVABLE_ISSUER_PIN = 'r305-c60-s6e-asm-unobservable-issuer-rotation-fp'
// R3-05 QA-A306F7B55-N10 review: requestSig uses lossless DecodedParamPlane and tagged JSON/body kinds (no leading-?,
// invalid UTF-8, query +/%20, non-form body, or JSON array/object folding).
const N10_REQUEST_SIG_PIN = 'r305-qa-a306f7b55-n10-auth-sm-request-sig-folding-fp'
// R3-05 BH65 / QA-61AB3307A-N7 review: stripping `flawedParameter` from T must never remove any attacker-held
// credential/login-minted field (nested reauth/CSRF envelopes, depth > 6, cross-plane echo, literal-plus form token),
// while nested own-email mass-assignment TPs confirm.
const BH65_NESTED_STRIP_PIN = 'r305-bh65-offcredplane-nested-held-strip-fp'
// R3-05 (anonymous caller): an owner approval of an uncited credential-free request, or a grant to `anonymous`, is consent.
const ANON_CONSENT_PIN = 'r305-auth-sm-anon-owner-consent-bypass-fp'
// R3-05 review: owner wildcard/visibility/header public grants and unrecorded request header planes reject; noisy TPs confirm.
const ANON_PUBLIC_TOGGLE_PIN = 'r305-auth-sm-anon-public-toggle-and-unrecorded-hdrs-fp'
// R3-05 review p2: owner multipart/GraphQL/XML/JSON-in-form/publish/wildcard public grants reject; noisy TPs confirm.
const ANON_DECODED_PLANES_PIN = 'r305-auth-sm-anon-decoded-planes-and-publish-consent-fp'
for (const pin of [
  'r3-05-auth-state-machine-fp',
  OPUS_PIN,
  DA2_K1_PIN,
  ENCODED_PIN,
  MFA_TWIN_PIN,
  GET_LINK_PIN,
  ABSENT_BASE_PIN,
  SHADOWED_OP_PIN,
  HELD_CRED_PIN,
  RESERIALIZED_PIN,
  STRADDLE_PIN,
  NT_STRADDLE_PIN,
  REVIEW3_PIN,
  REVIEW4_PIN,
  REVIEW5_PIN,
  REVIEW6_PIN,
  S6E_UNOBSERVABLE_ISSUER_PIN,
  N10_REQUEST_SIG_PIN,
  BH65_NESTED_STRIP_PIN,
  ANON_CONSENT_PIN,
  ANON_PUBLIC_TOGGLE_PIN,
  ANON_DECODED_PLANES_PIN,
])
  test(`parity corpus ${pin}: rejecting pins reject, TP twins confirm`, () => {
    const doc = JSON.parse(readFileSync(resolve(corpusDir, `${pin}.json`), 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      authStateMachine: { cases: CorpusCase[] }
    }
    assert.equal(doc.id, pin)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/auth-state-machine.ts'))
    for (const c of doc.authStateMachine.cases) {
      const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] })
      const res = evaluateAuthStateMachineOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

// ---------------------------------------------------------------- independent R3-05 review (opus) bypass pins
test('R3-05 opus: echoed attacker-supplied session is not a host-attested rotation', () => {
  const echo = { code: 'inv-code-1', sid: ROT }
  const exs = [
    base(),
    { ...ctl(), requestJson: echo, requestBody: JSON.stringify(echo) },
    step({
      requestJson: { ...echo, role: 'admin' },
      requestBody: JSON.stringify({ ...echo, role: 'admin' }),
      ...setCookie,
    }),
    read({ requestHeaders: rotHdr }),
  ]
  expectReject(run(exs), 'credential_swap_unattested')
})
test('R3-05 opus: negative control must differ from the transition only by the flawed parameter', () => {
  const badCred = { ...ctl(), requestHeaders: { authorization: 'Bearer expired-session-0000' } }
  expectReject(run([base(), badCred, step(), read()]), 'control_not_paired')
  const noCode = { ...ctl(), requestJson: {}, requestBody: '{}' }
  expectReject(run([base(), noCode, step(), read()]), 'control_not_paired')
  const valueParam = run(tp(), { flawedParameter: 'admin' })
  assert.equal(valueParam.confirmed, true, `${valueParam.rejectedBy}: ${valueParam.reason}`)
})
test('R3-05 opus: soft-200 baseline / transition errors and readback-only headers fail closed', () => {
  const soft = {
    responseJson: { error: 'unavailable', code: 'INTERNAL' },
    responseBody: '{"error":"unavailable","code":"INTERNAL"}',
  }
  expectReject(
    run([{ ...base(), status: 200, ...soft }, ctl(), step(), read()]),
    'baseline_already_authorized',
  )
  expectReject(run([base(), ctl(), step(soft), read()]), 'transition_not_successful')
  const hdr = { authorization: ATT, 'x-org-role': 'owner' }
  expectReject(
    run([base(), ctl(), step(), read({ requestHeaders: hdr })]),
    'readback_shape_mismatch',
  )
})
test('R3-05 opus: confounding accept, approval link via indirect id, and victim token hand-off', () => {
  const acc = ex(
    'acc',
    3,
    'mallory',
    'POST',
    '/invitations/accept',
    200,
    { code: 'inv-code-1' },
    { ok: true },
  )
  const shift = (e: Ex): Ex => ({ ...e, seq: e.seq + 10 })
  expectReject(
    run([base(), ctl(), acc, ...[step(), read()].map(shift)]),
    'confounding_transition_in_window',
  )
  const me = ex('me', 1, 'mallory', 'GET', '/me', 200, undefined, {
    id: 'u_8812ab',
    teamId: 'team_77x',
  })
  const appr = ex(
    'appr',
    2,
    'alice',
    'GET',
    '/teams/team_77x/join-requests/u_8812ab/approve',
    200,
    undefined,
    { ok: true },
  )
  expectReject(run([me, appr, ...tp().map(shift)]), 'victim_consent_present')
  const tok = { code: 'tk_99xx88yyzz' }
  const vt = ex('vt', 0, 'alice', 'GET', '/admin/tokens', 200, undefined, { token: tok.code })
  const handed = [
    vt,
    base(),
    { ...ctl(), requestJson: tok, requestBody: JSON.stringify(tok) },
    step({
      requestJson: { ...tok, role: 'admin' },
      requestBody: JSON.stringify({ ...tok, role: 'admin' }),
    }),
    read(),
  ]
  expectReject(run(handed), 'cross_principal_handoff')
})
test('R3-05 opus identity-binding: echoed session and victim device-approval GET still reject', () => {
  const echoed = ibBase(
    {
      pathAndQuery: `/oauth/callback?state=st_8c1f02&code=cd_4a2e77&sid=${ROT}`,
      responseHeaders: { 'set-cookie': `sid=${ROT}` },
    },
    { requestHeaders: rotHdr },
  )
  expectReject(ibRun(echoed) as never, 'binding_credential_mismatch')
  const exs = [
    ibBase()[0]!,
    ex('appr', 2, 'alice', 'GET', '/device/approve?user_code=WDJB-MJHT', 200, undefined, {
      ok: true,
    }),
    ...ibBase({ pathAndQuery: '/oauth/device/token?device_code=dvc-opaque-long-value' })
      .slice(1)
      .map(e => ({ ...e, seq: e.seq + 1 })),
  ]
  expectReject(ibRun(exs) as never, 'victim_consent_present')
})

// ---------------------------------------------------------------- BL-AUDIT-KERNEL P0 clean-twin parity
const form = (body: string, extra: Partial<Ex> = {}): Partial<Ex> => ({
  requestBody: body,
  requestJson: undefined,
  requestHeaders: { authorization: ATT, 'content-type': 'application/x-www-form-urlencoded' },
  ...extra,
})
test('BL-AUDIT-KERNEL P0: control carrying the flawed parameter percent-encoded is not a negative control', () => {
  const pair = (ctlPath: string, stepPath: string, param: string) =>
    run(
      [base(), { ...ctl(), pathAndQuery: ctlPath }, { ...step(), pathAndQuery: stepPath }, read()],
      {
        flawedParameter: param,
      },
    )
  // 3-char parameter: below the shared 4-char reflection floor, so it is undeclarable.
  expectReject(
    pair('/invitations/accept?o%74p=1', '/invitations/accept?otp=1', 'otp'),
    'flawed_parameter_missing',
  )
  expectReject(
    pair('/invitations/accept', '/invitations/accept?otp=1', 'otp'),
    'flawed_parameter_missing',
  )
  // 4+ chars: carriesParam derives from requestSig's URL-decoded strip, matching the control/transition parity check.
  const ctlEnc = { ...ctl(), ...form('skip%5Fmfa=1&code=inv-code-1') }
  const stepPlain = { ...step(), ...form('skip_mfa=1&code=inv-code-1') }
  expectReject(
    run([base(), ctlEnc, stepPlain, read()], { flawedParameter: 'skip_mfa' }),
    'control_carries_flawed_parameter',
  )
  const ctlQ = {
    ...ctl(),
    pathAndQuery: '/invitations/accept?skip%5fmfa=1',
    ...form('code=inv-code-1'),
  }
  const stepQ = {
    ...step(),
    pathAndQuery: '/invitations/accept?skip_mfa=1',
    ...form('code=inv-code-1'),
  }
  expectReject(
    run([base(), ctlQ, stepQ, read()], { flawedParameter: 'skip_mfa' }),
    'control_carries_flawed_parameter',
  )
  // Clean twin: the transition carries the key only percent-encoded; the control is parameter-free.
  const twin = run(
    [
      base(),
      { ...ctl(), ...form('code=inv-code-1') },
      { ...step(), ...form('skip%5Fmfa=1&code=inv-code-1') },
      read(),
    ],
    {
      flawedParameter: 'skip_mfa',
    },
  )
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
test('BL-AUDIT-KERNEL P0: structural confounder veto replaces the elevation wordlist', () => {
  const me = ex('me', 0, 'mallory', 'GET', '/me', 200, undefined, { id: 'u_8812ab' })
  const shift = (e: Ex): Ex => ({ ...e, seq: e.seq + 10 })
  const vw = (path: string, body: unknown) =>
    ex('vw', 1, 'alice', 'PATCH', path, 200, body, { ok: true })
  expectReject(
    run([me, vw('/users/u_8812ab/mfa', { enforced: false }), ...tp().map(shift)]),
    'victim_consent_present',
  )
  expectReject(
    run([me, vw('/invitations/accept', { code: 'inv-other', role: 'admin' }), ...tp().map(shift)]),
    'victim_consent_present',
  )
  const unrelated = run([
    me,
    vw('/users/u_alice_01/settings', { theme: 'dark' }),
    ...tp().map(shift),
  ])
  assert.equal(unrelated.confirmed, true, `${unrelated.rejectedBy}: ${unrelated.reason}`)
})

test('A1830 K2: a state-changing readback needs an explicit 403 baseline and a transition that was not refused', () => {
  const write = (id: string, seq: number, status: number, json: unknown): Ex =>
    ex(id, seq, 'mallory', 'POST', '/users/u-7/lock', status, { on: true }, json)
  const rounds = (denied: number, flawed: Ex): Ex[] => [
    write('base', 1, denied, { error: 'refused' }),
    ctl(),
    flawed,
    write('read', 4, 200, { ok: true }),
  ]
  assert.equal(run(rounds(403, step())).confirmed, true)
  expectReject(run(rounds(401, step())), 'readback_not_read')
  expectReject(run(rounds(422, step())), 'baseline_already_authorized')
  // C-DENIED-COMMIT needs a repeated B between N and T; a repeated write is no inert pre-state read.
  expectReject(run(rounds(403, step({ status: 403 }))), 'transition_not_successful')
  // `202 Accepted` queued the write, it did not complete it.
  const queued = rounds(403, step()).map(e => (e.exchangeId === 'read' ? { ...e, status: 202 } : e))
  expectReject(run(queued), 'readback_not_ok')
})

test('A1830 K2: a write refused only for its anti-forgery header never confirms', () => {
  const lock = (id: string, seq: number, status: number): Ex =>
    ex(id, seq, 'mallory', 'POST', '/users/u-7/lock', status, { on: true }, { ok: status === 200 })
  const rounds = (): Ex[] => [lock('base', 1, 403), ctl(), step(), lock('read', 4, 200)]
  const send = (header: string, tokens: Readonly<Record<string, string>>): Ex[] =>
    rounds().map(e => {
      const token = tokens[e.exchangeId]
      return token === undefined
        ? e
        : { ...e, requestHeaders: { ...e.requestHeaders, [header]: token } }
    })
  for (const header of ['x-csrf-token', 'x-xsrf-token']) {
    const all = { base: 'tok-1', ctl: 'tok-1', step: 'tok-1', read: 'tok-1' }
    assert.equal(run(send(header, all)).confirmed, true, header)
    expectReject(run(send(header, { step: 'tok-1', read: 'tok-1' })), 'readback_shape_mismatch')
    expectReject(run(send(header, { ...all, base: 'stale' })), 'readback_shape_mismatch')
    expectReject(run(send(header, { step: 'tok-1' })), 'control_not_paired')
    expectReject(run(send(header, { ...all, ctl: 'stale' })), 'control_not_paired')
    // A masked token hides its value: it equals nothing.
    const masked = { base: '[redacted]', ctl: '[redacted]', step: '[redacted]', read: '[redacted]' }
    expectReject(run(send(header, masked)), 'readback_shape_mismatch')
  }
})
test('A1830 K2: a flawed parameter sent as a header still pairs a write readback', () => {
  const lock = (id: string, seq: number, status: number): Ex =>
    ex(id, seq, 'mallory', 'POST', '/users/u-7/lock', status, { on: true }, { ok: status === 200 })
  const flawed = { ...ctl(), exchangeId: 'step', seq: 3, status: 200 }
  const res = run(
    [
      lock('base', 1, 403),
      ctl(),
      {
        ...flawed,
        requestHeaders: { ...flawed.requestHeaders, 'x-role': 'admin' },
        responseBody: '{"ok":true}',
        responseJson: { ok: true },
      },
      lock('read', 4, 200),
    ],
    { flawedParameter: 'x-role' },
  )
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})
