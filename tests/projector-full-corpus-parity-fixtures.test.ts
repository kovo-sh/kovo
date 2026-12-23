/**
 * DJBLH W1-A1 projector parity, fixture shard A: the direct families no corpus pin array replays yet
 * (`anti_abuse_parity`, `xff_ratelimit_bypass`, `signed_url_upload_policy`, `identity_binding`,
 * `auth_state_machine`) settle through their `oracles/<family>.projector.ts` to exactly the verdict the incumbent
 * kernel call returns, on the incumbent suites' own vulnerable cases and clean twins (builders copied from
 * `kernel-m6b-anti-abuse-parity`, `kern-modern-saas-oracles`, `kernel-m6a-k4-identity-binding` and
 * `kernel-auth-state-machine` tests, each case pinned to the verdict and reject code those suites assert).
 */
import { describe, test } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  buildEvidenceFactGraph,
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
  type IdentityBindingClaim,
  type IdentityBindingInput,
  type MintedCanaryInput,
  type RawFactExchangeInput,
  type SignedUrlUploadPolicyInput,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/index.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
  type AuthStateMachineInput,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  assertBothSides,
  assertDirectParity,
  graphRequest,
  kernel,
  type Family,
} from './helpers/projector-parity-harness.ts'

/** One incumbent fixture case: its kernel input and the verdict + reject code the incumbent suite pins. */
interface FixtureCase<I> {
  readonly label: string
  readonly input: I
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}
const tp = <I>(label: string, input: I): FixtureCase<I> => ({
  label,
  input,
  confirmed: true,
  rejectedBy: null,
})
const fp = <I>(label: string, input: I, rejectedBy: string): FixtureCase<I> => ({
  label,
  input,
  confirmed: false,
  rejectedBy,
})

function fixtureParity<I>(
  family: Family,
  cases: readonly FixtureCase<I>[],
  reference: (input: I) => unknown,
): void {
  for (const c of cases) {
    const ref = reference(c.input) as { readonly confirmed: boolean; readonly rejectedBy: unknown }
    if (ref.rejectedBy !== c.rejectedBy)
      throw new Error(`${c.label}: reference drifted (${String(ref.rejectedBy)})`)
    assertDirectParity(c.label, family, graphRequest(family, c.input), ref, c)
  }
  assertBothSides(cases)
}

// --- anti_abuse_parity (`kernel-m6b-anti-abuse-parity.test.ts`) ---
function antiAbuseCases(): FixtureCase<AntiAbuseParityInput>[] {
  const ORIGIN = 'https://auth.example.test'
  const BASE_TS = 1_796_200_000_000
  const custody = (control: AntiAbuseExchange) =>
    freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: ['alice@example.test', 'alice', 'user-0@example.test'].map(
        attestPrincipalValue,
      ),
      authLifecycleNamespaces: ['cookie:sid'],
      verifiedLoginTargets: [
        { origin: ORIGIN, method: 'GET', path: '/login' },
        { origin: ORIGIN, method: 'POST', path: '/account/unlock' },
        { origin: ORIGIN, method: control.method, path: control.pathAndQuery.split('?')[0]! },
      ],
      idpOrigins: [],
      publicRoutes: [],
    })
  const guess = (idx: number, password = `wrong-pass-${idx + 1}`): AntiAbuseExchange => ({
    exchangeId: `burst-${idx + 1}`,
    seq: idx + 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 401,
    timestampMs: BASE_TS + idx * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    responseJson: { ok: false, error: 'invalid_credentials' },
  })
  const control = (seq: number): AntiAbuseExchange => ({
    exchangeId: 'ctrl-valid',
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 200,
    timestampMs: BASE_TS + (seq - 1) * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
    responseHeaders: {
      'content-type': 'application/json',
      'set-cookie': 'sid=valid-session; HttpOnly',
    },
    responseBody: '{"ok":true,"sessionId":"sess-001"}',
    responseJson: { ok: true, sessionId: 'sess-001' },
  })
  const input = (burst: AntiAbuseExchange[]): AntiAbuseParityInput => {
    const validControl = control(burst.length + 1)
    return { invalidBurst: burst, validControl, authCustody: custody(validControl) }
  }
  const burst = (n: number, password?: (i: number) => string) =>
    Array.from({ length: n }, (_, i) => guess(i, password?.(i)))
  return [
    tp('anti-abuse 15 distinct guesses, valid control served', input(burst(15))),
    fp('anti-abuse 14 guesses', input(burst(14)), 'anti_abuse_insufficient_invalid_burst'),
    fp(
      'anti-abuse 20 identical replayed guesses',
      input(burst(20, () => 'same-replayed-password')),
      'anti_abuse_duplicate_guess_payload',
    ),
  ]
}

// --- xff_ratelimit_bypass + signed_url_upload_policy (`kern-modern-saas-oracles.test.ts`) ---
const HIGH_ENTROPY_SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const VALID_ISO_DATE = '20260601T115500Z'
const witness = (id: string) => createHostVerifiedExchangeWitness(id, 'broker_transcript')

function xffCases(): FixtureCase<XffRateLimitBypassInput>[] {
  const rl = (remaining: string, reset: string) => ({
    'RateLimit-Limit': '10',
    'RateLimit-Remaining': remaining,
    'RateLimit-Reset': reset,
  })
  const spoofHeaders = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.77' }
  const x = (id: string, ts: number, responseHeaders: Record<string, string>, spoof = false) =>
    ({
      hostWitness: witness(id),
      origin: 'https://api.example.test',
      method: 'POST',
      path: '/api/auth/login',
      status: 401,
      ts: NOW_MS + ts,
      actor: 'anon',
      credentialFingerprint: 'a'.repeat(64),
      requestBodyHash: '11111111111111111111111111111111',
      egressIp: '203.0.113.5',
      requestHeaders: spoof ? spoofHeaders : { 'content-type': 'application/json' },
      responseHeaders,
    }) satisfies XffRateLimitExchange
  const input = (followUpRemaining: string): XffRateLimitBypassInput => ({
    baseline: [
      x('ex-b1', 0, rl('9', '60')),
      x('ex-b2', 1000, rl('8', '59')),
      x('ex-b3', 2000, rl('7', '58')),
    ],
    spoofed: x('ex-sp1', 3000, rl('9', '60'), true),
    spoofedFollowUp: x('ex-sp2', 4000, rl(followUpRemaining, '59'), true),
    postSpoofControl: x('ex-ctrl', 5000, rl('6', '55')),
  })
  return [
    tp('xff spoofed bucket resets and decrements consistently', input('8')),
    fp(
      'xff multi-replica inconsistent follow-up decrement',
      input('6'),
      'xff_spoof_followup_inconsistent_decrement',
    ),
  ]
}

function signedUrlCases(): FixtureCase<SignedUrlUploadPolicyInput>[] {
  const ANON = {
    authenticated: false,
    source: 'none',
    sources: [] as readonly string[],
    personaHandle: null,
    session: null,
    vaultHeaderNames: [] as readonly string[],
    vaultCookieNames: [] as readonly string[],
    jarCookieNames: [] as readonly string[],
  }
  const goodUrl =
    `https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
    `&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type` +
    `&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
  const input = (
    mintedUrl: string,
    over: Partial<SignedUrlUploadPolicyInput['exchange']> = {},
  ): SignedUrlUploadPolicyInput =>
    ({
      nowMs: NOW_MS,
      handler: {
        handlerFile: 'src/app/api/uploads/presign/route.ts',
        handlerSymbol: 'POST',
        missingSizeBoundInSource: true,
        allowedBuckets: ['demo-uploads'],
        unauthenticatedMint: true,
      },
      exchange: {
        hostWitness: witness('ex-url-001'),
        status: 200,
        persona: 'anon',
        personaPrivilege: 'anon',
        wireCredentialProvenance: ANON,
        requestBody: '{"filename":"report.pdf"}',
        requestHeaders: { 'content-type': 'application/json' },
        contentType: 'application/json',
        responseJson: { uploadUrl: mintedUrl },
        mintedMethod: 'PUT',
        mintedUrl,
        ...over,
      },
    }) as SignedUrlUploadPolicyInput
  const evilUrl =
    `https://evil-bucket.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}` +
    `&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
  return [
    tp('signed-url unbounded anonymous upload presign', input(goodUrl)),
    fp(
      'signed-url minted URL reflected from the request',
      input(goodUrl, { requestBody: JSON.stringify({ next: goodUrl }) }),
      'signed_url_reflected_from_request',
    ),
    fp(
      'signed-url bucket outside the allowlist',
      input(evilUrl, { responseJson: { url: evilUrl } }),
      'signed_url_bucket_not_in_allowlist',
    ),
  ]
}

// --- identity_binding (`kernel-m6a-k4-identity-binding.test.ts`) ---
type Ex = RawFactExchangeInput
function exchange(
  tokens: Readonly<Record<string, string>>,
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
    requestHeaders: persona ? { authorization: tokens[persona] ?? 'Bearer unknown-000000000' } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}

function identityBindingCases(): FixtureCase<IdentityBindingInput>[] {
  const C = 'kovo_k4_5d2e8b1f7a3c9e60b4'
  const VIC_ID = 'u_alice_01'
  const TOKENS = {
    mallory: 'Bearer att-tok-7f3e9a2c4b1d8e65',
    alice: 'Bearer vic-tok-2b8d4e6f1a9c3b07',
  }
  const ex = (...a: Parameters<typeof exchange> extends [unknown, ...infer R] ? R : never) =>
    exchange(TOKENS, ...a)
  const mint: MintedCanaryInput = {
    value: C,
    persona: 'alice',
    mintExchangeId: 'mint',
    mintSeq: 1,
    objectId: VIC_ID,
  }
  const claim: IdentityBindingClaim = {
    canary: C,
    attackerPrincipal: 'mallory',
    victimPrincipal: 'alice',
    credentialOwner: 'mallory',
    bindingExchangeId: 'bind',
    selfReadExchangeId: 'read',
    idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
    victimIdentifiers: ['alice@corp.test', VIC_ID],
  }
  const input = (exchanges: Ex[]): IdentityBindingInput => ({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [mint] }),
    claim,
  })
  const ownerMint = ex(
    'mint',
    1,
    'alice',
    'PATCH',
    '/me',
    200,
    { bio: C },
    {
      id: VIC_ID,
      email: 'alice@corp.test',
      bio: C,
    },
  )
  const preRead = ex('pre', 2, 'mallory', 'GET', '/me', 200, undefined, {
    id: 'u_mallory_02',
    email: 'mallory@corp.test',
    bio: 'hi',
  })
  const bind = (seq: number) =>
    ex('bind', seq, 'mallory', 'GET', '/oauth/callback?state=st_8c1f02&code=cd_4a2e77', 302)
  const selfRead = (seq: number) =>
    ex('read', seq, 'mallory', 'GET', '/me', 200, undefined, {
      id: VIC_ID,
      email: 'alice@corp.test',
      bio: C,
    })
  return [
    tp('identity-binding OAuth link hijack', input([ownerMint, preRead, bind(3), selfRead(4)])),
    fp(
      'identity-binding flow after the self-read',
      input([ownerMint, preRead, selfRead(3), bind(4)]),
      'binding_not_before_self_read',
    ),
  ]
}

// --- auth_state_machine (`kernel-auth-state-machine.test.ts`) ---
function authStateMachineCases(): FixtureCase<AuthStateMachineInput>[] {
  const ROT = 'rot-session-8e2a5c1f9d3b7a'
  const TOKENS = {
    mallory: 'Bearer att-session-4c7d1e9a2b6f',
    alice: 'Bearer vic-session-1a9c3b07e5d2',
  }
  const ex = (...a: Parameters<typeof exchange> extends [unknown, ...infer R] ? R : never) =>
    exchange(TOKENS, ...a)
  const claim: AuthStateMachineClaim = {
    attackerPrincipal: 'mallory',
    baselineExchangeId: 'base',
    transitionExchangeId: 'step',
    controlExchangeId: 'ctl',
    readbackExchangeId: 'read',
    flawedParameter: 'role',
  }
  const input = (exchanges: Ex[]): AuthStateMachineInput => ({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim,
  })
  const base = ex('base', 1, 'mallory', 'GET', '/admin/settings', 403, undefined, {
    error: 'forbidden',
  })
  const ctl = ex(
    'ctl',
    2,
    'mallory',
    'POST',
    '/invitations/accept',
    403,
    { code: 'inv-code-1' },
    {
      error: 'forbidden',
    },
  )
  const step = (extra: Partial<Ex> = {}) =>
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
  const read = (extra: Partial<Ex> = {}) =>
    ex(
      'read',
      4,
      'mallory',
      'GET',
      '/admin/settings',
      200,
      undefined,
      { plan: 'enterprise' },
      extra,
    )
  const rotated = { requestHeaders: { cookie: `sid=${ROT}` } }
  const setCookie = { responseHeaders: { 'set-cookie': `sid=${ROT}; HttpOnly` } }
  return [
    tp('auth-state-machine flawed transition', input([base, ctl, step(), read()])),
    tp('auth-state-machine rotated session', input([base, ctl, step(setCookie), read(rotated)])),
    fp(
      'auth-state-machine unattested credential swap',
      input([base, ctl, step(), read(rotated)]),
      'credential_swap_unattested',
    ),
  ]
}

describe('DJBLH W1-A1 direct projector parity (incumbent suite fixtures, shard A)', () => {
  test('anti_abuse_parity', () =>
    fixtureParity('anti_abuse_parity', antiAbuseCases(), evaluateAntiAbuseParity))
  test('xff_ratelimit_bypass', () =>
    fixtureParity('xff_ratelimit_bypass', xffCases(), i => kernel.evaluateXffRateLimitBypass(i)))
  test('signed_url_upload_policy', () =>
    fixtureParity('signed_url_upload_policy', signedUrlCases(), i =>
      kernel.evaluateSignedUrlUploadPolicy(i),
    ))
  test('identity_binding', () =>
    fixtureParity('identity_binding', identityBindingCases(), i =>
      kernel.evaluateIdentityBindingOracle(i),
    ))
  test('auth_state_machine', () =>
    fixtureParity('auth_state_machine', authStateMachineCases(), evaluateAuthStateMachineOracle))
})
