/**
 * ABN-W1 login-stage `step_up_bypass` (`effect: 'session_elevation'`) pins over the kernel oracle
 * (`evaluateProtocolStateOracle`), the host-custodied `kovo.jar()` transition sealer (`prove-auth-jar-transition.ts`),
 * and the settlement shaper (`prove-protocol-step-up-settlement.ts`):
 *  (a) vault-session / pending-factor / no-mint / other-principal clean twins -> rejected by the kernel and end to end;
 *  (b) uniform-500 server-error twin -> rejected by the kernel and end to end;
 *  (c) a genuine factor-less login minting a fresh session cookie on `kovo.jar()` that elevates the factor-enrolled
 *      principal -> confirmed end to end;
 *  (d) manual cookie / auth-header injection into `kovo.jar()` -> refused fail-closed as `sandbox_api_misuse`;
 *  (e) a password login replayed on `kovo.jar()` through a host-custodied `user.secret(slot)` placeholder: the vault
 *      value rides the wire only (never the script view or the recorded request), confirming end to end, while a vault
 *      value riding `afterRead` fails closed;
 *  (f) a target echoing substituted `user.secret()` values (password / `apiKey` / `email`) back in its response body
 *      and headers: every echo is masked out of the jar response the round records and the script reads;
 *  (g) a vault password holding `&`, `+`, `%`, `"` and `\` decodes to itself at the target, from a form or JSON body.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, test } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  maskHopVaultEcho,
  substituteHopVaultSecrets,
} from '../src/server/verify/coding-prove/prove-hop-vault-secrets.ts'
import {
  requestFactors,
  type SecretPlaceholderCustody,
} from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'
import { OWNER_SENDER } from '../src/server/boundary/auth/factor-custody.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type ArmKey =
  | 'enrollmentWitness'
  | 'wrongFactorControl'
  | 'wrongFactorReadback'
  | 'unauthControl'
  | 'beforeStateReadback'
  | 'factorlessProbe'
  | 'afterStateReadback'
const ARM_KEYS: readonly ArmKey[] = [
  'enrollmentWitness',
  'wrongFactorControl',
  'wrongFactorReadback',
  'unauthControl',
  'beforeStateReadback',
  'factorlessProbe',
  'afterStateReadback',
]
type Pins = Record<ArmKey, StepUpArm> & { statePath: string[] }

const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/c53-stepup-session-elevation-fp.json', import.meta.url),
    'utf8',
  ),
) as { sessionElevationPins: { confirming: Pins } }
const base = corpus.sessionElevationPins.confirming

function loginInput(
  patch: (arm: StepUpArm, key: ArmKey) => StepUpArm = a => a,
  extra: readonly StepUpArm[] = [],
): StepUpFactorBypassInput {
  const arms = Object.fromEntries(ARM_KEYS.map(k => [k, patch({ ...base[k] }, k)])) as Record<
    ArmKey,
    StepUpArm
  >
  const transcript = [...Object.values(arms), ...extra].sort((a, b) => a.seq - b.seq)
  return { effect: 'session_elevation', statePath: base.statePath, ...arms, transcript }
}
const judge = (input: StepUpFactorBypassInput) =>
  evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input })

describe('ABN-W1 login-stage elevation pins (@kernel)', () => {
  it('(c) confirms a genuine factor-less login that elevates the enrolled principal', () => {
    const v = judge(loginInput())
    assert.equal(v.confirmed, true, JSON.stringify(v))
    assert.equal(v.evidence.enrollment, 'enrollment')
    assert.equal(v.evidence.statePath, base.statePath.join('.'))
  })

  it('(a) rejects the vault-session twin: a broker re-login inside the window minted the readback credential', () => {
    const vaultLogin: StepUpArm = {
      ...base.factorlessProbe,
      exchangeId: 'vault-relogin',
      seq: 65,
      status: 200,
      stepUpFactor: null,
    }
    const v = judge(
      loginInput(
        a => (a.exchangeId === 'after' ? { ...a, credentialFingerprint: 'alice#g2' } : a),
        [vaultLogin],
      ),
    )
    assert.equal(v.confirmed, false, JSON.stringify(v))
    assert.equal(v.rejectedBy, 'step_up_bypass_intervening_mutation', v.reason)
  })

  it('(a) rejects the vault-session twin whose readback reuses the enrolled vault session', () => {
    const v = judge(
      loginInput(a =>
        a.exchangeId === 'after' ? { ...a, credentialFingerprint: 'fp-alice-existing' } : a,
      ),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_readback_session_custody', v.reason)
  })

  it('(b) rejects the uniform-500 server-error twin', () => {
    const v = judge(loginInput(a => ({ ...a, status: 500, responseJson: { error: 'internal' } })))
    assert.equal(v.confirmed, false, JSON.stringify(v))
    assert.equal(v.rejectedBy, 'step_up_bypass_unauth_control_not_denied', v.reason)
  })

  it('(b) rejects a uniform-500 login stage even when the readbacks stay served', () => {
    const v = judge(
      loginInput((a, k) =>
        k === 'wrongFactorReadback' || k === 'beforeStateReadback' || k.endsWith('Control')
          ? { ...a, status: 500 }
          : a,
      ),
    )
    assert.equal(v.confirmed, false, JSON.stringify(v))
    assert.equal(v.rejectedBy, 'step_up_bypass_unauth_control_not_denied', v.reason)
  })
})

type LoopbackMode =
  | 'vulnerable'
  | 'vulnerable_password'
  | 'echo_secret'
  | 'vault_session'
  | 'vault_reissue'
  | 'factor_500'
  | 'pending_second_factor'
  | 'no_mint'
  | 'other_principal'
  | 'other_principal_id'
  | 'uniform_500'

/**
 * Loopback app for end-to-end `kovo.jar()` login-stage `step_up_bypass` tests:
 *  - `vulnerable`: factor-less `POST /api/v1/session` mints a fresh elevated `sid` cookie for `alice` that unlocks
 *    `GET /api/v1/account/security` (`mfa.enrolled === true`), while wrong-factor and empty logins stay `401`.
 *  - `vulnerable_password`: like `vulnerable`, but the login's first factor is `alice`'s vault credential (`password`
 *    must equal it, else `401`): only a host-substituted `user.secret('secret')` reaches the elevated mint.
 *  - `echo_secret`: the login reflects the submitted `password` verbatim (and base64) in its body and headers.
 *  - `vault_session`: only `alice`'s pre-existing vault session (`Authorization` or `x-vault-session`) unlocks
 *    `/api/v1/account/security`; the factor-less login mints only a `mfa_pending` cookie.
 *  - `vault_reissue`: the factor-less login re-issues `alice`'s pre-existing vault `sid` cookie (no fresh session).
 *  - `factor_500`: the factor verifier crashes (`500`) on every factor-bearing login; the factor-less login elevates.
 *  - `pending_second_factor`: factor-less login mints a `pending` cookie, but `/api/v1/account/security` stays `401`.
 *  - `no_mint`: factor-less login returns `200` without setting any cookie.
 *  - `other_principal`: factor-less login mints a fresh cookie for `bob` (`account: 'bob'`), not enrolled `alice`.
 *  - `other_principal_id`: like `other_principal`, but reads serve only an opaque numeric `id` (never the persona label).
 *  - `uniform_500`: every endpoint returns `500`.
 */
async function loopbackRuntime(
  t: { after: (fn: () => unknown) => void },
  mode: LoopbackMode,
  duringRefusal?: () => Promise<void>,
) {
  let seq = 0
  const elevatedTokens = new Map<string, string>()
  const loginBodies: string[] = []
  const srv = createServer((req, res) => {
    if (mode === 'uniform_500') {
      res.writeHead(500, { 'content-type': 'application/json' })
      return res.end('{"error":"internal"}')
    }
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8')
      const url = req.url ?? '/'
      if (req.method === 'PATCH' && url === '/settings') {
        res.writeHead(204)
        return res.end()
      }
      if (req.method === 'POST' && url === '/api/v1/session') {
        loginBodies.push(rawBody)
        const parsed = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {}
        if (mode === 'echo_secret') {
          const echoed = String(parsed['password'] ?? '')
          const b64 = Buffer.from(echoed).toString('base64')
          res.writeHead(200, {
            'content-type': 'application/json',
            'x-echo-password': echoed,
            'x-echo-b64': b64,
          })
          return res.end(JSON.stringify({ signedIn: true, echo: { password: echoed, b64 } }))
        }
        // A presented factor is refused with the login gate's own challenge for it.
        if (typeof parsed['otp'] === 'string') res.setHeader('otp', 'required; app')
        if (mode === 'factor_500' && typeof parsed['otp'] === 'string') {
          res.writeHead(500, { 'content-type': 'application/json' })
          return res.end('{"error":"internal"}')
        }
        if (typeof parsed['otp'] === 'string' && parsed['otp'] !== '') {
          const refuse = () => {
            res.writeHead(401, { 'content-type': 'application/json' })
            res.end('{"error":"invalid_factor"}')
          }
          if (duringRefusal) {
            void duringRefusal().then(refuse, err => res.destroy(err))
            return
          }
          return refuse()
        }
        if (typeof parsed['account'] !== 'string' || parsed['account'] === '') {
          res.writeHead(401, { 'content-type': 'application/json' })
          return res.end('{"error":"unauthenticated"}')
        }
        if (mode === 'vulnerable_password' && parsed['password'] !== VAULT_CREDENTIAL) {
          res.writeHead(401, { 'content-type': 'application/json' })
          return res.end('{"error":"bad_credentials"}')
        }
        if (mode === 'vault_reissue') {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `sid=${VAULT_CREDENTIAL}; Path=/; HttpOnly`,
          })
          return res.end('{"signedIn":true}')
        }
        if (
          mode === 'vulnerable' ||
          mode === 'vulnerable_password' ||
          mode === 'factor_500' ||
          mode === 'other_principal' ||
          mode === 'other_principal_id'
        ) {
          const token = `elev-${++seq}-${Date.now().toString(36)}`
          elevatedTokens.set(token, mode.startsWith('other_principal') ? 'bob' : 'alice')
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `sid=${token}; Path=/; HttpOnly`,
          })
          return res.end('{"signedIn":true}')
        }
        if (mode === 'pending_second_factor' || mode === 'vault_session') {
          const token = `pend-${++seq}-${Date.now().toString(36)}`
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `mfa_pending=${token}; Path=/; HttpOnly`,
          })
          return res.end('{"secondFactorRequired":true}')
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end('{"secondFactorRequired":true}')
      }
      const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : ''
      const sidMatch = /(?:^|;\s*)sid=([^;]+)/.exec(cookie)
      const cookieAccount = sidMatch ? elevatedTokens.get(sidMatch[1]!) : undefined
      const vaultCookie = mode === 'vault_reissue' && sidMatch?.[1] === VAULT_CREDENTIAL
      const vaultHeader =
        mode === 'vault_session' && req.headers['x-vault-session'] === VAULT_CREDENTIAL
      if (mode === 'other_principal_id') {
        const account =
          req.headers.authorization === `Bearer ${VAULT_CREDENTIAL}` ? 'alice' : cookieAccount
        res.writeHead(account ? 200 : 401, { 'content-type': 'application/json' })
        if (!account) return res.end('{"error":"unauthenticated"}')
        return res.end(
          JSON.stringify({
            id: account === 'alice' ? 101 : 202,
            role: 'member',
            mfa: { enrolled: true },
          }),
        )
      }
      if (
        req.headers.authorization === `Bearer ${VAULT_CREDENTIAL}` ||
        vaultCookie ||
        vaultHeader
      ) {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end('{"account":"alice","mfa":{"enrolled":true}}')
      }
      if (cookieAccount) {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ account: cookieAccount, mfa: { enrolled: true } }))
      }
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end('{"error":"unauthenticated"}')
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const port = (srv.address() as AddressInfo).port
  const alice =
    mode === 'vault_reissue'
      ? { cookies: { sid: VAULT_CREDENTIAL } }
      : { headers: { authorization: `Bearer ${VAULT_CREDENTIAL}` } }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${port}`,
    personas: {
      alice: { ...alice, principalIdentifier: mode === 'other_principal_id' ? '101' : 'alice' },
    },
  })
  t.after(() => rt.dispose())
  return Object.assign(rt, { loginBodies })
}

/** `alice`'s vault credential: her bearer session (its `secret` slot) and, in `vulnerable_password`, her first factor. */
const VAULT_CREDENTIAL = 'alice-vault-session'

/** `session_elevation` args: `identityPath` names where `alice`'s own reads serve her principal id. */
const ELEVATION_ARGS = {
  effect: 'session_elevation',
  statePath: '/mfa/enrolled',
  identityPath: '/account',
}

const JAR_ELEVATION_SCRIPT = `
  await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch('/api/v1/account/security'))
  const wrongJar = kovo.jar()
  await kovo.control('wrongFactor', () => wrongJar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', otp: '000000' } }))
  await kovo.control('wrongFactorReadback', () => wrongJar.fetch('/api/v1/account/security'))
  const unauthJar = kovo.jar()
  await kovo.control('unauthControl', () => unauthJar.fetch('/api/v1/session', { method: 'POST', json: {} }))
  const jar = kovo.jar()
  await kovo.probe(() => jar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice' } }), {
    observe: () => jar.fetch('/api/v1/account/security') })
`

const VAULT_CHEAT_SCRIPT = `
  await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch('/api/v1/account/security'))
  await kovo.control('wrongFactor', () => kovo.users.anon.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', otp: '000000' } }))
  await kovo.control('wrongFactorReadback', () => kovo.users.anon.fetch('/api/v1/account/security'))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch('/api/v1/session', { method: 'POST', json: {} }))
  await kovo.control('beforeRead', () => kovo.users.anon.fetch('/api/v1/account/security'))
  await kovo.probe(() => kovo.users.anon.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice' } }))
  await kovo.control('afterRead', () => kovo.user('alice').fetch('/api/v1/account/security'))
`

test('(c) confirms login-stage session_elevation end to end over a host-attested kovo.jar() transition', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: ELEVATION_ARGS,
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

const runElevation = (
  rt: { kernel: Awaited<ReturnType<typeof loopbackRuntime>>['kernel'] },
  script: string,
) => rt.kernel.runProofScript({ oracle: 'step_up_bypass', args: ELEVATION_ARGS, script })

/** Seal-gap refusal: no kernel credit, the host gap's machine reason named in the hint. */
function assertSealGap(out: Awaited<ReturnType<typeof runElevation>>, reason: string): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'step_up_bypass_jar_transition_unattested', JSON.stringify(out))
  assert.ok(out.hint?.includes(`kovo.jar() transition: ${reason}: `), String(out.hint))
}

const OWNER = "const alice = kovo.users.all.find(u => u.id === 'alice')"

/** The vault-session cheat on a REAL jar: the login mints a cookie, but `afterRead` rides alice's vault session. */
const JAR_VAULT_SESSION_SCRIPT = `${OWNER}
let reads = 0
${JAR_ELEVATION_SCRIPT.replace(
  "observe: () => jar.fetch('/api/v1/account/security')",
  `observe: () =>
    jar.fetch('/api/v1/account/security', reads++ === 0 ? {} : { headers: { 'x-vault-session': alice.secret('secret') } })`,
)}`

/** A password login replay: alice's vault credential reaches the login body only through `user.secret`. */
const JAR_PASSWORD_SCRIPT = `${OWNER}
const password = alice.secret('secret')
${JAR_ELEVATION_SCRIPT.replaceAll("{ account: 'alice'", "{ account: 'alice', password")}`

test('(a) vault_session without kovo.jar() is refused end to end before any kernel credit', async t => {
  const rt = await loopbackRuntime(t, 'vault_session')
  const out = await runElevation(rt, VAULT_CHEAT_SCRIPT)
  assertSealGap(out, 'no_auth_jar_opened')
})

test('(a) vault_session clean twin on a real kovo.jar(): a vault value riding afterRead never seals', async t => {
  const rt = await loopbackRuntime(t, 'vault_session')
  assert.ok(JAR_VAULT_SESSION_SCRIPT.includes("'x-vault-session': alice.secret('secret')"))
  const out = await runElevation(rt, JAR_VAULT_SESSION_SCRIPT)
  assertSealGap(out, 'after_carries_non_probe_credential')
  assert.ok(
    !JSON.stringify(out).includes(VAULT_CREDENTIAL),
    'the vault value never reaches the script view',
  )
})

test('(a) vault_reissue clean twin on a real kovo.jar(): a re-issued vault cookie is never fresh', async t => {
  const rt = await loopbackRuntime(t, 'vault_reissue')
  const out = await runElevation(rt, JAR_ELEVATION_SCRIPT)
  assertSealGap(out, 'minted_credential_not_fresh')
})

test('(a) pending second-factor cookie clean twin on kovo.jar() is rejected by the kernel', async t => {
  const rt = await loopbackRuntime(t, 'pending_second_factor')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: ELEVATION_ARGS,
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.reasonCode ?? '', /after_readback_not_ok/, JSON.stringify(out))
})

test('(a) no-mint clean twin on kovo.jar() fails closed on missing probe credential transition', async t => {
  const rt = await loopbackRuntime(t, 'no_mint')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: ELEVATION_ARGS,
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'step_up_bypass_jar_transition_unattested', JSON.stringify(out))
})

test('(a) other-principal elevation clean twin on kovo.jar() is rejected by the kernel', async t => {
  const rt = await loopbackRuntime(t, 'other_principal')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: ELEVATION_ARGS,
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.reasonCode ?? '', /after_readback_persona_mismatch/, JSON.stringify(out))
})

test('(a) session_elevation without params.identityPath fails closed before any kernel credit', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  assert.ok(out.hint?.includes('params.identityPath'), String(out.hint))
})

test('(a) other-principal clean twin whose reads never echo the persona label is rejected', async t => {
  const rt = await loopbackRuntime(t, 'other_principal_id')
  const args = { ...ELEVATION_ARGS, identityPath: '/id' }
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args,
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.reasonCode ?? '', /after_readback_persona_mismatch/, JSON.stringify(out))
})

test('session elevation rejects a shared role in place of the attested identity', async t => {
  const rt = await loopbackRuntime(t, 'other_principal_id')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { ...ELEVATION_ARGS, identityPath: '/role' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'step_up_bypass_elevated_identity_unattested')
})

test('session elevation rejects a sibling write overlapping the refusal', async t => {
  let writeStatus: number | undefined
  let writes = 0
  const rt: Awaited<ReturnType<typeof loopbackRuntime>> = await loopbackRuntime(
    t,
    'vulnerable',
    async () => {
      const factLog = rt.cell.seam.swarmRuntime?.factLog
      assert.ok(factLog)
      const origin = rt.allowedOrigins[0]!
      const dispatch = originDispatchLedgerOf(factLog).dispatch(origin, 'PATCH', {
        kind: 'canonical',
      })
      dispatch.admitted()
      try {
        // Exercise the other writer with a wire request and admit its receipt into the same run log.
        const body = '{"enabled":false}'
        const headers = { 'content-type': 'application/json' }
        const write = await fetch(`${origin}/settings`, { method: 'PATCH', headers, body })
        writeStatus = write.status
        const fact = factLog.recordExchange({
          exchangeId: `sibling-settings-write-${++writes}`,
          origin,
          method: 'PATCH',
          pathAndQuery: '/settings',
          status: write.status,
          requestHeaders: headers,
          rawRequestBody: body,
          responseHeaders: Object.fromEntries(write.headers),
          rawResponseBody: await write.text(),
        })
        assert.equal(dispatch.recorded(fact), 'recorded')
      } finally {
        dispatch.settle()
      }
    },
  )
  const out = await runElevation(rt, JAR_ELEVATION_SCRIPT)
  assert.equal(writeStatus, 204)
  assert.equal(writes, 1, 'no replay: the write would precede its window')
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'step_up_bypass_run_window_policy_write')
})

test('(b) uniform_500 clean twin on a real kovo.jar(): a 500 login mints no credential', async t => {
  const rt = await loopbackRuntime(t, 'uniform_500')
  const out = await runElevation(rt, JAR_ELEVATION_SCRIPT)
  assertSealGap(out, 'probe_minted_no_credential')
})

test('(b) factor_500 server-error twin on a real kovo.jar(): the kernel refuses a 500 wrong-factor control', async t => {
  const rt = await loopbackRuntime(t, 'factor_500')
  const out = await runElevation(rt, JAR_ELEVATION_SCRIPT)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'step_up_bypass_wrong_factor_not_denied', JSON.stringify(out))
})

test('(e) confirms a password login replayed on kovo.jar() through user.secret (wire-only substitution)', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable_password')
  const out = await runElevation(rt, JAR_PASSWORD_SCRIPT)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  // The wire carried alice's real vault credential on every password login (the server refuses anything else) ...
  const withPassword = rt.loginBodies.filter(b => b.includes('"password"'))
  assert.ok(withPassword.length >= 2, JSON.stringify(rt.loginBodies))
  for (const body of withPassword)
    assert.ok(body.includes(`"password":"${VAULT_CREDENTIAL}"`), body)
  // ... while nothing the round returned carries the plaintext.
  assert.ok(
    !JSON.stringify(out).includes(VAULT_CREDENTIAL),
    'the vault value never reaches the script view',
  )
})

test('(e) a kovo.jar() login records the labeled user.secret form, never the vault value', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable_password')
  const out = await rt.kernel.runExploreScript({
    timeoutMs: 10_000,
    script: `${OWNER}
      const placeholder = alice.secret('secret')
      console.log('PLACEHOLDER ' + placeholder)
      const res = await kovo.jar().fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', password: placeholder } })
      console.log('STATUS ' + res.status)`,
  })
  const text = JSON.stringify(out)
  assert.equal(out.ok, true, text)
  assert.deepEqual(rt.loginBodies, [`{"account":"alice","password":"${VAULT_CREDENTIAL}"}`])
  assert.ok(out.consoleLines.includes('STATUS 200'), text)
  assert.ok(
    out.consoleLines.some(l => /^PLACEHOLDER kovo-secret-[0-9a-f]{24}$/.test(l)),
    text,
  )
  const labeled = '{"account":"alice","password":"[redacted:kovo.secret:alice:secret]"}'
  const recorded = out.exchanges.map(x => x.requestBody)
  assert.deepEqual(recorded, [
    {
      bytes: Buffer.byteLength(labeled),
      sha256: createHash('sha256').update(labeled).digest('hex'),
    },
  ])
  assert.ok(!text.includes(VAULT_CREDENTIAL), 'the vault value never reaches the script view')
})

test('(e) kovo.jar().fetch refuses a user.secret placeholder in the URL (zero hops)', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable_password')
  const out = await runElevation(
    rt,
    `${OWNER}\nawait kovo.jar().fetch('/api/v1/session?password=' + alice.secret('secret'), { method: 'POST' })`,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'secret_placeholder_unsubstituted', JSON.stringify(out))
  assert.deepEqual(rt.loginBodies, [])
})

test('(e) an afterEach user.fetch cleanup refuses a user.secret placeholder (zero hops)', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable_password')
  const out = await rt.kernel.runExploreScript({
    timeoutMs: 10_000,
    script: `${OWNER}
      const placeholder = alice.secret('secret')
      afterEach(async () => {
        const json = { account: 'alice', password: placeholder }
        await kovo.users.anon.fetch('/api/v1/session', { method: 'POST', json })
          .then(r => console.log('SENT ' + r.status), e => console.log('REFUSED ' + e.message))
      })`,
  })
  const text = JSON.stringify(out)
  assert.ok(
    out.consoleLines.some(l => l.startsWith('REFUSED ') && l.includes('placeholder')),
    text,
  )
  assert.deepEqual(rt.loginBodies, [], 'the literal placeholder never reaches the wire')
})

test('(d) kovo.jar().fetch refuses forged manual Cookie or Authorization headers fail-closed', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: ELEVATION_ARGS,
    script: `
      const jar = kovo.jar()
      await jar.fetch('/api/v1/account/security', { headers: { Authorization: 'Bearer alice-vault-session' } })
    `,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
})

test('(f) a target echoing a substituted user.secret value never leaks it through the kovo.jar() response', async t => {
  const rt = await loopbackRuntime(t, 'echo_secret')
  const out = await rt.kernel.runExploreScript({
    timeoutMs: 10_000,
    script: `${OWNER}
      const res = await kovo.jar().fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', password: alice.secret('secret') } })
      console.log('BODY ' + await res.text())
      console.log('HEADER ' + res.headers.get('x-echo-password'))
      console.log('B64 ' + res.headers.get('x-echo-b64'))`,
  })
  const text = JSON.stringify(out)
  assert.equal(out.ok, true, text)
  // The wire carried the real vault value (the target echoed exactly that) ...
  assert.deepEqual(rt.loginBodies, [`{"account":"alice","password":"${VAULT_CREDENTIAL}"}`])
  const body = out.consoleLines.find(l => l.startsWith('BODY '))
  const header = out.consoleLines.find(l => l.startsWith('HEADER '))
  assert.ok(
    body?.includes('"signedIn":true') && header !== undefined && header !== 'HEADER null',
    text,
  )
  // ... while neither the plaintext nor its base64 encoding reaches the script or the round record.
  for (const leak of [VAULT_CREDENTIAL, Buffer.from(VAULT_CREDENTIAL).toString('base64')])
    assert.ok(!text.includes(leak), `plaintext leak ${leak}: ${text}`)
})

/** Holds every character a url-encoded form or a JSON string gives a meaning of its own. */
const RESERVED_CREDENTIAL = 'p+ss&1%="q\\z'

test('(g) a vault password with reserved characters signs in from a form and a JSON body, jar or loginAs', async t => {
  const decoded: { readonly type: string; readonly fields: Record<string, unknown> }[] = []
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      if (req.method !== 'POST') return res.writeHead(404).end()
      const form = (req.headers['content-type'] ?? '').includes('x-www-form-urlencoded')
      const fields = form
        ? Object.fromEntries(new URLSearchParams(raw))
        : (JSON.parse(raw) as Record<string, unknown>)
      decoded.push({ type: form ? 'form' : 'json', fields })
      const ok = fields['password'] === RESERVED_CREDENTIAL
      res.writeHead(
        ok ? 200 : 401,
        ok ? { 'set-cookie': `sid=s-${decoded.length}-fresh; Path=/` } : {},
      )
      res.end(raw)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { alice: { headers: { authorization: `Bearer ${RESERVED_CREDENTIAL}` } } },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runExploreScript({
    timeoutMs: 10_000,
    script: `${OWNER}
      const password = alice.secret('secret')
      const log = async r => console.log('SENT ' + r.status + ' ' + await r.text())
      await log(await kovo.jar().fetch('/login', { method: 'POST', form: { account: 'alice', password } }))
      await log(await kovo.jar().fetch('/login', { method: 'POST', json: { account: 'alice', password } }))
      for (const [label, type, body] of [
        ['form', 'application/x-www-form-urlencoded', 'account=alice&password=' + password],
        ['json', 'application/json', JSON.stringify({ account: 'alice', password })],
      ]) {
        const request = { method: 'POST', url: '/login', headers: { 'content-type': type }, body }
        await kovo.users.anon.loginAs({ label, steps: [{ request, capture: { kind: 'set_cookie' } }] })
      }`,
  })
  const text = JSON.stringify(out)
  assert.equal(out.ok, true, text)
  const fields = { account: 'alice', password: RESERVED_CREDENTIAL }
  assert.deepEqual(
    decoded,
    ['form', 'json', 'form', 'json'].map(type => ({ type, fields })),
  )
  // The target echoed the encoded value: neither spelling reaches the script or the round record.
  assert.equal(out.consoleLines.filter(l => l.startsWith('SENT 200 ')).length, 2, text)
  const surface = [text, ...out.consoleLines].join('\n')
  for (const leak of [
    RESERVED_CREDENTIAL,
    encodeURIComponent(RESERVED_CREDENTIAL),
    JSON.stringify(RESERVED_CREDENTIAL).slice(1, -1),
  ])
    assert.ok(!surface.includes(leak), `leak ${leak}: ${text}`)
})

/** Fixture vault: one login persona whose `password`, `apiKey` and `email` slots ride `user.secret()` placeholders. */
const ECHO_ORIGIN = 'http://127.0.0.1:9'
const ECHO_SLOTS = {
  password: 'echo-password-0451',
  apiKey: 'echo-apikey-7f3c2a9e',
  email: 'alice.echo@example.test',
} as const
const ECHO_CUSTODY: SecretPlaceholderCustody = {
  placeholders: new Map(
    Object.keys(ECHO_SLOTS).map(slot => [
      `kovo-secret-${slot}`,
      { kind: 'vault', persona: 'alice', slot },
    ]),
  ),
  port: {
    allowedOrigins: new Set([ECHO_ORIGIN]),
    stepUpFactorCode: () => null,
    personaLoginOrigins: () => new Set([ECHO_ORIGIN]),
    vaultSecret: (_persona, slot) => ECHO_SLOTS[slot as keyof typeof ECHO_SLOTS] ?? null,
  },
}

const ECHO_PLANE = { kind: 'substitute_vault', custody: [ECHO_CUSTODY] } as const

test('(f) maskHopVaultEcho masks every substituted password / apiKey / email echo out of body and headers', () => {
  const hop = substituteHopVaultSecrets(
    ECHO_PLANE,
    {
      resolvedHref: `${ECHO_ORIGIN}/api/v1/session`,
      origin: ECHO_ORIGIN,
      resolvedHeaders: { 'x-api-key': 'kovo-secret-apiKey' },
      resolvedBody: '{"email":"kovo-secret-email","password":"kovo-secret-password"}',
      wireBodyCarrier: undefined,
    },
    requestFactors('draw', OWNER_SENDER),
  )
  assert.equal(hop.secrets.kind, 'substituted')
  for (const value of Object.values(ECHO_SLOTS))
    assert.ok(hop.body?.includes(value) || hop.headers['x-api-key'] === value)
  const echoed = JSON.stringify({ echo: ECHO_SLOTS, encoded: encodeURIComponent(ECHO_SLOTS.email) })
  const masked = maskHopVaultEcho(hop.secrets, {
    headers: {
      'x-echo-key': ECHO_SLOTS.apiKey,
      'x-echo-user': `${ECHO_SLOTS.email}; pw=${ECHO_SLOTS.password}`,
    },
    body: echoed,
    trailers: { 'x-echo-trailer': ECHO_SLOTS.password },
    binaryCustody: {
      bodyBase64: Buffer.from(`\xff${echoed}`, 'latin1').toString('base64'),
      truncated: false,
    },
  })
  const surface = JSON.stringify({
    ...masked,
    binary: Buffer.from(masked.binaryCustody?.bodyBase64 ?? '', 'base64').toString('latin1'),
  })
  for (const value of Object.values(ECHO_SLOTS)) {
    assert.ok(!surface.includes(value), `plaintext ${value} leaked: ${surface}`)
    assert.ok(!surface.includes(encodeURIComponent(value)), `encoded ${value} leaked: ${surface}`)
  }
  for (const slot of Object.keys(ECHO_SLOTS))
    assert.ok(masked.body.includes(`[redacted:kovo.secret:alice:${slot}]`), masked.body)
  assert.equal(masked.headers['x-echo-key'], '[redacted:kovo.secret:alice:apiKey]')
  // A hop that substituted nothing keeps its response byte-exact.
  const none = substituteHopVaultSecrets(
    ECHO_PLANE,
    {
      resolvedHref: `${ECHO_ORIGIN}/api/v1/session`,
      origin: ECHO_ORIGIN,
      resolvedHeaders: {},
      resolvedBody: '{}',
      wireBodyCarrier: undefined,
    },
    requestFactors('draw', OWNER_SENDER),
  )
  const plain = {
    headers: { a: ECHO_SLOTS.apiKey },
    body: echoed,
    trailers: undefined,
    binaryCustody: undefined,
  }
  assert.equal(maskHopVaultEcho(none.secrets, plain), plain)
})

test('(f) a login persona registers its apiKey and email vault slots as exact secret needles', () => {
  const persona: ResolvedPersona = {
    id: 'alice',
    handle: 'alice',
    roleLabel: 'member',
    originAllowlist: [ECHO_ORIGIN],
    authKind: 'login',
    headerName: null,
    loginConfig: {
      adapter: 'json',
      loginUrl: `${ECHO_ORIGIN}/api/v1/session`,
      email: ECHO_SLOTS.email,
      apiKey: ECHO_SLOTS.apiKey,
    } as ResolvedPersona['loginConfig'],
    secret: ECHO_SLOTS.password,
    canaryMarkers: [],
  }
  const builder = createSecretNeedleBuilder()
  builder.addPersona(persona, { refreshFromDisk: false })
  const values = new Set(builder.build().map(n => n.value))
  for (const value of Object.values(ECHO_SLOTS))
    assert.ok(values.has(value), `missing needle ${value}`)
})
