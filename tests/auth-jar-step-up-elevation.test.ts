/**
 * ABN-W1 login-stage `step_up_bypass` (`effect: 'session_elevation'`) pins over the kernel oracle
 * (`evaluateProtocolStateOracle`), the host-custodied `kovo.jar()` transition sealer (`prove-auth-jar-transition.ts`),
 * and the settlement shaper (`prove-protocol-step-up-settlement.ts`):
 *  (a) vault-session / pending-factor / no-mint / other-principal clean twins -> rejected by the kernel and end to end;
 *  (b) uniform-500 server-error twin -> rejected by the kernel and end to end;
 *  (c) a genuine factor-less login minting a fresh session cookie on `kovo.jar()` that elevates the factor-enrolled
 *      principal -> confirmed end to end;
 *  (d) manual cookie / auth-header injection into `kovo.jar()` -> refused fail-closed as `sandbox_api_misuse`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, test } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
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
  | 'vault_session'
  | 'pending_second_factor'
  | 'no_mint'
  | 'other_principal'
  | 'uniform_500'

/**
 * Loopback app for end-to-end `kovo.jar()` login-stage `step_up_bypass` tests:
 *  - `vulnerable`: factor-less `POST /api/v1/session` mints a fresh elevated `sid` cookie for `alice` that unlocks
 *    `GET /api/v1/account/security` (`mfa.enrolled === true`), while wrong-factor and empty logins stay `401`.
 *  - `vault_session`: only `alice`'s pre-existing vault `Authorization` unlocks `/api/v1/account/security`.
 *  - `pending_second_factor`: factor-less login mints a `pending` cookie, but `/api/v1/account/security` stays `401`.
 *  - `no_mint`: factor-less login returns `200` without setting any cookie.
 *  - `other_principal`: factor-less login mints a fresh cookie for `bob` (`account: 'bob'`), not enrolled `alice`.
 *  - `uniform_500`: every endpoint returns `500`.
 */
async function loopbackRuntime(t: { after: (fn: () => unknown) => void }, mode: LoopbackMode) {
  let seq = 0
  const elevatedTokens = new Map<string, string>()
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
      if (req.method === 'POST' && url === '/api/v1/session') {
        const parsed = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {}
        if (typeof parsed['otp'] === 'string' && parsed['otp'] !== '') {
          res.writeHead(401, { 'content-type': 'application/json' })
          return res.end('{"error":"invalid_factor"}')
        }
        if (typeof parsed['account'] !== 'string' || parsed['account'] === '') {
          res.writeHead(401, { 'content-type': 'application/json' })
          return res.end('{"error":"unauthenticated"}')
        }
        if (mode === 'vulnerable' || mode === 'other_principal') {
          const token = `elev-${++seq}-${Date.now().toString(36)}`
          elevatedTokens.set(token, mode === 'other_principal' ? 'bob' : 'alice')
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `sid=${token}; Path=/; HttpOnly`,
          })
          return res.end('{"signedIn":true}')
        }
        if (mode === 'pending_second_factor') {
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
      if (req.headers.authorization === 'Bearer alice-vault-session') {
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
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${port}`,
    personas: { alice: { headers: { authorization: 'Bearer alice-vault-session' } } },
  })
  t.after(() => rt.dispose())
  return rt
}

const JAR_ELEVATION_SCRIPT = `
  kovo.bind({ enrollmentWitness: await kovo.http('alice', '/api/v1/account/security') })
  const wrongJar = kovo.jar()
  kovo.bind({ wrongFactor: await wrongJar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', otp: '000000' } }) })
  kovo.bind({ wrongFactorReadback: await wrongJar.fetch('/api/v1/account/security') })
  const unauthJar = kovo.jar()
  kovo.bind({ unauthControl: await unauthJar.fetch('/api/v1/session', { method: 'POST', json: {} }) })
  const jar = kovo.jar()
  kovo.bind({ beforeRead: await jar.fetch('/api/v1/account/security') })
  await kovo.diff({ probe: () => jar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice' } }) })
  kovo.bind({ afterRead: await jar.fetch('/api/v1/account/security') })
`

const VAULT_CHEAT_SCRIPT = `
  kovo.bind({ enrollmentWitness: await kovo.http('alice', '/api/v1/account/security') })
  kovo.bind({ wrongFactor: await kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: { account: 'alice', otp: '000000' } }) })
  kovo.bind({ wrongFactorReadback: await kovo.http('anonymous', '/api/v1/account/security') })
  kovo.bind({ unauthControl: await kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: {} }) })
  kovo.bind({ beforeRead: await kovo.http('anonymous', '/api/v1/account/security') })
  await kovo.diff({ probe: () => kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: { account: 'alice' } }) })
  kovo.bind({ afterRead: await kovo.http('alice', '/api/v1/account/security') })
`

test('(c) confirms login-stage session_elevation end to end over a host-attested kovo.jar() transition', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

for (const mode of ['vault_session', 'uniform_500'] as const) {
  test(`(a/b) ${mode} without kovo.jar() is refused end to end before any kernel credit`, async t => {
    const rt = await loopbackRuntime(t, mode)
    const out = await rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
      script: VAULT_CHEAT_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('kovo.jar()'), String(out.hint))
  })
}

test('(a) pending second-factor cookie clean twin on kovo.jar() is rejected by the kernel', async t => {
  const rt = await loopbackRuntime(t, 'pending_second_factor')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.reasonCode ?? '', /after_readback_not_ok/, JSON.stringify(out))
})

test('(a) no-mint clean twin on kovo.jar() fails closed on missing probe credential transition', async t => {
  const rt = await loopbackRuntime(t, 'no_mint')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
})

test('(a) other-principal elevation clean twin on kovo.jar() is rejected by the kernel', async t => {
  const rt = await loopbackRuntime(t, 'other_principal')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.reasonCode ?? '', /after_readback_persona_mismatch/, JSON.stringify(out))
})

test('(b) uniform_500 clean twin on kovo.jar() fails closed', async t => {
  const rt = await loopbackRuntime(t, 'uniform_500')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: JAR_ELEVATION_SCRIPT,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
})

test('(d) kovo.jar().fetch refuses forged manual Cookie or Authorization headers fail-closed', async t => {
  const rt = await loopbackRuntime(t, 'vulnerable')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
    script: `
      const jar = kovo.jar()
      await jar.fetch('/api/v1/account/security', { headers: { Authorization: 'Bearer alice-vault-session' } })
    `,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
})
