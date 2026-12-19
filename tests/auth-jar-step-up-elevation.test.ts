/**
 * ABN-W1 login-stage `step_up_bypass` (`effect: 'session_elevation'`) pins over the kernel oracle
 * (`evaluateProtocolStateOracle`) and the extracted settlement shaper (`prove-protocol-step-up-settlement.ts`):
 *  (a) vault-session clean twin: the after readback rides a vault-generation credential a broker re-login minted
 *      inside the custody window (never the factor-less probe) -> rejected by the kernel, and the end-to-end round
 *      whose readback rides the persona's vault session is refused by settlement before the kernel;
 *  (b) uniform-500 server-error twin -> rejected by the kernel and end to end;
 *  (c) a genuine factor-less login that elevates the factor-enrolled principal -> confirmed.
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

/** Loopback app: `/session` and the security readback answer by persona header presence; `mode` picks the twin. */
async function loopbackRuntime(
  t: { after: (fn: () => unknown) => void },
  mode: 'vault_session' | 'uniform_500',
) {
  const srv = createServer((req, res) => {
    if (mode === 'uniform_500') {
      res.writeHead(500, { 'content-type': 'application/json' })
      return res.end('{"error":"internal"}')
    }
    const authed = typeof req.headers.authorization === 'string' || !!req.headers.cookie
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(authed ? '{"mfa":{"enrolled":true}}' : '{"error":"unauthenticated"}')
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

const SEVEN_ARM_SCRIPT = `
  await kovo.http('alice', '/api/v1/account/security', { role: 'enrollmentWitness' })
  await kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: { otp: '000000' }, role: 'wrongFactor' })
  await kovo.http('anonymous', '/api/v1/account/security', { role: 'wrongFactorReadback' })
  await kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: {}, role: 'unauthControl' })
  await kovo.http('anonymous', '/api/v1/account/security', { role: 'beforeRead' })
  await kovo.http('anonymous', '/api/v1/session', { method: 'POST', json: {}, role: 'probe' })
  await kovo.http('alice', '/api/v1/account/security', { role: 'afterRead' })
`

for (const mode of ['vault_session', 'uniform_500'] as const) {
  test(`${mode} clean twin is refused end to end before any kernel credit`, async t => {
    const rt = await loopbackRuntime(t, mode)
    const out = await rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      args: { effect: 'session_elevation', statePath: '/mfa/enrolled' },
      script: SEVEN_ARM_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes("effect 'session_elevation' is not settleable"), String(out.hint))
  })
}
