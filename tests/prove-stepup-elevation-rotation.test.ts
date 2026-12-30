/**
 * `step_up_bypass` settlement routes every kernel effect through one exhaustive switch. Login-stage effects
 * (`session_elevation`, `credential_rotation`) fail closed with a named custody gap before the kernel when a round lacks
 * their login arms (`prove-credential-rotation-loopback.test.ts` settles complete rotation rounds). An unknown effect names
 * the full set.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

async function loopbackRuntime(t: { after: (fn: () => unknown) => void }) {
  // Clean twin: every login is denied and every readback is unauthenticated.
  const srv = createServer((_req, res) => {
    res.writeHead(401, { 'content-type': 'application/json' })
    res.end('{"active":false}')
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const port = (srv.address() as AddressInfo).port
  const rt = await createSeamScanRuntime({ target: `http://127.0.0.1:${port}` })
  t.after(() => rt.dispose())
  return rt
}

test('credential_rotation fails closed with the login-twin custody gap (no arms needed)', async t => {
  const rt = await loopbackRuntime(t)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'credential_rotation', statePath: '/active' },
    script: `
      await kovo.control('unauthControl', () => kovo.user('anonymous').fetch('/login', { method: 'POST', json: {} }))
      await kovo.probe(() => kovo.user('anonymous').fetch('/account/password', { method: 'POST', json: {} }))
    `,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  assert.ok(
    out.hint?.includes("effect 'credential_rotation' is not settleable"),
    JSON.stringify(out),
  )
})

test('session_elevation fails closed up front even without the five step-up arms', async t => {
  const rt = await loopbackRuntime(t)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/active' },
    script: `
      await kovo.probe(() => kovo.user('anonymous').fetch('/login', { method: 'POST', json: {} }))
      await kovo.control('afterRead', () => kovo.user('anonymous').fetch('/profile'))
    `,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  assert.ok(out.hint?.includes("effect 'session_elevation' is not settleable"), JSON.stringify(out))
})

test('an unknown step-up effect is a malformed param naming every kernel effect', async t => {
  const rt = await loopbackRuntime(t)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'password_reset', statePath: '/active' },
    script: `await kovo.probe(() => kovo.user('anonymous').fetch('/login', { method: 'POST', json: {} }))`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'protocol_state_param_malformed', JSON.stringify(out))
  for (const effect of ['factor_removal', 'session_elevation', 'credential_rotation'])
    assert.ok(out.hint?.includes(effect), JSON.stringify(out))
})
