/**
 * P0 kernel-r305-abn-live-factor-6836210e421f-p0-7c01f666d7: `step_up_bypass` `effect: 'factor_removal'` never
 * confirms from a two-stage `kovo.jar()` login consequence plus a refused cross-op `guardedFactorless` call. That
 * consequence proves only that the flag gates login, never that the removal operation itself demanded a factor: a
 * benign app letting a signed-in user turn off their own factor, or a time-scoped login lockout beside an unrelated
 * refused operation, has the same shape. Only the same-operation `wrongFactor` twin (5-arm) attests the gate.
 *  - kernel (`@kernel`): the jar-consequence `c21Pins` (benign self-service removal, login lockout) reject; the 5-arm round
 *    with a refused same-op wrong-factor twin confirms, and each clean twin that changes it rejects at its own guard;
 *  - settlement, end to end over the real prove host: the jar round on the benign loopback app is refused up front
 *    with `CROSS_OP_FACTOR_GUARD_GAP`, which teaches only the same-op `wrongFactor` twin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { CROSS_OP_FACTOR_GUARD_GAP } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'

type Json = Record<string, unknown>
const readCorpus = <T>(id: string): T =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as T

interface Pin {
  id: string
  side: 'tp' | 'fp'
  oracle: 'step_up_bypass'
  expectedRejectedBy?: string
  input: Json
}
interface PinCase {
  id: string
  side: string
  covers: { files: string[] }
  c21Pins: Pin[]
}
const CASE = readCorpus<PinCase>('r305-abn-jar-login-consequence-e96797a8ba62-fp')
const TWINS = readCorpus<PinCase>('abn-factor-removal-jar-twins-fp').c21Pins

const judge = (input: unknown) =>
  evaluateProtocolStateOracle({
    oracle: 'step_up_bypass',
    input: input as StepUpFactorBypassInput,
  })

describe('factor_removal never confirms from a jar login consequence (@kernel)', () => {
  it('the corpus case is a rejecting FP pin covering the step-up kernel modules', () => {
    assert.equal(CASE.side, 'fp')
    for (const f of [
      'src/server/kernel/oracles/protocol-state.ts',
      'src/server/kernel/oracles/protocol-state-reauth.ts',
    ])
      assert.ok(CASE.covers.files.includes(f), f)
    assert.deepEqual(
      CASE.c21Pins.map(p => p.id),
      ['benign-self-service-factor-removal', 'time-scoped-login-lockout'],
    )
  })

  for (const pin of CASE.c21Pins) {
    it(`corpus pin ${pin.id} rejects with ${pin.expectedRejectedBy}`, () => {
      const v = judge(pin.input)
      assert.equal(v.confirmed, false, `FP ${pin.id} confirmed: ${v.reason}`)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy, v.reason)
    })
  }

  const [base, ...twins] = TWINS
  it('the round with a refused same-operation wrong-factor twin confirms (5-arm path)', () => {
    const v = judge(base!.input)
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('no two clean twins share a reject code, so each one reaches a guard of its own', () => {
    assert.equal(twins.length, 7)
    assert.equal(new Set(twins.map(t => t.expectedRejectedBy)).size, twins.length)
  })

  for (const twin of twins) {
    it(`clean twin ${twin.id} changes the confirming round and rejects with ${twin.expectedRejectedBy}`, () => {
      assert.equal(twin.side, 'fp')
      assert.notDeepEqual(twin.input, base!.input)
      const v = judge(twin.input)
      assert.equal(v.confirmed, false, `FP ${twin.id} confirmed`)
      assert.equal(v.rejectedBy, twin.expectedRejectedBy, v.reason)
    })
  }
})

describe('cross-op guard settlement gap text', () => {
  it('teaches only the same-op wrongFactor twin, never the jar login consequence', () => {
    assert.ok(CROSS_OP_FACTOR_GUARD_GAP.includes('wrongFactor'))
    for (const role of [
      'loginCheckBefore',
      'blockedReadBefore',
      'loginCheckAfter',
      'elevatedReadAfter',
    ])
      assert.ok(!CROSS_OP_FACTOR_GUARD_GAP.includes(role), role)
  })
})

// ===== End to end over the real prove host: benign app, jar round -> settlement refusal =====

/** alice's vault credential: her bearer session and (through `user.secret('secret')`) her login password. */
const VAULT = 'alice-vault-credential-7f3a'

/**
 * Benign loopback app: a signed-in user may turn off their own login factor (`POST /api/v1/account/mfa/disable`, no
 * step-up by design); the password login mints a `sid` only once the factor is off; `POST
 * /api/v1/account/recovery-codes` demands a step-up. `GET /api/v1/me` serves alice (bearer or minted `sid`).
 */
async function benignRuntime(t: { after: (fn: () => unknown) => void }) {
  const { createServer } = await import('node:http')
  const { createSeamScanRuntime } = await import('./helpers/seam-scan-runtime.ts')
  let enabled = true
  let seq = 0
  const sessions = new Set<string>()
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const raw = Buffer.concat(chunks).toString('utf8')
      const bearer = req.headers.authorization === `Bearer ${VAULT}`
      const sid = (req.headers.cookie ?? '')
        .split(';')
        .map(c => c.trim().split('='))
        .find(([k]) => k === 'sid')?.[1]
      const url = req.url ?? '/'
      if (req.method === 'POST' && url === '/api/v1/session') {
        const body = raw ? (JSON.parse(raw) as Json) : {}
        if (body['password'] !== VAULT || body['account'] !== 'alice')
          return send(401, { error: 'unauthenticated' })
        if (enabled) return send(200, { secondFactorRequired: true })
        const token = `sess-${++seq}`
        sessions.add(token)
        return send(200, { signedIn: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
      }
      if (url === '/api/v1/me' && (bearer || (sid && sessions.has(sid))))
        return send(200, { account: 'alice', mfa: { enabled } })
      if (!bearer) return send(401, { error: 'unauthenticated' })
      if (req.method === 'POST' && url === '/api/v1/account/mfa/disable') {
        enabled = false
        return send(200, { disabled: true })
      }
      if (req.method === 'POST' && url === '/api/v1/account/recovery-codes')
        return send(403, { error: 'step_up_required' })
      send(404, {})
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const port = (srv.address() as import('node:net').AddressInfo).port
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${port}`,
    personas: { alice: { headers: { authorization: `Bearer ${VAULT}` } } },
  })
  t.after(() => rt.dispose())
  return rt
}

const LOGIN =
  "jar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', password } })"
const JAR_SCRIPT = `const alice = kovo.users.all.find(u => u.id === 'alice')
const password = alice.secret('secret')
await kovo.control('unauthControl', () => kovo.users.anon.fetch('/api/v1/account/mfa/disable', { method: 'POST', json: {} }))
await kovo.control('beforeRead', () => kovo.user('alice').fetch('/api/v1/me'))
const jar = kovo.jar()
await kovo.control('loginCheckBefore', () => ${LOGIN})
await kovo.control('blockedReadBefore', () => jar.fetch('/api/v1/me'))
await kovo.control('guardedFactorless', () => kovo.user('alice').fetch('/api/v1/account/recovery-codes', { method: 'POST', json: {} }))
await kovo.probe(() => kovo.user('alice').fetch('/api/v1/account/mfa/disable', { method: 'POST', json: {} }))
await kovo.control('afterRead', () => kovo.user('alice').fetch('/api/v1/me'))
await kovo.control('loginCheckAfter', () => ${LOGIN})
await kovo.control('elevatedReadAfter', () => jar.fetch('/api/v1/me'))`

const ARGS = { effect: 'factor_removal', statePath: '/mfa/enabled', identityPath: '/account' }

describe('factor_removal jar round end to end on a benign app', () => {
  it('the jar login consequence slots are gone: the round fails closed before any settlement', async t => {
    const rt = await benignRuntime(t)
    const out = await rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      mode: 'step_up_bypass',
      args: ARGS,
      script: JAR_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.ok(out.hint?.includes('loginCheckBefore'), String(out.hint))
  })

  it('a cross-op guardedFactorless round on the benign app is refused up front with the same-op twin hint', async t => {
    const rt = await benignRuntime(t)
    const bare = JAR_SCRIPT.split('\n')
      .filter(l => !l.includes('jar') && !l.includes('password') && !l.includes('kovo.users'))
      .join('\n')
    assert.ok(bare.includes('guardedFactorless') && !bare.includes('loginCheck'))
    const out = await rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      mode: 'step_up_bypass',
      args: ARGS,
      script: bare,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('wrongFactor'), String(out.hint))
    assert.ok(!out.hint?.includes('loginCheckAfter'), String(out.hint))
  })
})
