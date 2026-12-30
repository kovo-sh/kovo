/**
 * P0 kernel-r305-abn-live-factor-6836210e421f-p0-7c01f666d7: `step_up_bypass` `effect: 'factor_removal'` never
 * confirms from a two-stage `kovo.jar()` login consequence plus a refused cross-op `guardedFactorless` call. That
 * consequence proves only that the flag gates login, never that the removal operation itself demanded a factor: a
 * benign app letting a signed-in user turn off their own factor, or a time-scoped login lockout beside an unrelated
 * refused operation, has the same shape. Only the same-operation `wrongFactor` twin (5-arm) attests the gate.
 *  - kernel (`@kernel`): the corpus `c21Pins` (benign self-service removal, login lockout) and the formerly confirming
 *    `factorRemovalJarPins` input with every clean twin reject; the same chain with a same-op wrong-factor twin confirms;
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
  side: 'fp'
  oracle: 'step_up_bypass'
  expectedRejectedBy: string
  input: Json
}
const CASE = readCorpus<{ id: string; side: string; covers: { files: string[] }; c21Pins: Pin[] }>(
  'r305-abn-jar-login-consequence-e96797a8ba62-fp',
)

const ARM_KEYS = [
  'unauthControl',
  'beforeStateReadback',
  'loginCheckBefore',
  'blockedReadBefore',
  'guardedFactorless',
  'factorlessProbe',
  'afterStateReadback',
  'loginCheckAfter',
  'elevatedReadAfter',
] as const
type ArmKey = (typeof ARM_KEYS)[number]
type Arm = Json & { seq: number }
interface Control {
  id: string
  patch: Partial<Record<ArmKey, Json | null>>
  extraTranscript?: Arm[]
  expected: { confirmed: false; rejectedBy: string }
}
const LEGACY = readCorpus<{
  factorRemovalJarPins: {
    confirming: Record<ArmKey, Arm> & { statePath: string[]; identityPath: string[] }
    clean_twin_negative_control: Control[]
  }
}>('abn-factor-removal-jar-twins-fp').factorRemovalJarPins

/** The jar-consequence kernel input the removed path used to confirm (no same-op `wrongFactor`). */
function legacyJarInput(patch: Control['patch'] = {}, extra: readonly Arm[] = []): unknown {
  const base = LEGACY.confirming
  const arms = Object.fromEntries(
    ARM_KEYS.map(k => [k, patch[k] === null ? null : { ...base[k], ...patch[k] }]),
  ) as Record<ArmKey, Arm | null>
  const transcript = [...ARM_KEYS.flatMap(k => arms[k] ?? []), ...extra].sort(
    (a, b) => a.seq - b.seq,
  )
  return {
    effect: 'factor_removal',
    statePath: base.statePath,
    wrongFactorControl: null,
    unauthControl: arms.unauthControl,
    beforeStateReadback: arms.beforeStateReadback,
    guardedFactorless: arms.guardedFactorless,
    factorlessProbe: arms.factorlessProbe,
    afterStateReadback: arms.afterStateReadback,
    jarConsequence: {
      identityPath: base.identityPath,
      loginCheckBefore: arms.loginCheckBefore,
      blockedReadBefore: arms.blockedReadBefore,
      loginCheckAfter: arms.loginCheckAfter,
      elevatedReadAfter: arms.elevatedReadAfter,
    },
    transcript,
  }
}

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

  it('the formerly confirming jar input and every legacy clean twin reject', () => {
    assert.equal(judge(legacyJarInput()).confirmed, false)
    for (const c of LEGACY.clean_twin_negative_control) {
      const v = judge(legacyJarInput(c.patch, c.extraTranscript ?? []))
      assert.equal(v.confirmed, false, `FP ${c.id} confirmed`)
      assert.equal(v.rejectedBy, c.expected.rejectedBy, `${c.id}: ${v.reason}`)
    }
  })

  it('the same chain with a refused same-operation wrong-factor twin still confirms (5-arm path)', () => {
    // c60-cd586bcd7f / c60-8c7ee98750: the 5-arm path reads each arm's observed header plane and the unauth
    // control's re-sent probe body; the legacy jar fixture recorded neither, so the confirming chain carries both.
    const withPlane = <T extends object>(a: T) => ({ ...a, requestHeaders: {} })
    const legacy = LEGACY.confirming
    const base = {
      ...legacy,
      factorlessProbe: withPlane(legacy.factorlessProbe),
      unauthControl: { ...withPlane(legacy.unauthControl), requestJson: {} },
      beforeStateReadback: withPlane(legacy.beforeStateReadback),
      afterStateReadback: withPlane(legacy.afterStateReadback),
    }
    const wrongFactorControl = {
      ...base.factorlessProbe,
      exchangeId: 'wrong-factor',
      seq: 5,
      status: 403,
      requestJson: { code: '000000' },
      attestedFactorFields: ['/code'],
      responseJson: { error: 'invalid_step_up_code' },
      stepUpFactor: 'invalid',
    }
    const unauthControl = { ...base.unauthControl, seq: 8 }
    const arms = [
      wrongFactorControl,
      unauthControl,
      base.beforeStateReadback,
      base.factorlessProbe,
      base.afterStateReadback,
    ]
    const v = judge({
      effect: 'factor_removal',
      statePath: base.statePath,
      wrongFactorControl,
      unauthControl,
      beforeStateReadback: base.beforeStateReadback,
      factorlessProbe: base.factorlessProbe,
      afterStateReadback: base.afterStateReadback,
      transcript: arms,
    })
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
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
      oracle: 'protocol_state',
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
      oracle: 'protocol_state',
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
