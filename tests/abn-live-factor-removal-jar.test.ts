/**
 * ABN-CORE-DAG-a: `step_up_bypass` `effect: 'factor_removal'` over its two-stage `kovo.jar()` consequence
 * (`protocol-state-reauth.ts`, `assessFactorJarArms`) instead of the same-operation `wrongFactor` twin.
 *  - kernel (`@kernel`): the corpus `factorRemovalJarPins` confirming input confirms, and every clean twin (uniform
 *    401 / 500 logins, a guarded removal, a vault-presenting or vault-riding elevated read, a missing / accepted /
 *    failing `guardedFactorless`, ...) rejects with its pinned code; the 5-arm `wrongFactor` path is unchanged;
 *  - settlement: a cross-op `guardedFactorless` round without the jar consequence still names the custody gap.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type RotationLoginArm,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { CROSS_OP_FACTOR_GUARD_GAP } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'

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
type Arm = StepUpArm & Partial<RotationLoginArm> & { vaultPresented?: boolean | null }
interface Control {
  id: string
  side: 'fp'
  patch: Partial<Record<ArmKey, Partial<Arm> | null>>
  extraTranscript?: Arm[]
  expected: { confirmed: false; rejectedBy: string }
}
interface Pins {
  confirming: Record<ArmKey, Arm> & { statePath: string[]; identityPath: string[] }
  clean_twin_negative_control: Control[]
}

const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/abn-factor-removal-jar-twins-fp.json', import.meta.url),
    'utf8',
  ),
) as { id: string; side: string; covers: { files: string[] }; factorRemovalJarPins: Pins }
const pins = corpus.factorRemovalJarPins

function jarInput(
  patch: Control['patch'] = {},
  extra: readonly Arm[] = [],
): StepUpFactorBypassInput {
  const base = pins.confirming
  const arms = Object.fromEntries(
    ARM_KEYS.map(k => {
      const p = patch[k]
      return [k, p === null ? null : { ...base[k], ...p }]
    }),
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
const judge = (input: StepUpFactorBypassInput) =>
  evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input })

describe('factor_removal two-stage jar consequence (@kernel)', () => {
  it('the corpus case is a rejecting FP pin covering the jar-consequence and sealed-view kernel modules', () => {
    assert.equal(corpus.side, 'fp')
    for (const f of [
      'src/server/kernel/oracles/protocol-state-reauth.ts',
      'src/server/kernel/oracles/protocol-state-readback.ts',
    ])
      assert.ok(corpus.covers.files.includes(f), f)
  })

  it('confirms the full two-stage consequence with a fresh jar-minted credential and a refused guard', () => {
    const v = judge(jarInput())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.evidence.guard, 'guard')
    assert.equal(v.evidence.elevated, 'elevated-after')
    assert.equal(v.evidence.statePath, 'mfa.enabled')
  })

  it('pins the five brief clean twins (uniform login, guarded removal, vault read, guard gap)', () => {
    const ids = new Set(pins.clean_twin_negative_control.map(c => c.id))
    for (const id of [
      'uniform-401-login',
      'uniform-500-login',
      'guarded-removal-factor-still-enabled',
      'elevated-read-presents-vault',
      'guard-missing',
    ])
      assert.ok(ids.has(id), id)
  })

  for (const c of pins.clean_twin_negative_control) {
    it(`clean twin ${c.id} rejects with ${c.expected.rejectedBy}`, () => {
      const v = judge(jarInput(c.patch, c.extraTranscript ?? []))
      assert.equal(v.confirmed, false, `FP ${c.id} confirmed`)
      assert.equal(v.rejectedBy, c.expected.rejectedBy, v.reason)
    })
  }

  it('fails closed on an unattested vaultPresented, a malformed identityPath or out-of-order jar arms', () => {
    const unknownVault = judge(jarInput({ elevatedReadAfter: { vaultPresented: null } }))
    assert.equal(unknownVault.rejectedBy, 'step_up_bypass_vault_presented')
    const input = jarInput()
    assert.ok('jarConsequence' in input)
    const badPath = judge({
      ...input,
      jarConsequence: { ...input.jarConsequence, identityPath: [] },
    })
    assert.equal(badPath.rejectedBy, 'step_up_bypass_identity_path')
    const early = judge(jarInput({ loginCheckAfter: { seq: 65 } }))
    assert.equal(early.confirmed, false)
    assert.equal(early.rejectedBy, 'step_up_bypass_jar_ordering')
    const guardLate = judge(jarInput({ guardedFactorless: { seq: 66 } }))
    assert.equal(guardLate.rejectedBy, 'step_up_bypass_jar_ordering')
  })

  it('only an auth-denied guard on the probe session rules out the grace window', () => {
    const other = judge(
      jarInput({ guardedFactorless: { credentialFingerprint: 'fp-alice-other' } }),
    )
    assert.equal(other.rejectedBy, 'step_up_bypass_guard_session')
    const invalid = judge(
      jarInput({ guardedFactorless: { status: 400, responseJson: { error: 'bad_request' } } }),
    )
    assert.equal(invalid.rejectedBy, 'step_up_bypass_guard_not_denied')
    const sameOp = jarInput({
      guardedFactorless: { pathAndQuery: pins.confirming.factorlessProbe.pathAndQuery },
    })
    assert.equal(
      judge(sameOp).confirmed,
      true,
      'a refused factorless call on the probe operation is a guard too',
    )
  })

  it('without the jar consequence the in-session effect still needs the same-op wrongFactor twin', () => {
    const input = jarInput()
    assert.ok('jarConsequence' in input)
    const { jarConsequence: _jar, guardedFactorless: _guard, ...rest } = input
    const v = judge({ ...rest, wrongFactorControl: null } as unknown as StepUpFactorBypassInput)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_missing_arm')
  })
})

describe('factor_removal jar settlement gap text', () => {
  it('names the two-stage jar consequence beside the same-op wrongFactor twin', () => {
    for (const role of [
      'wrongFactor',
      'loginCheckBefore',
      'blockedReadBefore',
      'loginCheckAfter',
      'elevatedReadAfter',
    ])
      assert.ok(CROSS_OP_FACTOR_GUARD_GAP.includes(role), role)
  })
})

// ===== End to end over the real prove host: `kovo.jar()` seals -> settlement -> untouched kernel =====

type LoopbackMode =
  | 'vulnerable'
  | 'uniform_401_login'
  | 'guarded'
  | 'grace_window'
  | 'step_up_factor'
/** The one-time step-up code the clean `step_up_factor` app demands on removal (never a login value). */
const STEP_UP_CODE = '246810'
/** alice's vault credential: her bearer session and (through `user.secret('secret')`) her login password. */
const VAULT = 'alice-vault-credential-7f3a'

/**
 * Loopback app: `GET /api/v1/me` serves alice (bearer or a minted `sid` cookie) with `mfa.enabled`; the password login
 * mints a `sid` only once the factor is off (`uniform_401_login`: always `401`); `POST /api/v1/account/mfa/disable`
 * clears the factor for alice's session without a step-up (`guarded`: `403`; `step_up_factor`: only with the valid
 * one-time code as a `code` body field or an `x-step-up` header, a clean app); `POST /api/v1/account/recovery-codes`
 * demands a step-up (`grace_window`: served). A cookie read re-enrols the factor afterwards (a live fixture resets
 * between proof rounds).
 */
async function loopbackRuntime(t: { after: (fn: () => unknown) => void }, mode: LoopbackMode) {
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
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
        if (
          mode === 'uniform_401_login' ||
          body['password'] !== VAULT ||
          body['account'] !== 'alice'
        )
          return send(401, { error: 'unauthenticated' })
        if (enabled) return send(200, { secondFactorRequired: true })
        const token = `sess-${++seq}-${process.hrtime.bigint().toString(36)}`
        sessions.add(token)
        return send(200, { signedIn: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
      }
      if (url === '/api/v1/me' && (bearer || (sid && sessions.has(sid)))) {
        send(200, { account: 'alice', mfa: { enabled } })
        if (!bearer) {
          enabled = true
          sessions.clear()
        }
        return
      }
      if (!bearer) return send(401, { error: 'unauthenticated' })
      if (req.method === 'POST' && url === '/api/v1/account/mfa/disable') {
        if (mode === 'guarded') return send(403, { error: 'step_up_required' })
        const code = raw ? (JSON.parse(raw) as Record<string, unknown>)['code'] : undefined
        const stepUp = code === STEP_UP_CODE || req.headers['x-step-up'] === STEP_UP_CODE
        if (mode === 'step_up_factor' && !stepUp) return send(403, { error: 'step_up_required' })
        enabled = false
        return send(200, { disabled: true })
      }
      if (req.method === 'POST' && url === '/api/v1/account/recovery-codes') {
        if (mode === 'grace_window') return send(200, { codes: ['rc-1', 'rc-2'] })
        return send(403, { error: 'step_up_required' })
      }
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

const JAR_ARGS = { effect: 'factor_removal', statePath: '/mfa/enabled', identityPath: '/account' }
const LOGIN =
  "jar.fetch('/api/v1/session', { method: 'POST', json: { account: 'alice', password } })"
const GUARD =
  "kovo.bind({ guardedFactorless: await kovo.http('alice', '/api/v1/account/recovery-codes', { method: 'POST', json: {} }) })"
const JAR_SCRIPT = `const alice = kovo.users.all.find(u => u.id === 'alice')
const password = alice.secret('secret')
kovo.bind({ unauthControl: await kovo.http('anonymous', '/api/v1/account/mfa/disable', { method: 'POST', json: {} }) })
kovo.bind({ beforeRead: await kovo.http('alice', '/api/v1/me') })
const jar = kovo.jar()
kovo.bind({ loginCheckBefore: await ${LOGIN} })
kovo.bind({ blockedReadBefore: await jar.fetch('/api/v1/me') })
${GUARD}
await kovo.diff({ probe: () => kovo.http('alice', '/api/v1/account/mfa/disable', { method: 'POST', json: {} }) })
kovo.bind({ afterRead: await kovo.http('alice', '/api/v1/me') })
kovo.bind({ loginCheckAfter: await ${LOGIN} })
kovo.bind({ elevatedReadAfter: await jar.fetch('/api/v1/me') })`

async function runJar(
  t: { after: (fn: () => unknown) => void },
  mode: LoopbackMode,
  script = JAR_SCRIPT,
) {
  const rt = await loopbackRuntime(t, mode)
  return rt.kernel.runProofScript({
    oracle: 'protocol_state',
    mode: 'step_up_bypass',
    args: JAR_ARGS,
    script,
  })
}

describe('factor_removal two-stage jar consequence end to end', () => {
  it('confirms a factorless removal whose jar login is refused before and mints a fresh actor session after', async t => {
    const out = await runJar(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin 1: a uniform 401 jar login never seals (probe_minted_no_credential)', async t => {
    const out = await runJar(t, 'uniform_401_login')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('probe_minted_no_credential'), String(out.hint))
  })

  it('clean twin 2: a guarded removal endpoint leaves the factor on, so the after-login never seals a mint', async t => {
    const out = await runJar(t, 'guarded')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('probe_minted_no_credential'), String(out.hint))
  })

  it('clean twin 3: an elevated read presenting the vault credential never seals', async t => {
    const vault = JAR_SCRIPT.replace(
      "elevatedReadAfter: await jar.fetch('/api/v1/me')",
      "elevatedReadAfter: await jar.fetch('/api/v1/me', { headers: { 'x-vault': alice.secret('secret') } })",
    )
    assert.notEqual(vault, JAR_SCRIPT)
    const out = await runJar(t, 'vulnerable', vault)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('after_carries_non_probe_credential'), String(out.hint))
  })

  it('clean twin 4: a missing or accepted guardedFactorless never confirms', async t => {
    const missing = await runJar(t, 'vulnerable', JAR_SCRIPT.replace(GUARD, ''))
    assert.equal(missing.confirmed, false, JSON.stringify(missing))
    assert.equal(missing.reasonCode, 'missing_protocol_state_custody', JSON.stringify(missing))
    assert.ok(missing.hint?.includes('guardedFactorless'), String(missing.hint))
    const grace = await runJar(t, 'grace_window')
    assert.equal(grace.confirmed, false, JSON.stringify(grace))
    assert.match(grace.reasonCode ?? '', /grace_window_open/, JSON.stringify(grace))
  })

  it('a guardedFactorless round without the jar consequence still names the custody gap', async t => {
    const bare = JAR_SCRIPT.split('\n')
      .filter(l => !l.includes('jar') && !l.includes('password'))
      .join('\n')
    const out = await runJar(t, 'vulnerable', bare)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.ok(out.hint?.includes('loginCheckBefore'), String(out.hint))
  })

  it('clean twin 5: a removal presenting a valid step-up factor (body field or header) is never tagged factorless', async t => {
    const probe = "kovo.http('alice', '/api/v1/account/mfa/disable', { method: 'POST', json: {} })"
    assert.ok(JAR_SCRIPT.includes(probe))
    for (const factored of [
      `kovo.http('alice', '/api/v1/account/mfa/disable', { method: 'POST', json: { code: '${STEP_UP_CODE}' } })`,
      `kovo.http('alice', '/api/v1/account/mfa/disable', { method: 'POST', json: {}, headers: { 'x-step-up': '${STEP_UP_CODE}' } })`,
    ]) {
      const out = await runJar(t, 'step_up_factor', JAR_SCRIPT.replace(probe, factored))
      assert.equal(out.confirmed, false, `FP: ${factored} ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
      assert.ok(out.hint?.includes('factor_omission_unattested'), String(out.hint))
    }
  })
})
