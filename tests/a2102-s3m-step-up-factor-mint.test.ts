/**
 * Rung-1 (<5s, $0) pins of the host code contrast (S3-M): a login-stage `step_up_bypass` whose target names no factor
 * carrier in its refusal. The real host sends its own wrong and valid TOTP codes (`kovo.mint('stepUpFactor')`) through
 * `kovo.jar()` to a loopback app that verifies them, and the untouched kernel judges the round.
 *  - TP twin: a form or JSON login that skips the second factor when the field is absent confirms;
 *  - clean twins: a login that requires the factor, and a `teamId` selector (refusing with 401 or with `200`), do not;
 *  - a valid code sent before the probe, registered as a team id, or used in a signed-in session proves nothing.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test, type TestContext } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { totpCodeAt } from './helpers/totp-code.ts'

const SEED = 'JBSWY3DPEHPK3PXP'
const STEP_MS = 30_000
const SESSION = 'alice-session-5b1f09c2'
const CONTRAST = 'coding_prove.step_up.host_code_contrast_attested'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/**
 *  - `skips_factor`: a sent `otp` is verified, an absent one is ignored (the defect);
 *  - `requires_factor`: the hardened twin;
 *  - `team_selector`: `teamId` picks a registered team, an absent one the default team; no factor is involved;
 *  - `team_selector_200`: the same, but every login refusal is a `200`.
 */
type Mode = 'skips_factor' | 'requires_factor' | 'team_selector' | 'team_selector_200'

async function loginApp(t: TestContext, mode: Mode) {
  t.mock.timers.enable({ apis: ['Date'], now: Math.floor(Date.now() / STEP_MS) * STEP_MS })
  const sessions = new Set<string>()
  const teams = new Set<string>()
  let mfa = true
  const isValid = (code: string) =>
    [-STEP_MS, 0, STEP_MS].some(d => totpCodeAt(SEED, Date.now() + d) === code)
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const isJson = String(req.headers['content-type']).includes('json')
      const body = (
        isJson ? JSON.parse(raw || '{}') : Object.fromEntries(new URLSearchParams(raw))
      ) as Record<string, string | undefined>
      const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      const signedIn = req.headers.authorization === `Bearer ${SESSION}` || sessions.has(sid)
      const sent = body['otp'] ?? body['teamId']
      // A used code is spent: the clock enters the next time step once its request is answered.
      if (sent !== undefined && isValid(sent))
        res.on('finish', () => t.mock.timers.setTime(Date.now() + STEP_MS))
      if (req.url === '/api/account') {
        return signedIn
          ? send(200, { email: 'alice@example.test', mfa: { enrolled: mfa } })
          : send(401, { error: 'unauthenticated' })
      }
      if (req.url === '/api/teams') {
        teams.add(body['id'] ?? '')
        return send(201, { ok: true })
      }
      if (req.url === '/api/mfa/disable') {
        // The account's recent sign-in stands in for a code that was not sent.
        if (!signedIn) return send(401, { error: 'unauthenticated' })
        if (sent !== undefined && !isValid(sent)) return send(403, { error: 'refused' })
        mfa = false
        return send(200, { ok: true })
      }
      const refuse = () => send(mode === 'team_selector_200' ? 200 : 401, { success: false })
      if (body['user'] !== 'alice' || body['password'] !== 'pw-alice-long') return refuse()
      const selects = mode === 'team_selector' || mode === 'team_selector_200'
      if (selects ? sent !== undefined && !teams.has(sent) : sent !== undefined && !isValid(sent))
        return refuse()
      if (mode === 'requires_factor' && sent === undefined) return refuse()
      const minted = `s${sessions.size}-${Math.random().toString(36).slice(2)}`
      sessions.add(minted)
      send(200, { success: true }, { 'set-cookie': `sid=${minted}; Path=/; HttpOnly` })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      personas: {
        alice: {
          headers: { authorization: `Bearer ${SESSION}` },
          principalIdentifier: 'alice@example.test',
        },
        bob: { headers: { authorization: 'Bearer bob-session-9d27' } },
      },
      maxDurationMs: 3_600_000,
    },
  )
  t.after(() => rt.dispose())
  const record = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(record, 'the run vault holds alice')
  record.loginConfig = { adapter: 'json', email: 'alice@example.test', totpSeed: SEED }
  return rt
}

interface Round {
  readonly field?: 'otp' | 'teamId'
  readonly encoding?: 'form' | 'json'
  /** The wrong-factor value: the host's decoy, or one the script made up. */
  readonly wrong?: string
  /** Script lines before the probe, and after its readback. */
  readonly before?: string
  readonly after?: string
}

const DECOY = "kovo.mint('stepUpFactor', { persona: 'alice', decoy: true })"
/** The valid code's sign-in: read, sign in, read on a new jar. */
const VALID_LOGIN = `
  const validJar = kovo.jar()
  await validJar.fetch(me)
  await validJar.fetch(login, post({ ...creds, [field]: valid }))
  await validJar.fetch(me)`

function loginScript(r: Round): string {
  return `
  const [me, login, field] = ['/api/account', '/api/session', '${r.field ?? 'otp'}']
  const creds = { user: 'alice', password: 'pw-alice-long' }
  const post = body => ({ method: 'POST', ${r.encoding ?? 'form'}: body })
  const valid = String(kovo.mint('stepUpFactor', { persona: 'alice' }))
  await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch(me))
  const wrongJar = kovo.jar()
  const wrong = String(${r.wrong ?? DECOY})
  await kovo.control('wrongFactor', () => wrongJar.fetch(login, post({ ...creds, [field]: wrong })))
  await kovo.control('wrongFactorReadback', () => wrongJar.fetch(me))
  await kovo.control('unauthControl', () => kovo.jar().fetch(login, post({ user: 'nobody' })))
  ${r.before ?? ''}
  const jar = kovo.jar()
  await kovo.probe(() => jar.fetch(login, post(creds)), { observe: () => jar.fetch(me) })
  ${r.after ?? VALID_LOGIN}`
}

async function prove(t: TestContext, mode: Mode, round: Round = {}) {
  const rt = await loginApp(t, mode)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/email' },
    script: loginScript(round),
  })
  return { out, contrasts: rt.counters()[CONTRAST] ?? 0 }
}

for (const encoding of ['form', 'json'] as const)
  test(`TP twin: a ${encoding} login that skips an absent factor confirms on the host's own codes`, async t => {
    const { out, contrasts } = await prove(t, 'skips_factor', { encoding })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(contrasts > 0)
  })

test('clean twin: a login that requires the factor is rejected', async t => {
  const { out, contrasts } = await prove(t, 'requires_factor')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(contrasts, 0)
})

for (const mode of ['team_selector', 'team_selector_200'] as const)
  test(`clean twin: ${mode} refuses both codes, so its field is no factor`, async t => {
    const { out, contrasts } = await prove(t, mode, { field: 'teamId' })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.equal(contrasts, 0)
  })

const NO_CONTRAST: readonly (readonly [string, Mode, Round])[] = [
  ['no valid code was sent', 'skips_factor', { after: '' }],
  ['the wrong code is a script literal', 'skips_factor', { wrong: "'000000'" }],
  ['the valid code went before the probe', 'skips_factor', { before: VALID_LOGIN, after: '' }],
  [
    'the valid sign-in was never read back',
    'skips_factor',
    { after: 'await kovo.jar().fetch(login, post({ ...creds, [field]: valid }))' },
  ],
  [
    // Another user's request leaves the code unspent for alice, so her sign-in names a team that now exists.
    'another user registered the valid code as a team first',
    'team_selector',
    { field: 'teamId', before: "await kovo.user('bob').fetch('/api/teams', post({ id: valid }))" },
  ],
]
for (const [why, mode, round] of NO_CONTRAST)
  test(`no contrast: ${why}`, async t => {
    const { out, contrasts } = await prove(t, mode, round)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
    assert.equal(contrasts, 0)
  })

test('clean twin: a signed-in session whose recent sign-in excuses the code gets no contrast', async t => {
  const rt = await loginApp(t, 'requires_factor')
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'factor_removal', statePath: '/mfa/enrolled' },
    script: `
      const alice = kovo.user('alice')
      const off = (user, json) => user.fetch('/api/mfa/disable', { method: 'POST', json })
      const code = opts => kovo.mint('stepUpFactor', { persona: 'alice', ...opts })
      await kovo.control('wrongFactor', () => off(alice, { otp: code({ decoy: true }) }))
      await kovo.control('unauthControl', () => off(kovo.users.anon, {}))
      await kovo.probe(() => off(alice, {}), { observe: () => alice.fetch('/api/account') })
      await off(alice, { otp: code({}) })`,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  // The host allows no signed-in write after the probe, so this contrast cannot even be recorded.
  assert.equal(out.reasonCode, 'post_probe_mutation_before_settlement', JSON.stringify(out))
})
