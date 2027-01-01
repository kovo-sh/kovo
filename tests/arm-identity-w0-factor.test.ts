/**
 * Rung-1 (<5s, $0) pin of step-up factor custody round 2: every code of a run (browser sign-in, step-up, host control)
 * goes through the one spent-step record; a code is drawn as its request is sent, with the period and digits its
 * `otpauth://` seed names; and a `factors_only` substitution refuses every other secret by itself.
 */
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  disposeRunFactorSteps,
  dispatchFactorCode,
  OWNER_SENDER,
  type FactorSender,
} from '../src/server/boundary/auth/factor-custody.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { parseTotpSeed } from '../src/server/boundary/auth/totp.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import { Store } from '../src/server/store.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { activeDialOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchExchange,
  hostPreProbeArmDispatch,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  PLAIN_CARRIER,
  requestFactors,
  substituteVaultPlaceholders,
  type SecretPlaceholderCustody,
  type SecretPlaceholderEntry,
} from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { inFormField, type FakeField } from './helpers/auth-browser-driver-fake.ts'
import { totpCodeAt } from './helpers/totp-code.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const SECRET = 'JBSWY3DPEHPK3PXP'
const OTHER_SECRET = 'GEZDGNBVGY3TQOJQ'
const uri = (params: string, secret = SECRET): string =>
  `otpauth://totp/app-a:alice?secret=${secret}&${params}`
/** A step long enough that no test crosses it by accident, and one short enough to wait out for real. */
const LONG_STEP = uri('period=86400')
const SHORT_STEP = uri('period=1')

const personaWith = (totpSeed: string, id = 'alice'): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: 'member',
  originAllowlist: ['http://127.0.0.1:9'],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'json', email: `${id}@example.test`, totpSeed },
  secret: `${id}-password-77c1`,
  canaryMarkers: [],
})

const drawAs = (sender: FactorSender) => ({ validity: 'derived', sender, mode: 'draw' }) as const

test('an otpauth seed is computed with its own digits, period and algorithm; a malformed one is no factor', () => {
  // RFC 6238 Appendix B vectors (8 digits).
  const ascii = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
  const sha256Key = `${ascii}GEZDGNBVGY3TQOJQGEZA====`
  assert.equal(totpCodeAt(uri('digits=8', ascii), 59_000), '94287082')
  assert.equal(totpCodeAt(uri('digits=8&algorithm=SHA256', sha256Key), 59_000), '46119246')
  // A 60s step at 118s is the 30s step at 59s: counter 1.
  assert.equal(totpCodeAt(uri('digits=8&period=60', ascii), 118_000), '94287082')
  for (const bad of ['digits=99', 'period=0', 'period=abc', 'algorithm=MD5'])
    assert.equal(parseTotpSeed(uri(bad)), null, bad)

  const minute = personaWith(uri('digits=8&period=60'))
  const at = 60_000 * 1_000 + 31_000
  const first = dispatchFactorCode('run-period', minute, drawAs(OWNER_SENDER), at)
  assert.ok(first?.kind === 'code')
  assert.match(first.code, /^\d{8}$/)
  // 25s later a 30s step would be over; this seed's is not.
  assert.deepEqual(dispatchFactorCode('run-period', minute, drawAs(OWNER_SENDER), at + 25_000), {
    kind: 'step_spent',
    retryAfterMs: 4_000,
  })
  const decoy = { ...drawAs(OWNER_SENDER), validity: 'decoy' } as const
  const wrong = dispatchFactorCode('run-period', minute, decoy, at)
  assert.ok(wrong?.kind === 'code')
  assert.match(wrong.code, /^\d{8}$/)
  disposeRunFactorSteps('run-period')
})

test('a time step is spent by the sender of its code, and by its owner for everyone', () => {
  const alice = personaWith(LONG_STEP)
  const bob = { kind: 'persona', persona: 'bob' } as const
  const control = { kind: 'host_control' } as const
  const ask = (sender: FactorSender) =>
    dispatchFactorCode('run-sender', alice, drawAs(sender), 1_000)?.kind
  const peek = { ...drawAs(OWNER_SENDER), mode: 'peek' } as const
  assert.equal(ask(control), 'code')
  assert.equal(ask(control), 'step_spent')
  assert.equal(ask(bob), 'code')
  assert.equal(dispatchFactorCode('run-sender', alice, peek, 1_000)?.kind, 'code')
  assert.equal(ask(OWNER_SENDER), 'code', 'neither another sender nor a peek spends the owner step')
  assert.equal(ask(OWNER_SENDER), 'step_spent')
  // Once the owner used the code, a denial of anyone else's replay would say nothing about that sender.
  assert.equal(ask({ kind: 'persona', persona: 'carol' }), 'step_spent')
  disposeRunFactorSteps('run-sender')
})

/** A sign-in page (the Playwright edge) that asks for a one-time code after the password; records the codes typed. */
function otpSignInBrowser(origin: string, codes: string[]): AuthBrowserDriver {
  let step: 'password' | 'otp' | 'done' = 'password'
  const locator = (selector: string) => {
    const kind = selector.includes('one-time-code')
      ? 'otp'
      : selector.includes('data-kovo-sso')
        ? 'none'
        : selector.includes('submit')
          ? 'submit'
          : 'password'
    const count = async () => (kind === step || (kind === 'submit' && step !== 'done') ? 1 : 0)
    const advance = async () => void (step = step === 'password' ? 'otp' : 'done')
    const self: AuthBrowserLocator & FakeField = {
      ...{ count, first: () => self, and: () => self, filter: () => self },
      waitFor: settledWaitFor(count),
      ...inFormField,
      fill: async () => undefined,
      pressSequentially: async value => void codes.push(value),
      ...{ click: advance, press: advance },
    }
    return self
  }
  const page: AuthBrowserPage = {
    ...{ goto: async () => undefined, waitForTimeout: async () => undefined },
    ...{ waitForLoadState: async () => undefined, close: async () => undefined },
    url: () => `${origin}/${step === 'done' ? 'home' : 'login'}`,
    evaluate: async (): Promise<any> => [],
    ...{ frames: () => [], getByRole: fakeRoleButtons, locator },
  }
  const cookie = {
    name: 'sid',
    value: 'signed-in-cookie-1234567890abcdef',
    domain: 'app-a.example',
  }
  const context: AuthBrowserContext = {
    ...{ route: async () => undefined, newPage: async () => page },
    storageState: async () => ({ cookies: [], origins: [] }),
    ...{ cookies: async () => [cookie], close: async () => undefined },
  }
  return { newContext: async () => context, close: async () => undefined }
}

function signInFixture(t: TestContext, totpSeed: string) {
  const origin = 'https://app-a.example'
  const dir = mkdtempSync(join(tmpdir(), 'kovo-factor-login-'))
  const storage = new Store(dir)
  t.after(() => (storage.close(), rmSync(dir, { recursive: true, force: true })))
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Factor sign-in', seeds: [origin], environment: 'public' },
  })
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'alice', roleLabel: 'member' },
    ...{ originAllowlist: [origin], authKind: 'login', canaryMarkers: [], secret: 'Password!42x' },
    loginConfig: {
      ...{ adapter: 'browser_session', email: 'alice@app-a.example', loginUrl: `${origin}/login` },
      ...{ totpSeed },
    },
  })
  const codes: string[] = []
  const manager = new PersonaAuthManager({
    launchBrowser: async () => otpSignInBrowser(origin, codes),
    resolveHost: async () => ['93.184.216.34'],
  })
  const persona = resolveRunPersonas(storage, projectId, [id]).get('alice')
  assert.ok(persona)
  const signIn = (runId: string | undefined) =>
    manager
      .authenticatePersona(storage, projectId, id, undefined, runId, { persist: false })
      .then(succeeded)
  return { persona, codes, signIn }
}

test('a sign-in spends the time step of the code it typed: a step-up in that step is refused', async t => {
  const { persona, codes, signIn } = signInFixture(t, LONG_STEP)
  t.after(() => disposeRunFactorSteps('run-login'))
  await signIn('run-login')
  assert.deepEqual(codes, [totpCodeAt(LONG_STEP, Date.now())])
  const stepUp = (runId: string) =>
    dispatchFactorCode(runId, persona, drawAs(OWNER_SENDER), Date.now())?.kind
  assert.equal(stepUp('run-login'), 'step_spent')
  assert.equal(stepUp('run-other'), 'code')
  disposeRunFactorSteps('run-other')
  // An operator's own sign-in belongs to no run: it types its code and records nothing.
  await signIn(undefined)
  assert.equal(codes.length, 2)
})

test('a sign-in after a step-up in the same time step waits and types the next code', async t => {
  const { persona, codes, signIn } = signInFixture(t, SHORT_STEP)
  t.after(() => disposeRunFactorSteps('run-late-login'))
  // The step-up holds the step one second ahead, so the sign-in below always meets a spent one.
  const ahead = Date.now() + 1_000
  const sent = dispatchFactorCode('run-late-login', persona, drawAs(OWNER_SENDER), ahead)
  assert.ok(sent?.kind === 'code')
  await signIn('run-late-login')
  assert.ok(Date.now() >= sent.validUntilMs, 'the sign-in typed a code of a spent step')
  assert.equal(codes.length, 1)
  assert.notEqual(codes[0], sent.code)
})

test('a factors_only substitution refuses vault and disposable secrets itself, before any code is drawn', () => {
  const asked: string[] = []
  const factor: SecretPlaceholderEntry = {
    ...{ kind: 'factor', persona: 'alice', validity: 'derived', issued: new Set<string>() },
  }
  const custody: SecretPlaceholderCustody = {
    placeholders: new Map<string, SecretPlaceholderEntry>([
      ['__FACTOR__', factor],
      ['__PASSWORD__', { kind: 'vault', persona: 'alice', slot: 'password' }],
    ]),
    port: {
      allowedOrigins: new Set(['http://127.0.0.1:9']),
      personaLoginOrigins: () => new Set(['http://127.0.0.1:9']),
      vaultSecret: () => (asked.push('vault'), 'alice-password-77c1'),
      stepUpFactorCode: () => {
        asked.push('factor')
        return { kind: 'code', code: '123456', validUntilMs: Number.MAX_SAFE_INTEGER }
      },
    },
  }
  const substitute = (plane: 'factors_only' | 'substitute_vault', text: string) =>
    substituteVaultPlaceholders(
      ...([plane, [custody], PLAIN_CARRIER, text, 'http://127.0.0.1:9'] as const),
      requestFactors('draw', OWNER_SENDER),
    )
  for (const text of ['__PASSWORD__', 'otp=__FACTOR__&p=__PASSWORD__'])
    assert.deepEqual(substitute('factors_only', text), {
      ...{ kind: 'refused', reason: 'secret_not_factor' },
    })
  assert.deepEqual(asked, [])
  const own = substitute('factors_only', 'otp=__FACTOR__')
  assert.ok(own.kind === 'substituted')
  assert.equal(own.wire, 'otp=123456')
  const jar = substitute('substitute_vault', 'otp=__FACTOR__&p=__PASSWORD__')
  assert.ok(jar.kind === 'substituted')
  assert.equal(jar.wire, 'otp=123456&p=alice-password-77c1')
})

/** A proof round over the real host core; `send` is the transport edge. */
function proofRound(runId: string, seed: string, throttle: (attempt: number) => void = () => {}) {
  const alice = personaWith(seed)
  const wire: Array<{ readonly persona: string; readonly otp: string }> = []
  let attempts = 0
  const origins = new Set(['http://127.0.0.1:9'])
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId, targetOrigin: 'http://127.0.0.1:9' },
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async () => ({ kind: 'mint_fault', fault: 'persona_absent' }),
      personaLoginOrigins: () => origins,
      vaultSecret: () => null,
      stepUpFactorCode: (_persona, ask) =>
        dispatchFactorCode(
          ...([runId, alice] as const),
          ask.sender.kind === 'persona' ? { ...ask, sender: OWNER_SENDER } : ask,
          Date.now(),
        ),
    },
    send: async (persona, req) => {
      throttle(++attempts)
      const { otp } = JSON.parse(String(req.body)) as { otp: string }
      wire.push({ persona, otp })
      const status = persona === 'alice' ? 200 : 401
      return { status, headers: { 'content-type': 'application/json' }, body: `{"otp":"${otp}"}` }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const otp = roundMintApi(core, state, new Set(), 'read')('stepUpFactor', { persona: 'alice' })
  return { core, state, wire, request: { url: '/api/step-up', method: 'POST', json: { otp } } }
}

test('a throttled step-up keeps its unsent code in the same step and draws a new one in the next', async t => {
  t.after(() => ['run-throttle-same', 'run-throttle-next'].forEach(disposeRunFactorSteps))
  const start = Math.floor(Date.now() / 30_000) * 30_000
  t.mock.timers.enable({ apis: ['Date'], now: start })
  const throttleOnce = (then: () => void) => (attempt: number) => {
    if (attempt !== 1) return
    then()
    throw new BrokerThrottled('http://127.0.0.1:9', 1, 'test cooldown')
  }
  const same = proofRound(
    'run-throttle-same',
    SECRET,
    throttleOnce(() => {}),
  )
  await dispatchExchange(same.core, same.state, 'alice', same.request)
  assert.deepEqual(same.wire, [{ persona: 'alice', otp: totpCodeAt(SECRET, start) }])

  const later = throttleOnce(() => t.mock.timers.setTime(start + 30_000))
  const next = proofRound('run-throttle-next', SECRET, later)
  const recorded = await dispatchExchange(next.core, next.state, 'alice', next.request)
  const code = totpCodeAt(SECRET, start + 30_000)
  assert.deepEqual(next.wire, [{ persona: 'alice', otp: code }])
  // The round records the label of the code that was sent, never the code.
  assert.ok(recorded.requestBody?.includes('[redacted:kovo.factor:alice:derived]'))
  assert.ok(!JSON.stringify(next.state.exchanges).includes(code))
})

test('a pre-probe anonymous arm sends the step-up code and leaves the probe its own', async t => {
  t.after(() => disposeRunFactorSteps('run-inherit'))
  const { core, state, wire, request } = proofRound('run-inherit', LONG_STEP)
  const inherit = { kind: 'inherit', dial: activeDialOf(state.fork) } as const
  const arm = {
    ...{ code: 'anon_control', placement: 'pre_probe', persona: 'anonymous', role: null },
    ...{ request, demandKey: 'step-up' },
  } as unknown as Parameters<ReturnType<typeof hostPreProbeArmDispatch>>[0]
  await hostPreProbeArmDispatch(core, state, 'round', inherit)(arm)
  await dispatchExchange(core, state, 'alice', request)
  const code = totpCodeAt(LONG_STEP, Date.now())
  assert.deepEqual(
    wire.map(w => w.otp),
    [code, code],
  )
  assert.deepEqual(
    state.exchanges.map(e => e.status),
    [401, 200],
  )
})

/** A loopback app that accepts each account's code once (RFC 6238 §5.2), answering the time each request arrived. */
async function singleUseApp(t: TestContext, seeds: Readonly<Record<string, string>>) {
  const used = new Set<string>()
  const statuses: number[] = []
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += String(chunk)))
    req.on('end', () => {
      const account = String(req.headers.authorization).replace('Bearer session-', '')
      const { otp } = JSON.parse(body) as { otp: string }
      const seed = seeds[account]
      const steps = [0, -1_000].map(d => (seed ? totpCodeAt(seed, Date.now() + d) : ''))
      const ok = steps.includes(otp) && !used.has(`${account}:${otp}`)
      used.add(`${account}:${otp}`)
      statuses.push(ok ? 200 : 403)
      res.writeHead(ok ? 200 : 403, { 'content-type': 'application/json' }).end('{}')
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const personas = Object.fromEntries(
    Object.keys(seeds).map(id => [
      id,
      { headers: { authorization: `Bearer session-${id}` }, tenant: `tenant-${id}` },
    ]),
  )
  const target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({ target, personas })
  t.after(() => rt.dispose())
  for (const [id, seed] of Object.entries(seeds)) {
    const record = rt.cell.seam.swarmRuntime?.personas?.get(id)
    assert.ok(record)
    record.loginConfig = personaWith(seed, id).loginConfig ?? null
  }
  const explore = (script: string) =>
    rt.kernel.runExploreScript({
      ...{ timeoutMs: 10_000, script },
    })
  return { explore, statuses }
}

test('kovo.sync releases two personas with their own codes, and refuses one code on two arms unsent', async t => {
  const app = await singleUseApp(t, { alice: LONG_STEP, bob: uri('period=86400', OTHER_SECRET) })
  const out = await app.explore(`
    const send = (id, persona) => {
      const otp = kovo.mint('stepUpFactor', { persona })
      return () => kovo.user(id).fetch('/api/step-up', { method: 'POST', json: { otp } })
    }
    try { await kovo.sync([send('alice', 'alice'), send('alice', 'alice')]); console.log('SENT') }
    catch (e) { console.log('REFUSED ' + (e as Error).message) }
    const both = await kovo.sync([send('alice', 'alice'), send('bob', 'bob')])
    console.log('BOTH ' + both.map(r => r.status).join())`)
  assert.match(out.consoleLines[0] ?? '', /^REFUSED .*two arms carry/, JSON.stringify(out))
  assert.equal(out.consoleLines[1], 'BOTH 200,200', JSON.stringify(out))
  assert.deepEqual(app.statuses, [200, 200])
})

test('concurrent step-ups of one persona each send their own code', async t => {
  const app = await singleUseApp(t, { alice: SHORT_STEP })
  const out = await app.explore(`
    const step = () => kovo.user('alice').fetch('/api/step-up', {
      method: 'POST', json: { otp: kovo.mint('stepUpFactor', { persona: 'alice' }) },
    })
    const both = await Promise.all([step(), step()])
    console.log('BOTH ' + both.map(r => r.status).join())`)
  assert.deepEqual(out.consoleLines, ['BOTH 200,200'], JSON.stringify(out))
  assert.deepEqual(app.statuses, [200, 200])
})
