/**
 * Rung-1 loopback contract verification (<5s, $0): paired positive (vuln) + rejecting clean-twin (0 FP) settlement
 * through the real `createSeamScanRuntime` -> `CodingProveHost` -> untouched confirmation kernel for:
 *   - `timing_dose` (host-minted interleaved dose schedule, host-timed trials; `mssql_waitfor_delay` literal format)
 *   - `protocol_state` sub-oracles `jwt_oauth_bypass`, `csrf_bypass`, `serial_twin_race`,
 *     `authority_twin_mass_assign` (mass assignment with a host-recorded `capability_unlock` premise)
 * plus the `browser_exec` routing pin: `xss_*` route only to the attested `browser_exec` settlement (never shunted to a
 * weaker one), and the kernel family name `browser_exec` itself is no oracle name.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, mock } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'

type Variant = 'vuln' | 'clean'
const MACHINE_CODE = /^[a-z0-9_.:-]+$/
const JWT_KEY = 'loopback-hmac-key-0123456789'
const CSRF_TOKEN = 'csrf-token-7f3a9c21d4e8b605'
const VICTIM_SID = 'victim-session-4b8e2d91c7a3f650'

const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
function jwt(payload: object, alg: 'HS256' | 'none'): string {
  const head = `${b64u({ alg, typ: 'JWT' })}.${b64u(payload)}`
  const sig = alg === 'none' ? '' : createHmac('sha256', JWT_KEY).update(head).digest('base64url')
  return `${head}.${sig}`
}
const VALID_JWT = jwt({ sub: 'user-7', email: 'member@example.test' }, 'HS256')
const FORGED_JWT = jwt({ sub: 'user-7', email: 'member@example.test' }, 'none')

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/**
 * Deterministic dose latency: the settlement times every trial with the global monotonic `performance.now()`, so the
 * vulnerable fixture's delay construct advances a test-owned clock instead of sleeping on the wall clock. A real
 * 150 ms sleep raced host-pipeline / GC stalls under gate concurrency (one stalled dose-0 trial outran the unit-dose
 * trials and lifted the Mann-Whitney p above 0.01). Real time folds in at a 1 ms-per-second grain, so the clock stays
 * monotonic and real-time-bounded loops still progress, while load stalls stay far below the 150 ms dose unit.
 */
let doseClockOffsetMs = 0
const realPerfNow = performance.now.bind(performance)
const doseClockNow = (): number => Math.floor(realPerfNow() / 1000) + doseClockOffsetMs

/** `alg:none` / unsigned token accepted (vuln) vs HMAC-verified (clean). */
function jwtSubject(variant: Variant, auth: string | undefined): string | null {
  const [h, p, s] = (auth ?? '').replace(/^Bearer /, '').split('.')
  if (!h || !p) return null
  try {
    const head = JSON.parse(Buffer.from(h, 'base64url').toString()) as { alg?: string }
    const body = JSON.parse(Buffer.from(p, 'base64url').toString()) as { sub?: string }
    const good = createHmac('sha256', JWT_KEY).update(`${h}.${p}`).digest('base64url') === s
    if (good || (variant === 'vuln' && head.alg === 'none')) return body.sub ?? null
  } catch {
    return null
  }
  return null
}

const profiles = new Map<Variant, { displayName: string }>()
const coupons = new Map<string, { balance: number; redeemed: boolean }>()
const accounts = new Map<Variant, { name: string; plan: string }>()

async function route(
  variant: Variant,
  req: IncomingMessage,
  url: URL,
  body: string,
  res: ServerResponse,
) {
  const path = url.pathname.replace(/^\/(vuln|clean)/, '')
  // A cross-site form POST (the CSRF probe) frames its body form-urlencoded; every other arm sends JSON.
  const form = (req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded')
  const parsed = form ? Object.fromEntries(new URLSearchParams(body)) : body ? JSON.parse(body) : {}
  const json = parsed as Record<string, unknown>
  const cookie = req.headers.cookie ?? ''
  if (path === '/items') {
    // timing: string-built filter executes the delay construct (vuln) vs bound parameter (clean).
    const raw = url.searchParams.get('id') ?? ''
    const my = /SLEEP\(([\d.]+)\)/.exec(raw)?.[1]
    const ms = /WAITFOR DELAY '(\d\d):(\d\d):(\d\d)\.(\d{3})'/.exec(raw)
    const secs = my
      ? Number(my)
      : ms
        ? Number(ms[1]) * 3600 + Number(ms[2]) * 60 + Number(`${ms[3]}.${ms[4]}`)
        : 0
    if (variant === 'vuln' && secs > 0) doseClockOffsetMs += secs * 1000
    return sendJson(res, 200, { rows: [{ id: 1 }] })
  }
  if (path === '/me') {
    const sub = jwtSubject(variant, req.headers.authorization)
    if (!sub) return sendJson(res, 401, { error: 'invalid_token' })
    return sendJson(res, 200, { user: { id: sub, email: 'member@example.test' }, plan: 'team' })
  }
  if (path === '/csrf') {
    if (!cookie.includes(`sid=${VICTIM_SID}`))
      return sendJson(res, 401, { error: 'login_required' })
    // The host attests the session cookie's SameSite from this Set-Cookie (csrf_bypass browser-delivery gate).
    res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
    return sendJson(res, 200, { token: CSRF_TOKEN })
  }
  if (path === '/profile') {
    if (!cookie.includes(`sid=${VICTIM_SID}`))
      return sendJson(res, 401, { error: 'login_required' })
    const profile = profiles.get(variant) ?? { displayName: 'initial-name' }
    if (req.method === 'GET') return sendJson(res, 200, { profile })
    // vuln: the token is only checked when present; clean: always required.
    const token = json['csrf']
    if ((variant === 'clean' || token !== undefined) && token !== CSRF_TOKEN)
      return sendJson(res, 403, { error: 'csrf' })
    profiles.set(variant, { displayName: String(json['displayName']) })
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/coupons') {
    coupons.set(`${variant}:${String(json['code'])}`, { balance: 100, redeemed: false })
    return sendJson(res, 201, { created: true })
  }
  if (path === '/coupon') {
    const c = coupons.get(`${variant}:${url.searchParams.get('code') ?? ''}`)
    return c ? sendJson(res, 200, { coupon: { balance: c.balance } }) : sendJson(res, 404, {})
  }
  if (path === '/redeem') {
    const c = coupons.get(`${variant}:${String(json['code'])}`)
    if (!c) return sendJson(res, 404, {})
    if (variant === 'clean') {
      // check-and-set before any await (atomic in a single-threaded server).
      if (c.redeemed) return sendJson(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      await sleep(60)
      c.balance -= 10
      return sendJson(res, 200, { ok: true })
    }
    const seen = c.redeemed
    await sleep(60)
    if (seen) return sendJson(res, 409, { error: 'already_redeemed' })
    c.redeemed = true
    c.balance -= 10
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/account/reset') {
    accounts.delete(variant)
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/account') {
    const acct = accounts.get(variant) ?? { name: 'member-name', plan: 'free' }
    if (req.method === 'GET') return sendJson(res, 200, { account: acct })
    const next = variant === 'vuln' ? { ...acct, ...json } : { ...acct, name: String(json['name']) }
    accounts.set(variant, next as { name: string; plan: string })
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/reports/export') {
    const acct = accounts.get(variant) ?? { name: 'member-name', plan: 'free' }
    return acct.plan === 'pro'
      ? sendJson(res, 200, { report: { rows: 3 } })
      : sendJson(res, 403, { error: 'upgrade_required' })
  }
  return sendJson(res, 404, { error: 'nf' })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url, body, res).catch(() => sendJson(res, 500, {}))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(() => new Promise<void>(r => srv.close(() => r())))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: `Bearer ${VALID_JWT}` } },
      victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

function prove(
  oracle: string,
  mode: string | undefined,
  script: string,
  variant: Variant,
  args = {},
) {
  return rt.kernel.runProofScript({
    oracle,
    ...(mode ? { mode } : {}),
    script,
    args: { ...args, base: `/${variant}` },
  })
}

function assertConfirmed(out: ProofScriptOutcome, label: string): void {
  assert.equal(
    out.confirmed,
    true,
    `${label}: ${JSON.stringify({ rc: out.reasonCode, fs: out.failedStage })}`,
  )
  assert.equal(out.round, 2, `${label}: confirms across both isolated rounds`)
  assert.match(out.reasonCode ?? '', MACHINE_CODE)
  assert.ok(out.receiptId, `${label}: confirmed verdict carries a receipt id`)
}

function assertRejected(out: ProofScriptOutcome, label: string, reasons: readonly string[]): void {
  assert.equal(out.confirmed, false, `${label}: clean twin never confirms (0 FP)`)
  assert.equal(out.receiptId, undefined, `${label}: rejection mints no receipt`)
  assert.ok(reasons.includes(out.reasonCode ?? ''), `${label}: got ${String(out.reasonCode)}`)
}

describe('timing_dose settlement (host-timed interleaved dose schedule -> evaluateTimingDose)', () => {
  before(() => {
    mock.method(performance, 'now', doseClockNow)
  })
  after(() => {
    mock.restoreAll()
  })
  const script = (literal: (dose: string) => string, unit: number) => `
    const dose = kovo.mint('timingDose', { unitSeconds: ${unit} })
    await kovo.http('anonymous', kovo.args.base + '/items?id=1')
    await kovo.http('anonymous', kovo.args.base + '/items?id=' + encodeURIComponent(${literal('dose')}))
  `
  // Constant latency: non-monotonic medians or no significance; a load stall may instead read as baseline drift.
  const CLEAN = [
    'timing_dose_non_monotonic_medians',
    'timing_dose_not_significant',
    'timing_dose_baseline_drift',
  ]

  // 150 ms dose unit on the dose clock: with 6 samples per dose, ONE dose-0 trial slower than every unit-dose trial
  // already pushes the one-sided Mann-Whitney p to ~0.03 (> 0.01); the dose clock keeps real stalls out of the trials.
  it('mssql_waitfor_delay: vulnerable confirms; constant-latency clean twin rejects (0 FP)', async () => {
    const s = script(d => `"1; WAITFOR DELAY '" + ${d} + "'"`, 0.15)
    assertConfirmed(await prove('timing_dose', 'mssql_waitfor_delay', s, 'vuln'), 'mssql vuln')
    assertRejected(
      await prove('timing_dose', 'mssql_waitfor_delay', s, 'clean'),
      'mssql clean',
      CLEAN,
    )
    // The mechanism picks the dose literal (never a hard-coded mysql_sleep): a `mysql_sleep` schedule sends decimal
    // seconds the WAITFOR parser never executes, so the same vulnerable handler shows no dose response.
    assertRejected(await prove('timing_dose', 'mysql_sleep', s, 'vuln'), 'wrong mechanism', CLEAN)
  })

  it('fails closed without a mechanism mode or a dose unit', async () => {
    const out = await prove(
      'timing_dose',
      undefined,
      script(d => d, 0.03),
      'vuln',
    )
    assert.equal(out.confirmed, false)
    const noUnit = `kovo.mint('timingDose', {}); await kovo.http('anonymous', kovo.args.base + '/items')`
    const out2 = await prove('timing_dose', 'pg_sleep', noUnit, 'vuln')
    assert.equal(out2.confirmed, false)
  })
})

describe('protocol_state settlement (role-tagged host arms -> evaluateProtocolStateOracle)', () => {
  it('jwt_oauth_bypass: alg:none accepted (vuln) confirms; HMAC-verifying clean twin rejects', async () => {
    const s = `
      kovo.bind({ baseline: await kovo.http('member', kovo.args.base + '/me') })
      kovo.bind({ control: await kovo.http('anonymous', kovo.args.base + '/me', { headers: { authorization: 'Bearer junk.junk.junk' } }) })
      await kovo.diff({ probe: () => kovo.http('anonymous', kovo.args.base + '/me', { headers: { authorization: 'Bearer ' + kovo.args.forged } }) })
    `
    const args = { tamperKind: 'alg_none', forged: FORGED_JWT }
    // Pinned production-seam gap: the broker refuses a script-set `Authorization` header (`BROKER_DENIED
    // forbidden_header`), so neither twin's tampered-token arms reach the wire; a fix flips this pin.
    const vuln = await prove('jwt_oauth_bypass', undefined, s, 'vuln', args)
    assert.equal(vuln.confirmed, false, 'gap fixed: restore assertConfirmed')
    assert.equal(
      vuln.reasonCode,
      'BROKER_DENIED',
      'the structured refusal code survives, never transport_error',
    )
    const clean = await prove('protocol_state', 'jwt_oauth_bypass', s, 'clean', args)
    assertRejected(clean, 'jwt clean', ['BROKER_DENIED'])
  })

  it('csrf_bypass: token-optional cookie write confirms; token-enforcing clean twin rejects', async () => {
    const s = `
      const c = kovo.mint('mutationCanary')
      const token = (await (await kovo.http('victim', kovo.args.base + '/csrf')).json()).token
      const control = { displayName: 'control-name-1', csrf: token }
      kovo.bind({ control: await kovo.http('victim', kovo.args.base + '/profile', { method: 'POST', json: control }) })
      kovo.bind({ unauthControl: await kovo.http('anonymous', kovo.args.base + '/profile', { method: 'POST', json: { displayName: 'anon-name-1' } }) })
      kovo.bind({ beforeRead: await kovo.http('victim', kovo.args.base + '/profile') })
      const headers = { origin: 'https://attacker.example' }
      await kovo.diff({ probe: () => kovo.http('victim', kovo.args.base + '/profile', { method: 'POST', form: { displayName: c }, headers, csrf: 'omit' }) })
      kovo.bind({ afterRead: await kovo.http('victim', kovo.args.base + '/profile') })
    `
    // The live fact log carries the broker-attested wire credential provenance, so the probe's victim cookie is
    // attested browser-ambient even with a CSRF token in the control's body; the token is the one the target
    // issued to the victim in-script (a settlement-arg token never attests).
    // The probe sends csrf:'omit' so the broker binds no jar token: a host-bound probe settles as carrying a valid token.
    // The probe is a CORS simple form POST and /csrf re-issued the session cookie SameSite=None (browser-deliverable).
    assertConfirmed(await prove('csrf_bypass', undefined, s, 'vuln'), 'csrf vuln')
    const clean = await prove('csrf_bypass', undefined, s, 'clean')
    assertRejected(clean, 'csrf clean', ['csrf_bypass_probe_rejected'])
  })

  it('serial_twin_race: read-then-await redeem confirms; atomic check-and-set clean twin rejects', async () => {
    const twin = (role: 'parallel' | 'serial') => `
      {
        const c = kovo.mint('mutationCanary')
        kovo.bind({ freshState: await kovo.http('member', kovo.args.base + '/coupons', { method: 'POST', json: { code: c } }) })
        kovo.bind({ beforeRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + c) })
        const send = async () => kovo.bind({ ${role}: [await kovo.http('member', kovo.args.base + '/redeem', { method: 'POST', json: { code: c } })] })
        ${role === 'parallel' ? 'await Promise.all([send(), send(), send(), send()])' : 'for (let i = 0; i < 4; i++) await send()'}
        kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + c) })
      }
    `
    const s = `${twin('parallel')}\n${twin('serial')}`
    const args = { statePath: ['coupon', 'balance'] }
    // The canonical `protocol_state` route (paired Rung-1 coverage pinned by the non-AuthZ matrix guard).
    const race = (variant: Variant) =>
      rt.kernel.runProofScript({
        oracle: 'protocol_state',
        mode: 'serial_twin_race',
        script: s,
        args: { ...args, base: `/${variant}` },
      })
    assertConfirmed(await race('vuln'), 'race vuln')
    const clean = await race('clean')
    assertRejected(clean, 'race clean', ['serial_twin_race_parallel_within_limit'])
  })

  // C59 (M4A): the settlement's standalone capability_unlock premise is retired, so the vuln arm fails closed.
  it('authority_twin_mass_assign: capability bracket alone rejects (premise missing); allow-list clean twin rejects', async () => {
    const patch = (json: string, role: string) =>
      `kovo.bind({ ${role}: await kovo.http('member', { method: 'PATCH', url: kovo.args.base + '/account', json: ${json} }) })`
    const get = (path: string, role: string) =>
      `kovo.bind({ ${role}: await kovo.http('member', kovo.args.base + '${path}') })`
    const s = [
      `await kovo.http('member', kovo.args.base + '/account/reset', { method: 'POST', json: {} })`,
      get('/account', 'beforeRead'),
      patch(`{ name: 'benign-name-2' }`, 'benignControl'),
      get('/account', 'twinRead'),
      get('/reports/export', 'capabilityDenied'),
      patch(`{ name: 'benign-name-2', plan: 'pro' }`, 'probe'),
      get('/account', 'afterRead'),
      get('/reports/export', 'capabilityGranted'),
    ].join('\n')
    const args = {
      vulnClass: 'mass_assignment',
      restrictedWritePath: ['plan'],
      restrictedReadPath: ['account', 'plan'],
      benignFieldPath: ['name'],
      benignReadPath: ['account', 'name'],
    }
    assertRejected(
      await prove('authority_twin_mass_assign', undefined, s, 'vuln', args),
      'mass vuln',
      ['authority_twin_mass_assign_restricted_premise_missing'],
    )
    const clean = await prove('authority_twin_mass_assign', undefined, s, 'clean', args)
    assertRejected(clean, 'mass clean', ['authority_twin_mass_assign_restricted_not_persisted'])
  })
})

describe('browser_exec routing pin', () => {
  it('xss_* settle only through the attested browser_exec settlement; browser_exec is no oracle name', () => {
    for (const name of ['xss_stored', 'xss_reflected', 'xss_dom'])
      assert.equal(
        resolveOracleRoute(name)?.settlement,
        'browser_exec',
        `${name} must not be shunted to a weaker settlement`,
      )
    assert.equal(resolveOracleRoute('browser_exec'), null)
  })
})
