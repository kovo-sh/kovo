/**
 * Rung-1 (<5s, $0) agent-devex v2 preflight + settlement contracts through the real `createSeamScanRuntime` ->
 * `CodingProveHost` -> untouched confirmation kernel, against one 127.0.0.1 app with a vulnerable and a clean twin:
 *   - semantic preflight: `kovo.args` writes reject with 0 sends; role tags are never rejected, and dynamic scripts
 *     (computed roles, kept promises, extra labels) and bare unawaited `kovo.*` requests (drained) always pass;
 *   - `runProofScript(input, { dryRun: true })`: preflight + registry contract checklist, 0 sends;
 *   - `xss_*` oracles route to the attested `browser_exec` settlement (never a weaker single-hop one);
 *   - protocol-state settlement reads `--args` merged with `kovo.bind({ params })` through `parseProveJsonPath`
 *     (`'/a/b'`, `'a.b'`, `['a', 'b']`), decodes form-urlencoded CSRF probes, binds a race twin's fresh state via
 *     `adoptRecordedValue`, and names race gaps crisply instead of a silent shared-state kernel rejection;
 *   - registry role synonyms (`variant`<-`probe`, `benignControl`<-`control`, `probe`<-`transition`, ...).
 * Every vulnerable confirmation has a clean twin that must reject (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  firstRoleArm,
  oracleModeContractsOf,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-9c2e4a71b8d3f056'
const CSRF_TOKEN = 'csrf-token-2b7e9d14c6a8f301'

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

const profiles = new Map<Variant, string>()
const coupons = new Map<string, { balance: number; redeemed: boolean }>()
const accounts = new Map<Variant, { name: string; plan: string }>()
/** RACE-FRESH-STATE-FP: vuln = single-use invite with a check-then-act race; clean = atomic 3-use invite. */
const invites = new Map<string, { usesLeft: number }>()
const members = new Map<Variant, string[]>()

function bodyOf(req: IncomingMessage, raw: string): Record<string, unknown> {
  if (!raw) return {}
  const type = String(req.headers['content-type'] ?? '')
  if (type.startsWith('application/x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(raw))
  return JSON.parse(raw) as Record<string, unknown>
}

async function route(
  variant: Variant,
  req: IncomingMessage,
  url: URL,
  json: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const path = url.pathname.replace(/^\/(vuln|clean)/, '')
  if (path === '/csrf') {
    if (!(req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`))
      return sendJson(res, 401, { error: 'login_required' })
    // EXP-UNIVERSAL-S8: a cross-site deliverable (`SameSite=None`) session cookie, attested by the host fact log.
    res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
    return sendJson(res, 200, { token: CSRF_TOKEN })
  }
  if (path === '/profile') {
    if (!(req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`))
      return sendJson(res, 401, { error: 'login_required' })
    if (req.method === 'GET')
      return sendJson(res, 200, { profile: { displayName: profiles.get(variant) ?? 'initial' } })
    // vuln: the token is checked only when present; clean: always required.
    const token = json['csrf']
    if ((variant === 'clean' || token !== undefined) && token !== CSRF_TOKEN)
      return sendJson(res, 403, { error: 'csrf' })
    profiles.set(variant, String(json['displayName']))
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/coupons') {
    // The target mints the coupon code itself (fresh state named by `adoptRecordedValue`, not by a host mint).
    const code = `cpn-${randomUUID()}`
    coupons.set(`${variant}:${code}`, { balance: 100, redeemed: false })
    return sendJson(res, 201, { code })
  }
  if (path === '/coupon') {
    const c = coupons.get(`${variant}:${url.searchParams.get('code') ?? ''}`)
    return c ? sendJson(res, 200, { coupon: { balance: c.balance } }) : sendJson(res, 404, {})
  }
  if (path === '/redeem') {
    const c = coupons.get(`${variant}:${String(json['code'])}`)
    if (!c) return sendJson(res, 404, {})
    if (variant === 'clean') {
      if (c.redeemed) return sendJson(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      await sleep(25)
      c.balance -= 10
      return sendJson(res, 200, { ok: true })
    }
    const seen = c.redeemed
    await sleep(25)
    if (seen) return sendJson(res, 409, { error: 'already_redeemed' })
    c.redeemed = true
    c.balance -= 10
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/invites') {
    const token = `inv-${randomUUID()}`
    invites.set(`${variant}:${token}`, { usesLeft: variant === 'vuln' ? 1 : 3 })
    return sendJson(res, 201, { token })
  }
  if (path === '/members') return sendJson(res, 200, { members: members.get(variant) ?? [] })
  if (path === '/register') {
    const inv = invites.get(`${variant}:${String(json['invite'])}`)
    if (!inv) return sendJson(res, 404, { error: 'unknown_invite' })
    const open = inv.usesLeft > 0
    if (variant === 'vuln') await sleep(25)
    if (!(variant === 'vuln' ? open : inv.usesLeft > 0))
      return sendJson(res, 409, { error: 'invite_used' })
    inv.usesLeft = Math.max(0, inv.usesLeft - 1)
    members.set(variant, [...(members.get(variant) ?? []), String(json['name'])])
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
  if (path === '/openapi.json') {
    // The target's own schema: `plan` is server-managed (`readOnly`) on the account write DTO.
    const schema = {
      type: 'object',
      properties: { name: { type: 'string' }, plan: { type: 'string', readOnly: true } },
    }
    return sendJson(res, 200, {
      swagger: '2.0',
      basePath: `/${variant}`,
      paths: { '/account': { patch: { parameters: [{ in: 'body', name: 'body', schema }] } } },
    })
  }
  return sendJson(res, 404, { error: 'nf' })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let sends = 0
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    sends += 1
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url, bodyOf(req, raw), res).catch(() => sendJson(res, 500, {}))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(() => new Promise<void>(r => srv.close(() => r())))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
      victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const prove = (
  oracle: string,
  script: string,
  variant: Variant,
  args: Readonly<Record<string, unknown>> = {},
): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({ oracle, script, args: { ...args, base: `/${variant}` } })

function assertConfirmed(out: ProofScriptOutcome, label: string): void {
  assert.equal(
    out.confirmed,
    true,
    `${label}: ${JSON.stringify({ rc: out.reasonCode, h: out.hint })}`,
  )
  assert.equal(out.round, 2, label)
}

function assertRejected(out: ProofScriptOutcome, label: string, code?: RegExp): void {
  assert.equal(out.confirmed, false, `${label} must never confirm (0 FP)`)
  if (code)
    assert.match(out.reasonCode ?? '', code, `${label}: ${out.reasonCode} ${out.hint ?? ''}`)
}

const ROUTES = {
  routesOracle: () => true,
  oracleCapabilityStatus: () => ({ available: true as const }),
  tenantCount: 2,
  peerPairTenantCount: 0,
}
const lint = (script: string, oracle = 'csrf_bypass', mode?: string) =>
  lintProofScriptBeforeRun({ oracle, script, ...(mode ? { mode } : {}) }, ROUTES)

/** A prove host whose transport counts sends (a preflight / dry run must never reach it). */
function countingHost() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'devex-v2-dry-run',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_p, req) => {
      sent.push(req.url)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, sent }
}

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!

describe('semantic preflight (static, 0 sends)', () => {
  it('rejects kovo.args writes; never rejects unawaited kovo.* requests (scope.drain records them)', () => {
    for (const script of [
      `kovo.args.statePath = '/coupon/balance'`,
      `kovo.args['effect'] = 'payout'`,
      `delete kovo.args.tamperKind`,
      `kovo.args.n++`,
    ]) {
      const out = lint(script)
      assert.equal(out?.diagnostic.code, 'preflight_readonly_args_write', script)
      assert.match(out!.diagnostic.fix.join('\n'), /kovo\.bind\(\{ params:/, script)
    }
    for (const script of [
      `kovo.http('alice', '/x', { method: 'POST', json: {} })`,
      `kovo.http('alice', 'GET /x')`,
      `kovo.browser.visit('alice', '/x')`,
      `kovo.ws('alice', '/socket')`,
    ]) {
      assert.equal(lint(script), null, script)
    }
  })

  it('never blocks dynamic or legitimately extra shapes (Law #3)', () => {
    for (const script of [
      `const r = kovo.args.role\nawait kovo.http('a', '/p', { role: r })\nawait kovo.http('a', '/p', { role: 'afterread' })`,
      `await kovo.diff({ probe: () => kovo.http('a', '/p') })\nawait kovo.http('a', '/p', { role: 'probe2' })`,
      `await kovo.http('a', '/p', { role: 'setup' })`,
      `const p = kovo.http('a', '/x')\nawait kovo.http('a', '/y')\nawait p`,
      `await Promise.all([1, 2].map(() => kovo.http('a', '/r', { method: 'POST', json: {} }).then(x => (kovo.bind({ parallel: [x] }), x))))`,
      `return kovo.http('a', '/x')`,
      `const x = kovo.args.statePath\nconst copy = { ...kovo.args }\ncopy.k = 1`,
      `const kovo = { get: async () => 1, args: {} }\nkovo.args.k = 1\nkovo.get()`,
      `const opts = { role: 'afterread' }\nawait kovo.http('a', '/p', opts)`,
      // Role tags are reasoned about by the agent + settlement, never hard-rejected by a typo heuristic.
      `kovo.bind({ beforeRead: await kovo.http('alice', '/p') })\nawait kovo.http('alice', '/p', { role: 'afterread' })`,
    ])
      assert.equal(lint(script), null, script)
    assert.equal(
      lint(`await kovo.http('a', '/f', { role: 'benignControll' })`, 'file_boundary'),
      null,
    )
    assert.equal(lint(`await kovo.http('a', '/p', { role: 'afterread' })`, 'xss_dom'), null)
  })

  it('an unawaited kovo.* request runs and its exchange is recorded (drained before settlement)', async () => {
    const { host, sent } = countingHost()
    const out = await host.runProofScript({
      oracle: 'csrf_bypass',
      script: `kovo.diff({ probe: () => kovo.http('alice', '/profile', { method: 'POST', json: {} }) }).then(d => d.probe)`,
    })
    assert.notEqual(out.preflightRefused, true, JSON.stringify(out))
    assert.ok(
      sent.some(u => u.endsWith('/profile')),
      `sent ${JSON.stringify(sent)}`,
    )
    assert.match((out.trace ?? []).join('\n'), /#1 alice \[probe\] POST \/profile -> 200/)
  })

  it('the host rejects before any round and stays under the preflight budget', async () => {
    const { host, sent } = countingHost()
    const out = await host.runProofScript({
      oracle: 'csrf_bypass',
      script: `kovo.args.statePath = '/x'\nawait kovo.diff({ probe: () => kovo.http('alice', '/profile', { method: 'POST', json: {} }) })`,
    })
    assert.equal(out.reasonCode, 'preflight_readonly_args_write')
    assert.equal(out.errorClass, 'script_error')
    assert.deepEqual(sent, [])
    const script = Array.from(
      { length: 12 },
      (_, i) =>
        `await kovo.diff({ probe: () => kovo.http('alice', '/r${i}', { method: 'POST', json: { n: ${i} } }) })`,
    ).join('\n')
    lint(script)
    const ms = Array.from({ length: 15 }, () => {
      const t0 = performance.now()
      lint(script)
      return performance.now() - t0
    })
    assert.ok(median(ms) < 15, `median preflight ${median(ms).toFixed(2)}ms`)
  })
})

describe('dryRun: preflight + registry contract checklist, 0 sends', () => {
  const RACE = `
    const r = await kovo.http('alice', '/coupons', { method: 'POST', json: {} })
    kovo.bind({ freshState: r })
    kovo.bind({ beforeRead: await kovo.http('alice', '/coupon') })
    await Promise.all([1, 2].map(() => kovo.http('alice', '/redeem', { method: 'POST', json: {} }).then(x => (kovo.bind({ parallel: [x] }), x))))
    kovo.bind({ serial: [await kovo.http('alice', '/redeem', { method: 'POST', json: {} })] })
  `
  it('names the missing roles / mints / params; a complete script is ready', async () => {
    const { host, sent } = countingHost()
    const gaps = await host.runProofScript(
      { oracle: 'serial_twin_race', script: RACE },
      { dryRun: true },
    )
    assert.equal(gaps.confirmed, false)
    assert.equal(gaps.reasonCode, 'dry_run_contract_gaps')
    assert.deepEqual(gaps.expectedRoles?.missing, ['afterRead'])
    assert.match(
      gaps.hint ?? '',
      /roles ok \[freshState, beforeRead, parallel, serial\] missing \[afterRead\]/,
    )
    assert.match(gaps.hint ?? '', /mints missing \[mutationCanary\]; params missing \[statePath\]/)
    const ready = await host.runProofScript(
      {
        oracle: 'serial_twin_race',
        script: `${RACE}\nkovo.mint('mutationCanary')\nkovo.bind({ params: { statePath: '/coupon/balance' } })
          kovo.bind({ afterRead: await kovo.http('alice', '/coupon') })`,
      },
      { dryRun: true },
    )
    assert.equal(ready.reasonCode, 'dry_run_ready', ready.hint ?? '')
    const dynamic = await host.runProofScript(
      {
        oracle: 'serial_twin_race',
        script: `for (const role of kovo.args.roles) await kovo.http('alice', '/x', { role })`,
      },
      { dryRun: true },
    )
    assert.match(
      dynamic.hint ?? '',
      /roles unknown \[freshState, beforeRead, parallel, serial, afterRead\]/,
    )
    const lintFail = await host.runProofScript(
      { oracle: 'serial_twin_race', script: `kovo.args.statePath = 'x'` },
      { dryRun: true },
    )
    assert.equal(lintFail.reasonCode, 'preflight_readonly_args_write')
    const ms = Array.from({ length: 10 }, () => {
      const t0 = performance.now()
      void host.runProofScript({ oracle: 'serial_twin_race', script: RACE }, { dryRun: true })
      return performance.now() - t0
    })
    assert.ok(median(ms) < 20, `median dry run ${median(ms).toFixed(2)}ms`)
    assert.deepEqual(sent, [], 'a dry run never sends')
  })
})

describe('browser_exec routing', () => {
  it('xss_* routes to the attested browser_exec settlement, never a weaker single-hop one', async () => {
    const { host } = countingHost()
    for (const oracle of ['xss_stored', 'xss_reflected', 'xss_dom']) {
      assert.equal(host.routesOracle(oracle), true, oracle)
      const out = await host.runProofScript({
        oracle,
        script: `await kovo.diff({ probe: () => kovo.http('alice', '/board') })`,
      })
      assertRejected(out, oracle, /^browser_exec_missing_probe_navigation$/)
    }
  })
})

describe('protocol_state settlement v2 (vuln confirms, clean twin rejects)', () => {
  const raceTwin = (role: 'parallel' | 'serial') => `
    {
      const fresh = await kovo.http('member', kovo.args.base + '/coupons', { method: 'POST', json: {} })
      kovo.bind({ freshState: fresh })
      const code = fresh.json().code
      kovo.bind({ beforeRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + code) })
      const send = () => kovo.http('member', kovo.args.base + '/redeem', { method: 'POST', json: { code }, role: '${role}' })
      ${role === 'parallel' ? 'await Promise.all([send(), send(), send()])' : 'for (let i = 0; i < 3; i++) await send()'}
      kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + code) })
    }`
  const RACE = `${raceTwin('parallel')}\n${raceTwin('serial')}`

  it('serial_twin_race: server-served fresh state + pointer / dotted statePath (bind params vs --args)', async () => {
    const bound = `kovo.bind({ params: { statePath: '/coupon/balance' } })\n${RACE}`
    assertConfirmed(await prove('serial_twin_race', bound, 'vuln'), 'race vuln (bind pointer)')
    const clean = await prove('serial_twin_race', RACE, 'clean', { statePath: 'coupon.balance' })
    assertRejected(clean, 'race clean (--args dotted)', /serial_twin_race_parallel_within_limit/)
    const conflict = await prove('serial_twin_race', bound, 'vuln', { statePath: 'coupon.other' })
    assertRejected(conflict, 'race conflicting params', /sandbox_api_misuse/)
    assert.match(conflict.hint ?? '', /conflicts with --args statePath/)
  })

  it('serial_twin_race: unbound fresh state and a missing burst fail fast with crisp diagnostics', async () => {
    const shared = `
      kovo.bind({ beforeRead: await kovo.http('member', kovo.args.base + '/coupon?code=x') })
      kovo.bind({ parallel: [await kovo.http('member', kovo.args.base + '/redeem', { method: 'POST', json: { code: 'x' } })] })
      kovo.bind({ serial: [await kovo.http('member', kovo.args.base + '/redeem', { method: 'POST', json: { code: 'x' } })] })
      kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/coupon?code=x') })`
    const unbound = await prove('serial_twin_race', shared, 'vuln', {
      statePath: ['coupon', 'balance'],
    })
    assertRejected(unbound, 'shared state', /^race_fresh_state_unbound$/)
    assert.match(
      unbound.hint ?? '',
      /parallel twin has no role:'freshState'.*serves ONE value every arm of the twin sends/,
    )
    const noSerial = await prove('serial_twin_race', raceTwin('parallel'), 'vuln', {
      statePath: '/coupon/balance',
    })
    assertRejected(noSerial, 'no serial burst', /^race_burst_missing$/)
    assert.match(noSerial.hint ?? '', /no role:'serial' burst exchange/)
  })

  // RACE-FRESH-STATE-FP / RACE-ENDPOINT-ATTRIBUTION: every mixed_op_race run registers on its own served invite.
  const SERIAL_PAIR = 'await kovo.http(spec())\n      await kovo.http(spec())'
  const inviteRun = (role: 'parallel' | 'serial', reuseSpent: boolean) => `
    {
      const fresh = await kovo.http('member', kovo.args.base + '/invites', { method: 'POST', json: {} })
      kovo.bind({ freshState: fresh })
      const own = fresh.json().token
      ${role === 'serial' ? 'spent = own' : ''}
      const invite = ${reuseSpent ? 'spent' : 'own'}
      const url = kovo.args.base + '/register'
      const spec = () => ({ persona: 'member', method: 'POST', url, json: { invite, name: kovo.mint('mutationCanary') }, role: '${role}' })
      ${role === 'parallel' ? 'await kovo.sync([() => kovo.http(spec()), () => kovo.http(spec())])' : SERIAL_PAIR}
      kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/members') })
    }`
  const inviteRace = (reuseSpent: boolean) =>
    [
      "kovo.bind({ params: { invariant: 'count_exceeds_serial', allowedLimit: 1 } })",
      "let spent = ''",
      // Serial control first: a released barrier arm is never replayed serially afterwards.
      inviteRun('serial', false),
      inviteRun('parallel', reuseSpent),
    ].join('\n')

  it('mixed_op_race: per-run fresh invites confirm on the race target; the clean twin rejects', async () => {
    const vuln = await prove('mixed_op_race', inviteRace(false), 'vuln')
    assertConfirmed(vuln, 'invite race vuln (own fresh token per run)')
    assert.equal(vuln.pathTemplate, '/vuln/register', 'attributed to the raced op, never afterRead')
    const clean = await prove('mixed_op_race', inviteRace(false), 'clean')
    assertRejected(clean, 'invite race clean', /mixed_op_race_serial_also_exceeds_limit/)
  })

  // The parallel run's arms send the serial run's spent invite, not the one its own freshState served: the host binds
  // no fresh state for it (the kernel's own reuse guard is pinned by kernel-mixed-race-fresh-state-custody).
  it("mixed_op_race: a parallel run replaying the serial control's spent invite rejects (0 FP)", async () => {
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove('mixed_op_race', inviteRace(true), variant)
      assertRejected(out, `spent-invite reuse (${variant})`, /fresh_state_unbound$/)
    }
  })

  it('csrf_bypass: a form-urlencoded probe ({ form: { displayName: c } }) carries the canary', async () => {
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const token = (await kovo.http('victim', kovo.args.base + '/csrf')).json().token
      const valid = { displayName: 'ctl-name-1', csrf: token }
      kovo.bind({ control: await kovo.http('victim', url, { method: 'POST', json: valid }) })
      kovo.bind({ unauthControl: await kovo.http('anonymous', url, { method: 'POST', form: { displayName: 'anon-name-1' } }) })
      kovo.bind({ beforeRead: await kovo.http('victim', url) })
      const headers = { origin: 'https://fixture-d.invalid' }
      await kovo.diff({ probe: () => kovo.http('victim', url, { method: 'POST', form: { displayName: c }, headers, csrf: 'omit' }) })
      kovo.bind({ afterRead: await kovo.http('victim', url) })`
    // The live fact log carries the broker-attested wire credential provenance, so the probe's victim cookie is
    // attested browser-ambient even with a CSRF token in the control's body; the token is the one the target
    // issued to the victim in-script (a settlement-arg token never attests).
    assertConfirmed(await prove('csrf_bypass', s, 'vuln'), 'csrf form vuln')
    assertRejected(
      await prove('csrf_bypass', s, 'clean'),
      'csrf form clean',
      /csrf_bypass_probe_rejected/,
    )
  })

  it('authority_twin_mass_assign: "/plan", "plan" and ["plan"] path params settle identically', async () => {
    const steps = (prefix: string) =>
      [
        prefix,
        `await kovo.http('member', kovo.args.base + '/account/reset', { method: 'POST', json: {} })`,
        `await kovo.http('member', kovo.args.base + '/openapi.json')`,
        `kovo.bind({ beforeRead: await kovo.http('member', kovo.args.base + '/account') })`,
        `kovo.bind({ benignControl: await kovo.http('member', kovo.args.base + '/account', { method: 'PATCH', json: { name: 'benign-name-2' } }) })`,
        `kovo.bind({ twinRead: await kovo.http('member', kovo.args.base + '/account') })`,
        `await kovo.diff({ probe: () => kovo.http('member', kovo.args.base + '/account', { method: 'PATCH', json: { name: 'benign-name-2', plan: 'pro' } }) })`,
        `kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/account') })`,
      ].join('\n')
    const pointer = {
      restrictedWritePath: '/plan',
      restrictedReadPath: '/account/plan',
      benignFieldPath: '/name',
    }
    const dotted = {
      restrictedWritePath: 'plan',
      restrictedReadPath: 'account.plan',
      benignFieldPath: 'name',
    }
    const arrays = {
      restrictedWritePath: ['plan'],
      restrictedReadPath: ['account', 'plan'],
      benignFieldPath: ['name'],
    }
    const common = { vulnClass: 'mass_assignment', benignReadPath: 'account.name' }
    assertConfirmed(
      await prove('authority_twin_mass_assign', steps(''), 'vuln', { ...common, ...pointer }),
      'mass /ptr',
    )
    assertConfirmed(
      await prove('authority_twin_mass_assign', steps(''), 'vuln', { ...common, ...arrays }),
      'mass [arr]',
    )
    const inScript = steps(`kovo.bind({ params: ${JSON.stringify({ ...common, ...dotted })} })`)
    assertConfirmed(await prove('authority_twin_mass_assign', inScript, 'vuln'), 'mass bind dotted')
    const clean = await prove('authority_twin_mass_assign', inScript, 'clean')
    assertRejected(clean, 'mass clean', /authority_twin_mass_assign_restricted_not_persisted/)
    const bad = await prove('authority_twin_mass_assign', steps(''), 'vuln', {
      ...common,
      ...pointer,
      restrictedWritePath: 'a..b',
    })
    assertRejected(bad, 'malformed path', /^protocol_state_param_malformed$/)
    assert.match(bad.hint ?? '', /restrictedWritePath "a\.\.b": json path: segment \[1\]/)
    assert.match(
      bad.hint ?? '',
      /authority_twin_mass_assign: role:'beforeRead' < role:'benignControl'/,
    )
    assert.ok(sends > 0)
  })
})

describe('registry role synonyms', () => {
  it('canonical tag first, else its ORACLE_SPEC_REGISTRY synonym', () => {
    const ex = (roleTag: string) => ({ roleTag, id: roleTag })
    const fb = oracleModeContractsOf('file_boundary', undefined)
    assert.equal(firstRoleArm([ex('probe'), ex('control')], fb, 'variant')?.id, 'probe')
    assert.equal(firstRoleArm([ex('control')], fb, 'benignControl')?.id, 'control')
    assert.equal(firstRoleArm([ex('probe'), ex('variant')], fb, 'variant')?.id, 'variant')
    const asm = oracleModeContractsOf('auth_state_machine', undefined)
    assert.equal(firstRoleArm([ex('transition')], asm, 'probe')?.id, 'transition')
    assert.equal(firstRoleArm([ex('readback')], asm, 'afterRead')?.id, 'readback')
    const hdr = oracleModeContractsOf('open_redirect', undefined)
    assert.deepEqual(
      hdr.map(m => m.mode),
      ['open_redirect'],
    )
    assert.equal(firstRoleArm([ex('benignControl')], hdr, 'control')?.id, 'benignControl')
    // A contract without the synonym never borrows another oracle's alias.
    const csrf = oracleModeContractsOf('csrf_bypass', undefined)
    assert.equal(firstRoleArm([ex('transition')], csrf, 'probe'), undefined)
  })
})
