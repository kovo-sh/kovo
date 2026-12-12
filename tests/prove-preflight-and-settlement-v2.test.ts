/**
 * Rung-1 (<5s, $0) agent-devex v2 preflight + settlement contracts through the real `createSeamScanRuntime` ->
 * `CodingProveHost` -> untouched confirmation kernel, against one 127.0.0.1 app with a vulnerable and a clean twin:
 *   - semantic preflight: `kovo.args` writes reject with 0 sends; role tags are never rejected, and dynamic scripts
 *     (computed roles, kept promises, extra labels) and bare unawaited `kovo.*` requests (drained) always pass;
 *   - `runProofScript(input, { dryRun: true })`: preflight + registry contract checklist, 0 sends;
 *   - `xss_*` oracles route to the attested `browser_exec` settlement (never a weaker single-hop one);
 *   - protocol-state settlement reads `--args` merged with `kovo.bind({ params })` through `parseProveJsonPath`
 *     (`'/a/b'`, `'a.b'`, `['a', 'b']`), decodes form-urlencoded CSRF probes, binds a race twin's fresh state via
 *     `kovo.adopt`, and names race gaps crisply instead of a silent shared-state kernel rejection;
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
  lintProofScriptBeforeRun,
  oracleModeContractsOf,
} from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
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
    // The target mints the coupon code itself (fresh state named by `kovo.adopt`, not by a host mint).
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
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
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
      `kovo.post('alice', '/x', { json: {} })`,
      `kovo.http('alice', 'GET /x')`,
      `kovo.browser.visit('alice', '/x')`,
      `kovo.ws('alice', '/socket')`,
    ]) {
      assert.equal(lint(script), null, script)
    }
  })

  it('never blocks dynamic or legitimately extra shapes (Law #3)', () => {
    for (const script of [
      `const r = kovo.args.role\nawait kovo.get('a', '/p', { role: r })\nawait kovo.get('a', '/p', { role: 'afterread' })`,
      `await kovo.get('a', '/p', { role: 'probe' })\nawait kovo.get('a', '/p', { role: 'probe2' })`,
      `await kovo.get('a', '/p', { role: 'setup' })`,
      `const p = kovo.get('a', '/x')\nawait kovo.get('a', '/y')\nawait p`,
      `await Promise.all([1, 2].map(() => kovo.post('a', '/r', { json: {}, role: 'parallel' })))`,
      `return kovo.get('a', '/x')`,
      `const x = kovo.args.statePath\nconst copy = { ...kovo.args }\ncopy.k = 1`,
      `const kovo = { get: async () => 1, args: {} }\nkovo.args.k = 1\nkovo.get()`,
      `const opts = { role: 'afterread' }\nawait kovo.get('a', '/p', opts)`,
      // Role tags are reasoned about by the agent + settlement, never hard-rejected by a typo heuristic.
      `await kovo.get('alice', '/p', { role: 'beforeRead' })\nawait kovo.get('alice', '/p', { role: 'afterread' })`,
    ])
      assert.equal(lint(script), null, script)
    assert.equal(
      lint(`await kovo.get('a', '/f', { role: 'benignControll' })`, 'file_boundary'),
      null,
    )
    assert.equal(lint(`await kovo.get('a', '/p', { role: 'afterread' })`, 'xss_dom'), null)
  })

  it('an unawaited kovo.* request runs and its exchange is recorded (drained before settlement)', async () => {
    const { host, sent } = countingHost()
    const out = await host.runProofScript({
      oracle: 'csrf_bypass',
      script: `kovo.post('alice', '/profile', { json: {}, role: 'probe' })`,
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
      script: `kovo.args.statePath = '/x'\nawait kovo.post('alice', '/profile', { json: {}, role: 'probe' })`,
    })
    assert.equal(out.reasonCode, 'preflight_readonly_args_write')
    assert.equal(out.errorClass, 'script_error')
    assert.deepEqual(sent, [])
    const script = Array.from(
      { length: 12 },
      (_, i) => `await kovo.post('alice', '/r${i}', { json: { n: ${i} }, role: 'probe' })`,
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
    const r = await kovo.post('alice', '/coupons', { json: {}, role: 'freshState' })
    await kovo.get('alice', '/coupon', { role: 'beforeRead' })
    await Promise.all([1, 2].map(() => kovo.post('alice', '/redeem', { json: {}, role: 'parallel' })))
    await kovo.post('alice', '/redeem', { json: {}, role: 'serial' })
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
          await kovo.get('alice', '/coupon', { role: 'afterRead' })`,
      },
      { dryRun: true },
    )
    assert.equal(ready.reasonCode, 'dry_run_ready', ready.hint ?? '')
    const dynamic = await host.runProofScript(
      {
        oracle: 'serial_twin_race',
        script: `for (const role of kovo.args.roles) await kovo.get('alice', '/x', { role })`,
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
        script: `await kovo.get('alice', '/board', { role: 'probe' })`,
      })
      assertRejected(out, oracle, /^browser_exec_missing_probe_navigation$/)
    }
  })
})

describe('protocol_state settlement v2 (vuln confirms, clean twin rejects)', () => {
  const raceTwin = (role: 'parallel' | 'serial') => `
    {
      const fresh = await kovo.post('member', kovo.args.base + '/coupons', { json: {}, role: 'freshState' })
      const code = kovo.adopt(fresh, '/code')
      await kovo.get('member', kovo.args.base + '/coupon?code=' + code, { role: 'beforeRead' })
      const send = () => kovo.post('member', kovo.args.base + '/redeem', { json: { code }, role: '${role}' })
      ${role === 'parallel' ? 'await Promise.all([send(), send(), send()])' : 'for (let i = 0; i < 3; i++) await send()'}
      await kovo.get('member', kovo.args.base + '/coupon?code=' + code, { role: 'afterRead' })
    }`
  const RACE = `${raceTwin('parallel')}\n${raceTwin('serial')}`

  it('serial_twin_race: adopted fresh state + pointer / dotted statePath (bind params vs --args)', async () => {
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
      await kovo.get('member', kovo.args.base + '/coupon?code=x', { role: 'beforeRead' })
      await kovo.post('member', kovo.args.base + '/redeem', { json: { code: 'x' }, role: 'parallel' })
      await kovo.post('member', kovo.args.base + '/redeem', { json: { code: 'x' }, role: 'serial' })
      await kovo.get('member', kovo.args.base + '/coupon?code=x', { role: 'afterRead' })`
    const unbound = await prove('serial_twin_race', shared, 'vuln', {
      statePath: ['coupon', 'balance'],
    })
    assertRejected(unbound, 'shared state', /^race_fresh_state_unbound$/)
    assert.match(
      unbound.hint ?? '',
      /parallel twin has no role:'freshState'.*kovo\.adopt\(freshRes/,
    )
    const noSerial = await prove('serial_twin_race', raceTwin('parallel'), 'vuln', {
      statePath: '/coupon/balance',
    })
    assertRejected(noSerial, 'no serial burst', /^race_burst_missing$/)
    assert.match(noSerial.hint ?? '', /no role:'serial' burst exchange/)
  })

  it('csrf_bypass: a form-urlencoded probe ({ form: { displayName: c } }) carries the canary', async () => {
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const token = (await kovo.get('victim', kovo.args.base + '/csrf')).json().token
      const valid = { displayName: 'ctl-name-1', csrf: token }
      await kovo.post('victim', url, { json: valid, role: 'control' })
      await kovo.post('anonymous', url, { form: { displayName: 'anon-name-1' }, role: 'unauthControl' })
      await kovo.get('victim', url, { role: 'beforeRead' })
      const headers = { origin: 'https://fixture-d.invalid' }
      await kovo.post('victim', url, { form: { displayName: c }, headers, csrf: 'omit', role: 'probe' })
      await kovo.get('victim', url, { role: 'afterRead' })`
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
        `await kovo.post('member', kovo.args.base + '/account/reset', { json: {} })`,
        `await kovo.get('member', kovo.args.base + '/openapi.json')`,
        `await kovo.get('member', kovo.args.base + '/account', { role: 'beforeRead' })`,
        `await kovo.patch('member', kovo.args.base + '/account', { json: { name: 'benign-name-2' }, role: 'benignControl' })`,
        `await kovo.get('member', kovo.args.base + '/account', { role: 'twinRead' })`,
        `await kovo.patch('member', kovo.args.base + '/account', { json: { name: 'benign-name-2', plan: 'pro' }, role: 'probe' })`,
        `await kovo.get('member', kovo.args.base + '/account', { role: 'afterRead' })`,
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
