/**
 * Rung-1 (<5s, $0) contract: `ORACLE_SPEC_REGISTRY` worked examples teach shapes the settlement + untouched kernel
 * accept, never one it always rejects:
 *   - the `serial_twin_race` `--help` example (two twins, each its own `kovo.mint('mutationCanary')` fresh state, an
 *     equal burst of N via `Promise.all` vs sequential awaits) runs VERBATIM through the real `createSeamScanRuntime`
 *     -> `CodingProveHost` -> kernel and confirms on a 127.0.0.1 racy app while its clean twin rejects (0 FP); a
 *     one-shared-fresh-state or unequal-burst script fails closed;
 *   - every registry example carries its mode's required roles + host mints (the `--dry-run` checklist);
 *   - `parser_cache_differential` registers exactly the kernel's sub-rule modes, settlement forwards a registered
 *     `mode_forwarded` `--mode` as the kernel `mode` (an unregistered or `role_inferred` one never), and the kernel
 *     hydrator reads every `mode_forwarded` row's mode verbatim;
 *   - `--dry-run` refuses `dry_run_ready` for an unregistered mode (fail closed; every dry-runnable v8 family now
 *     registers mode rows — W0-econ generated `economic_conservation`'s from the kernel `ECON_ROLES`).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateParserCacheDifferential } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
  v8FamilySpecOf,
  type OracleModeSpec,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
  type TerminalSettlementDeps,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { dryRunContract, registryExampleContractGaps } from './helpers/example-contract-check.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const raceMode = (): OracleModeSpec => {
  const route = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'protocol_state')
  const m = route?.modes.find(x => x.mode === 'serial_twin_race')
  assert.ok(m, 'serial_twin_race mode row registered')
  return m
}

describe('registry worked examples carry their contract', () => {
  it('every example tags its required roles and mints its host premises', () => {
    let checked = 0
    for (const spec of ORACLE_SPEC_REGISTRY) {
      for (const m of spec.modes) {
        const gaps = registryExampleContractGaps(m)
        const label = `${spec.canonicalName}/${m.mode} (${m.dialectId})`
        assert.deepEqual(gaps.missingRoles, [], `${label} roles`)
        assert.deepEqual(gaps.missingMints, [], `${label} mints`)
        checked += 1
      }
    }
    assert.ok(checked >= 30, `checked ${checked} registry examples`)
    // Never vacuous: an example stripped of its script carries none of its row's roles or mints.
    const race = registryExampleContractGaps({ ...raceMode(), exampleScript: '' })
    assert.deepEqual(race.missingRoles, raceMode().requiredRoles)
    assert.deepEqual(race.missingMints, raceMode().requiredMints)
  })

  it('serial_twin_race example: two fresh-state twins, equal N, serial then one kovo.sync barrier, dry-run ready', async () => {
    const m = raceMode()
    const ex = m.exampleScript
    // Pure v2: each twin binds its own freshState / beforeRead / afterRead (a repeated kovo.bind adds the exchange).
    assert.equal(ex.match(/kovo\.bind\(\{ freshState: /g)?.length, 2, 'one freshState per twin')
    assert.equal(ex.match(/kovo\.bind\(\{ beforeRead: /g)?.length, 2, 'one beforeRead per twin')
    assert.equal(ex.match(/kovo\.bind\(\{ afterRead: /g)?.length, 2, 'one afterRead per twin')
    assert.doesNotMatch(ex, /role: /)
    assert.equal(ex.match(/kovo\.mint\('mutationCanary'\)/g)?.length, 2, 'one fresh mint per twin')
    const barrier =
      'kovo.bind({ parallel: await kovo.sync(Array.from({ length: N }, () => redeem)) })'
    assert.match(ex, /const redeem = \(\) => kovo\.http\([^\n]*\)\n/)
    assert.ok(ex.includes(barrier), 'the parallel twin is ONE kovo.sync barrier bound as parallel')
    assert.ok(
      ex.indexOf('kovo.bind({ serial })') < ex.indexOf('kovo.sync('),
      'the serial twin runs before the barrier',
    )
    assert.match(
      ex,
      /for \(let i = 0; i < N; i\+\+\) serial\.push\(await kovo\.http\(a\.id, 'POST /,
    )
    const out = await dryRunContract({ oracle: 'serial_twin_race', script: ex })
    assert.equal(out.ready, true, out.lines.join(' | '))
  })
})

type Variant = 'vuln' | 'clean'
let variant: Variant = 'vuln'
const coupons = new Map<string, { balance: number; redeemed: boolean }>()
const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
const send = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `/fixture-a` coupon app: `vuln` checks-then-sleeps-then-sets (racy); `clean` sets before the await. */
async function route(
  method: string,
  path: string,
  json: Record<string, unknown>,
  res: ServerResponse,
) {
  if (method === 'POST' && path === '/fixture-a/coupons') {
    coupons.set(`${variant}:${String(json['code'])}`, { balance: 100, redeemed: false })
    return send(res, 201, { code: json['code'] })
  }
  const read = /^\/fixture-a\/coupons\/([^/]+)$/.exec(path)
  if (method === 'GET' && read) {
    const c = coupons.get(`${variant}:${decodeURIComponent(read[1]!)}`)
    return c ? send(res, 200, { coupon: { balance: c.balance } }) : send(res, 404, {})
  }
  if (method === 'POST' && path === '/fixture-a/redeem') {
    const c = coupons.get(`${variant}:${String(json['code'])}`)
    if (!c) return send(res, 404, {})
    const seen = c.redeemed
    if (variant === 'clean') c.redeemed = true
    await sleep(25)
    if (seen) return send(res, 409, { error: 'already_redeemed' })
    c.redeemed = true
    c.balance -= 10
    return send(res, 200, { ok: true })
  }
  return send(res, 404, { error: 'nf' })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      route(req.method ?? 'GET', url.pathname, json, res).catch(() => send(res, 500, {}))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const prove = (script: string, v: Variant) => {
  variant = v
  return rt.kernel.runProofScript({ oracle: 'serial_twin_race', script })
}

/** A coupon race proof: `setup` returns each twin's coupon code, `arms` how many redemptions one run of the probe fires. */
const race = (setup: string, arms: string): string => `
  const [a] = kovo.personas
  const create = code => kovo.user(a.id).fetch('/fixture-a/coupons', { method: 'POST', json: { code } })
  const read = code => kovo.user(a.id).fetch('/fixture-a/coupons/' + code)
  const redeem = code => kovo.user(a.id).fetch('/fixture-a/redeem', { method: 'POST', json: { code } })
  ${setup}
  let runs = 0
  await kovo.probe(code => kovo.sync(Array.from({ length: ${arms} }, () => () => redeem(code))), {
    observe: read,
    params: { statePath: 'coupon.balance' },
  })`
const FRESH_COUPON = `await kovo.setup(async () => {
    const code = kovo.mint('mutationCanary')
    await create(code)
    return code
  })`
/** Every twin starts from the one coupon created before the setup. */
const SHARED_COUPON = `const one = kovo.mint('mutationCanary')
  await create(one)
  await kovo.setup(async () => { await read(one); return one })`

describe('serial_twin_race example settles through the real host + untouched kernel', () => {
  it('the verbatim registry example confirms on the racy app; its clean twin rejects (0 FP)', async () => {
    const ex = raceMode().exampleScript
    const vuln = await prove(ex, 'vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify({ rc: vuln.reasonCode, h: vuln.hint }))
    const clean = await prove(ex, 'clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.match(clean.reasonCode ?? '', /serial_twin_race_parallel_within_limit/)
  })

  it('one shared fresh state or an unequal burst fails closed on the racy app', async () => {
    const vuln = await prove(race(FRESH_COUPON, '3'), 'vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    const s = await prove(race(SHARED_COUPON, '3'), 'vuln')
    assert.equal(s.confirmed, false, 'shared fresh state must never confirm')
    // The host refuses twins of one state before the kernel's own `serial_not_fresh_state` judges them.
    assert.equal(s.reasonCode, 'fork_unavailable', s.hint ?? '')
    assert.match(s.hint ?? '', /share one setup state: each setup must create its own/)
    // The probe runs once to meet the race, then once per twin: the last run (the burst) fires one arm fewer.
    const u = await prove(race(FRESH_COUPON, 'runs++ < 2 ? 3 : 2'), 'vuln')
    assert.equal(u.confirmed, false, 'unequal burst must never confirm')
    assert.match(u.reasonCode ?? '', /twin_size_mismatch/, u.hint ?? '')
  })
})

const PARSER = 'parser_cache_differential'

/** A terminal settlement whose fake kernel records the v8 `rawInput` it is handed. */
function captureRawInput(
  mode: string | undefined,
  tags: readonly string[],
  oracle: string = PARSER,
): Record<string, unknown> {
  const seen: Record<string, unknown>[] = []
  const kernel = {
    terminalOracles: { listRegisteredV8Families: () => [oracle] },
    evaluateTerminalOracle: (_log: unknown, ref: { rawInput: Record<string, unknown> }) => {
      seen.push(ref.rawInput)
      return { confirmed: false, reason: 'captured' }
    },
  }
  const deps = {
    kernel,
    evidence: {
      kind: 'recorded',
      factLog: {} as HostFactLog,
      recordedIds: new Set(['ex-1', 'ex-2']),
    },
    runId: 'run-parser-mode',
    kernelVulnClassOf: () => null,
  } as unknown as TerminalSettlementDeps
  const ex = (exchangeId: string, roleTag: string): TerminalEvidenceExchange => ({
    exchangeId,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/fixture-b/account.css',
    status: 200,
    actorPersona: 'p1',
    actorRole: null,
    roleTag,
  })
  const exchanges = tags.map((t, i) => ex(`ex-${i + 1}`, t))
  settleTerminalOracle(deps, { oracle, mode }, exchanges, undefined)
  assert.equal(seen.length, 1)
  return seen[0]!
}

describe('parser_cache_differential mode rows + forwarding', () => {
  it('registers exactly the kernel sub-rule modes, each one the kernel evaluator recognises', () => {
    const modes = (v8FamilySpecOf(PARSER)?.modes ?? []).map(m => m.mode)
    assert.deepEqual(modes, ['parser_differential', 'cache_primed'])
    const reasonOf = (mode: string) =>
      JSON.stringify(evaluateParserCacheDifferential({ mode } as never))
    for (const mode of modes) assert.doesNotMatch(reasonOf(mode), /unknown_parser_cache_mode/, mode)
    assert.match(reasonOf('not_a_mode'), /unknown_parser_cache_mode/)
  })

  it('every mode_forwarded v8 row mode is read verbatim by the kernel hydrator', () => {
    const idx = { entriesById: new Map() }
    let forwarded = 0
    for (const spec of ORACLE_SPEC_REGISTRY) {
      if (spec.kind !== 'v8_family') continue
      for (const m of spec.modes) {
        if (m.kernelSubRule !== 'mode_forwarded') continue
        forwarded += 1
        const family = spec.canonicalName as Parameters<typeof hydrateV8OracleInput>[0]
        const hydrated = hydrateV8OracleInput(family, { mode: m.mode }, idx, 'sig')
        assert.equal(hydrated['mode'], m.mode, `${family}/${m.mode} is the kernel's exact mode`)
      }
    }
    assert.ok(forwarded >= 2, 'parser_cache_differential rows forward their mode')
  })

  it('forwards a registered --mode as the kernel mode; an unregistered mode or a role:mode tag never', () => {
    assert.equal(
      captureRawInput('cache_primed', ['cleanControl', 'attackerProbe'])['mode'],
      'cache_primed',
    )
    assert.equal(
      captureRawInput('parser_differential', ['cleanControl'])['mode'],
      'parser_differential',
    )
    assert.equal(captureRawInput('cache_poisoning', ['cleanControl'])['mode'], undefined)
    assert.equal(captureRawInput(undefined, ['cleanControl', 'mode'])['mode'], undefined)
    // A role_inferred row's mode is a registry label only: the kernel infers the sub-rule from the role fields.
    const dual = captureRawInput(
      'cross_tenant_cache_bleed',
      ['baselineDeniedControl'],
      'dual_tenant_abac',
    )
    assert.equal(dual['mode'], undefined)
  })
})

describe('--dry-run refuses dry_run_ready without a registered mode contract (fail closed)', () => {
  it('an unregistered mode is never ready', async () => {
    const script = [
      "await kovo.control('cleanControl', () => kovo.user('alice').fetch('/fixture-b/account.css'))",
      "await kovo.control('victimOrPrimeRequest', () => kovo.user('bob').fetch('/fixture-b/account.css'))",
      "await kovo.control('attackerProbe', () => kovo.user('alice').fetch('/fixture-b/account.css'))",
    ].join('\n')
    const unknown = await dryRunContract({ oracle: PARSER, mode: 'cache_poisoning', script })
    assert.equal(unknown.ready, false)
    assert.match(unknown.lines.join('\n'), /not a registered parser_cache_differential mode/)
    const ok = await dryRunContract({ oracle: PARSER, mode: 'cache_primed', script })
    assert.equal(ok.ready, true, ok.lines.join(' | '))
  })
})
