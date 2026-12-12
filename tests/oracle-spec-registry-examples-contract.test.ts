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
 *   - `--dry-run` refuses `dry_run_ready` for a family with zero mode rows or an unregistered mode (fail closed).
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
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
  type TerminalSettlementDeps,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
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
        const out = proofContractChecklist({
          oracle: spec.canonicalName,
          mode: m.mode,
          script: m.exampleScript,
        })
        // A dialect sharing its mode name with an earlier row is resolved to that row: not checkable by mode.
        const line = out.lines.find(l => l.startsWith(`mode ${m.mode} (${m.dialectId})`))
        if (line === undefined) continue
        checked += 1
        assert.doesNotMatch(line, /roles [^;]*missing/, `${spec.canonicalName}/${m.mode}`)
        assert.doesNotMatch(line, /mints [^;]*missing/, `${spec.canonicalName}/${m.mode}`)
      }
    }
    assert.ok(checked >= 30, `checked ${checked} registry examples`)
  })

  it('serial_twin_race example: two fresh-state twins, equal burst N, kovo.burst vs sequential, dry-run ready', () => {
    const m = raceMode()
    const ex = m.exampleScript
    assert.equal(ex.match(/role: 'freshState'/g)?.length, 2, 'one freshState per twin')
    assert.equal(ex.match(/kovo\.mint\('mutationCanary'\)/g)?.length, 2, 'one fresh mint per twin')
    assert.match(ex, /await kovo\.burst\(\{[^\n]*role: 'parallel' \}, N\)/)
    assert.match(ex, /for \(let i = 0; i < N; i\+\+\) await kovo\.post\([^\n]*role: 'serial'/)
    const out = proofContractChecklist({ oracle: 'serial_twin_race', script: ex })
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

/** A twin block in the example's own vocabulary (persona preamble binds `a`). */
const twin = (handle: string, role: 'parallel' | 'serial', n: number, fresh = true): string => {
  const call = `kovo.post(a.id, '/fixture-a/redeem', { json: { code: ${handle} }, role: '${role}' })`
  return [
    fresh ? `const ${handle} = kovo.mint('mutationCanary')` : '',
    fresh
      ? `await kovo.post(a.id, '/fixture-a/coupons', { json: { code: ${handle} }, role: 'freshState' })`
      : '',
    `await kovo.get(a.id, '/fixture-a/coupons/' + ${handle}, { role: 'beforeRead' })`,
    role === 'parallel'
      ? `await Promise.all(Array.from({ length: ${n} }, () => ${call}))`
      : `for (let i = 0; i < ${n}; i++) await ${call}`,
    `await kovo.get(a.id, '/fixture-a/coupons/' + ${handle}, { role: 'afterRead' })`,
  ].join('\n')
}
const PREAMBLE = "const [a] = kovo.personas\nkovo.bind({ params: { statePath: 'coupon.balance' } })"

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
    const shared = [PREAMBLE, twin('c1', 'parallel', 3), twin('c1', 'serial', 3, false)].join('\n')
    const s = await prove(shared, 'vuln')
    assert.equal(s.confirmed, false, 'shared fresh state must never confirm')
    assert.match(s.reasonCode ?? '', /serial_not_fresh_state/, s.hint ?? '')
    const unequal = [PREAMBLE, twin('c1', 'parallel', 3), twin('c2', 'serial', 2)].join('\n')
    const u = await prove(unequal, 'vuln')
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
  it('a family with zero mode rows, or an unregistered mode, is never ready', () => {
    const zero = proofContractChecklist({ oracle: 'economic_conservation', script: '' })
    assert.equal(zero.ready, false, zero.lines.join(' | '))
    assert.match(zero.lines.join('\n'), /registers no mode row/)
    const script = [
      "await kovo.get(a.id, '/fixture-b/account.css', { role: 'cleanControl' })",
      "await kovo.get(b.id, '/fixture-b/account.css', { role: 'victimOrPrimeRequest' })",
      "await kovo.get(a.id, '/fixture-b/account.css', { role: 'attackerProbe' })",
    ].join('\n')
    const unknown = proofContractChecklist({ oracle: PARSER, mode: 'cache_poisoning', script })
    assert.equal(unknown.ready, false)
    assert.match(unknown.lines.join('\n'), /not a registered parser_cache_differential mode/)
    const ok = proofContractChecklist({ oracle: PARSER, mode: 'cache_primed', script })
    assert.equal(ok.ready, true, ok.lines.join(' | '))
  })
})
