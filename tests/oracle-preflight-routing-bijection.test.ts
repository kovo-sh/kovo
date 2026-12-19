/**
 * Preflight ↔ settlement bijection for `kovo-run --prove <oracle>`: every name the prove host's preflight accepts
 * settles through a live route, a registered v8 family, or a kernel single-hop class whose terminal rule its receipt
 * can satisfy — never a terminal fallback that can only reject. Near-miss names (`xss`, `rce`, `injection`, ...)
 * either route to the live settlement of their taxonomy class or are refused at preflight naming the canonical routes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY, resolveReceiptRule } from '../src/server/oracle-spec.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  describeOracles,
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
  settlementOracleName,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { settlesCrossSite } from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** Kernel single-hop specs no prove receipt can satisfy (no host browser trace / probe nonce is ever cited). */
const TERMINAL_UNSATISFIABLE = new Set(['browser', 'impact:markup'])
/** Specs with dedicated live routes: a route-less name under one never settles through the terminal fallback. */
const DEDICATED_ROUTE = new Set([...TERMINAL_UNSATISFIABLE, 'impact:injection'])

function host() {
  const sent: string[] = []
  const ports = proveHostTestPorts()
  const h = createCodingProveHost({
    ...ports,
    runId: 'oracle-preflight-routing-bijection',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_p, req) => {
      sent.push(req.url)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { h, sent, kernel: ports.kernel }
}

/** Every name an engine could plausibly pass: routes, aliases, kernel labels, taxonomy aliases, v8 families. */
function candidateNames(v8: readonly string[]): string[] {
  const names = new Set<string>([
    ...describeOracles().flatMap(r => [r.canonical, ...r.aliases]),
    ...DEFAULT_ORACLE_SPEC_REGISTRY.list().flatMap(s => s.labels),
    ...VULN_TAXONOMY.flatMap(e => [e.id, ...e.aliases]),
    ...v8,
  ])
  return [...names].sort()
}

describe('oracle preflight ↔ routing bijection', () => {
  it('every preflight-accepted name settles live; none reaches a terminal-unsatisfiable checker', () => {
    const { h, kernel } = host()
    const specs = kernel.terminalOracles
    const v8: readonly string[] = specs.listRegisteredV8Families()
    const kernelResolves = (vc: string) => specs.resolveOracleSpec({ vulnClass: vc }) !== null
    let accepted = 0
    for (const name of candidateNames(v8)) {
      if (!h.routesOracle(name)) continue
      accepted++
      if (v8.includes(name)) continue
      const route = resolveOracleRoute(name)
      // `browser_csrf` settles inside the terminal arm through its own handler, never the terminal fallback.
      const terminal =
        route === null ||
        (['terminal', 'auth_state_machine'].includes(route.settlement) &&
          !settlesCrossSite({ oracle: name }))
      if (!terminal) {
        // A live route settles a route-table name (a near miss settles as the name its taxonomy maps to).
        assert.equal(resolveOracleRoute(settlementOracleName(name)), route, name)
        continue
      }
      const vc = resolveKernelVulnClass(name, kernelResolves)
      assert.notEqual(vc, null, `${name}: accepted but no kernel class`)
      const { rule, spec } = resolveReceiptRule(vc!)
      assert.notEqual(rule, 'none', `${name} -> ${vc}: terminal rule-less class`)
      const lands = route === null ? DEDICATED_ROUTE : TERMINAL_UNSATISFIABLE
      assert.ok(!lands.has(spec!.id), `${name} -> ${vc}: terminal fallback lands on ${spec!.id}`)
    }
    assert.ok(accepted > describeOracles().length, `accepted ${accepted}`)
  })

  it('no route-table name or alias is refused at preflight', () => {
    const { h } = host()
    for (const r of describeOracles())
      for (const n of [r.canonical, ...r.aliases]) assert.equal(h.routesOracle(n), true, n)
  })

  it('unambiguous near-miss names route to the live settlement of their taxonomy class', () => {
    const { h } = host()
    const expected: ReadonlyArray<readonly [string, string, string]> = [
      ['xss', 'xss_stored', 'xss_stored'],
      ['markup', 'xss_stored', 'xss_stored'],
      ['html_injection', 'xss_stored', 'xss_stored'],
      ['dom_xss', 'xss_stored', 'xss_dom'],
      ['template_injection', 'compute_expr', 'ssti'],
      ['rce', 'compute_expr', 'cmdi'],
      ['command_injection', 'compute_expr', 'cmdi'],
      ['nosql_injection', 'query_differential', 'nosqli'],
      ['lfi', 'file_boundary', 'path_traversal'],
    ]
    for (const [name, canonical, claim] of expected) {
      assert.equal(h.routesOracle(name), true, name)
      assert.equal(resolveOracleRoute(name)?.canonical, canonical, name)
      assert.equal(settlementOracleName(name), claim, name)
    }
    // Route-table names and live terminal classes keep their own spelling.
    for (const name of ['xss_reflected', 'sqli_error', 'auth_bypass', 'csrf', 'sqli'])
      assert.equal(settlementOracleName(name), name, name)
  })

  it('an ambiguous near miss is refused at preflight with the canonical routes it could mean', async () => {
    const { h, sent } = host()
    for (const name of ['injection', 'injection_input']) {
      assert.equal(h.routesOracle(name), false, name)
      const hint = oracleNotRoutableHint(name)
      for (const canonical of ['query_differential', 'compute_expr', 'file_boundary'])
        assert.ok(hint.includes(canonical), `${name}: ${hint}`)
      const out = await h.runProofScript({
        oracle: name,
        script: `await kovo.diff({ probe: () => kovo.http('alice', '/items') })`,
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'oracle_not_routable', name)
      assert.equal(out.preflightRefused, true, name)
    }
    assert.deepEqual(sent, [], 'a preflight refusal never sends')
  })

  it('a terminal-unsatisfiable or rule-less kernel label with no live route is refused', () => {
    const { h, kernel } = host()
    const v8: readonly string[] = kernel.terminalOracles.listRegisteredV8Families()
    for (const name of ['postmessage', 'cache_poisoning']) {
      assert.equal(h.routesOracle(name), false, name)
      assert.ok(!v8.includes(name), name)
    }
  })

  it('route-table names keep their kernel.prove class; route-less near misses never land on a dead rule', () => {
    const { kernel } = host()
    const specs = kernel.terminalOracles
    const kernelResolves = (vc: string) => specs.resolveOracleSpec({ vulnClass: vc }) !== null
    // Routed injection aliases keep the live host-expression single-hop path.
    for (const name of ['ssti', 'cmdi', 'sqli_error', 'nosqli', 'path_traversal', 'xss_stored'])
      assert.equal(resolveKernelVulnClass(name, kernelResolves), name, name)
    for (const name of ['xss', 'markup', 'dom_xss', 'postmessage', 'cache_poisoning', 'injection'])
      assert.ok(
        !TERMINAL_UNSATISFIABLE.has(
          resolveReceiptRule(resolveKernelVulnClass(name, kernelResolves) ?? '').spec?.id ?? '',
        ),
        name,
      )
  })

  it('a near-miss xss name settles through attested browser execution, not the terminal fallback', async () => {
    const { h } = host()
    for (const oracle of ['xss', 'markup', 'html_injection']) {
      const out = await h.runProofScript({
        oracle,
        script: `await kovo.diff({ probe: () => kovo.http('alice', '/board') })`,
      })
      assert.equal(out.confirmed, false, oracle)
      assert.match(out.reasonCode ?? '', /^browser_exec_/, `${oracle}: ${out.reasonCode}`)
    }
  })
})
