/**
 * Mint-spec single source + tenant-topology-aware `Run facts:` oracle line. Rung 1, hermetic, `$0`, well under 5s.
 *
 *   - structured (record-returning) mint metadata has one source: `SDK_MINT_SPECS` (`oracle-spec-registry.ts`); the
 *     generated `kovo.d.ts` surface (`SDK_SURFACE_SPEC.mints`) covers exactly its kinds with matching shapes, and the
 *     rendered swarm prompts list them once, rendered from that surface (never a hand-typed list);
 *   - zero or one attested tenant marks cross-tenant mutation unavailable in the run facts;
 *     two tenants or an unresolved tenant add no topology restrictions;
 *   - the static head stays byte-identical across topologies (KV prefix).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  ORACLE_SPEC_REGISTRY,
  SDK_MINT_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

describe('structured mint specs derive from the one registry', () => {
  test('kovo.d.ts mint surface covers exactly SDK_MINT_SPECS with matching record / handle shapes', () => {
    assert.deepEqual(Object.keys(SDK_SURFACE_SPEC.mints).sort(), Object.keys(SDK_MINT_SPECS).sort())
    for (const [kind, spec] of Object.entries(SDK_MINT_SPECS)) {
      const surface = SDK_SURFACE_SPEC.mints[kind as keyof typeof SDK_SURFACE_SPEC.mints]
      assert.equal(surface.returns.trimStart().startsWith('{'), spec.returns === 'record', kind)
    }
  })

  test('rendered solo Root / child prompts list the mint kinds once, rendered from the registry (never hand-typed)', () => {
    const kinds = Object.keys(SDK_MINT_SPECS).sort()
    // A coordinating Root mints nothing and names no mint kind.
    assert.doesNotMatch(render([persona('a', 't1')], 'root'), /kovo\.mint\(/)
    for (const kind of ['root_solo', 'child_prover'] as const) {
      const prompt = render([persona('a', 't1')], kind)
      // The ONE mint-kind list: the Script API `- Mints:` line, rendered from `SDK_SURFACE_SPEC.mints`.
      const lines = prompt.split('\n').filter(l => l.startsWith('- Mints: kovo.mint('))
      assert.equal(lines.length, 1, `${kind}: one rendered mint line`)
      assert.deepEqual([...lines[0]!.matchAll(/'(\w+)'/g)].map(m => m[1]).sort(), kinds, kind)
      // Every other quoted mint kind the prompt names is a registered one (no stale or invented kind).
      for (const m of prompt.matchAll(/kovo\.mint\('(\w+)'/g))
        assert.ok(kinds.includes(m[1]!), `${kind} prompt names unregistered mint ${m[1]}`)
    }
  })
})

const ANON: SwarmFloorPersona = { id: 'anonymous', authenticated: false, tenant: null, role: null }
const persona = (id: string, tenant: string | null): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant,
  role: 'member',
})

const oracleNames = ORACLE_SPEC_REGISTRY.map(spec => spec.canonicalName)

function render(
  personas: readonly SwarmFloorPersona[],
  kind: 'root' | 'root_solo' | 'child_prover' = 'child_prover',
): string {
  const rt: WorkerPromptRuntime = {
    allowedOrigins: ['http://app.test'],
    personas,
    kernel: { listOracles: () => oracleNames },
    telemetry: { recordCounter: () => {} },
  }
  return buildWorkerSystemPrompt(rt, 'http://app.test/', kind)
}

const exceptions = (prompt: string): string[] =>
  prompt
    .split('\n')
    .filter(
      line =>
        line.startsWith('Unavailable this run ') || line.startsWith('Unwitnessed capability '),
    )

const CROSS_TENANT =
  'Unwitnessed capability (distinct_tenants): cross_tenant_read, cross_tenant_write, tenancy_handle_squat, ' +
  'egress_exfil, dual_tenant_abac'
const RANKED =
  'Unwitnessed capability (ranked_same_tenant_pair): intra_tenant_rbac, sensitive_disclosure'
const SAME_TENANT = 'Unwitnessed capability (same_tenant_principal_pair): cross_account_enrollment'

describe('Run facts: oracle exceptions are the capability manifest verdicts of the persona topology', () => {
  test('one attested tenant: every cross-tenant pairing oracle is unwitnessed distinct_tenants', () => {
    const prompt = render([ANON, persona('owner', 't1'), persona('member', 't1')])
    assert.deepEqual(exceptions(prompt), [CROSS_TENANT, RANKED])
  })

  test('anonymous-only runs additionally witness no distinct principal pair', () => {
    assert.deepEqual(exceptions(render([ANON])), [
      CROSS_TENANT,
      RANKED,
      'Unwitnessed capability (distinct_principal_pair): field_scope_rls, xss_stored, parser_cache_differential',
      SAME_TENANT,
    ])
  })

  test('two tenants witness distinct_tenants; an unresolved tenant witnesses nothing', () => {
    assert.deepEqual(exceptions(render([persona('a', 't1'), persona('b', 't2')])), [
      RANKED,
      SAME_TENANT,
    ])
    assert.deepEqual(exceptions(render([persona('a', 't1'), persona('b', null)])), [
      CROSS_TENANT,
      RANKED,
      SAME_TENANT,
    ])
  })

  test('static head is byte-identical across topologies and renders are deterministic', () => {
    const one = render([persona('a', 't1')])
    const two = render([persona('a', 't1'), persona('b', 't2')])
    const head = (p: string) => p.slice(0, p.indexOf('\nRun facts:\n'))
    assert.equal(head(one), head(two))
    assert.equal(one, render([persona('a', 't1')]))
  })
})
