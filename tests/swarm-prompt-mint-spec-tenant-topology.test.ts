/**
 * Mint-spec single source + tenant-topology-aware `Run facts:` oracle line. Rung 1, hermetic, `$0`, well under 5s.
 *
 *   - structured (record-returning) mint metadata has one source: `SDK_MINT_SPECS` (`oracle-spec-registry.ts`); the
 *     generated `kovo.d.ts` surface (`SDK_SURFACE_SPEC.mints`) covers exactly its kinds with matching shapes, and the
 *     rendered swarm prompts hand-type no mint-kind list;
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

  test('rendered Root / child prompts hand-type no mint-kind list (kinds live in the generated kovo.d.ts)', () => {
    for (const kind of ['root', 'child_verify'] as const) {
      const prompt = render([persona('a', 't1')], kind)
      for (const mint of Object.keys(SDK_MINT_SPECS))
        assert.ok(
          !prompt.includes(`'${mint}'`) && !prompt.includes(`"${mint}"`),
          `${kind} prompt lists ${mint}`,
        )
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
  kind: 'root' | 'child_verify' = 'child_verify',
): string {
  const rt: WorkerPromptRuntime = {
    repo: null,
    allowedOrigins: ['http://app.test'],
    personas,
    kernel: { listOracles: () => oracleNames },
    telemetry: { recordCounter: () => {} },
  }
  return buildWorkerSystemPrompt(rt, 'http://app.test/', kind)
}

const exceptions = (prompt: string): string[] =>
  prompt.split('\n').filter(line => line.startsWith('Unavailable this run '))

describe('Run facts: oracle exceptions follow the attested tenant topology', () => {
  test('one attested tenant marks only the cross-tenant mutation routes unavailable', () => {
    const prompt = render([ANON, persona('owner', 't1'), persona('member', 't1')])
    assert.deepEqual(exceptions(prompt), [
      'Unavailable this run (personas attest 1 tenant): cross_tenant_write, tenancy_handle_squat',
    ])
  })

  test('anonymous-only runs mark cross-tenant mutation unavailable', () => {
    assert.deepEqual(exceptions(render([ANON])), [
      'Unavailable this run (personas attest 0 tenants): cross_tenant_write, tenancy_handle_squat',
    ])
  })

  test('two tenants, or an unresolved tenant, keep every oracle', () => {
    for (const personas of [
      [persona('a', 't1'), persona('b', 't2')],
      [persona('a', 't1'), persona('b', null)],
    ]) {
      assert.deepEqual(exceptions(render(personas)), [])
    }
  })

  test('static head is byte-identical across topologies and renders are deterministic', () => {
    const one = render([persona('a', 't1')])
    const two = render([persona('a', 't1'), persona('b', 't2')])
    const head = (p: string) => p.slice(0, p.indexOf('\nRun facts:\n'))
    assert.equal(head(one), head(two))
    assert.equal(one, render([persona('a', 't1')]))
  })
})
