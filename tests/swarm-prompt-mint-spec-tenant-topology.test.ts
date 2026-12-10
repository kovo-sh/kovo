/**
 * Mint-spec single source + tenant-topology-aware `Run facts:` oracle line. Rung 1, hermetic, `$0`, well under 5s.
 *
 *   - structured (record-returning) mint metadata has one source: `SDK_MINT_SPECS` (`oracle-spec-registry.ts`); the
 *     generated `kovo.d.ts` surface (`SDK_SURFACE_SPEC.mints`) covers exactly its kinds with matching shapes, and the
 *     rendered swarm prompts hand-type no mint-kind list;
 *   - an attested single-tenant topology omits the cross-tenant mutation oracles from `Run facts:` while keeping
 *     `cross_tenant_read`, `intra_tenant_rbac` and the non-AuthZ oracles; two tenants or an unresolved tenant keep all;
 *   - the static head stays byte-identical across topologies (KV prefix).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SDK_MINT_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { CANONICAL_PROVE_ORACLES } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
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
    for (const kind of ['root', 'child'] as const) {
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

function render(personas: readonly SwarmFloorPersona[], kind: 'root' | 'child' = 'child'): string {
  const rt: WorkerPromptRuntime = {
    repo: null,
    allowedOrigins: ['http://app.test'],
    personas,
    kernel: { listOracles: () => CANONICAL_PROVE_ORACLES },
    telemetry: { recordCounter: () => {} },
  }
  return buildWorkerSystemPrompt(rt, 'http://app.test/', kind)
}

const oracleLine = (prompt: string): string => {
  const line = prompt.split('\n').find(l => l.startsWith('Confirmation-kernel oracles: '))
  assert.ok(line !== undefined, 'oracle line present')
  return line
}
const advertised = (prompt: string): string[] =>
  oracleLine(prompt)
    .replace(/^Confirmation-kernel oracles: /, '')
    .replace(/ \(omitted.*$/, '')
    .split(', ')

describe('Run facts: oracle line follows the attested tenant topology', () => {
  test('one attested tenant omits cross_tenant_write, keeps read / rbac / non-AuthZ', () => {
    const prompt = render([ANON, persona('owner', 't1'), persona('member', 't1')])
    const kept = advertised(prompt)
    assert.ok(!kept.includes('cross_tenant_write'))
    for (const o of [
      'cross_tenant_read',
      'intra_tenant_rbac',
      'query_differential',
      'missing_authentication',
    ])
      assert.ok(kept.includes(o), o)
    assert.match(
      oracleLine(prompt),
      /\(omitted, personas attest 1 tenant\(s\): cross_tenant_write\)$/,
    )
  })

  test('anonymous-only runs omit cross-tenant mutation too', () => {
    assert.ok(!advertised(render([ANON])).includes('cross_tenant_write'))
  })

  test('two tenants, or an unresolved tenant, keep every oracle', () => {
    for (const personas of [
      [persona('a', 't1'), persona('b', 't2')],
      [persona('a', 't1'), persona('b', null)],
    ]) {
      assert.deepEqual(advertised(render(personas)), [...CANONICAL_PROVE_ORACLES])
      assert.doesNotMatch(oracleLine(render(personas)), /omitted/)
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
