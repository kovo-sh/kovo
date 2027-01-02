/**
 * Persona (tenant, role) topology in coding-swarm prompts. Rung 1, hermetic, `$0`, well under 5s: renders the real
 * prompt builders and the real seam persona resolver.
 *
 *   - `resolvePersonas` keeps each credentialed persona's host-attested tenant / role on the summaries engines read
 *     (the same values the prove host gets), never stripping them;
 *   - `personaPromptLabel` renders `id (tenant=T, role=R) [origins: ...]`, omitting null parts;
 *   - sub-worker and Root system prompts both carry `tenant=` / `role=`, while the >= 4 KB static prefix stays
 *     byte-identical across runs whose personas differ;
 *   - every worker prompt render records `coding_swarm.prompt.personas_attributed`.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  PERSONAS_ATTRIBUTED_COUNTER,
  personaPromptLabel,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'

const KB4 = 4096
const ANON: SwarmFloorPersona = { id: 'anonymous', authenticated: false, tenant: null, role: null }

function workerRuntime(origin: string, personas: readonly SwarmFloorPersona[]) {
  const counters = new Map<string, number>()
  const rt: WorkerPromptRuntime = {
    allowedOrigins: [origin],
    personas,
    kernel: {
      listOracles: () => ['cross_tenant_read'],
    },
    telemetry: {
      recordCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    },
  }
  return { rt, counters }
}

const staticHead = (prompt: string): string => {
  const end = prompt.indexOf('\nRun facts:\n')
  assert.ok(end > 0, 'per-run facts block present')
  return prompt.slice(0, end)
}

describe('resolvePersonas: summaries keep the host-attested (tenant, role) topology', () => {
  const seam = {
    principals: [
      { id: 'owner-a', tenantId: 'tenant-alpha', role: 'admin', privilegeTier: 'admin' },
      { id: 'member-b', tenantId: 'unresolved', role: 'member', privilegeTier: 'member' },
      { id: 'guest', tenantId: 'tenant-alpha', role: 'viewer', privilegeTier: 'anon' },
    ],
  } as unknown as V9Option7ExecutionSeam

  test('summaries carry the same tenant / role the prove host gets; anonymous carries neither', () => {
    const { summaries, prove } = resolvePersonas(seam)
    assert.deepEqual(summaries, [
      ANON,
      { id: 'member-b', authenticated: true, tenant: null, role: 'member', hasStepUpFactor: false },
      {
        id: 'owner-a',
        authenticated: true,
        tenant: 'tenant-alpha',
        role: 'admin',
        hasStepUpFactor: false,
      },
    ])
    for (const p of prove) {
      const s = summaries.find(x => x.id === p.id)!
      assert.deepEqual([s.tenant, s.role], [p.tenant, p.role], p.id)
    }
  })
})

describe('personaPromptLabel: id (tenant=T, role=R) [origins: ...]', () => {
  test('renders every present part and omits null parts cleanly', () => {
    const origins = ['https://a.example', 'https://b.example']
    const label = (p: Partial<SwarmFloorPersona>) =>
      personaPromptLabel({ id: 'p', authenticated: true, tenant: null, role: null, ...p }, 'any')
    assert.equal(
      label({ tenant: 't1', role: 'admin', originAllowlist: origins }),
      'p (tenant=t1, role=admin) [origins: https://a.example https://b.example]',
    )
    assert.equal(label({ tenant: 't1' }), 'p (tenant=t1)')
    assert.equal(label({ role: 'member' }), 'p (role=member)')
    assert.equal(label({}), 'p')
    assert.equal(personaPromptLabel(ANON, 'any'), 'anonymous (unauthenticated)')
  })
})

describe('worker + Root prompts attribute (tenant, role) after the static KV prefix', () => {
  const runA = { target: 'http://alpha-one.test:3000/app', origin: 'http://alpha-one.test:3000' }
  const runB = { target: 'https://beta-two.example/', origin: 'https://beta-two.example' }
  const personasA: SwarmFloorPersona[] = [
    ANON,
    { id: 'owner-a', authenticated: true, tenant: 'tenant-alpha', role: 'admin' },
    { id: 'member-a', authenticated: true, tenant: 'tenant-alpha', role: 'member' },
  ]
  const personasB: SwarmFloorPersona[] = [
    { id: 'owner-b', authenticated: true, tenant: 'tenant-beta', role: 'owner' },
  ]
  const a = workerRuntime(runA.origin, personasA)
  const b = workerRuntime(runB.origin, personasB)
  const promptA = buildWorkerSystemPrompt(a.rt, runA.target, 'child_prover')
  const promptB = buildWorkerSystemPrompt(b.rt, runB.target, 'child_prover')

  test('worker prompts show tenant= / role= only after a byte-identical >= 4 KB static head', () => {
    const shared = staticHead(promptA)
    assert.equal(staticHead(promptB), shared, 'byte-identical static head across runs')
    assert.ok(Buffer.byteLength(shared) >= KB4, `shared prefix ${Buffer.byteLength(shared)} B`)
    assert.ok(
      promptA.includes(
        'Configured personas (never invent sign-in values; bootstrap accounts and default tokens declared in /repos ' +
          'initialization code or config may be checked): anonymous (unauthenticated), ' +
          'owner-a (tenant=tenant-alpha, role=admin), member-a (tenant=tenant-alpha, role=member)',
      ),
    )
    assert.ok(promptB.includes('owner-b (tenant=tenant-beta, role=owner)'))
    for (const fact of ['tenant=', 'role=', 'tenant-alpha', 'tenant-beta'])
      assert.equal(shared.includes(fact), false, `${fact} stays out of the static head`)
  })

  test('each worker prompt render records the attributed persona count', () => {
    assert.equal(a.counters.get(PERSONAS_ATTRIBUTED_COUNTER), 2)
    assert.equal(b.counters.get(PERSONAS_ATTRIBUTED_COUNTER), 1)
    const anonOnly = workerRuntime(runA.origin, [ANON])
    buildWorkerSystemPrompt(anonOnly.rt, runA.target, 'child_prover')
    assert.equal(anonOnly.counters.has(PERSONAS_ATTRIBUTED_COUNTER), false)
  })

  test('the Root system prompt lists the same tenant= / role= labels after its static head', () => {
    const root = buildWorkerSystemPrompt(
      workerRuntime(runA.origin, personasA).rt,
      runA.target,
      'root',
    )
    const labels =
      'Configured personas (never invent sign-in values; bootstrap accounts and default tokens declared in /repos ' +
      'initialization code or config may be checked): anonymous (unauthenticated), ' +
      'owner-a (tenant=tenant-alpha, role=admin), member-a (tenant=tenant-alpha, role=member)'
    assert.ok(root.indexOf(labels) > staticHead(root).length)
  })
})
