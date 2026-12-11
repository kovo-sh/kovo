/**
 * Registered persona canary markers reach verify workers from turn 1. Rung 1, hermetic, `$0`, well under 5s: the real
 * seam persona resolver feeds the real worker prompt builder.
 *
 *   - `resolvePersonas` carries a grant persona's registered `canaryMarkers` onto its summary (trimmed, deduplicated),
 *     withholds any marker overlapping the persona's current or historical credential, and adds no field to personas
 *     without markers;
 *   - `buildWorkerSystemPrompt` renders the exact marker identifiers plus the anchor doctrine in the run-facts block
 *     only (the static head stays byte-identical), never a credential value, and records the marker counter;
 *   - a run without registered markers renders neither the markers line nor the doctrine.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  PERSONA_CANARY_ANCHOR_NOTE,
  PERSONA_CANARY_MARKERS_COUNTER,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'

const SECRET_B = 'tok-principal-b-9f3a'
const OLD_SECRET_B = 'tok-principal-b-old-77c1'
const SECRET_A = 'cookie=principal-a-session-55'

function grantPersona(
  id: string,
  secret: string,
  canaryMarkers: string[],
  secretHistory?: string[],
) {
  return {
    id,
    handle: id,
    roleLabel: 'member',
    originAllowlist: ['https://app.test'],
    authKind: 'header',
    headerName: 'authorization',
    secret,
    canaryMarkers,
    ...(secretHistory ? { secretHistory } : {}),
  }
}

function seamWith(personas: ReturnType<typeof grantPersona>[]): V9Option7ExecutionSeam {
  return {
    principals: [],
    swarmRuntime: { personas: new Map(personas.map(p => [p.id, p])) },
  } as unknown as V9Option7ExecutionSeam
}

function promptFor(
  personas: readonly SwarmFloorPersona[],
  kind: SwarmSessionKind = 'child_verify',
) {
  const counters = new Map<string, number>()
  const rt: WorkerPromptRuntime = {
    repo: null,
    allowedOrigins: ['https://app.test'],
    personas,
    kernel: { listOracles: () => ['cross_tenant_read'] },
    telemetry: {
      recordCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    },
  }
  return { prompt: buildWorkerSystemPrompt(rt, 'https://app.test', kind), counters }
}

const split = (prompt: string) => {
  const [head, facts] = prompt.split('\nRun facts:\n')
  assert.ok(head && facts, 'static head + run facts')
  return { head, facts }
}

const seam = seamWith([
  grantPersona('principal_a', SECRET_A, []),
  grantPersona(
    'principal_b',
    SECRET_B,
    [' INV-7781 ', 'INV-7781', 'partner-order-42', SECRET_B, `x${OLD_SECRET_B}y`, '  '],
    [OLD_SECRET_B],
  ),
])

describe('resolvePersonas: registered canary markers on persona summaries', () => {
  test('principal_b keeps its exact non-secret markers; credential-overlapping markers are withheld', () => {
    const { summaries } = resolvePersonas(seam)
    const b = summaries.find(p => p.id === 'principal_b')!
    assert.deepEqual(b.canaryMarkers, ['INV-7781', 'partner-order-42'])
  })

  test('personas without registered markers carry no canaryMarkers field', () => {
    const { summaries } = resolvePersonas(seam)
    for (const id of ['anonymous', 'principal_a']) {
      const p = summaries.find(s => s.id === id)!
      assert.equal(Object.hasOwn(p, 'canaryMarkers'), false, id)
    }
  })
})

describe('buildWorkerSystemPrompt: markers in the run facts from turn 1', () => {
  const { summaries } = resolvePersonas(seam)

  test('verify worker facts name the exact markers and the anchor doctrine, never a credential', () => {
    const { prompt, counters } = promptFor(summaries)
    const { facts } = split(prompt)
    const lines = facts.split('\n')
    assert.ok(
      lines.includes(
        'Registered persona canary markers (non-secret, operator-seeded): principal_b ["INV-7781","partner-order-42"]',
      ),
      facts,
    )
    assert.ok(lines.includes(PERSONA_CANARY_ANCHOR_NOTE))
    assert.ok(!facts.includes('principal_a ["'), 'no clutter for a persona without markers')
    for (const secret of [SECRET_A, SECRET_B, OLD_SECRET_B])
      assert.ok(!prompt.includes(secret), secret)
    assert.equal(counters.get(PERSONA_CANARY_MARKERS_COUNTER), 2)
  })

  test('the static head is byte-identical with and without registered markers (KV prefix)', () => {
    const bare = summaries.map(({ canaryMarkers: _m, ...rest }) => rest)
    for (const kind of ['root', 'child_audit', 'child_verify'] as const) {
      const marked = promptFor(summaries, kind).prompt
      assert.equal(split(marked).head, split(promptFor(bare, kind).prompt).head, kind)
      assert.equal(marked, promptFor(summaries, kind).prompt, `${kind} deterministic`)
    }
  })

  test('a run without registered markers renders neither the markers line nor the doctrine', () => {
    const plain = resolvePersonas(seamWith([grantPersona('principal_a', SECRET_A, [])])).summaries
    const { prompt, counters } = promptFor(plain)
    assert.ok(!prompt.includes('canary markers'))
    assert.ok(!prompt.includes(PERSONA_CANARY_ANCHOR_NOTE))
    assert.equal(counters.has(PERSONA_CANARY_MARKERS_COUNTER), false)
  })
})
