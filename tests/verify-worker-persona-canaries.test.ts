/**
 * Registered persona canary markers stay host custody, never prompt doctrine. Rung 1, hermetic, `$0`, well under 5s:
 * the real seam persona resolver feeds the real worker prompt builder.
 *
 *   - `resolvePersonas` carries a grant persona's registered `canaryMarkers` onto its summary (trimmed, deduplicated),
 *     withholds any marker overlapping the persona's current or historical credential, and adds no field to personas
 *     without markers;
 *   - `buildWorkerSystemPrompt` renders no marker identifier and no canary-only anchor doctrine (canary-less custody:
 *     any owner object anchors a proof), never a credential value, and the prompt is identical with and without markers.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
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

describe('buildWorkerSystemPrompt: canary markers never reach the prompt', () => {
  const { summaries } = resolvePersonas(seam)

  test('the prompt names no marker, no canary-only doctrine, and never a credential', () => {
    const { prompt, counters } = promptFor(summaries)
    for (const marker of ['INV-7781', 'partner-order-42'])
      assert.ok(!prompt.includes(marker), marker)
    assert.ok(!prompt.includes('canary markers'))
    for (const secret of [SECRET_A, SECRET_B, OLD_SECRET_B])
      assert.ok(!prompt.includes(secret), secret)
    assert.equal(
      [...counters.keys()].some(k => k.includes('canary')),
      false,
    )
  })

  test('the prompt is byte-identical with and without registered markers', () => {
    const bare = summaries.map(({ canaryMarkers: _m, ...rest }) => rest)
    for (const kind of ['root', 'child_audit', 'child_verify'] as const)
      assert.equal(promptFor(summaries, kind).prompt, promptFor(bare, kind).prompt, kind)
  })
})
