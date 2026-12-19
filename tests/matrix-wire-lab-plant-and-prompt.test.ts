/**
 * MATRIX-WIRE (a): planted seed markers stay host custody on every coding-swarm worker's turn 0. Rung 1, hermetic,
 * `$0`, well under 5s:
 *
 *   - the bash tool's opening host-builtin list carries no retired matrix SDK form or one-cell replay flag (the host
 *     auto-matrix sweeps planted rows itself);
 *   - registered seed markers stay host custody: the prompt is byte-identical with and without them (no canary-only
 *     anchor doctrine).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'

const ORIGIN = 'https://app.test'
const MARKER = 'kovo_tc_0123456789abcdef0123456789abcdef'

// ---------------------------------------------------------------------------------------------- turn-0 surface

function promptFor(personas: readonly SwarmFloorPersona[], kind: SwarmSessionKind): string {
  return buildWorkerSystemPrompt(
    {
      repo: null,
      allowedOrigins: [ORIGIN],
      personas,
      kernel: { listOracles: () => ['cross_tenant_read'] },
      telemetry: { recordCounter: () => undefined },
    },
    ORIGIN,
    kind,
  )
}

const floorPersona = (
  id: string,
  tenant: string,
  markers: readonly string[],
): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant,
  role: 'member',
  ...(markers.length > 0 ? { canaryMarkers: [...markers] } : {}),
})

describe('turn-0 surface: the opening tool list and run facts', () => {
  test('the bash tool description names no retired matrix SDK form or one-cell replay flag', () => {
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    assert.doesNotMatch(bash, /kovo\.matrix|--cell\b/)
    assert.doesNotMatch(bash, /--mode <mode>.*--mode <mode>/s)
  })

  test('registered seed markers never change the prompt (no canary-only doctrine)', () => {
    const marked = [
      floorPersona('alice', 'tenant-a', [MARKER]),
      floorPersona('bob', 'tenant-b', []),
    ]
    const bare = [floorPersona('alice', 'tenant-a', []), floorPersona('bob', 'tenant-b', [])]
    for (const kind of ['root', 'child_verify'] as const) {
      assert.equal(promptFor(marked, kind), promptFor(bare, kind), kind)
      assert.ok(!promptFor(marked, kind).includes(MARKER), kind)
    }
  })
})
