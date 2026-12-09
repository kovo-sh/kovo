/**
 * Engine prompt <-> tool-table parity (Shift-Left Audit L5 #2, AGENTS.md *Contract-test every cross-layer boundary*).
 *
 * Every tool or shell command an engine's system prompt names must be one that engine actually offers for the same
 * runtime capabilities: `kovo-run` / `kovo-board` (shell commands) only when the `bash` tool is offered (`minimal`),
 * `prove` only in `high-coord`, `prove_kernel` only in `accelerated`, `run_proof_script` only when the host bound
 * `runProofScript`. Prompts come from each engine's real builder; tool tables from each engine's real tool factory.
 * Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { buildMinimalSwarmSystemPrompt } from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { SwarmFloorResult } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  workerTools,
  type SwarmContext,
} from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import { highCoordWorkerSystemPrompt } from '../src/server/experiments/coding-swarm-high-coord/worker-prompt.ts'
import { buildSystemPrompt } from '../src/server/experiments/coding-swarm-high-coord/planner-prompts.ts'
import {
  planToolsFor,
  REFINE_TOOLS,
} from '../src/server/experiments/coding-swarm-high-coord/coordinator-tools.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import { areaWorkerSystemPrompt } from '../src/server/experiments/coding-swarm-accelerated/area-workers.ts'
import {
  areaWorkerTools,
  CODING_SWARM_ACCELERATED_TOOLS,
} from '../src/server/experiments/coding-swarm-accelerated/area-tools.ts'
import type { SeededSurface } from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'

const TARGET = 'http://app.test'
/** Shell commands that only exist inside the `minimal` engine's `bash` tool. */
const SHELL_COMMANDS = ['kovo-run', 'kovo-board'] as const
const ORACLES = ['bola', 'tenancy_canary', 'query_differential']

interface Capabilities {
  readonly scripts: boolean
  readonly repo: boolean
  readonly sandbox: boolean
}
const CAPABILITY_MATRIX: readonly Capabilities[] = [
  { scripts: true, repo: true, sandbox: true },
  { scripts: true, repo: false, sandbox: false },
  { scripts: false, repo: true, sandbox: true },
  { scripts: false, repo: false, sandbox: false },
]
const label = (c: Capabilities): string =>
  `scripts=${c.scripts} repo=${c.repo} sandbox=${c.sandbox}`

const names = (tools: readonly { readonly function: { readonly name: string } }[]): string[] =>
  tools.map(t => t.function.name)

/** Every tool name any engine can offer (all ports bound) plus the bash-only shell commands. */
function toolVocabulary(): string[] {
  const all = fakeRuntime({ scripts: true, repo: true, sandbox: true })
  return [
    ...new Set([
      ...names(CODING_SWARM_TOOLS),
      ...names(workerTools({ rt: all } as unknown as SwarmContext)),
      ...names(planToolsFor(all.repo as HighCoordRuntime['repo'])),
      ...names(REFINE_TOOLS),
      ...names(CODING_SWARM_ACCELERATED_TOOLS),
      ...SHELL_COMMANDS,
    ]),
  ].sort()
}

/** Identifier-token occurrence (not part of a longer identifier, a `--flag`, or a hyphenated word). */
const mentions = (prompt: string, name: string): boolean =>
  new RegExp(`(?<![\\w-])${name.replace(/[-]/g, '\\-')}(?![\\w-])`).test(prompt)

/** Names from the vocabulary the prompt mentions that the offered table does not back. */
function unbacked(prompt: string, offered: readonly string[]): string[] {
  const offer = new Set(offered)
  return toolVocabulary().filter(name => {
    if (!mentions(prompt, name)) return false
    if ((SHELL_COMMANDS as readonly string[]).includes(name)) return !offer.has('bash')
    return !offer.has(name)
  })
}

function fakeRuntime(c: Capabilities) {
  const repo = c.repo
    ? {
        root: '/repo',
        readFile: async () => '',
        listFiles: async () => [],
      }
    : null
  return {
    repo,
    allowedOrigins: [TARGET],
    personas: [{ id: 'owner', authenticated: true }],
    ...(c.sandbox
      ? { sandbox: { exec: async () => ({ exitCode: 0, stdout: '', stderr: '' }) } }
      : {}),
    kernel: {
      listOracles: () => ORACLES,
      prove: async () => ({ confirmed: false, oracle: 'bola', reasonCode: 'x' }),
      ...(c.scripts ? { runProofScript: async () => ({ confirmed: false }) } : {}),
    },
  }
}

const FLOOR = {
  opsProbed: 0,
  proveCalls: 0,
  confirmations: [],
  transportErrors: 0,
} as unknown as SwarmFloorResult

const SEEDED: SeededSurface = {
  mode: 'black_box',
  packets: [],
  oracleCatalog: ORACLES,
  personas: [{ id: 'owner', authenticated: true }] as unknown as SeededSurface['personas'],
  surfaceProjected: false,
  familyPriorityRanks: new Map(),
}

describe('engine prompt/tool parity: prompts name only tools the engine offers', () => {
  test('the vocabulary covers every engine verdict channel (checker is not vacuous)', () => {
    const vocab = toolVocabulary()
    for (const n of ['bash', 'kovo-run', 'run_proof_script', 'prove', 'prove_kernel']) {
      assert.ok(vocab.includes(n), n)
    }
    assert.deepEqual(unbacked('call prove_kernel then kovo-run', ['prove']), [
      'kovo-run',
      'prove_kernel',
    ])
    assert.deepEqual(unbacked('use kovo-run --prove; do not re-prove', ['bash']), [])
  })

  for (const caps of CAPABILITY_MATRIX) {
    test(`minimal (${label(caps)}): bash + kovo-run only`, () => {
      const rt = fakeRuntime(caps)
      const prompt = buildMinimalSwarmSystemPrompt(rt as never, TARGET)
      const offered = names(CODING_SWARM_TOOLS)
      assert.deepEqual(unbacked(prompt, offered), [])
      assert.ok(mentions(prompt, 'kovo-run'))
      for (const n of ['run_proof_script', 'prove_kernel', 'http_request']) {
        assert.equal(mentions(prompt, n), false, n)
      }
    })

    test(`high-coord worker + planner (${label(caps)}): run_proof_script + prove, never kovo-run`, () => {
      const rt = fakeRuntime(caps) as unknown as HighCoordRuntime
      const workerOffered = names(workerTools({ rt } as unknown as SwarmContext))
      const worker = highCoordWorkerSystemPrompt(rt)
      assert.deepEqual(unbacked(worker, workerOffered), [])
      assert.ok(mentions(worker, 'prove'))
      assert.equal(mentions(worker, 'kovo-run'), false)
      assert.equal(mentions(worker, 'run_proof_script'), caps.scripts)
      // The planner's own wakes only ever carry planning tools or refine_lead (`LeadPlanner.wake`): it briefs
      // workers, so its prompt must not name a worker tool (http_request / run_proof_script / prove).
      const planner = buildSystemPrompt(rt, ORACLES)
      const plannerOffered = [...names(planToolsFor(rt.repo)), ...names(REFINE_TOOLS)]
      assert.deepEqual(unbacked(planner, plannerOffered), [])
      for (const n of ['kovo-run', 'http_request', 'run_proof_script', 'prove']) {
        assert.equal(mentions(planner, n), false, n)
      }
    })

    test(`accelerated (${label(caps)}): run_proof_script + prove_kernel, never kovo-run`, () => {
      const rt = fakeRuntime(caps)
      const offered = names(areaWorkerTools(rt as never, ['owner']))
      const prompt = areaWorkerSystemPrompt({
        rt: rt as never,
        seeded: SEEDED,
        floor: FLOOR,
        target: TARGET,
      })
      assert.deepEqual(unbacked(prompt, offered), [])
      assert.ok(mentions(prompt, 'prove_kernel'))
      assert.equal(mentions(prompt, 'kovo-run'), false)
      assert.equal(mentions(prompt, 'run_proof_script'), caps.scripts)
    })
  }
})
