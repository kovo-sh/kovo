/**
 * Engine prompt <-> tool-table parity (Shift-Left Audit L5 #2, AGENTS.md *Contract-test every cross-layer boundary*).
 *
 * Every tool or shell command an engine's system prompt names must be one that engine actually offers for the same
 * runtime capabilities: `kovo-run` / `kovo-board` (shell commands) only when the `bash` tool is offered (shared
 * coding workers, i.e. the workers the Coordinator spawns and the Solo-Lead), and the `coding-swarm-coordinator`
 * Coordinator prompt names only its own session tools (`bash` + the four Coordinator tools). Prompts come from each
 * engine's real builder; tool tables from each engine's real tool table.
 * Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import {
  buildWorkerSystemPrompt,
  WORKER_TOOL_DOCS,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { COORDINATOR_SESSION_TOOLS } from '../src/server/engine/coding-swarm/coordinator-loop.ts'
import {
  buildCoordinatorSystemPrompt,
  renderSoloLeadBrief,
  renderWorkerBrief,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'

const TARGET = 'http://app.test'
/** Shell commands that only exist inside the shared workers' `bash` tool. */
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

/** Every tool name any engine can offer plus the bash-only shell commands. */
function toolVocabulary(): string[] {
  return [
    ...new Set([
      ...names(CODING_SWARM_TOOLS),
      ...names(COORDINATOR_SESSION_TOOLS),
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
    personas: [{ id: 'owner', authenticated: true, tenant: null, role: null }],
    telemetry: { recordCounter: () => {} },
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

describe('engine prompt/tool parity: prompts name only tools the engine offers', () => {
  test('the vocabulary covers every engine tool channel (checker is not vacuous)', () => {
    const vocab = toolVocabulary()
    for (const n of ['bash', 'kovo-run', 'spawn_worker', 'wait_for_workers', 'finish_scan']) {
      assert.ok(vocab.includes(n), n)
    }
    assert.deepEqual(unbacked('call spawn_worker then kovo-run', ['finish_scan']), [
      'kovo-run',
      'spawn_worker',
    ])
    assert.deepEqual(unbacked('use kovo-run --prove; do not re-prove', ['bash']), [])
  })

  test('coordinator: names only its session tools; worker + Solo-Lead briefs name only worker tools', () => {
    const offered = names(COORDINATOR_SESSION_TOOLS)
    const coordinatorTools = COORDINATOR_SWARM_TOOLS.map(t => t.name)
    for (const n of coordinatorTools) assert.ok(offered.includes(n), `session offers ${n}`)
    const prompt = buildCoordinatorSystemPrompt()
    assert.deepEqual(unbacked(prompt, offered), [])
    for (const n of offered) assert.ok(mentions(prompt, n), n)
    const brief = renderWorkerBrief('w1', {
      area: 'auth',
      goal: 'verify tenancy',
      startingHints: ['src/routes'],
      personaHint: 'owner vs member',
    })
    for (const text of [brief, renderSoloLeadBrief(TARGET)]) {
      assert.deepEqual(unbacked(text, names(CODING_SWARM_TOOLS)), [])
      assert.ok(mentions(text, 'kovo-run'))
    }
  })

  for (const caps of CAPABILITY_MATRIX) {
    test(`shared worker (${label(caps)}): bash + kovo-run only`, () => {
      const rt = fakeRuntime(caps)
      if (!caps.scripts) {
        // No runProofScript: fail closed (never a silent script-less prompt variant).
        assert.throws(
          () => buildWorkerSystemPrompt(rt as never, TARGET),
          /missing required worker facts: kernel\.runProofScript/,
        )
        return
      }
      const prompt = buildWorkerSystemPrompt(rt as never, TARGET)
      const offered = names(CODING_SWARM_TOOLS)
      assert.deepEqual(unbacked(prompt, offered), [])
      assert.ok(mentions(prompt, 'kovo-run'))
      assert.ok(mentions(prompt, 'kovo-board'))
      assert.ok(
        prompt.includes(WORKER_TOOL_DOCS),
        'worker prompt embeds the worker tool docs verbatim',
      )
      for (const n of ['run_proof_script', 'prove_kernel', 'http_request']) {
        assert.equal(mentions(prompt, n), false, n)
      }
    })
  }
})
