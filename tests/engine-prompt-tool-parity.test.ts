/**
 * Engine prompt <-> tool-table parity (Shift-Left Audit L5 #2, AGENTS.md *Contract-test every cross-layer boundary*).
 *
 * Every tool or shell command an engine's system prompt names must be one that engine actually offers for the same
 * runtime capabilities: `kovo-run` / `kovo-board` (shell commands) only when the `bash` tool is offered (the shared
 * coding sessions: the Universal Root Agent and the sub-workers it spawns). Check both prompts and the descriptions
 * in the real session tool tables, which carry the shell command grammar and Root control guidance.
 * Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import {
  buildWorkerSystemPrompt,
  WORKER_TOOL_DOCS,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { ROOT_SESSION_TOOLS, sessionTools } from '../src/server/engine/coding-swarm/root-session.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'

const TARGET = 'http://app.test'
/** Shell commands that only exist inside the shared workers' `bash` tool. */
const SHELL_COMMANDS = ['kovo-run', 'kovo-board'] as const
const ORACLES = ['bola', 'tenancy_canary', 'query_differential']

interface Capabilities {
  readonly repo: boolean
  readonly sandbox: boolean
}
const CAPABILITY_MATRIX: readonly Capabilities[] = [
  { repo: true, sandbox: true },
  { repo: false, sandbox: false },
]
const label = (c: Capabilities): string => `repo=${c.repo} sandbox=${c.sandbox}`

const names = (tools: readonly { readonly function: { readonly name: string } }[]): string[] =>
  tools.map(t => t.function.name)

/** Every tool name any engine can offer plus the bash-only shell commands. */
function toolVocabulary(): string[] {
  return [
    ...new Set([...names(CODING_SWARM_TOOLS), ...names(ROOT_SESSION_TOOLS), ...SHELL_COMMANDS]),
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
      runProofScript: async () => ({ confirmed: false }),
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

  test('Root prompt, tool descriptions and briefs name only offered tools', () => {
    const offered = names(ROOT_SESSION_TOOLS)
    for (const t of COORDINATOR_SWARM_TOOLS)
      assert.equal(
        ROOT_SESSION_TOOLS.find(tool => tool.function.name === t.name)?.function.description,
        t.description,
        t.name,
      )
    for (const tool of ROOT_SESSION_TOOLS) {
      assert.deepEqual(unbacked(tool.function.description, offered), [], tool.function.name)
    }
    for (const caps of CAPABILITY_MATRIX) {
      const prompt = buildWorkerSystemPrompt(fakeRuntime(caps) as never, TARGET, 'root')
      assert.deepEqual(unbacked(prompt, offered), [], label(caps))
    }
    const rootBrief = renderRootBrief({
      target: TARGET,
      targetMode: { kind: 'blackbox', liveBaseUrl: TARGET },
      orientationCard: 'Host deterministic floor (already ran): floor: 0 confirmed',
      maxChildren: 0,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.deepEqual(unbacked(rootBrief, offered), [])
    for (const mode of ['audit', 'verify'] as const) {
      const brief = renderRootWorkerBrief('w1', { mode, area: 'src/auth', brief: 'verify tenancy' })
      const tools = sessionTools({ kind: 'child', mode, brief: '' })
      assert.deepEqual(unbacked(brief, names(tools)), [], mode)
      assert.ok(brief.includes('verify tenancy'), mode)
      assert.equal(mentions(brief, 'kovo-run'), false, mode)
    }
  })

  for (const caps of CAPABILITY_MATRIX) {
    test(`verification worker (${label(caps)}): bash exposes the shell builtins`, () => {
      const rt = fakeRuntime(caps)
      const prompt = buildWorkerSystemPrompt(rt as never, TARGET, 'child_verify')
      const tools = sessionTools({ kind: 'child', mode: 'verify', brief: '' })
      const offered = names(tools)
      assert.deepEqual(offered, ['bash'])
      assert.deepEqual(unbacked(prompt, offered), [])
      assert.ok(mentions(prompt, 'kovo-run'))
      const bash = tools.find(tool => tool.function.name === 'bash')
      assert.ok(bash)
      assert.deepEqual(unbacked(bash.function.description, offered), [])
      for (const command of SHELL_COMMANDS)
        assert.ok(mentions(bash.function.description, command), command)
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
