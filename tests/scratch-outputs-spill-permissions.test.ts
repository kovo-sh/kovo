/**
 * Host tool-output spills vs the container-shared `<scratch>/outputs/` dir. The container's `shell_exec` spills its own
 * output to `outputs/turn-<seq>.txt` as UID 10001 (mode 0600); a host spill that reused that name (or truncated any
 * foreign file) died with an uncaught EACCES and failed the whole cell. Pins: the host pre-creates `outputs/` before
 * any container runs, parallel calls of one turn land in distinct host-namespaced files without touching
 * container-written ones, and an unwritable `outputs/` is a reported `spill_failed`, never a crash.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { prepareStickyScratchDir } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const INLINE_MAX = 1_024
const dirs: string[] = []
after(() => {
  for (const d of dirs) {
    chmodSync(d, 0o700)
    rmSync(d, { recursive: true, force: true })
  }
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})
const reply = (text: string, toolCalls: SwarmLlmToolCall[] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})
const bigOutput = (command: string) => `${command}:`.padEnd(INLINE_MAX * 4, command.slice(-1))

function runtime(counters: Map<string, number>): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    surface: { read: () => null },
    repo: null,
    sandbox: {
      execBash: async ({ command }) => ({ exitCode: 0, stdout: bigOutput(command), stderr: '' }),
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (name, delta) =>
        void counters.set(name, (counters.get(name) ?? 0) + (delta ?? 1)),
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
  }
}

/** One turn of 4 parallel oversized `bash` calls, then stop. */
async function runTurn(scratchDir: string) {
  const commands = ['ls a', 'ls b', 'ls c', 'ls d']
  const script = [
    reply(
      'read',
      commands.map((c, i) => bash(`call_${i}`, c)),
    ),
    reply('done'),
  ]
  const seen: { role: string; content?: unknown }[][] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      seen.push(req.messages.map(m => ({ ...m })))
      return script[seen.length - 1] ?? reply('done')
    },
  }
  const counters = new Map<string, number>()
  const r = await runMinimalCodingWorker({
    role: { kind: 'child', mode: 'verify', brief: '' } as const,
    rt: runtime(counters),
    llm,
    board: new SwarmBoard(() => {}),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir,
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: INLINE_MAX,
    nowMs: () => 0,
  })
  const tools = (seen[1] ?? []).filter(m => m.role === 'tool').map(m => String(m.content))
  return { r, tools, counters }
}

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'spill-perms-'))
  dirs.push(root)
  return root
}

test('the host pre-creates outputs/ in the sticky scratch before any container command runs', () => {
  const scratch = prepareStickyScratchDir({})
  try {
    const outputs = statSync(join(scratch.scratchDir, 'outputs'))
    assert.ok(outputs.isDirectory())
    assert.equal(outputs.uid, process.getuid?.() === 0 ? 10001 : process.getuid?.())
  } finally {
    scratch.cleanup()
  }
})

test('parallel oversized calls of one turn spill to distinct host files; container turn-N spills stay untouched', async () => {
  const scratchDir = join(tempRoot(), 'w1')
  const outputs = join(scratchDir, 'outputs')
  mkdirSync(outputs, { recursive: true })
  // Container-side `shell_exec` spills already occupy turn-1..4 with owner-only, read-only modes.
  for (let n = 1; n <= 4; n += 1)
    writeFileSync(join(outputs, `turn-${n}.txt`), `container ${n}`, { mode: 0o400 })
  const { r, tools, counters } = await runTurn(scratchDir)
  assert.equal(r.stopReason, 'finished')
  assert.equal(r.spills, 4)
  assert.equal(counters.get('coding_swarm_minimal.spill'), 4)
  assert.equal(counters.get('coding_swarm_minimal.spill_failed'), undefined)
  for (let n = 1; n <= 4; n += 1)
    assert.equal(readFileSync(join(outputs, `turn-${n}.txt`), 'utf8'), `container ${n}`)
  const hostFiles = readdirSync(outputs).filter(f => !f.startsWith('turn-'))
  assert.equal(new Set(hostFiles).size, 4, `distinct host spill files: ${hostFiles.join(', ')}`)
  const bodies = hostFiles.map(f => readFileSync(join(outputs, f), 'utf8')).sort()
  assert.deepEqual(bodies, ['ls a', 'ls b', 'ls c', 'ls d'].map(bigOutput).sort())
  for (const [i, text] of tools.entries()) {
    assert.match(text, /^exit=0 \(output \d+ bytes spilled to [^)]+\)\n/)
    assert.ok(text.includes(`ls ${'abcd'[i]}:`), 'each tool result previews its own output')
  }
})

test('a pre-existing host-name file is never truncated: the spill reports EEXIST instead of overwriting', async () => {
  const scratchDir = join(tempRoot(), 'w1')
  const outputs = join(scratchDir, 'outputs')
  mkdirSync(outputs, { recursive: true })
  const first = await runTurn(scratchDir)
  const names = readdirSync(outputs).sort()
  const before = names.map(f => readFileSync(join(outputs, f), 'utf8'))
  for (const f of names) writeFileSync(join(outputs, f), `planted ${f}`)
  const again = await runTurn(scratchDir)
  assert.equal(first.r.spills, 4)
  assert.equal(again.r.stopReason, 'finished')
  assert.equal(again.r.spills, 0)
  assert.equal(again.counters.get('coding_swarm_minimal.spill_failed'), 4)
  for (const f of names) assert.equal(readFileSync(join(outputs, f), 'utf8'), `planted ${f}`)
  assert.equal(before.length, 4)
  for (const text of again.tools)
    assert.match(text, /spill to \S+ failed \(EEXIST\), only head \+ tail kept/)
})

test('an unwritable outputs/ never crashes the worker loop with an uncaught EACCES', async t => {
  if (process.getuid?.() === 0) return t.skip('root bypasses directory permission bits')
  const scratchDir = join(tempRoot(), 'w1')
  const outputs = join(scratchDir, 'outputs')
  mkdirSync(outputs, { recursive: true })
  chmodSync(outputs, 0o500)
  try {
    const { r, tools, counters } = await runTurn(scratchDir)
    assert.equal(r.stopReason, 'finished')
    assert.equal(r.spills, 0)
    assert.equal(counters.get('coding_swarm_minimal.spill_failed'), 4)
    assert.equal(tools.length, 4)
    for (const text of tools) {
      assert.match(
        text,
        /^exit=0 \(output \d+ bytes; spill to \S+ failed \(EACCES\), only head \+ tail kept\)/,
      )
      assert.match(text, /bytes omitted — full output not saved/)
    }
    assert.deepEqual(readdirSync(outputs), [])
  } finally {
    chmodSync(outputs, 0o700)
  }
})
