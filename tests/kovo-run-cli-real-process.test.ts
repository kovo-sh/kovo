/**
 * `kovo-run` as the agent runs it (`<5s`, `$0`): a real `bash` spawns the generated `kovo-run` shim, which hands argv +
 * stdin over the workspace relay to a real worker session (`runMinimalCodingWorker`). Only the LLM and the prove kernel
 * port are scripted. Pins the command grammar end to end:
 *   - a `--prove` usage error is one actionable text line, or one JSON document only when `--json` asked for it;
 *   - `--help`, explore, inline `kovo.prove(...)`, `--oracle` and `--dry-run` each take their one host path, and a
 *     refused command sends nothing to the kernel;
 *   - a session without a runway still gets its role facts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type {
  ExploreScriptInput,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  openBuiltinSandboxRelay,
  refuseInContainerBuiltin,
  RELAY_DIRNAME,
  type RelayDispatch,
} from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { dispatchCodingSwarmBuiltin } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { SwarmWorkspace } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import type { SwarmSessionRole } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://127.0.0.1:9'

/** A workspace whose shell is a real host `bash` with the relay shims first on PATH. */
async function realBashWorkspace(t: TestContext): Promise<SwarmWorkspace> {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-run-cli-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const scratchDir = join(root, 's')
  const sharedDir = join(root, 'shared')
  for (const d of [scratchDir, sharedDir]) mkdirSync(d)
  let dispatch: RelayDispatch = refuseInContainerBuiltin
  const relay = await openBuiltinSandboxRelay({
    scratchDir,
    mountedAt: scratchDir,
    dispatch: (...call) => dispatch(...call),
    bump: () => {},
  })
  t.after(() => relay.close())
  relay.rotateToken()
  const PATH = `${join(scratchDir, RELAY_DIRNAME, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin`
  return {
    scratchDir,
    mountedAt: scratchDir,
    shared: { hostDir: sharedDir, mountedAt: sharedDir },
    sandbox: {
      execBash: ({ command }) =>
        new Promise((resolve, reject) => {
          const { child } = spawnDisposable(t, 'bash', ['-c', command], {
            env: { PATH },
            stdio: ['ignore', 'pipe', 'pipe'],
            timeout: 4_000,
          })
          let stdout = ''
          let stderr = ''
          child.stdout?.on('data', (b: Buffer) => void (stdout += b.toString()))
          child.stderr?.on('data', (b: Buffer) => void (stderr += b.toString()))
          child.on('error', reject)
          child.on('close', code => {
            const totalBytes = Buffer.byteLength(stdout) + Buffer.byteLength(stderr)
            const facts = { signal: null, timedOut: false, durationMs: 0, totalBytes }
            resolve({ exitCode: code ?? 1, stdout, stderr, truncated: false, ...facts })
          })
        }),
    },
    bindBuiltinRelayDispatcher(handlers) {
      const origin = { kind: 'relayed' } as const
      dispatch = async ({ builtin, argv, stdin }) => ({
        outcome: 'relay_builtin',
        ...(await dispatchCodingSwarmBuiltin(builtin, [...argv], stdin, handlers, origin)),
      })
      return () => void (dispatch = refuseInContainerBuiltin)
    },
    release: async () => {},
  }
}

/** Run each shell command as one turn of a real child session; its tool result text by command. */
async function runCommands(
  t: TestContext,
  commands: readonly string[],
  role: SwarmSessionRole = { kind: 'subworker', brief: '', coverage: null },
) {
  const proofs: ProofScriptInput[] = []
  const explores: ExploreScriptInput[] = []
  const results: string[] = []
  const progress: string[] = []
  const counters = new Map<string, number>()
  let turn = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => turn,
    spendUsd: () => 0,
    complete: async req => {
      const appended = req.messages.slice(req.messages.findLastIndex(m => m.role === 'assistant'))
      for (const m of appended) {
        if (m.role === 'tool') results.push(String(m.content))
        else if (String(m.content).startsWith('[host progress]')) progress.push(String(m.content))
      }
      const command = commands[turn++]
      const res: SwarmLlmResponse = {
        text: command === undefined ? 'done' : '',
        toolCalls:
          command === undefined
            ? []
            : [
                {
                  id: `c${turn}`,
                  type: 'function',
                  function: { name: 'bash', arguments: JSON.stringify({ command }) },
                },
              ],
        finishReason: command === undefined ? 'stop' : 'tool_calls',
        usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
        model: 'mock',
      }
      return res
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [],
    broker: { send: async () => assert.fail('no egress'), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['bola'],
      runExploreScript: async input => {
        explores.push(input)
        return {
          ok: true,
          exitCode: 0,
          consoleLines: ['explored'],
          notes: [],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
          exchanges: [],
        }
      },
      runProofScript: async input => {
        proofs.push(input)
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'http_error',
          reasonCode: 'transport_error',
        }
      },
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const workspace = await realBashWorkspace(t)
  await runMinimalCodingWorker({
    rt,
    llm,
    board: new SwarmBoard(() => {}),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'api',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: workspace.scratchDir,
    executionPlane: { kind: 'workspace', workspace },
    runway: { kind: 'unbounded' },
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    role,
  })
  assert.equal(results.length, commands.length)
  return { results, proofs, explores, counters, progress }
}

/** A relayed (real shim process) form of `kovo-run <args>` that prints the shim's own exit code last. */
const viaShim = (args: string): string => `kovo-run ${args}; echo "shim_exit=$?"`

test('--prove usage errors: one text line, or one JSON document only under --json; the kernel sees nothing', async t => {
  const refused = [
    ['--oracle bola', /stdin was empty/],
    ['--prove bola --bogus', /unknown flag '--bogus'/],
    ['--prove bola --from r9', /unknown explore script 'r9'/],
    ['--prove a/b', /--prove takes the bare oracle name/],
  ] as const
  const { results, proofs, explores, counters } = await runCommands(
    t,
    refused.flatMap(([args]) => [viaShim(args), viaShim(`${args} --json`)]),
  )
  refused.forEach(([args, why], i) => {
    const [text, json] = [results[2 * i]!, results[2 * i + 1]!]
    assert.match(text, why, args)
    assert.match(text, /kovo-run: [^\n]* Run: kovo-run --help\nshim_exit=2/, args)
    assert.ok(!text.includes('"usageError"'), args)
    const doc = JSON.parse(json.slice(json.indexOf('{'), json.lastIndexOf('}') + 1)) as Record<
      string,
      unknown
    >
    assert.equal(doc.confirmed, false)
    assert.equal(doc.ok, false)
    assert.match(String(doc.usageError), why)
    assert.match(json, /shim_exit=2/)
  })
  assert.deepEqual([proofs.length, explores.length], [0, 0])
  assert.equal(counters.get('coding_swarm_minimal.tool.invalid_args'), 2 * (refused.length - 1))
  assert.equal(counters.get('coding_swarm_minimal.kovo_run.from_missing'), 2)
})

test('each command kind takes its one host path through the shim', async t => {
  const { results, proofs, explores } = await runCommands(t, [
    viaShim('--prove bola --help'),
    viaShim(`-e 'console.log(1)' --args '{"k":1}'`),
    viaShim(`--op 'GET /a' -e 'await kovo.prove({})'`),
    viaShim(`--op 'GET /a' -e 'console.log(1)'`),
    viaShim(`--oracle bola --mode read -e 'return 1'`),
    viaShim('--prove bola --dry-run'),
  ])
  const [help, explore, inline, stray, named] = results
  assert.match(help!, /usage: kovo-run/)
  assert.match(help!, /shim_exit=0/)
  assert.match(explore!, /\[r1\] explore ok: 0 exchange\(s\)\nconsole:\n {2}explored/)
  assert.match(inline!, /REJECTED \[/)
  assert.match(inline!, /shim_exit=1/)
  assert.match(stray!, /--op is only valid in proof mode/)
  assert.match(stray!, /shim_exit=2/)
  assert.match(named!, /REJECTED \[[^\]]+\] transport_error bola\/read r1/)
  assert.deepEqual(
    explores.map(e => [e.script, e.args]),
    [['console.log(1)', { k: 1 }]],
  )
  assert.deepEqual(
    proofs.map(p => [p.oracle, p.mode, p.opId, p.script, p.dryRun]),
    [
      [UNIVERSAL_PROVE_ORACLE, undefined, 'GET /a', 'await kovo.prove({})', undefined],
      ['bola', 'read', undefined, 'return 1', undefined],
      ['bola', undefined, undefined, '', true],
    ],
  )
})

test('an unbounded session appends its role facts, and no line at all without any', async t => {
  const coverage = {
    untouchedDirs: () => ['src/admin', 'src/billing'],
    sourceModulesProgress: () => ({ inspected: 1, total: 9, dirsTouched: 1, dirsTotal: 3 }),
  }
  const explorer = { kind: 'subworker', brief: '', coverage } as const
  const facts = await runCommands(t, ['true', 'true'], explorer)
  assert.equal(facts.progress.length, 1, 'the unchanged facts are never repeated')
  assert.match(facts.progress[0]!, /unbounded.* · unread_dirs=2\/3: src\/admin, src\/billing$/)
  assert.deepEqual((await runCommands(t, ['true', 'true'])).progress, [])
})
