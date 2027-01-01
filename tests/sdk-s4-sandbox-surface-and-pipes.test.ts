/**
 * SDK DevEx S4: the sandbox surface the model reads and the builtin output contract it relies on (< 5s, no Docker).
 *
 *   - `last-run.out` is staged on EVERY `kovo-run` (help, refusals, host errors, failed rounds); a compound builtin
 *     command (`kovo-run ... | jq`) needs the workspace relay, so a worker without a workspace refuses it (exit 2,
 *     `NO_RELAY_USAGE`) before any builtin runs;
 *   - `kovo-run --help` answers in audit mode; the exit taxonomy is 0 ok / 1 rejection / 2 refusal / 3 host error;
 *   - the `bash` schema carries ONE generated discovery line (help, dry-run, `/kovo-sdk` docs, exit codes);
 *   - explore rounds pass `runTag: r<N>`, support `--json`, and end with an artifact footer;
 *   - `/kovo-shared/README.md` documents every host-written plane file (and no file without a writer), and the
 *     unmounted read-only fallback serves `/kovo-shared/` (README included) from the host-only plane.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  ProofScriptOutcome,
  RuntimeSandboxPort,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  renderSharedPlaneReadme,
  writeSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  CODING_SWARM_TOOLS,
  NO_RELAY_USAGE,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
const fresh = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-sdk-s4-'))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** A real host `bash` standing in for the sandbox (the real `jq` filters the builtin output). */
const bashSandbox: RuntimeSandboxPort = {
  async execBash({ command }) {
    const child = spawnSync('bash', ['-c', command], { encoding: 'utf8', timeout: 2_000 })
    return inlineSandboxExecResult({
      exitCode: child.status ?? 1,
      stdout: child.stdout,
      stderr: child.stderr,
    })
  },
}

interface Step {
  readonly command: string
  readonly stdin?: string
}

/** One worker session: one tool call per turn; returns each call's tool message + `last-run.out` right after it. */
async function runSteps(
  steps: readonly Step[],
  kernel: Partial<MinimalSwarmRuntime['kernel']>,
): Promise<{ outputs: string[]; lastRun: string[] }> {
  const scratchDir = join(fresh(), 'w1')
  const outputs: string[] = []
  const lastRun: string[] = []
  let turn = 0
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => turn,
    spendUsd: () => 0,
    async complete(req) {
      if (turn > 0 && turn <= steps.length) {
        const last = req.messages.at(-1) as { content: string }
        outputs.push(last.content)
        lastRun.push(readFileSync(join(scratchDir, 'last-run.out'), 'utf8'))
      }
      const step = steps[turn++]
      const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
      if (step === undefined)
        return { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'mock' }
      const call = {
        id: `c${turn}`,
        type: 'function' as const,
        function: { name: 'bash', arguments: JSON.stringify(step) },
      }
      return { text: 'go', toolCalls: [call], finishReason: 'tool_calls', usage, model: 'mock' }
    },
  })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'a', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      listOracles: () => ['bola'],
      runProofScript: async i => ({ confirmed: false, oracle: i.oracle, round: 1 as const }),
      runExploreScript: async () => assert.fail('unexpected explore round'),
      ...kernel,
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    sandbox: bashSandbox,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => ({ kind: 'unlimited' }),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt,
    llm,
    board: new SwarmBoard(),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(scratchDir),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
  })
  return { outputs, lastRun }
}

const exitOf = (out: string): number => Number(/^exit=(\d+)/.exec(out)?.[1])
const bodyOf = (out: string): string => out.slice(out.indexOf('\n') + 1)

describe('S4 last-run.out + exit taxonomy (real worker loop, no workspace)', () => {
  it('stages last-run.out on every kovo-run; a piped builtin without a workspace relay is refused', async () => {
    const inputs: ExploreScriptInput[] = []
    const failed: ExploreScriptOutcome = {
      ok: false,
      exitCode: 1,
      consoleLines: [],
      notes: [],
      browserExchanges: 2,
      exchanges: [
        {
          exchangeId: 'x1',
          persona: 'a',
          method: 'GET',
          path: '/v/1',
          status: 404,
          bytes: 3,
          preview: 'nope',
          bodyDigest: 'sha256:0',
          universe: { kind: 'canonical' as const },
          foreignCanaryHits: [],
        },
      ],
      error: { name: 'Error', message: 'boom', errorClass: 'script_error' },
    }
    const { outputs, lastRun } = await runSteps(
      [
        { command: 'kovo-run --json', stdin: "await kovo.user('a').fetch('/v/1')" },
        { command: "kovo-run --json | jq -r '.exchanges[0].status'", stdin: 'return 1' },
        { command: 'kovo-run', stdin: 'return 2' },
        { command: 'kovo-run --prove bola', stdin: "await kovo.user('a').fetch('/v/1')" },
        { command: 'kovo-run --prove bola --bogus' },
      ],
      {
        runExploreScript: async i => {
          inputs.push(i)
          return failed
        },
        runProofScript: async () => {
          throw new Error('kernel transport reset')
        },
      },
    )
    // Explore rounds name their archives by script id.
    assert.deepEqual(
      inputs.map(i => i.archive?.runTag),
      ['r1', 'r2'],
    )
    // (1) --json: one JSON document; the failed round settles exit 1 and is staged verbatim.
    assert.equal(exitOf(outputs[0]!), 1)
    const doc = JSON.parse(bodyOf(outputs[0]!)) as {
      id: string
      ok: boolean
      exchanges: { status: number }[]
      artifacts: { browser?: { exchanges: number; wireIndex: string }; readme: string }
    }
    assert.equal(doc.id, 'r1')
    assert.equal(doc.ok, false)
    assert.equal(doc.artifacts.browser?.exchanges, 2)
    assert.match(doc.artifacts.readme, /README\.md$/)
    assert.equal(lastRun[0], bodyOf(outputs[0]!))
    // (2) no workspace, no relay: the piped call is refused before the builtin runs (last-run.out untouched).
    assert.deepEqual([exitOf(outputs[1]!), bodyOf(outputs[1]!)], [2, NO_RELAY_USAGE])
    assert.equal(lastRun[1], lastRun[0], 'a refused relay call never stages last-run.out')
    // (3) text explore: compact artifact footer closes the table.
    assert.match(bodyOf(outputs[2]!), /^\[r2\] explore failed/)
    assert.match(
      bodyOf(outputs[2]!),
      /\nartifacts: browser 2 exchange\(s\) -> \S+wire-index\.jsonl · plane \S+README\.md$/,
    )
    // (4) a kernel/host error is retryable exit 3, staged too.
    assert.equal(exitOf(outputs[3]!), 3)
    assert.match(lastRun[3]!, /kernel error: Error: kernel transport reset/)
    // (5) a usage error is exit 2 and still overwrites last-run.out.
    assert.equal(exitOf(outputs[4]!), 2)
    assert.match(lastRun[4]!, /unknown flag '--bogus'/)
  })

  it('audit mode runs the full kovo-run surface: help (exit 0) and an explore round reach the kernel', async () => {
    const scripts: string[] = []
    const { outputs, lastRun } = await runSteps(
      [
        { command: 'kovo-run --help' },
        { command: 'kovo-run --oracle bola --help' },
        { command: 'kovo-run', stdin: 'return 1' },
      ],
      {
        runExploreScript: async i => {
          scripts.push(i.script)
          throw new Error('kernel transport reset')
        },
      },
    )
    assert.deepEqual(
      scripts,
      ['return 1'],
      'the audit explore round reaches the kernel (no egress block)',
    )
    assert.deepEqual(outputs.map(exitOf), [0, 0, 3])
    assert.match(lastRun[0]!, /^usage: kovo-run/)
    assert.doesNotMatch(lastRun[2]!, /audit-mode worker has no target egress/)
  })

  it('a preflight refusal (0 requests) is exit 2; a settled rejection stays exit 1', () => {
    const base: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'bola',
      round: 1,
      reasonCode: 'no_diff',
    }
    const req = proveReq('bola')
    assert.equal(renderProveRun(req, base, new KovoRunRecipeCards()).exitCode, 1)
    const refused = { ...base, reasonCode: 'invalid_args', preflightRefused: true as const }
    assert.equal(renderProveRun(req, refused, new KovoRunRecipeCards()).exitCode, 2)
  })
})

describe('S4 bash schema discovery line', () => {
  it('surfaces help, the SDK docs and the exit taxonomy in ONE generated line (no --dry-run step)', () => {
    const lines = CODING_SWARM_TOOLS[0]!.function.description.split('\n')
    const hits = lines.filter(l => l.includes('kovo-run --help'))
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.includes('--oracle'), false, 'no scoped oracle help')
    for (const needle of [
      'kovo-run --help',
      '/kovo-sdk/kovo.d.ts',
      '/kovo-sdk/oracles/<oracle>.md',
      '0 confirmed',
      '1 settled rejection',
      '2 usage/preflight refusal',
      '3 retryable host error',
    ])
      assert.ok(hits[0]!.includes(needle), needle)
    assert.ok(!hits[0]!.includes('--dry-run'), hits[0])
  })
})

describe('S4 /kovo-shared surface docs, README and unmounted fallback', () => {
  it('documents every host-written plane file in README.md, and only those', () => {
    const root = fresh()
    const shared = join(root, 'shared')
    mkdirSync(shared)
    writeSharedPlaneReadme(shared)
    const readme = readFileSync(join(shared, 'README.md'), 'utf8')
    assert.equal(readme, renderSharedPlaneReadme())
    for (const file of ['wire-index.jsonl', 'bundles/index.jsonl', 'observed-surface.jsonl'])
      assert.ok(readme.includes(`## /kovo-shared/${file}`), file)
    // No production writer copies `/surface/` docs or static-lead JSONL into the plane: the README never advertises them.
    for (const file of ['surface/', 'sink-hypotheses.jsonl', 'source-modules.jsonl'])
      assert.ok(!readme.includes(file), file)
    // The documented bundle-index one-liner runs as written against a real index line.
    mkdirSync(join(shared, 'bundles'))
    const line = {
      url: '/app.js',
      persona: 'a',
      path: '/kovo-shared/bundles/abc.js',
      bytes: 3,
      bodyTruncated: false,
    }
    writeFileSync(join(shared, 'bundles', 'index.jsonl'), `${JSON.stringify(line)}\n`)
    const oneLiner = /try: `(jq [^`]*bundles\/index\.jsonl)`/.exec(readme)?.[1]
    assert.ok(oneLiner)
    // Absolute `/kovo-shared` paths: rebase onto the host plane dir and run from an unrelated cwd.
    const run = spawnSync('bash', ['-c', oneLiner.replaceAll('/kovo-shared/', `${shared}/`)], {
      cwd: root,
      encoding: 'utf8',
    })
    assert.equal(run.stdout.trim(), '/kovo-shared/bundles/abc.js')
  })

  it('the unmounted read-only fallback serves /kovo-shared/ (README even before any write)', async () => {
    const scratch = new WorkerScratch(join(fresh(), 'w1'), undefined)
    assert.ok(scratch.servesHostSide('/kovo-shared/README.md'))
    const ls0 = await scratch.readOnly(['ls', '/kovo-shared'], null)
    assert.deepEqual(ls0, { exitCode: 0, text: 'README.md' })
    const cat = await scratch.readOnly(['cat', '/kovo-shared/README.md'], null)
    assert.equal(cat?.exitCode, 0)
    assert.equal(cat?.text, renderSharedPlaneReadme())
    mkdirSync(join(scratch.shared.hostDir, 'bundles'), { recursive: true })
    writeFileSync(join(scratch.shared.hostDir, 'bundles', 'index.jsonl'), '{"url":"/a"}\n')
    const ls1 = await scratch.readOnly(['ls', '/kovo-shared'], null)
    assert.deepEqual(ls1, { exitCode: 0, text: 'README.md\nbundles/' })
    const idx = await scratch.readOnly(
      ['sed', '-n', '1,1p', '/kovo-shared/bundles/index.jsonl'],
      null,
    )
    assert.deepEqual(idx, { exitCode: 0, text: '{"url":"/a"}' })
    const missing = await scratch.readOnly(['cat', '/kovo-shared/nope.json'], null)
    assert.equal(missing?.exitCode, 1)
  })
})
