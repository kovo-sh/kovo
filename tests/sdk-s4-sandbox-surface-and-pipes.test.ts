/**
 * SDK DevEx S4: the sandbox surface the model reads and the builtin pipe contract it relies on (< 5s, no Docker).
 *
 *   - `last-run.out` is staged on EVERY `kovo-run` (help, refusals, host errors, failed rounds), and `| jq` runs with
 *     pipefail semantics (`builtinExit || filterExit`) whenever the builtin printed anything;
 *   - `kovo-run --help` answers in audit mode; the exit taxonomy is 0 ok / 1 rejection / 2 refusal / 3 host error;
 *   - the `bash` schema carries ONE generated discovery line (help, dry-run, `/kovo-sdk` docs, exit codes);
 *   - explore rounds pass `runTag: r<N>`, support `--json`, and end with an artifact footer;
 *   - projected surface docs land in `/kovo-shared/surface/`, `/kovo-shared/README.md` documents every plane file,
 *     and the unmounted read-only fallback serves `/kovo-shared/` (README included) from the host-only plane.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  projectCodingSurface,
  publishSurfaceToSharedPlane,
} from '../src/server/app/coding-surface-projector.ts'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  ProofScriptOutcome,
  RuntimeSandboxPort,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderProveRun,
  KovoRunRecipeCards,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  renderSharedPlaneReadme,
  writeSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { RootWorkerMode } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'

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
    return { exitCode: child.status ?? 1, stdout: child.stdout, stderr: child.stderr }
  },
}

interface Step {
  readonly command: string
  readonly stdin?: string
}

/** One worker session: one tool call per turn; returns each call's tool message + `last-run.out` right after it. */
async function runSteps(
  mode: RootWorkerMode,
  steps: readonly Step[],
  kernel: Partial<MinimalSwarmRuntime['kernel']>,
): Promise<{ outputs: string[]; lastRun: string[] }> {
  const scratchDir = join(fresh(), 'w1')
  const outputs: string[] = []
  const lastRun: string[] = []
  let turn = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => turn,
    spendUsd: () => 0,
    async complete(req) {
      if (turn > 0) {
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
  }
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'a', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
      runProofScript: async i => ({ confirmed: false, oracle: i.oracle, round: 1 as const }),
      runExploreScript: async () => assert.fail('unexpected explore round'),
      ...kernel,
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    sandbox: bashSandbox,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 1 },
    surface: { read: () => null },
  }
  await runMinimalCodingWorker({
    role: { kind: 'child', mode, brief: '' } as const,
    rt,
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
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
  })
  return { outputs, lastRun }
}

const exitOf = (out: string): number => Number(/^exit=(\d+)/.exec(out)?.[1])
const bodyOf = (out: string): string => out.slice(out.indexOf('\n') + 1)

describe('S4 builtin pipes + exit taxonomy (real worker loop, real bash + jq filter)', () => {
  it('stages last-run.out on every kovo-run and pipes failing builtins with pipefail', async () => {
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
        },
      ],
      error: { name: 'Error', message: 'boom', errorClass: 'script_error' },
    }
    const { outputs, lastRun } = await runSteps(
      'verify',
      [
        { command: 'kovo-run --json', stdin: "await kovo.get('a', '/v/1')" },
        { command: "kovo-run --json | jq -r '.exchanges[0].status'", stdin: 'return 1' },
        { command: 'kovo-run', stdin: 'return 2' },
        { command: 'kovo-run --prove bola', stdin: "await kovo.get('a', '/v/1')" },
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
      ['r1', 'r2', 'r3'],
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
    // (2) pipefail: the filter ran on the failed round's output; the builtin's exit 1 wins.
    assert.equal(exitOf(outputs[1]!), 1)
    assert.match(
      bodyOf(outputs[1]!),
      /^404\n\[pipefail\] kovo-run exited 1; its full output is in last-run\.out$/,
    )
    assert.equal(
      (JSON.parse(lastRun[1]!) as { id: string }).id,
      'r2',
      'the full output stays in last-run.out',
    )
    // (3) text explore: compact artifact footer closes the table.
    assert.match(bodyOf(outputs[2]!), /^\[r3\] explore failed/)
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

  it('audit mode answers kovo-run --help (exit 0) but refuses egress (exit 2), both staged', async () => {
    const { outputs, lastRun } = await runSteps(
      'audit',
      [
        { command: 'kovo-run --help' },
        { command: 'kovo-run --oracle bola --help' },
        { command: 'kovo-run', stdin: 'return 1' },
      ],
      {},
    )
    assert.deepEqual(outputs.map(exitOf), [0, 0, 2])
    assert.match(lastRun[0]!, /^usage: kovo-run/)
    assert.match(lastRun[2]!, /audit-mode worker has no target egress/)
  })

  it('a filter never runs on empty builtin output (the builtin exit passes through)', async () => {
    const call = {
      id: 'c1',
      type: 'function' as const,
      function: {
        name: 'bash',
        arguments: JSON.stringify({ command: "kovo-run | rg 'x'", stdin: 'return 1' }),
      },
    }
    const out = await dispatchCodingSwarmToolCall(call, {
      kovoRun: async () => ({ exitCode: 1, text: '' }),
      kovoBoard: () => assert.fail('unexpected board call'),
      shell: async () => assert.fail('a builtin pipe never reaches the shell handler'),
      pipeBuiltin: async () => assert.fail('an empty builtin output is never filtered'),
      counter: () => {},
    })
    assert.deepEqual(out, { exitCode: 1, text: '' })
  })

  it('a preflight refusal (0 requests) is exit 2; a settled rejection stays exit 1', () => {
    const base: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'bola',
      round: 1,
      reasonCode: 'no_diff',
    }
    const req = { oracle: 'bola', dryRun: false }
    assert.equal(renderProveRun(req, base, new KovoRunRecipeCards()).exitCode, 1)
    const refused = { ...base, reasonCode: 'invalid_args', preflightRefused: true as const }
    assert.equal(renderProveRun(req, refused, new KovoRunRecipeCards()).exitCode, 2)
  })
})

describe('S4 bash schema discovery line', () => {
  it('surfaces help, dry-run, the SDK docs and the exit taxonomy in ONE generated line', () => {
    const lines = CODING_SWARM_TOOLS[0]!.function.description.split('\n')
    const hits = lines.filter(l => l.includes('kovo-run --oracle <o> --help'))
    assert.equal(hits.length, 1)
    for (const needle of [
      'kovo-run --help',
      'kovo-run --prove <o> --dry-run',
      '/kovo-sdk/kovo.d.ts',
      '/kovo-sdk/recipes.md',
      '0 confirmed',
      '1 settled rejection',
      '2 usage/preflight refusal',
      '3 retryable host error',
    ])
      assert.ok(hits[0]!.includes(needle), needle)
  })
})

describe('S4 /kovo-shared surface docs, README and unmounted fallback', () => {
  it('copies projected JSON docs into surface/ and documents every plane file in README.md', async () => {
    const root = fresh()
    const shared = join(root, 'shared')
    mkdirSync(shared)
    const projected = await projectCodingSurface({
      outDir: join(root, 'surface'),
      targetUrl: TARGET,
      allowedOrigins: [TARGET],
      personas: [{ name: 'a', tenant: 't1', role: 'member', headers: {} }],
      repoDir: null,
      mode: 'minimal',
      capturedWireTemplates: [],
      readRoleDenials: () => [
        { method: 'GET', path: '/v/1', allowedPersona: 'a', deniedPersona: 'b', deniedStatus: 403 },
      ],
    })
    const copied = publishSurfaceToSharedPlane(projected, shared)
    assert.ok(copied >= 3)
    const denials = JSON.parse(
      readFileSync(join(shared, 'surface', 'role-denials.json'), 'utf8'),
    ) as {
      pairs: { deniedStatus: number }[]
    }
    assert.equal(denials.pairs[0]!.deniedStatus, 403)
    writeSharedPlaneReadme(shared)
    const readme = readFileSync(join(shared, 'README.md'), 'utf8')
    assert.equal(readme, renderSharedPlaneReadme())
    for (const file of [
      'wire-index.jsonl',
      'bundles/index.jsonl',
      'probe-coverage.jsonl',
      'surface/*.json',
    ])
      assert.ok(readme.includes(`## ${file}`), file)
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
    const run = spawnSync('bash', ['-c', oneLiner], { cwd: shared, encoding: 'utf8' })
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
