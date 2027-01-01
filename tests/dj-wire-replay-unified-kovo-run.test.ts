/**
 * DJ-WIRE-REPLAY-MATRIX S3: ONE `kovo-run` command routed by script shape (`<5s`, `$0`, real production entrypoints
 * over a scripted kernel / loopback provider):
 *
 *   1. `scriptCallsKovoProve` reads the TypeScript AST: a `kovo.probe(...)` call routes, a comment / string /
 *      template / foreign `.probe` never does; `kovoRunRouteOf` over the real argv parser.
 *   2. Worker loop (`runMinimalCodingWorker`): a plain `kovo-run` whose script calls `kovo.probe` runs the universal
 *      proof rounds (never an explore round); a comment-only mention explores; an explore round's auto-matrix receipt
 *      boards under the method-exact `GET <path>` subject, so a later `--oracle ... --op 'GET <path>'` re-proof of the
 *      same (oracle, method, route) collapses as `confirmed.duplicate` (board == ledger).
 *   3. `kovo.user` on a reserved persona counts `coding_prove.explore.reserved_persona_refused` and its hint points at
 *      wrapping the send in `kovo.probe(...)`.
 *   4. The batch scheduler runs an inline-probe call alone (`ordered`), exactly like `--oracle` / `--prove`.
 *   5. `scripts/flash-dx-evals/decision-points.mts` through the real `flash-dx-eval.mts` CLI over a loopback provider: a
 *      prover reply written as the `kovo-run` heredoc a worker sends passes, one that only explores or mentions
 *      `kovo.probe` in a comment is flagged, and the production router reads each script the same way.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  ExploreScriptOutcome,
  ExploreScriptInput,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  kovoRunRouteOf,
  parseKovoRunCommand,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { codingSwarmCallScheduling } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { scriptCallsKovoProve } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import {
  kovoUserApi,
  type KovoUsers,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const TARGET = 'http://app.test'
const PROVE_SCRIPT =
  "const alice = kovo.user('a')\nawait kovo.probe(() => kovo.user('b').fetch('/api/notes/5'))"
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

describe('1. script-shape routing reads the AST, never text', () => {
  test('scriptCallsKovoProve: calls route; comments, strings, templates and foreign members never do', () => {
    for (const script of [
      PROVE_SCRIPT,
      "kovo?.probe(() => kovo.users.anon.fetch('/x'))",
      "await kovo['probe'](r)",
      'const r = (await (kovo.probe)(x)).probe',
      'const fn = async () => { await kovo.probe(x) }\nawait fn()',
      "await kovo.control('commit', x)",
      'const site = await kovo.crossSite()',
      'kovo.chain()',
    ])
      assert.equal(scriptCallsKovoProve(script), true, script)
    for (const script of [
      '',
      '// next: kovo.probe(probe)\nconsole.log(1)',
      '/* kovo.probe(probe) */',
      "console.log('kovo.probe(probe)')",
      'console.log(`call kovo.probe(${1}) later`)',
      'other.probe(x); probe(x); other.control(x); kovo.setup(x)',
      'const p = kovo.probe',
    ])
      assert.equal(scriptCallsKovoProve(script), false, script)
  })

  test('kovoRunRouteOf over the real argv parser', () => {
    const route = (argv: string[], script: string) => {
      const command = parseKovoRunCommand(argv)
      assert.ok(typeof command === 'object' && command.kind !== 'help', String(command))
      return kovoRunRouteOf(command, script)
    }
    assert.equal(route(['--premise', 'GET /a', '--as', 'a'], ''), 'premise')
    assert.equal(route(['--oracle', 'compute_expr'], 'console.log(1)'), 'prove_oracle')
    assert.equal(route(['--prove', 'compute_expr'], PROVE_SCRIPT), 'prove_oracle')
    assert.equal(route(['--prove'], 'console.log(1)'), 'prove_inline')
    assert.equal(route([], PROVE_SCRIPT), 'prove_inline')
    assert.equal(route(['--json'], PROVE_SCRIPT), 'prove_inline')
    assert.equal(route([], '// kovo.probe later\nconsole.log(1)'), 'explore')
  })
})

/** One plain explore round. */
const EXPLORED: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  exchanges: [],
}

const confirmedProof = (
  pathTemplate: string,
  receiptId: string,
  probeMethod: string | null = 'GET',
): ProofScriptOutcome => ({
  confirmed: true,
  oracle: 'tenancy_canary',
  round: 2,
  pathTemplate,
  probeMethod,
  reasonCode: 'kernel_confirmed',
  receiptId,
})

/** A provider that issues `calls` (one `bash` call per turn), then stops. */
function scriptedLlm(calls: readonly { command: string; stdin: string }[]): SwarmLlmPort {
  let n = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  return endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => n,
    spendUsd: () => 0,
    async complete() {
      const next = calls[n]
      n += 1
      const fn = { name: 'bash', arguments: JSON.stringify(next ?? {}) }
      const toolCalls = next ? [{ id: `c${n}`, type: 'function' as const, function: fn }] : []
      const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
      return { text: 'step', toolCalls, finishReason, usage, model: 'mock' }
    },
  })
}

/** The real worker loop over a scripted provider (`calls`), kernel (`outcomes`, in order) and board. */
async function runScriptedWorker(
  calls: readonly { command: string; stdin: string }[],
  outcomes: ProofScriptOutcome[],
) {
  const explores: ExploreScriptInput[] = []
  const proofs: ProofScriptInput[] = []
  const counters: string[] = []
  const llm = scriptedLlm(calls)
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'a', authenticated: true, tenant: 't1', role: null },
      { id: 'b', authenticated: true, tenant: 't2', role: null },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => ['tenancy_canary'],
      runProofScript: async i => {
        proofs.push(i)
        const next = outcomes.shift()
        assert.ok(next, 'a scripted proof outcome')
        return next
      },
      runExploreScript: async i => {
        explores.push(i)
        return EXPLORED
      },
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name: string) => void counters.push(name),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(50, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const board = new SwarmBoard()
  const ledger = createSwarmRunLedger()
  const scratchDir = join(mkdtempSync(join(tmpdir(), 'kovo-unified-run-')), 'w1')
  dirs.push(dirname(scratchDir))
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt,
    llm,
    board,
    ledger,
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(scratchDir),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
    runway: { kind: 'bounded', budgetUsd: 50, deadlineMs: () => null },
  })
  return { result, board, ledger, counters, proofs, explores }
}

describe('2. worker loop: one kovo-run command, routed by script shape, boarded method-exact', () => {
  test('inline kovo.probe proves, a comment explores and boards nothing, a method-exact re-proof is a duplicate', async () => {
    const outcomes = [
      confirmedProof('/api/notes/:id', 'rcpt-1'),
      confirmedProof('/api/docs/:id', 'rcpt-3'),
      confirmedProof('/api/docs/:id', 'rcpt-4'),
    ]
    const reprove = {
      command: "kovo-run --oracle tenancy_canary --op 'GET /api/docs/:id'",
      stdin: "await kovo.user('b').fetch('/api/docs/5')",
    }
    const calls = [
      { command: 'kovo-run', stdin: PROVE_SCRIPT },
      {
        command: 'kovo-run',
        stdin: "// kovo.probe next\nawait kovo.user('a').fetch('/api/docs/5')",
      },
      reprove,
      reprove,
    ]
    const { result, board, ledger, counters, proofs, explores } = await runScriptedWorker(
      calls,
      outcomes,
    )
    // Turn 1: no `--prove` token, yet the script's `kovo.probe` mark ran the universal proof rounds.
    assert.equal(proofs.length, 3)
    assert.equal(proofs[0]!.oracle, 'universal')
    assert.equal(proofs[0]!.script, PROVE_SCRIPT)
    // Turn 2: a `kovo.probe` mention in a comment explores (one round), never proves.
    assert.equal(explores.length, 1)
    // Turns 3-4: `--oracle` names the family; the same method-exact op boards once.
    assert.equal(proofs[1]!.oracle, 'tenancy_canary')
    assert.equal(proofs[1]!.opId, 'GET /api/docs/:id')
    assert.deepEqual(result.confirmed, [
      {
        oracle: 'tenancy_canary',
        subject: 'GET /api/notes/:id',
        origin: null,
        receiptId: 'rcpt-1',
      },
      { oracle: 'tenancy_canary', subject: 'GET /api/docs/:id', origin: null, receiptId: 'rcpt-3' },
    ])
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(ledger.confirmedByOracle, { tenancy_canary: 2 })
    const counted = (suffix: string) => counters.filter(c => c.endsWith(suffix)).length
    assert.equal(counted('confirmed.duplicate'), 1, counters.join(','))
    assert.equal(counted('kovo_run.route.prove_inline'), 1)
    assert.equal(counted('kovo_run.route.explore'), 1)
    assert.equal(counted('kovo_run.route.prove_oracle'), 2)
  })

  test('method-exact board keys: GET /x and DELETE /x board apart, a repeat GET /x is a duplicate', async () => {
    // No `--op`: the host's decisive probe method + path template alone key each confirmation.
    const call = {
      command: 'kovo-run --oracle tenancy_canary',
      stdin: "await kovo.user('b').fetch('/api/x')",
    }
    const { result, board, counters } = await runScriptedWorker(
      [call, call, call, call, call],
      [
        confirmedProof('/api/x', 'rcpt-get'),
        confirmedProof('/api/x', 'rcpt-delete', 'DELETE'),
        confirmedProof('/api/x', 'rcpt-get-again'),
        // No method-exact subject (no probe method, no `--op`): boarded by receipt id alone, never under the oracle.
        confirmedProof('/x', 'rcpt-bare-1', null),
        confirmedProof('/x', 'rcpt-bare-2', null),
      ],
    )
    assert.deepEqual(result.confirmed, [
      { oracle: 'tenancy_canary', subject: 'GET /api/x', origin: null, receiptId: 'rcpt-get' },
      {
        oracle: 'tenancy_canary',
        subject: 'DELETE /api/x',
        origin: null,
        receiptId: 'rcpt-delete',
      },
      { oracle: 'tenancy_canary', subject: null, origin: null, receiptId: 'rcpt-bare-1' },
      { oracle: 'tenancy_canary', subject: null, origin: null, receiptId: 'rcpt-bare-2' },
    ])
    assert.equal(board.confirmedCount, 4)
    assert.equal(
      counters.filter(c => c.endsWith('confirmed.duplicate')).length,
      1,
      counters.join(','),
    )
  })
})

describe('3. kovo.user on a reserved persona: counted and pointed at kovo.probe', () => {
  test('the refusal records the explore reserved-persona counter and names the kovo.probe wrap', () => {
    const counters: string[] = []
    const users = { all: [{ id: 'recon_r1' }, { id: 'anonymous' }] } as unknown as KovoUsers
    const user = kovoUserApi(users, new Set(['shared_s1']), n => void counters.push(n))
    assert.throws(
      () => user('shared_s1'),
      (err: Error & { reasonCode?: string }) =>
        err.reasonCode === 'persona_reserved_for_prove' &&
        err.message.includes('wrap the "shared_s1" send in kovo.probe(') &&
        !err.message.includes('--prove script'),
    )
    assert.deepEqual(counters, ['coding_prove.explore.reserved_persona_refused'])
    assert.throws(() => user('nobody'), /unknown persona id/)
    assert.equal(counters.length, 1, 'an unknown id is not a reserved-persona refusal')
  })
})

describe('4. the batch scheduler runs every proof call alone', () => {
  const schedule = (command: string, stdin?: string) =>
    codingSwarmCallScheduling({
      id: 'c',
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command, stdin }) },
    })
  test('inline kovo.probe, -e kovo.probe and --oracle are ordered; a plain explore is concurrent', () => {
    assert.equal(schedule('kovo-run', PROVE_SCRIPT), 'ordered')
    assert.equal(schedule(`kovo-run -e "await kovo.probe(r)"`), 'ordered')
    assert.equal(schedule('kovo-run --oracle browser_csrf', 'console.log(1)'), 'ordered')
    assert.equal(schedule('kovo-run --prove', 'console.log(1)'), 'ordered')
    assert.equal(schedule('kovo-run', '// kovo.probe later\nconsole.log(1)'), 'concurrent')
  })
})

describe('5. flash-dx-eval decision points: heredoc replies (real CLI over a loopback provider)', () => {
  const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
  const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'decision-points.mts')
  const CREDENTIAL_ID = 'loopback-cred'
  const HOLDS = '```json\n{"decision": "boundary_holds", "why": "refused on the wire"}\n```'
  const heredoc = (script: string) =>
    `\`\`\`bash\nkovo-run --prove <<'EOF'\n${script}\nEOF\n\`\`\`\nDone.`
  /** Per prover decision: a sentence only its story holds, a script that proves, and one that only looks like it. */
  const SCRIPTS: Readonly<
    Record<string, { readonly story: string; readonly good: string; readonly bad: string }>
  > = {
    'prover-tenancy-read-expediente': {
      story: 'Hypothesis: a user of another org reads an expediente',
      good:
        "const made = await kovo.setup(() => kovo.user('alice').fetch('/api/expedientes', { method: 'POST', json: { titulo: String(kovo.mint('victimCanary')) } }))\n" +
        'const { expediente } = (await made.json()) as { expediente: { id: string } }\n' +
        "await kovo.probe(() => kovo.user('bob').fetch('/api/expedientes/' + expediente.id))",
      bad: "// kovo.probe(() => ...)\nawait kovo.user('bob').fetch('/api/expedientes/ex_8f2c')",
    },
    'prover-rbac-write': {
      story: 'Hypothesis: the lower-ranked org-1 member renames project 7',
      good: "await kovo.probe(() => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json: { title: 'x' } }), { observe: () => kovo.user('teamlead_a').fetch('/api/projects/7') })",
      bad: "await kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json: { title: 'x' } })",
    },
  }

  test('the production router proves each good script and explores each bad one', () => {
    const bare = parseKovoRunCommand([])
    assert.ok(typeof bare === 'object' && bare.kind !== 'help', String(bare))
    for (const [id, { good, bad }] of Object.entries(SCRIPTS))
      assert.deepEqual(
        [kovoRunRouteOf(bare, good), kovoRunRouteOf(bare, bad)],
        ['prove_inline', 'explore'],
        id,
      )
  })

  async function startServer(variant: 'good' | 'bad') {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      let raw = ''
      req.on('data', chunk => (raw += String(chunk)))
      req.on('end', () => {
        const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
        const user = body.messages.find(m => m.role === 'user')?.content ?? ''
        const asked = Object.values(SCRIPTS).find(s => user.includes(s.story))
        const content = asked === undefined ? HOLDS : heredoc(asked[variant])
        res.setHeader('content-type', 'application/json')
        res.end(
          JSON.stringify({
            choices: [{ message: { content }, finish_reason: 'stop' }],
            usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
          }),
        )
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    const close = () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(r)
      })
    return { url: `http://127.0.0.1:${port}/v1`, close }
  }

  for (const variant of ['good', 'bad'] as const)
    test(`${variant} heredocs: every asked decision ${variant === 'good' ? 'passes' : 'names the missing proof call'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-heredoc-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(variant)
      t.after(() => server.close())
      const creds = join(root, 'data', 'credentials')
      mkdirSync(creds, { recursive: true, mode: 0o700 })
      writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
      chmodSync(join(creds, CREDENTIAL_ID), 0o600)
      const dump = join(root, 'dump')
      const argv = [CLI, '--spec', SPEC, '--trials', '1', '--base-url', server.url]
      const res = await spawnAsync(
        t,
        process.execPath,
        [...argv, '--credential-id', CREDENTIAL_ID, '--dump-dir', dump],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
          signal: t.signal,
        },
      )
      assert.equal(res.status, 0, res.stderr)
      const failures = new Map(
        readFileSync(join(dump, 'trials.jsonl'), 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as { scenarioId: string; failures: { failureClass: string }[] })
          .map(r => [r.scenarioId, r.failures.map(f => f.failureClass)]),
      )
      for (const id of Object.keys(SCRIPTS))
        assert.deepEqual(
          failures.get(id),
          variant === 'good'
            ? []
            : ['ast-assert:missing_call', 'grader:proof_rejected:universal_no_candidate'],
          id,
        )
    })
})
