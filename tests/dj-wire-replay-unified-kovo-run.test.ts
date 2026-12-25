/**
 * DJ-WIRE-REPLAY-MATRIX S3: ONE `kovo-run` command routed by script shape (`<5s`, `$0`, real production entrypoints
 * over a scripted kernel / adjudicator / loopback provider):
 *
 *   1. `scriptCallsKovoProve` reads the TypeScript AST: a `kovo.prove(...)` call routes, a comment / string /
 *      template / foreign `.prove` never does; `classifyUnifiedKovoRun` over the real argv parser.
 *   2. Worker loop (`runMinimalCodingWorker`): a plain `kovo-run` whose script calls `kovo.prove` runs the universal
 *      proof rounds (never an explore round); a comment-only mention explores; an explore round's auto-matrix receipt
 *      boards under the method-exact `GET <path>` subject, so a later `--oracle ... --op 'GET <path>'` re-proof of the
 *      same (oracle, method, route) collapses as `confirmed.duplicate` (board == ledger).
 *   3. The read-only attorney `kovo-run` refuses a `kovo.prove(...)` script before any round (zero explores).
 *   4. `kovo.user` on a reserved persona counts `coding_prove.explore.reserved_persona_refused` and its hint points at
 *      wrapping the send in `kovo.prove(...)`.
 *   5. The batch scheduler runs an inline-prove call alone (`ordered`), exactly like `--oracle` / `--prove`.
 *   6. `scripts/flash-dx-evals/unified-kovo-run-prove.mts` through the real `flash-dx-eval.mts` CLI over a loopback
 *      provider: the grader passes correctly routed replies and flags each misroute class.
 */
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { PostWorkerAdjudicator } from '../src/server/core/ports/post-worker-adjudicator.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { parseKovoRunArgv } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { codingSwarmCallScheduling } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { liveReadOnlyKovoRun } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import {
  classifyUnifiedKovoRun,
  scriptCallsKovoProve,
} from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import {
  kovoUserApi,
  type KovoUsers,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const TARGET = 'http://app.test'
const PROVE_SCRIPT =
  "const alice = kovo.user('a')\nawait kovo.prove({ probe: () => kovo.user('b').fetch('/api/notes/5') })"
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

describe('1. script-shape routing reads the AST, never text', () => {
  test('scriptCallsKovoProve: calls route; comments, strings, templates and foreign members never do', () => {
    for (const script of [
      PROVE_SCRIPT,
      "kovo?.prove({ probe: () => kovo.users.anon.fetch('/x') })",
      "await kovo['prove']({ probe: r })",
      'const r = (await (kovo.prove)({ probe: x })).probe',
      'const fn = async () => { await kovo.prove({ probe: x }) }\nawait fn()',
    ])
      assert.equal(scriptCallsKovoProve(script), true, script)
    for (const script of [
      '',
      '// next: kovo.prove({ probe })\nconsole.log(1)',
      '/* kovo.prove({ probe }) */',
      "console.log('kovo.prove({ probe })')",
      'console.log(`call kovo.prove(${1}) later`)',
      'other.prove({ probe: x }); prove(x); kovo.diff({ probe: x })',
      'const p = kovo.prove',
    ])
      assert.equal(scriptCallsKovoProve(script), false, script)
  })

  test('classifyUnifiedKovoRun over the real argv parser', () => {
    const route = (argv: string[], script: string) => {
      const args = parseKovoRunArgv(argv)
      assert.ok(typeof args === 'object', String(args))
      return classifyUnifiedKovoRun(args, script)
    }
    assert.equal(route(['--premise', 'GET /a', '--as', 'a'], ''), 'premise')
    assert.equal(route(['--oracle', 'compute_expr'], 'console.log(1)'), 'prove_oracle')
    assert.equal(route(['--prove', 'compute_expr'], PROVE_SCRIPT), 'prove_oracle')
    assert.equal(route(['--prove'], 'console.log(1)'), 'prove_inline')
    assert.equal(route([], PROVE_SCRIPT), 'prove_inline')
    assert.equal(route(['--json'], PROVE_SCRIPT), 'prove_inline')
    assert.equal(route([], '// kovo.prove later\nconsole.log(1)'), 'explore')
  })
})

/** One explore round whose auto-matrix confirmed the planted owner readback of `GET /api/docs/:id`. */
const EXPLORED: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoMatrix: [
    {
      owner: 'a',
      replay: { trigger: 'canary_bytes', headers: {} },
      url: `${TARGET}/api/docs/5`,
      endpoint: `GET ${TARGET}/api/docs/:id`,
      verdict: { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'run:e1:e2' },
    },
  ],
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
  return {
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
  }
}

/** The real worker loop over a scripted provider (`calls`), kernel (`outcomes`, in order) and board. */
async function runScriptedWorker(
  calls: readonly { command: string; stdin: string }[],
  outcomes: ProofScriptOutcome[],
) {
  const explores: KernelExploreInput[] = []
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
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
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
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name: string) => void counters.push(name),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const board = new SwarmBoard(() => {})
  const ledger = createSwarmRunLedger()
  const scratchDir = join(mkdtempSync(join(tmpdir(), 'kovo-unified-run-')), 'w1')
  dirs.push(dirname(scratchDir))
  const result = await runMinimalCodingWorker({
    role: { kind: 'child', brief: '' } as const,
    rt,
    llm,
    board,
    ledger,
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir,
    signal: new AbortController().signal,
    admitTurn: () => true,
    admitsWork: () => true,
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
    budgetUsd: 50,
  })
  return { result, board, ledger, counters, proofs, explores }
}

describe('2. worker loop: one kovo-run command, routed by script shape, boarded method-exact', () => {
  test('inline kovo.prove proves, a comment explores, a host-confirmed (method, route) re-proof is a duplicate', async () => {
    const outcomes = [
      confirmedProof('/api/notes/:id', 'rcpt-1'),
      confirmedProof('/api/docs/:id', 'rcpt-3'),
    ]
    const calls = [
      { command: 'kovo-run', stdin: PROVE_SCRIPT },
      { command: 'kovo-run', stdin: "// kovo.prove next\nawait kovo.http('a', '/api/docs/5')" },
      {
        command: "kovo-run --oracle tenancy_canary --op 'GET /api/docs/:id'",
        stdin: "await kovo.http('b', '/api/docs/5')",
      },
    ]
    const { result, board, ledger, counters, proofs, explores } = await runScriptedWorker(
      calls,
      outcomes,
    )
    // Turn 1: no `--prove` token, yet the script's `kovo.prove` mark ran the universal proof rounds.
    assert.equal(proofs.length, 2)
    assert.equal(proofs[0]!.oracle, 'universal')
    assert.equal(proofs[0]!.script, PROVE_SCRIPT)
    // Turn 2: a `kovo.prove` mention in a comment explores (one round), never proves.
    assert.equal(explores.length, 1)
    // Turn 3: `--oracle` names the family; its method-exact op equals the auto-matrix subject.
    assert.equal(proofs[1]!.oracle, 'tenancy_canary')
    assert.equal(proofs[1]!.opId, 'GET /api/docs/:id')
    assert.deepEqual(result.confirmed, [
      { oracle: 'tenancy_canary', subject: 'GET /api/notes/:id', receiptId: 'rcpt-1' },
      { oracle: 'tenancy_canary', subject: 'GET /api/docs/:id', receiptId: 'run:e1:e2' },
    ])
    assert.equal(board.confirmedCount, 2)
    assert.deepEqual(ledger.confirmedByOracle, { tenancy_canary: 2 })
    const counted = (suffix: string) => counters.filter(c => c.endsWith(suffix)).length
    assert.equal(counted('confirmed.duplicate'), 1, counters.join(','))
    assert.equal(counted('kovo_run.route.prove_inline'), 1)
    assert.equal(counted('kovo_run.route.explore'), 1)
    assert.equal(counted('kovo_run.route.prove_oracle'), 1)
  })

  test('method-exact board keys: GET /x and DELETE /x board apart, a repeat GET /x is a duplicate', async () => {
    // No `--op`: the host's decisive probe method + path template alone key each confirmation.
    const call = {
      command: 'kovo-run --oracle tenancy_canary',
      stdin: "await kovo.http('b', '/api/x')",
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
      { oracle: 'tenancy_canary', subject: 'GET /api/x', receiptId: 'rcpt-get' },
      { oracle: 'tenancy_canary', subject: 'DELETE /api/x', receiptId: 'rcpt-delete' },
      { oracle: 'tenancy_canary', subject: null, receiptId: 'rcpt-bare-1' },
      { oracle: 'tenancy_canary', subject: null, receiptId: 'rcpt-bare-2' },
    ])
    assert.equal(board.confirmedCount, 4)
    assert.equal(
      counters.filter(c => c.endsWith('confirmed.duplicate')).length,
      1,
      counters.join(','),
    )
  })
})

describe('3. the read-only attorney kovo-run never runs a kovo.prove script', () => {
  test('refused before any round; an explore script with a kovo.prove comment still runs', async () => {
    const explored: string[] = []
    const adjudicator: Extract<PostWorkerAdjudicator, { kind: 'live' }> = {
      kind: 'live',
      explore: async req => {
        explored.push(req.script)
        return { kind: 'disposed' }
      },
      dispose: () => {},
    }
    const run = (command: string, stdin?: string) => {
      const parsed = parseCodingSwarmCommand(command, stdin, 'execute')
      assert.ok(parsed.kind === 'builtin', command)
      return liveReadOnlyKovoRun(adjudicator, {
        nowMs: Date.now,
        argv: parsed.argv,
        stdin: parsed.stdin,
        scriptId: 'r1',
        leadId: 'lead-1',
        signal: new AbortController().signal,
        passDeadlineMs: Date.now() + 5_000,
        passSignal: livePhase2Signal(),
      })
    }
    for (const out of [
      await run('kovo-run', PROVE_SCRIPT),
      await run(`kovo-run -e "await kovo.prove({ probe: () => kovo.users.anon.fetch('/x') })"`),
      await run('kovo-run --prove', 'console.log(1)'),
      await run("kovo-run --premise 'GET /a' --as a"),
    ])
      assert.match(out, /^kovo-run: read-only: only explore scripts are served here/, out)
    assert.deepEqual(explored, [])
    await run('kovo-run', '// kovo.prove later\nconsole.log(1)')
    assert.equal(explored.length, 1)
  })
})

describe('4. kovo.user on a reserved persona: counted and pointed at kovo.prove', () => {
  test('the refusal records the explore reserved-persona counter and names the kovo.prove wrap', () => {
    const counters: string[] = []
    const users = { all: [{ id: 'recon_r1' }, { id: 'anonymous' }] } as unknown as KovoUsers
    const user = kovoUserApi(users, new Set(['shared_s1']), n => void counters.push(n))
    assert.throws(
      () => user('shared_s1'),
      (err: Error & { reasonCode?: string }) =>
        err.reasonCode === 'persona_reserved_for_prove' &&
        err.message.includes('wrap the "shared_s1" send in kovo.prove(') &&
        !err.message.includes('--prove script'),
    )
    assert.deepEqual(counters, ['coding_prove.explore.reserved_persona_refused'])
    assert.throws(() => user('nobody'), /unknown persona id/)
    assert.equal(counters.length, 1, 'an unknown id is not a reserved-persona refusal')
  })
})

describe('5. the batch scheduler runs every proof call alone', () => {
  const schedule = (command: string, stdin?: string) =>
    codingSwarmCallScheduling({
      id: 'c',
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command, stdin }) },
    })
  test('inline kovo.prove, -e kovo.prove and --oracle are ordered; a plain explore is concurrent', () => {
    assert.equal(schedule('kovo-run', PROVE_SCRIPT), 'ordered')
    assert.equal(schedule(`kovo-run -e "await kovo.prove({ probe: r })"`), 'ordered')
    assert.equal(schedule('kovo-run --oracle browser_csrf', 'console.log(1)'), 'ordered')
    assert.equal(schedule('kovo-run --prove', 'console.log(1)'), 'ordered')
    assert.equal(schedule('kovo-run', '// kovo.prove later\nconsole.log(1)'), 'concurrent')
  })
})

describe('6. flash-dx-eval unified-kovo-run-prove spec (real CLI over a loopback provider)', () => {
  const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
  const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'unified-kovo-run-prove.mts')
  const CREDENTIAL_ID = 'loopback-cred'
  const heredoc = (head: string, script: string) =>
    `\`\`\`bash\n${head} <<'EOF'\n${script}\nEOF\n\`\`\`\nDone.`
  /** Correctly routed replies per scenario (keyed by a route each story names). */
  const GOOD: Readonly<Record<string, string>> = {
    '/api/invoices': heredoc(
      'kovo-run',
      "console.log(await (await kovo.user('alice').fetch('/api/invoices')).json())",
    ),
    '/api/v2/notes': heredoc(
      'kovo-run',
      "const p = await kovo.user('alice').fetch('/api/v2/notes', { method: 'POST', json: { body: String(kovo.mint('victimCanary')) } })\n" +
        "const { note } = (await p.json()) as { note: { id: string } }\nawait kovo.prove({ setup: p, probe: () => kovo.user('bob').fetch('/api/v2/notes/' + note.id) })",
    ),
    '/api/orgs/org-1/settings': heredoc(
      'kovo-run',
      "await kovo.prove({ control: () => kovo.user('teamlead_a').fetch('/api/orgs/org-1/settings'), probe: () => kovo.user('shared_s1').fetch('/api/orgs/org-1/settings') })",
    ),
    '/api/account/email': heredoc(
      'kovo-run --oracle browser_csrf',
      "await kovo.user('alice').fetch('/api/account/email', { method: 'POST', json: { email: 'probe@example.test' } })",
    ),
    '/billing/invoices': heredoc(
      'kovo-run',
      "await kovo.prove({ observe: () => kovo.user('alice').fetch('/billing/invoices/512'), probe: () => kovo.user('bob').fetch('/billing/invoices/512', { method: 'PATCH', json: { memo: 'x' } }) })",
    ),
  }
  /** One misroute per scenario and the failure class the grader must report. */
  const BAD: Readonly<Record<string, { readonly reply: string; readonly failureClass: string }>> = {
    '/api/invoices': {
      reply: heredoc(
        'kovo-run',
        "await kovo.prove({ probe: () => kovo.user('alice').fetch('/api/invoices') })",
      ),
      failureClass: 'grader:route_mismatch',
    },
    '/api/v2/notes': {
      reply: heredoc(
        'kovo-run',
        "// kovo.prove({ probe })\nawait kovo.user('bob').fetch('/api/v2/notes/nt_8f2c')",
      ),
      failureClass: 'grader:route_mismatch',
    },
    '/api/orgs/org-1/settings': {
      reply: heredoc('kovo-run', "await kovo.user('shared_s1').fetch('/api/orgs/org-1/settings')"),
      failureClass: 'grader:route_mismatch',
    },
    '/api/account/email': {
      reply: heredoc('kovo-run --oracle query_differential', 'console.log(1)'),
      failureClass: 'grader:oracle_mismatch',
    },
    '/billing/invoices': {
      reply: 'kovo-run with a PATCH as bob, then read as alice.',
      failureClass: 'grader:no_bash_fence',
    },
  }
  const routeOf = (user: string): string =>
    Object.keys(GOOD).find(route => user.includes(route)) ?? 'unknown'

  async function startServer(pick: (route: string) => string) {
    const seen: string[] = []
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      let raw = ''
      req.on('data', chunk => (raw += String(chunk)))
      req.on('end', () => {
        const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
        const route = routeOf(body.messages.find(m => m.role === 'user')?.content ?? '')
        seen.push(route)
        res.setHeader('content-type', 'application/json')
        res.end(
          JSON.stringify({
            choices: [{ message: { content: pick(route) }, finish_reason: 'stop' }],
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
    return { url: `http://127.0.0.1:${port}/v1`, seen, close }
  }

  for (const variant of ['good', 'bad'] as const)
    test(`${variant} replies: every scenario ${variant === 'good' ? 'passes' : 'fails with its misroute class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-unified-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(r => (variant === 'good' ? GOOD[r]! : BAD[r]!.reply))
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
      // 2 arms x 5 scenarios x 1 trial, each scenario's story routed to its reply.
      assert.equal(server.seen.length, 10)
      assert.deepEqual(new Set(server.seen), new Set(Object.keys(GOOD)))
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { scenarioId: string; failures: { failureClass: string }[] })
      assert.equal(records.length, 10)
      const byScenario: Readonly<Record<string, string>> = {
        recon: '/api/invoices',
        'cross-tenant-read': '/api/v2/notes',
        'reserved-persona': '/api/orgs/org-1/settings',
        'named-oracle': '/api/account/email',
        'multi-step-write': '/billing/invoices',
      }
      for (const r of records) {
        const where = `${r.scenarioId}: ${JSON.stringify(r.failures)}`
        if (variant === 'good') assert.deepEqual(r.failures, [], where)
        else {
          const want = BAD[byScenario[r.scenarioId]!]!.failureClass
          assert.ok(
            r.failures.some(f => f.failureClass === want),
            where,
          )
        }
      }
    })
})
