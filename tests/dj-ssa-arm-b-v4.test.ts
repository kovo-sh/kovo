/**
 * Arm B v4 (Rung 1, `$0`): what the host lets a swarm run at once, and which leads a proof or a refusal settles. The board,
 * its verbs, the surface ledger and the engine are the production ones; every proof outcome comes from the real prove host
 * and kernel over 127.0.0.1 apps and their lab forks. Only the LLM is scripted.
 *   (a) provers on lab forks are bounded by the host's CPUs and memory, and no spawn raises that bound;
 *   (b) a proof sealed for the policy review settles the leads on the claims the host says it sealed, and no other;
 *   (c) a lead spelled as source spells it is matched under a mount the app showed, never to another live route.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  resolveLiveSandboxReplCapacity,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  type ProverHostCapacity,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { sealedClaimsOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime-proof.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { recordBoardConfirmation } from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  attestedOperationOf,
  attestedOriginOf,
  confirmedSubjectOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { seamHostFactsOf } from '../src/server/engine/coding-swarm/swarm-host-facts.ts'
import {
  deliverBoardDelta,
  freshTurnBoundary,
} from '../src/server/engine/coding-swarm/turn-boundary.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  createSwarmRunLedger,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { MinimalWorkerOptions } from '../src/server/engine/coding-swarm/worker-session-options.ts'
import {
  confirmationNamesLead,
  leadInputOf,
} from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { LAB_PRIMARY_DEFAULT_MEMORY_BYTES } from '../src/server/run-safety-budgets.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { tapExchanges, tappedHop } from './helpers/route-hops.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { boardLeadHost, FINISHED, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const GIB = 1024 ** 3
const MIB = 1024 ** 2
const TARGET = 'http://app-a.test'
const REPORT = 'GET /api/reports/:id'

describe('(a) provers a host can run at once', () => {
  const TABLES = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
  const forks = (hostCpus: number): ProverHostCapacity => ({
    kind: 'lab_forks',
    ...{ hostCpus, forkMemoryBytes: LAB_PRIMARY_DEFAULT_MEMORY_BYTES },
  })
  const provers = (
    freeGib: number,
    proverCapacity: ProverHostCapacity,
    opened = 0,
    unopened = 0,
  ) => {
    const agents = resolveSwarmAgentHostCeiling(
      {
        memAvailableBytes: freeGib * GIB,
        standbyReserveBytes: LAB_PRIMARY_DEFAULT_MEMORY_BYTES,
        proverCapacity,
      },
      { containerized: 1 + opened, containerless: 0, unopened },
    )
    return resolveMaxSubWorkers(undefined, undefined, agents, TABLES).maxChildren
  }

  it('on lab forks: one per fork boot the CPUs carry, the same once every prover opened its container', () => {
    assert.equal(provers(69, forks(32)), 16)
    assert.equal(provers(69, forks(32), 16, 16), 16, 'spawned, no container open yet')
    assert.equal(provers(69 - 8.5, forks(32), 16), 16, 'every container open')
    assert.equal(provers(69, forks(16)), 8)
  })

  it('on lab forks: memory bounds them too, and never ratchets up as provers open', () => {
    // 10 GiB beyond the standby holds four provers of 512 MiB + 2 GiB each.
    assert.equal(provers(12, forks(32)), 4)
    for (const opened of [1, 2, 3, 4])
      assert.ok(provers(12 - (opened + 1) / 2, forks(32), opened) <= 4, `${opened} open`)
    assert.equal(provers(3, forks(32)), 1, 'one prover always fits beside the Root')
    assert.equal(provers(69, forks(Number.NaN)), 1, 'an unreadable CPU count is one boot')
  })

  it('on a shared target: the container ceiling, up to the sandbox REPL slots', () => {
    const shared = (sandboxReplCapacity: number) =>
      ({ kind: 'shared_target', sandboxReplCapacity }) as const
    assert.equal(provers(12, shared(64)), 20, '10 GiB / 512 MiB')
    assert.equal(provers(69, shared(32)), 32)
    assert.equal(provers(69, shared(4)), 4)
  })

  it('leaves the pure topology unclamped', () => {
    assert.equal(resolveMaxSubWorkers(undefined, undefined, 200, TABLES).maxChildren, 199)
  })

  it('the production host facts say which one a run has', t => {
    const unused = async (): Promise<never> => assert.fail('the port is never called')
    const v9ForkUniverse = { kind: 'bound', port: { fork: unused, forkability: unused } } as const
    const seam = createTestExecutionSeam({
      storage: realRunStore(fn => t.after(fn)).store,
      v9ForkUniverse,
    })
    const local = seamHostFactsOf(seam, 'http://127.0.0.1:8080').hostMemory().proverCapacity
    assert.ok(local?.kind === 'lab_forks')
    assert.ok(local.hostCpus >= 1)
    assert.equal(local.forkMemoryBytes, 2048 * MIB)
    assert.deepEqual(seamHostFactsOf(seam, 'https://app-a.example').hostMemory().proverCapacity, {
      ...{ kind: 'shared_target', sandboxReplCapacity: resolveLiveSandboxReplCapacity() },
    })
  })
})

function harness(t: TestContext, target = TARGET) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arm-b-v4-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'shared'))
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger, target, counter: () => {} },
    personas: ['olga', 'mia'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const readWire = (cursor: number) =>
    readLedgerRows(plane.hostDir, cursor, () => assert.fail('an unparsable ledger row'))
  const host = boardLeadHost({ repoRoot: () => dir, readWire })
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  let sent = 0
  const ok = (workerId: string, ...argv: string[]) => {
    const out = run(workerId, ...argv)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  return {
    ...{ board, counters, ledger, readWire, ok, target },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    lead: (workerId: string, route: string, oracle: string | null, text = `${route} ${oracle}`) =>
      ok(
        workerId,
        ...['lead', 'src', '--route', route],
        ...(oracle === null ? [] : ['--oracle', oracle]),
        text,
      ),
    /** A lead already on the board under a name `kovo-board lead --oracle` refuses: a sealed claim, or one no route owns. */
    labelled: (
      workerId: string,
      route: string,
      oracle: string | null,
      text = `${route} ${oracle}`,
    ) =>
      void board.postLead(
        workerId,
        'src',
        text,
        { kind: 'model_authored' },
        { origin: null, route: operationKey(route), oracle },
      ),
    states: () => board.leads.rows().map(r => r.state.kind),
    stop: (workerId: string) =>
      void board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause: FINISHED }),
    /** `GET path` answered `302` to `location`, as the seam send taps it. */
    redirect: (path: string, location: string) =>
      routeLedger.recordHop(
        tappedHop({
          ...{ url: new URL(path, target).href, persona: 'olga', status: 302, location },
          exchangeId: `e${++sent}`,
        }),
      ),
    explore: (workerId: string, roundId: string, ...answers: [string, string, number][]) => {
      const exchanges = answers.map(([persona, op, status]): ExploreScriptExchange => {
        const [method = '', path = ''] = op.split(' ')
        return {
          ...{ exchangeId: `e${++sent}`, persona, method, path, status },
          universe: { kind: 'canonical' as const },
          ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${sent}`, foreignCanaryHits: [] },
        }
      })
      routeLedger.foldExplore({
        ...{ workerId, roundId, personaCount: 2, plane: plane.hostDir },
        exchanges: tapExchanges(routeLedger, target, exchanges),
      })
    },
  }
}
type Harness = ReturnType<typeof harness>

/** A prover's real session on `h`'s board, which has read every event so far. */
function sessionOf(t: TestContext, h: Harness, workerId: string) {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-arm-b-v4-session-'))
  t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
  const llm: SwarmLlmPort = {
    ...{ model: 'fixture', calls: () => 0, spendUsd: () => 0 },
    complete: () => assert.fail('no model is asked'),
  }
  const o: MinimalWorkerOptions = {
    ...{ rt: chaosRuntime({ runId: 'arm-b-v4', target: TARGET, llm }).rt, llm, board: h.board },
    ...{ ledger: createSwarmRunLedger(), workerId, area: 'src', target: TARGET },
    ...{ sessionId: `arm-b-v4:${workerId}`, ...hostOnlySession(scratchDir) },
    ...{
      signal: t.signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
    },
    role: { kind: 'subworker', duty: 'prover', brief: 'x' },
  }
  const session = new WorkerSession({
    ...{ o, scratch: new WorkerScratch(scratchDir, undefined), systemPrompt: 'SYSTEM' },
    ...{ outputsDir: join(scratchDir, 'outputs'), now: () => 0 },
    ...{ counter: () => {}, swarmCounter: () => {} },
    stats: () => ({ turns: 0, toolCalls: 0, spills: 0 }),
    observeRestart: (_reason, restart) => restart(),
  })
  session.seenSeq = h.board.head
  return { o, session, swarmCounter: () => {}, readWire: h.readWire }
}

const acquit = (seq: string, round: string) => [
  ...['acquit', seq, '--basis', 'wire', '--round', round],
  'the other member is refused',
]

/** The outcome of a proof the policy review will decide, over the real host. */
async function sealed(oracle: string, tenants: Parameters<typeof proveOnForks>[0]['tenants']) {
  const script =
    tenants === ONE_WORKSPACE
      ? readScript(false).replaceAll('%72eports', 'reports')
      : crossScript(false).replaceAll('%72eports', 'reports')
  const { out, why } = await proveOnForks({ oracle, tenants, script, guard: 'none' })
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'effect_policy_open', why)
  return out
}

/** `out` with other sealed claims (`null`: recorded before the host named them). */
function withClaims(out: ProofScriptOutcome, sealedClaims: readonly string[] | null) {
  const copy = structuredClone(out)
  const { fact } = (
    copy.rejectionFacts as unknown as { witness: { fact: Record<string, unknown> } }
  ).witness
  if (sealedClaims === null) delete fact['sealedClaims']
  else fact['sealedClaims'] = sealedClaims
  return copy
}

/** The state of one lead per oracle on the report route, each held by the prover, once its proof settled. */
function settledBy(t: TestContext, out: ProofScriptOutcome, oracles: readonly (string | null)[]) {
  const h = harness(t)
  for (const [i, oracle] of oracles.entries()) {
    h.labelled('w1', REPORT, oracle)
    h.ok('w2', 'claim', String(i + 1))
  }
  h.board.leads.observeProof('w2', ['p1'], out)
  h.stop('w2')
  return Object.fromEntries(oracles.map((o, i) => [String(o), h.states()[i]]))
}

const SEALED = 'settled_policy_sealed'

describe('(b) the claims a sealed proof settles', () => {
  it('a lead on a sealed claim name is about the whole operation, one at a sink about its input', () => {
    assert.deepEqual(leadInputOf('access_control', null), { kind: 'whole_operation' })
    for (const sink of ['xss_stored', 'browser_exec', 'compute_expr', 'nobody_knows_it', null])
      assert.deepEqual(leadInputOf(sink, null), { kind: 'unstated' }, String(sink))
  })

  it('the host names them, by the oracle proved and by a universal round', async () => {
    const claims = async (oracle: string, tenants: typeof ONE_WORKSPACE) =>
      sealedClaimsOf(await sealed(oracle, tenants))
    assert.deepEqual(await claims('intra_tenant_rbac', ONE_WORKSPACE), ['access_control'])
    assert.deepEqual(await claims('cross_tenant_read', TWO_WORKSPACES), ['tenancy_canary'])
    const universal = await claims('universal', TWO_WORKSPACES)
    assert.ok(universal?.includes('tenancy_canary'), String(universal))
  })

  it('a universal round settles each lead on a claim it sealed for good, and no lead on another flaw', async t => {
    const round = withClaims(await sealed('universal', TWO_WORKSPACES), [
      'tenancy_canary',
      'access_control',
    ])
    const settles = [
      ...['access_control', 'intra_tenant_rbac', 'tenancy_canary', 'idor'],
      ...['cross_tenant_read', 'cross_tenant_write', null],
    ]
    const others = [
      ...['missing_authentication', 'egress_exfil', 'auth_bypass', 'xss_stored'],
      ...['file_boundary', 'compute_expr', 'browser_csrf'],
    ]
    assert.deepEqual(settledBy(t, round, [...settles, ...others]), {
      ...Object.fromEntries(settles.map(o => [String(o), SEALED])),
      ...Object.fromEntries(others.map(o => [o, 'open'])),
    })
  })

  it('a role round never settles a tenancy lead, nor a tenancy round a role lead', async t => {
    const both = ['access_control', 'tenancy_canary']
    assert.deepEqual(settledBy(t, await sealed('intra_tenant_rbac', ONE_WORKSPACE), both), {
      ...{ access_control: SEALED, tenancy_canary: 'open' },
    })
    assert.deepEqual(settledBy(t, await sealed('cross_tenant_read', TWO_WORKSPACES), both), {
      ...{ access_control: 'open', tenancy_canary: SEALED },
    })
  })

  it('a proof recorded without them settles by its own oracle alone', async t => {
    const old = withClaims(await sealed('cross_tenant_read', TWO_WORKSPACES), null)
    assert.equal(sealedClaimsOf(old), null)
    assert.deepEqual(settledBy(t, old, ['idor', 'cross_tenant_write', 'access_control']), {
      ...{ idor: SEALED, cross_tenant_write: 'open', access_control: 'open' },
    })
  })

  it("never settles another worker's lead, nor either of two unnamed ones", async t => {
    const h = harness(t)
    const out = await sealed('cross_tenant_read', TWO_WORKSPACES)
    h.lead('w1', REPORT, 'tenancy_canary', 'held by w3')
    h.ok('w3', 'claim', '1')
    h.lead('w1', REPORT, 'tenancy_canary', 'held by nobody')
    for (const [text, seq] of [
      ['one', '3'],
      ['two', '4'],
    ] as const) {
      h.lead('w1', REPORT, null, text)
      h.ok('w2', 'claim', seq)
    }
    h.board.leads.observeProof('w2', ['p1'], out)
    assert.deepEqual(h.states(), ['claimed', 'open', 'claimed', 'claimed'])
    assert.equal(h.counters.get('board.lead_claimed_settlement_ambiguous'), 1)
  })

  it('a refusal rules out a lead that names the sealed claim, cited from an explore round or a proof', async t => {
    const h = harness(t)
    for (const seq of ['1', '2', '3']) {
      h.labelled('w1', REPORT, seq === '3' ? 'tenancy_canary' : 'access_control', seq)
      h.ok('w2', 'claim', seq)
    }
    h.explore('w2', 'r1', ['mia', 'GET /api/reports/7', 403])
    h.ok('w2', ...acquit('1', 'r1'))
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'decoded_path' },
      script: readScript(true).replaceAll('%72eports', 'reports'),
    })
    assert.equal(out.confirmed, false, why)
    h.board.leads.observeProof('w2', ['p1'], out)
    h.ok('w2', ...acquit('2', 'p1'))
    h.refused('w2', /judged intra_tenant_rbac, not the lead's tenancy_canary/, ...acquit('3', 'p1'))
    assert.deepEqual(h.states(), ['acquitted', 'acquitted', 'claimed'])
  })

  it('a Tier 1 proof confirms the lead that names the claim its route is sealed under, and no tenancy lead', async t => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'raw_path' },
      script: readScript(true),
    })
    assert.equal(out.confirmed, true, why)
    const subject = confirmedSubjectOf(out, undefined)
    const origin = attestedOriginOf(out)
    const { receiptId } = out
    assert.ok(subject !== null && origin !== null && receiptId, why)
    const h = harness(t, origin)
    const oracles = ['access_control', 'intra_tenant_rbac', 'tenancy_canary', 'nobody_knows_it']
    for (const oracle of oracles) h.labelled('w1', subject, oracle)
    const settles = settledOracleRefsOf('intra_tenant_rbac', null, out)
    const input = agenticConfirmationOf(
      ...([h.board, 'w2'] as const),
      { oracle: 'intra_tenant_rbac', settles, subject, origin, receiptId },
      'return 1',
    )
    const boarded = recordBoardConfirmation(h.board, { confirmedByOracle: {} }, input, () => {})
    assert.ok(boarded.kind === 'boarded')
    assert.deepEqual(h.states(), ['settled_confirmed', 'settled_confirmed', 'open', 'open'])
    const confirmed = h.board.readDeltaSince(0).events.find(e => e.kind === 'confirmed')
    assert.ok(confirmed?.kind === 'confirmed')
    assert.deepEqual(
      h.board.leads.rows().map(({ lead }) => confirmationNamesLead(lead, confirmed)),
      [true, true, false, false],
    )
  })

  it('in the production engine: a universal proof settles the claimed role lead for good', async () => {
    const outcome = await sealed('universal', ONE_WORKSPACE)
    assert.deepEqual(sealedClaimsOf(outcome), ['access_control'])
    const bash = (command: string): SwarmLlmResponse => ({
      text: '',
      toolCalls: [
        {
          ...{ id: `c${command.length}`, type: 'function' },
          function: { name: 'bash', arguments: JSON.stringify({ command }) },
        },
      ],
      ...{ finishReason: 'tool_calls', model: 'fixture' },
      usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
    })
    const turns = [
      bash(
        `kovo-board lead src --route '${REPORT}' --oracle intra_tenant_rbac any member reads it`,
      ),
      bash('kovo-board claim 1'),
      bash("kovo-run --prove -e 'await kovo.probe(async () => {})'"),
      bash('kovo-board leads'),
    ]
    let transcript = ''
    const { rt, c } = chaosRuntime({
      ...{ runId: 'arm-b-v4-loop', target: TARGET },
      llm: {
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          transcript = req.messages.map(m => String(m.content ?? '')).join('\n')
          const done = bash('')
          const args = JSON.stringify({ disposition: 'inconclusive', summary: 'done' })
          const finish = { name: 'finish_scan', arguments: args }
          return (
            turns[req.conversation!.turn] ?? {
              ...done,
              toolCalls: [{ ...done.toolCalls[0]!, function: finish }],
            }
          )
        },
      },
      kernel: { runProofScript: async () => outcome },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: TARGET, budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 1 },
      signal: AbortSignal.timeout(4_000),
    })
    assert.match(transcript, /\[sealed for policy review by proof \S+:p1 [^\]]*\] #1 lead/)
    assert.equal(c('board.lead_settled_policy_sealed'), 1)
  })
})

const MOUNT = '/ctx/api/v1'
const RECORD = 'GET /v1/records/:recordId'

/**
 * Records under `/ctx/api/v1`, nothing at `/v1`. `raw_path`: a member of another workspace is refused by a guard of the raw
 * path alone; `none`: everyone reads every record.
 */
const mountedApp = (guard: 'raw_path' | 'none') => async (): Promise<AppCopy> => {
  const records = new Map<string, { id: string; owner: string; note: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown) =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      const url = req.url ?? '/'
      const [, id] = /^\/ctx\/api\/v1\/records(?:\/([^/]+))?$/.exec(decodeURIComponent(url)) ?? []
      if (req.method === 'POST') {
        const made = { id: `rec_${randomUUID()}`, owner: who, note: String(JSON.parse(raw).note) }
        records.set(made.id, made)
        return send(201, { id: made.id })
      }
      const record = records.get(id ?? '')
      if (record === undefined) return send(404, { error: 'not_found' })
      const isGuarded = guard === 'raw_path' && url.startsWith(`${MOUNT}/records/`)
      return isGuarded && record.owner !== who
        ? send(403, { error: 'forbidden' })
        : send(200, record)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const proveMounted = async (guard: 'raw_path' | 'none') => {
  const script = crossScript(guard === 'raw_path')
    .replaceAll('/api/reports', `${MOUNT}/records`)
    .replaceAll('/api/%72eports', `${MOUNT}/${guard === 'none' ? 'records' : '%72ecords'}`)
  const { out, why } = await proveOnForks({
    ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, script },
    ...{ guard: 'none', serve: mountedApp(guard) },
  })
  assert.equal(out.confirmed, guard === 'raw_path', why)
  const origin = attestedOriginOf(out)
  assert.ok(origin, why)
  return { out, origin, why }
}

/** Source routes that answered under `mount`, and never as source spells them: they show it. */
const showMount = (h: Harness, mount: string) => {
  for (const path of ['/projects', '/teams', '/invoices/:id'])
    h.ledger.recordDiscovery({ source: 'source_attested', origin: h.target, method: 'GET', path })
  h.explore(
    ...(['w9', 'r1'] as const),
    ...['/projects', '/teams', '/invoices/7'].map((p): [string, string, number] => [
      ...(['olga', `GET ${mount}${p}`, 200] as const),
    ]),
  )
}

/** One round in which the app answered `path` under `mount`, and `404` as spelled: its word that the two are one route. */
const disclaim = (h: Harness, mount: string, path: string) =>
  h.explore('w9', 'r0', ['olga', `GET ${path}`, 404], ['olga', `GET ${mount}${path}`, 403])

describe('(c) a lead spelled without the mount of its app', () => {
  it('is sealed by a proof on its mounted path, once that mount was observed and the bare path is no route', async t => {
    const { out, origin, why } = await proveMounted('none')
    assert.ok(attestedOperationOf(out)?.startsWith(`GET ${MOUNT}/records/`), why)
    for (const [isObserved, isDisclaimed] of [
      [false, false],
      [false, true],
      [true, false],
      [true, true],
    ]) {
      const h = harness(t, origin)
      if (isObserved) showMount(h, MOUNT)
      if (isDisclaimed) disclaim(h, '/ctx/api', '/v1/records/7')
      h.lead('w1', RECORD, 'tenancy_canary')
      h.ok('w2', 'claim', '1')
      h.board.leads.observeProof('w2', ['p1'], out)
      h.stop('w2')
      assert.deepEqual(h.states(), [isObserved && isDisclaimed ? SEALED : 'open'])
    }
  })

  it('is confirmed by a Tier 1 receipt on its mounted path, named or not', async t => {
    const { out, origin, why } = await proveMounted('raw_path')
    const h = harness(t, origin)
    // The base path of a served spec is a mount by itself.
    h.ledger.recordMount({ kind: 'served_spec', origin, path: '/ctx/api' })
    disclaim(h, '/ctx/api', '/v1/%72ecords/7')
    h.lead('w1', 'GET /v1/%72ecords/:recordId', 'cross_tenant_read')
    h.lead('w1', 'GET /v1/%72ecords/:recordId', null)
    h.lead('w1', 'GET /v1/invoices/:id', 'cross_tenant_read')
    h.ok('w2', 'claim', '2')
    const { receiptId } = out
    assert.ok(receiptId, why)
    const settles = settledOracleRefsOf('cross_tenant_read', null, out)
    const subject = confirmedSubjectOf(out, undefined)
    const input = agenticConfirmationOf(
      ...([h.board, 'w2'] as const),
      { oracle: 'cross_tenant_read', settles, subject, origin, receiptId },
      'return 1',
    )
    const boarded = recordBoardConfirmation(h.board, { confirmedByOracle: {} }, input, () => {})
    assert.equal(boarded.kind, 'boarded')
    assert.deepEqual(h.states(), ['settled_confirmed', 'settled_confirmed', 'open'])
  })

  it('is ruled out by a refusal on its mounted path, which its holder is shown', async t => {
    const h = harness(t)
    showMount(h, MOUNT)
    disclaim(h, '/ctx/api', '/v1/records/7')
    h.lead('w1', RECORD, 'intra_tenant_rbac')
    h.ok('w2', 'claim', '1')
    const boundary = freshTurnBoundary()
    const deps = sessionOf(t, h, 'w2')
    h.explore('w4', 'r1', ['mia', `GET ${MOUNT}/records/7`, 403])
    await deliverBoardDelta(deps, boundary)
    const shown = deps.session.snapshot().map(m => String(m.content))
    assert.match(shown.join('\n'), /GET \/ctx\/api\/v1\/records\/:id: mia 403 \(w4:r1\)/)
    h.explore('w2', 'r1', ['mia', `GET ${MOUNT}/records/8`, 403])
    h.ok('w2', ...acquit('1', 'r1'))
    assert.deepEqual(h.states(), ['acquitted'])
  })

  it('naming no oracle, is not ruled out while its mounted path answered anomalously', t => {
    const h = harness(t)
    showMount(h, MOUNT)
    h.lead('w1', RECORD, null)
    h.ok('w2', 'claim', '1')
    h.explore('w2', 'r1', ['mia', `GET ${MOUNT}/records/8`, 403])
    h.board.leads.observeAnomaly({
      kind: 'foreign_canary',
      route: operationKey(`GET ${MOUNT}/records/:id`),
      ...{ servedBy: { origin: TARGET }, exchangeIds: ['e1'] },
    } as unknown as Parameters<Harness['board']['leads']['observeAnomaly']>[0])
    h.refused('w2', /answered anomalously/, ...acquit('1', 'r1'))
  })

  /** Whether a refusal on `sent` is one on `route`, after `h` recorded what it did. */
  const matches = (h: Harness, route: string, sent: string): boolean => {
    h.lead('w1', route, 'intra_tenant_rbac')
    h.explore('w4', 'r8', ['mia', sent, 403])
    const [{ lead } = assert.fail('no lead')] = h.board.leads.rows()
    const rows = h.readWire(0).rows.filter(r => r.roundId === 'r8')
    assert.equal(rows.length, 1)
    return h.board.leads.rowsOnRoute(rows, lead).length === 1
  }

  it('matches under a language mount whose first segment is an id in source', t => {
    const h = harness(t)
    showMount(h, '/en')
    disclaim(h, '/en', '/7/items/list')
    assert.ok(matches(h, 'GET /:id/items/list', 'GET /en/7/items/list'))
  })

  it('matches under a mount only the app’s own redirect shows, and a redirect there is no bare route', t => {
    const h = harness(t)
    h.explore('w9', 'r1', ['olga', 'GET /en/users', 200])
    h.ledger.recordMount({ kind: 'root_redirect', origin: TARGET, path: '/en/' })
    disclaim(h, '/en', '/users/7')
    assert.ok(matches(h, 'GET /users/:id', 'GET /en/users/7'))
  })

  it('takes no page a root redirect or a sign-in names for a mount, only the directory such a path shows', t => {
    for (const [kind, path, route, sent, isMatch] of [
      ['root_redirect', '/admin', 'GET /users/:id', 'GET /admin/users/7', false],
      ['root_redirect', '/admin', 'GET /tokens', 'GET /admin/tokens', false],
      ['auth_path', '/auth', 'GET /tokens', 'GET /auth/tokens', false],
      ['auth_path', '/auth', 'GET /users/:id', 'GET /auth/users/7', false],
      ['auth_path', '/ctx/api/auth', 'GET /users/:id', 'GET /ctx/api/users/7', true],
    ] as const) {
      const h = harness(t)
      h.ledger.recordMount({ kind, origin: TARGET, path })
      assert.equal(h.ledger.snapshot().mounts.length, 1)
      const bare = route.slice('GET '.length).replace(':id', '7')
      disclaim(h, sent.slice('GET '.length, -bare.length), bare)
      assert.equal(matches(h, route, sent), isMatch, `${kind} ${path}: ${route} <- ${sent}`)
    }
  })

  it('reads a 302 to the mounted path as no bare route, and a 302 anywhere else as one', t => {
    for (const [location, isMatch] of [
      ['/api/v1/users/7', true],
      ['/login', false],
    ] as const) {
      const h = harness(t)
      showMount(h, '/api/v1')
      h.redirect('/users/7', location)
      const bare = h.ledger
        .snapshot()
        .operations.find(o => o.identity.operation.template === '/users/:id')
      assert.deepEqual(
        bare?.answers.map(a => a.status),
        [302],
      )
      assert.equal(matches(h, 'GET /users/:id', 'GET /api/v1/users/7'), isMatch, location)
    }
  })

  it('never matches a route the app also serves without the mount, whatever it answered', t => {
    for (const status of [200, 403, 405]) {
      const h = harness(t)
      showMount(h, '/api/v1')
      h.explore('w9', 'r2', ['olga', 'GET /users/7', status])
      assert.equal(matches(h, 'GET /users/:id', 'GET /api/v1/users/7'), false, String(status))
    }
    const h = harness(t)
    showMount(h, '/api/v1')
    h.explore('w9', 'r2', ['olga', 'GET /users/7', 404])
    assert.ok(matches(h, 'GET /users/:id', 'GET /api/v1/users/7'), 'a 404 is no route')
  })

  it('stops matching once the bare path answers', t => {
    const h = harness(t)
    showMount(h, '/api/v1')
    disclaim(h, '/api/v1', '/users/7')
    assert.ok(matches(h, 'GET /users/:id', 'GET /api/v1/users/7'))
    h.explore('w9', 'r2', ['olga', 'GET /users/7', 200])
    const rows = h.readWire(0).rows.filter(r => r.roundId === 'r8')
    assert.equal(h.board.leads.rowsOnRoute(rows, h.board.leads.rows()[0]!.lead).length, 0)
  })

  it('never matches another path, another method, or a path of no literal segment', t => {
    for (const [route, sent] of [
      ['GET /admin/users/:id', 'GET /api/v1/users/7'],
      ['DELETE /users/:id', 'GET /api/v1/users/7'],
      ['GET /:id', 'GET /api/v1/7'],
      ['GET /', 'GET /api/v1'],
    ] as const) {
      const h = harness(t)
      showMount(h, '/api/v1')
      assert.equal(matches(h, route, sent), false, `${route} <- ${sent}`)
    }
  })
})
