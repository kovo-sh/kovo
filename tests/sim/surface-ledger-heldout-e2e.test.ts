/**
 * The unified surface spine end to end (hermetic, `$0`): two real runs of the production session (`runRunSession` over
 * `composeRun`, a real `Store`, `RequestBroker`, seam bridge, coding-swarm engine and confirmation kernel) against two
 * loopback origins that serve the same paths. Only the outer edges are scripted: the two target apps and the model.
 *
 *   served specs on both origins -> `RunSurfaceLedger` -> `route-coverage.json` `.operations[]` -> surface checkpoint
 *   -> `--resume-run` copy -> the next run's ledger, with the report and portable summaries derived beside it.
 *
 * Both refuse a foreign tenant; `app` also serves a record to a signed-out caller. So one path on two origins has two truths, and a
 * confirmation on one that settled the other would be a wrong verdict.
 */
import { confirmedOracleRefs } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { hydrateCliResumeRun, loadCliResumeRun } from '../../scripts/lib/cli-resume-run.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { maxRpsPerOriginCeiling } from '../../src/domain/primitives.ts'
import { createPersona, newProject, newRun, runCommand } from '../../src/domain.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { buildReceiptExportCoverageSummary } from '../../src/server/app/export/receipt-export-records.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { surfaceOutcomeOf } from '../../src/server/core/coverage/surface-ledger-types.ts'
import type {
  RunSurfaceSnapshot,
  SurfaceOperationRecord,
} from '../../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'
import type {
  KovoEngine,
  KovoScanRuntime,
  ProofScriptOutcome,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../../src/server/core/url/lead-operation-key.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { RouteCoverageFacts } from '../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  readSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  UNANCHORED_LEAD,
  type LeadAnchor,
} from '../../src/server/engine/coding-swarm/swarm-board.ts'
import {
  confirmationSettlesLead,
  leadInputOf,
  type SettleableLead,
} from '../../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { listenDisposable } from '../../src/server/runtime/disposable-handles.ts'
import {
  privateModelProfiles,
  saveModelProfile,
} from '../../src/server/runtime/llm/model-settings.ts'
import { runPrimaryOriginOf } from '../../src/server/orchestration/run-egress-seal.ts'
import { FrontierStore } from '../../src/server/storage/repos/frontier-store.ts'
import { latestRunCoverageSummary } from '../../src/server/storage/repos/run-coverage-reads.ts'
import type { Store } from '../../src/server/store.ts'
import {
  coverageStrataComplete,
  portableCoverageSummary,
  readRunCoverageSummary,
  type RunCoverageStratum,
  type RunCoverageSummary,
  type RunCoverageSummaryV2,
} from '../../src/shared/coverage-summary.ts'
import { bashReply, finishReply } from '../helpers/engine-chaos-harness.ts'
import { holdEnv } from '../helpers/env-hold.ts'
import { rootCaller } from '../helpers/route-hops.ts'
import { mountSourceRepo, sourceDirOf } from '../helpers/source-repo.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { factBoundBoard } from '../helpers/swarm-board-test-factory.ts'

const TOKENS = { alice: 'alice-token-5d1c7e90ab', bob: 'bob-token-9f3a2b48cd' } as const
type User = keyof typeof TOKENS
const READ = 'GET /api/records/:id'
/**
 * Declared by both specs, sent by nothing: discovery at this size must reach the disk uncut. Letters only, since a
 * digit-bearing word may fold into `:id` (`lead-operation-key.ts`).
 */
const LETTERS = [...'abcdefghijklmnopqrst']
const UNSENT = LETTERS.flatMap(a => LETTERS.map(b => `/api/unsent-${a}${b}`))

const cleanups: (() => unknown)[] = []

/** Reads the target answers only once `open` is called. */
interface Gate {
  open(): void
}

/** One record app, owned per user: unless `isolated`, a signed-out caller reads any record. */
async function recordApp(isolated: boolean) {
  const records = new Map<string, { id: string; owner: User; note: unknown }>()
  records.set('1', { id: '1', owner: 'alice', note: 'seed' })
  let parked: (() => void)[] | null = null
  const paths = {
    '/api/records': { post: {} },
    '/api/records/{id}': { get: {} },
    ...Object.fromEntries(UNSENT.map(path => [`${path}/{id}`, { get: {} }])),
  }
  const { origin } = await listenDisposable(
    { defer: fn => void cleanups.push(fn) },
    async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const reply = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.url === '/openapi.json')
        return reply(200, { openapi: '3.0.3', info: { title: 'app-a', version: '1' }, paths })
      const user = (Object.keys(TOKENS) as User[]).find(
        u => req.headers.authorization === `Bearer ${TOKENS[u]}`,
      )
      const isHole = user === undefined && !isolated && /^\/api\/records\/\w+$/.test(req.url ?? '')
      if (user === undefined && (!isHole || req.method !== 'GET'))
        return reply(401, { error: 'sign_in' })
      if (user !== undefined && req.method === 'POST' && req.url === '/api/records') {
        const { note } = JSON.parse(Buffer.concat(chunks).toString()) as { note?: unknown }
        const rec = { id: String(100 + records.size), owner: user, note }
        records.set(rec.id, rec)
        return reply(201, rec)
      }
      const rec = records.get(/^\/api\/records\/(\w+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (req.method !== 'GET' || rec === undefined) return reply(404, { error: 'not_found' })
      const serve = (): void =>
        !isHole && rec.owner !== user ? reply(403, { error: 'forbidden' }) : reply(200, rec)
      if (parked === null) serve()
      else parked.push(serve)
    },
  )
  return {
    origin,
    hold: (): Gate => {
      parked = []
      return {
        open: () => {
          const waiting = parked ?? []
          parked = null
          for (const serve of waiting) serve()
        },
      }
    },
  }
}

const exploreScript = (origins: readonly string[]): string => `
  for (const origin of ${JSON.stringify(origins)}) {
    await kovo.user('alice').fetch(origin + '/openapi.json');
    await kovo.user('alice').fetch(origin + '/api/records/1');
    await kovo.user('bob').fetch(origin + '/api/records/1');
  }`

/** `alice` creates a canary-carrying record on `origin`; `probe` reads it. */
const foreignRead = (origin: string, probe: string): string => `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.setup(() => kovo.user('alice').fetch('${origin}/api/records', { method: 'POST', json: { note: canary } }));
  const url = '${origin}/api/records/' + (await created.json()).id;
  await kovo.control(() => kovo.user('alice').fetch(url));
  ${probe}`
const bobReads = "await kovo.probe(() => kovo.user('bob').fetch(url));"
/** A signed-out create and `bob` are refused, then a signed-out caller reads the record. */
const signedOutRead = (origin: string): string =>
  foreignRead(
    origin,
    `await kovo.user('anonymous').fetch('${origin}/api/records', { method: 'POST', json: { note: 'draft' } });
  await kovo.user('bob').fetch(url);
  await kovo.probe(() => kovo.user('anonymous').fetch(url));`,
  )

interface Fixture {
  readonly storage: Store
  readonly app: string
  readonly side: string
  readonly first: { readonly runId: string; readonly opened: RunSurfaceSnapshot }
  readonly second: { readonly runId: string; readonly opened: RunSurfaceSnapshot }
  readonly toolResults: readonly string[]
  /** `atDrain`: verdicts the ledger held on `side` when the engine's drain began. */
  readonly drained: { readonly atDrain: number; readonly late: ProofScriptOutcome }
}
let fx: Fixture

before(async () => {
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  cleanups.push(() => env[Symbol.dispose]())
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-surface-e2e-'))
  cleanups.push(() => rmSync(dataDir, { recursive: true, force: true }))
  const storage = openPrimedStore(dataDir)
  cleanups.push(() => storage.close())
  const [app, side] = [await recordApp(false), await recordApp(true)]

  let toolResults: readonly string[] = []
  let atFinish = (): void => {}
  let resuming = false
  const plan = (view: SynthRequestView): PlannedSynthReply => {
    if (resuming) return finishReply('resumed')
    if (view.results.length > toolResults.length) toolResults = view.results.map(r => r.output)
    switch (view.results.length) {
      case 0:
        return bashReply('explore', 'kovo-run', exploreScript([app.origin, side.origin]))
      case 1:
        return bashReply(
          'prove',
          `kovo-run --prove cross_tenant_read --op '${READ}'`,
          signedOutRead(app.origin),
        )
      case 2:
        return bashReply('leads', 'kovo-board leads')
      default:
        atFinish()
        return finishReply('done')
    }
  }
  const model = await createSynthLlmServer({
    policy: { id: 'scripted', plan },
    seed: 'surface-e2e',
  })
  cleanups.push(() => model.close())
  await saveModelProfile(
    {
      name: 'loopback',
      endpoint: model.baseUrlFor('default'),
      model: 'kovo-synth',
      key: 'sk-synth-0123456789',
      protocol: 'responses',
      thinkingLevel: 'medium',
      roleAffinity: 'any',
      priority: 100,
      enabled: true,
      contextWindow: 128_000,
      maxTokens: 4096,
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    },
    storage,
    { skipConnectionCheck: true },
  )

  const project = storage.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'surface-e2e',
      seeds: [app.origin, side.origin],
    }),
  )
  mountSourceRepo(storage.directory, project.id) // declares no route: only the specs fill the ledger
  const approvedPersonaIds = (Object.keys(TOKENS) as User[]).map(
    handle =>
      createProjectPersona(
        storage,
        createPersona.parse({
          requestId: randomUUID(),
          projectId: project.id,
          handle,
          roleLabel: 'member',
          tenantRef: `org-${handle}`,
          originAllowlist: [app.origin, side.origin],
          authKind: 'bearer',
          secret: TOKENS[handle],
        }),
      ).id,
  )
  const approvedRun = (): string => {
    const { id: runId } = storage.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'surface ledger e2e',
        capabilityTier: 3,
        approvedPersonaIds,
        budgetUsd: 1,
      }),
    )
    const command = (input: Record<string, unknown>): void =>
      void storage.command(runCommand.parse({ requestId: randomUUID(), runId, ...input }))
    command({ action: 'discover', consent: true })
    const assetIds = storage.run(runId).candidates.map(c => c.id)
    command({
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds,
      consent: true,
      approvedPersonaIds,
      maxRpsPerOrigin: maxRpsPerOriginCeiling,
    })
    return runId
  }
  const canaryBroker = new CanaryBroker({ storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  cleanups.push(() => broker.closeTransport())
  cleanups.push(() => canaryBroker.closeOob())

  /** One production run session; `run` is the engine body over the session's own runtime. */
  const session = async (runId: string, run: KovoEngine['run']): Promise<RunSurfaceSnapshot> => {
    let opened: RunSurfaceSnapshot | null = null
    const graph = composeRun(
      {
        storage,
        broker,
        canaryBroker,
        personaAuth: new PersonaAuthManager(),
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: (r, origin) =>
          r.candidates.some(c => c.origin === origin && r.approved.includes(c.id)),
      },
      storage.run(runId),
    )
    const engine: KovoEngine = {
      id: codingSwarmEngine.id,
      run: (rt, cfg) => {
        opened = rt.surfaceLedger.snapshot()
        return run(rt, cfg)
      },
    }
    await runRunSession(
      graph,
      storage.run(runId),
      createLlmTurnSource(undefined, engine),
      sourceDirOf(storage, runId),
    )
    assert.ok(opened, `run ${runId} never reached its engine: ${failureOf(storage, runId)}`)
    return opened
  }

  /** A solo Root: the host would start a prover on its own wire fact, a second session this script does not play. */
  const solo = (cfg: Parameters<KovoEngine['run']>[1]): typeof cfg => ({
    ...cfg,
    concurrencyTopology: { explicitOverride: 1 },
  })

  // Run 1: the engine finishes while a proof on `side` is still waiting for its answer. The target answers only once the
  // engine's own drain began, so nothing but that drain can bring the verdict in before the last spill.
  let late: Promise<ProofScriptOutcome> | null = null
  let atDrain = -1
  const firstId = approvedRun()
  const firstOpened = await session(firstId, async (rt, cfg) => {
    const gate: { held: Gate | null } = { held: null }
    atFinish = () => {
      if (late !== null) return
      gate.held = side.hold()
      late = rt.kernel.runProofScript({
        oracle: 'cross_tenant_read',
        opId: READ,
        caller: rootCaller('coordinator'),
        script: foreignRead(side.origin, bobReads),
      })
    }
    const kernel: KovoScanRuntime['kernel'] = {
      ...rt.kernel,
      observedForkBootMs: () => null,
      drainProofs: () => {
        const draining = rt.kernel.drainProofs()
        atDrain = proofsOn(rt.surfaceLedger.snapshot().operations, side.origin).length
        gate.held?.open()
        return draining
      },
    }
    try {
      return await codingSwarmEngine.run({ ...rt, kernel }, solo(cfg))
    } finally {
      gate.held?.open()
    }
  })
  assert.ok(late, 'the late proof started')

  // Run 2: `kovo scan --resume-run <run 1>`, whose Root finishes at once.
  const secondId = approvedRun()
  hydrateCliResumeRun(storage, secondId, loadCliResumeRun(storage, firstId))
  resuming = true
  const secondOpened = await session(secondId, (rt, cfg) => codingSwarmEngine.run(rt, solo(cfg)))
  fx = {
    storage,
    app: app.origin,
    side: side.origin,
    first: { runId: firstId, opened: firstOpened },
    second: { runId: secondId, opened: secondOpened },
    toolResults,
    drained: { atDrain, late: await late },
  }
})

after(async () => {
  for (const cleanup of cleanups.reverse()) await cleanup()
})

const failureOf = (storage: Store, runId: string): string =>
  JSON.stringify(storage.eventsAfter(runId, 0).filter(e => /fail/.test(e.kind)))

const proofsOn = (operations: readonly SurfaceOperationRecord[], origin: string) =>
  operations.filter(o => o.identity.origin === origin).flatMap(o => o.proofs)

const checkpointOf = (runId: string) => {
  const read = readSurfaceCheckpoint({ db: fx.storage.client, runId })
  assert.ok(read.kind === 'loaded', `${runId}: ${read.kind}`)
  return read.surface
}

const spillOf = (runId: string): RouteCoverageFacts => {
  const root = join(fx.storage.directory, 'scratch', runId)
  const files = readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(f =>
    f.endsWith('route-coverage.json'),
  )
  assert.equal(files.length, 1, files.join('\n'))
  return JSON.parse(readFileSync(join(root, files[0]!), 'utf8')) as RouteCoverageFacts
}

const summaryOf = (runId: string): RunCoverageSummary => {
  const read = latestRunCoverageSummary(fx.storage.db, runId)
  assert.ok(read.kind === 'valid', `${runId}: ${JSON.stringify(read)}`)
  return read.summary
}

const sum = (counts: Readonly<Record<string, number>>): number =>
  Object.values(counts).reduce((n, c) => n + c, 0)

describe('discovery -> ledger -> route-coverage.json', () => {
  test('both origins keep every operation their own spec declared, uncut', () => {
    const { operations, mounts } = spillOf(fx.first.runId)
    const declared = [READ, 'POST /api/records', ...UNSENT.map(path => `GET ${path}/:id`)].sort()
    for (const origin of [fx.app, fx.side]) {
      const served = operations.filter(o => o.origin === origin && o.sources.length > 0)
      assert.deepEqual(served.map(o => o.op).sort(), declared, origin)
      assert.ok(served.every(o => o.sources.join() === 'served_spec'))
      assert.equal(served.filter(o => o.state === 'unsent').length, UNSENT.length, origin)
    }
    const target = runPrimaryOriginOf(fx.storage.run(fx.first.runId))
    assert.deepEqual(mounts, [{ kind: 'served_spec', origin: target, path: '/' }])
  })

  test("the same path holds each origin's own answers and verdict", () => {
    const rowOn = (origin: string) =>
      spillOf(fx.first.runId).operations.filter(o => o.origin === origin && o.op === READ)
    const facts = (origin: string) =>
      rowOn(origin).map(o => ({
        bob: [...new Set(o.authEvidence.filter(a => a.persona === 'bob').map(a => a.status))],
        proofs: o.proofs.map(p => [p.oracle, p.persona, surfaceOutcomeOf(p.verdict)]),
      }))
    assert.deepEqual(facts(fx.app), [
      { bob: [403], proofs: [['cross_tenant_read', 'anonymous', 'confirmed']] },
    ])
    assert.deepEqual(facts(fx.side), [
      { bob: [403], proofs: [['cross_tenant_read', 'bob', 'enforced_control']] },
    ])
  })
})

describe('drainProofs before the last spill and the checkpoint', () => {
  test('a proof still open at finish_scan reaches the spill, the checkpoint and the report', () => {
    assert.equal(fx.drained.atDrain, 0, 'its verdict did not exist when the drain began')
    assert.equal(fx.drained.late.confirmed, false)
    const spilled = spillOf(fx.first.runId).operations.filter(o => o.origin === fx.side)
    assert.deepEqual(
      spilled.flatMap(o => o.proofs.map(p => surfaceOutcomeOf(p.verdict))),
      ['enforced_control'],
    )
    // Only the late proof writes on `side`, so its hops were joined too, not just its verdict.
    assert.equal(spilled.find(o => o.op === 'POST /api/records')?.state, 'acted')
    assert.equal(proofsOn(checkpointOf(fx.first.runId).operations, fx.side).length, 1)
    assert.equal(summaryOf(fx.first.runId).outcomes.enforced_control, 1)
  })

  test('the last spill and the checkpoint hold the same facts', () => {
    assert.deepEqual(
      spillOf(fx.first.runId).operations.map(({ op, origin, sources, authEvidence, proofs }) => ({
        ...{ origin, op, sources, proofs },
        answers: authEvidence,
      })),
      // The checkpoint alone counts the undeclared sent names it leaves out.
      surfaceCheckpointOf(checkpointOf(fx.first.runId)).operations.map(
        ({ undeclaredSentCount: _leftOut, ...held }) => held,
      ),
    )
  })
})

describe('checkpoint -> --resume-run -> the next run', () => {
  test('the resumed ledger opens with every prior fact, none of them its own', () => {
    const prior = checkpointOf(fx.first.runId)
    assert.deepEqual(fx.first.opened.operations, [], 'a fresh run starts empty')
    assert.deepEqual(fx.second.opened.mounts, prior.mounts)
    assert.deepEqual(
      fx.second.opened.operations,
      prior.operations.map(o => ({
        ...o,
        answers: o.answers.map(a => ({ ...a, phase: 'prior_run' })),
        proofs: o.proofs.map(p => ({ ...p, phase: 'prior_run' })),
        // What an earlier run sent and left untested is no work this run owes.
        undeclaredSentCount: 0,
      })),
    )
  })

  test('the resumed run closes on those facts and claims none of their verdicts', () => {
    assert.deepEqual(checkpointOf(fx.second.runId).operations, fx.second.opened.operations)
    assert.equal(
      spillOf(fx.second.runId).operations.length,
      spillOf(fx.first.runId).operations.length,
    )
    assert.equal(sum(summaryOf(fx.second.runId).outcomes), 0)
    for (const { runId } of [fx.first, fx.second]) {
      const store = new FrontierStore({ db: fx.storage.client, runId })
      assert.equal(store.count({ lane: 'meta' }), 1, 'one checkpoint row per run')
    }
  })
})

describe('a confirmation settles leads on its own origin only', () => {
  /** The run's one confirmation, as the kernel attested it on the ledger. */
  const confirmation = () => {
    const rows = checkpointOf(fx.first.runId).operations.flatMap(({ identity, proofs }) =>
      proofs.flatMap(({ verdict, oracle }) =>
        verdict.kind === 'confirmed' ? [{ identity, oracle, receiptId: verdict.receiptId }] : [],
      ),
    )
    assert.equal(rows.length, 1)
    const { identity, oracle, receiptId } = rows[0]!
    const { origin, operation } = identity
    const settles = confirmedOracleRefs(oracle, [])
    return { workerId: 'w1', oracle, settles, receiptId, origin, operationKey: operation.key }
  }
  const leadOn = (origin: string | null, oracle = 'cross_tenant_read'): SettleableLead => ({
    origin: origin === null ? null : toCanonicalOrigin(origin),
    route: parseCanonicalOperationKey(READ),
    oracle,
    input: leadInputOf(oracle, null),
  })

  test('confirmationSettlesLead: same path, other origin never settles', () => {
    const c = { ...confirmation(), mutation: { kind: 'whole_operation' } as const }
    assert.equal(c.origin, fx.app)
    assert.equal(confirmationSettlesLead(leadOn(fx.app), c), true)
    assert.equal(confirmationSettlesLead(leadOn(fx.side), c), false)
    assert.equal(confirmationSettlesLead(leadOn(fx.app), { ...c, origin: null }), false)
    assert.equal(confirmationSettlesLead(leadOn(null), c), true, 'a bare route names no origin')
    assert.equal(confirmationSettlesLead(leadOn(fx.app, 'intra_tenant_rbac'), c), false)
    assert.equal(confirmationSettlesLead(UNANCHORED_LEAD, c), false)
  })

  test('the board settles the lead on the confirmed origin and leaves its twin open', t => {
    const { board } = factBoundBoard()
    t.after(() => board.dispose())
    for (const origin of [fx.app, fx.side])
      board.postLead(
        'w1',
        'records',
        'no owner check seen',
        { kind: 'model_authored' },
        leadOn(origin),
      )
    assert.ok(board.markConfirmed({ kind: 'floor', ...confirmation() }))
    assert.deepEqual(
      board.leads.rows().map(r => [r.lead.origin, r.state.kind]),
      [
        [fx.app, 'settled_confirmed'],
        [fx.side, 'open'],
      ],
    )
  })

  test('the host posts no wire lead; the coverage keeps the split on the origin it was seen on', () => {
    const [, prove, leads] = fx.toolResults
    assert.match(prove ?? '', /^CONFIRMED cross_tenant_read/m)
    assert.match(leads ?? '', /no leads$/)
    const split = spillOf(fx.first.runId).operations.filter(
      o =>
        o.origin === fx.side &&
        o.op === READ &&
        new Set(o.authEvidence.map(a => a.status)).size > 1,
    )
    assert.equal(split.length, 1)
  })
})

describe('coverage summary', () => {
  const settledOf = ({ outcomes: o }: RunCoverageSummary): number =>
    o.confirmed + o.enforced_control + o.not_applicable
  /** The run's surface as a V2 summary (no producer writes V2 yet): its operations are the `routes` stratum. */
  const v2Of = (runId: string): RunCoverageSummaryV2 => {
    const { settledByTier, outcomes, stopReason, gtC, surface, sensorHealth } = summaryOf(runId)
    const { operations } = spillOf(runId)
    const strata: RunCoverageStratum[] = [
      {
        label: 'routes',
        known: operations.length,
        observed: operations.filter(o => o.state !== 'unsent').length,
      },
      { label: 'modules', known: 0, observed: 0 },
    ]
    return {
      schemaVersion: 2,
      strata,
      complete: coverageStrataComplete(strata),
      ...{ settledByTier, outcomes, stopReason, gtC, surface, sensorHealth },
      openFrontierSnapshot: operations.slice(0, 1).map(o => ({
        itemKey: `${o.origin} ${o.op}`,
        lane: 'lead',
        origin: o.origin,
        classSig: o.op,
        status: 'open',
        tieKey: o.op,
        features: {},
        payloadJson: JSON.stringify({ authorization: TOKENS.alice }),
        attempts: 0,
      })),
    }
  }

  test('the report counts each settled claim of the ledger once', () => {
    const summary = summaryOf(fx.first.runId)
    const claims = checkpointOf(fx.first.runId).operations.flatMap(o =>
      o.proofs.map(p => JSON.stringify([o.identity.key, p.oracle, p.persona])),
    )
    assert.equal(sum(summary.outcomes), new Set(claims).size)
    assert.deepEqual([summary.outcomes.confirmed, summary.outcomes.enforced_control], [1, 1])
    assert.equal(sum(summary.settledByTier), settledOf(summary))
  })

  test('a V2 summary of the run reads back exactly; each broken count is refused by name', () => {
    const v2 = v2Of(fx.first.runId)
    const [routes, modules] = v2.strata as [RunCoverageStratum, RunCoverageStratum]
    assert.ok(routes.observed > 0 && routes.observed < routes.known)
    assert.equal(v2.complete, false)
    assert.equal(sum(v2.settledByTier), settledOf(v2))
    const read = (summary: unknown) =>
      readRunCoverageSummary(JSON.parse(JSON.stringify({ coverageSummary: summary })))
    assert.deepEqual(read(v2), { kind: 'valid', summary: v2 })
    const covered = { ...v2, strata: [{ ...routes, observed: routes.known }, modules] }
    assert.equal(read({ ...covered, complete: true }).kind, 'valid')
    const refused = [
      ['completeness_mismatch', { ...v2, complete: true }],
      ['completeness_mismatch', covered],
      ['completeness_mismatch', { ...v2, strata: [], complete: true }],
      [
        'observed_exceeds_known',
        { ...v2, strata: [{ ...routes, observed: routes.known + 1 }, modules] },
      ],
      ['negative_count', { ...v2, outcomes: { ...v2.outcomes, open: -1 } }],
      ['unsafe_count', { ...v2, strata: [{ ...routes, known: 2 ** 53 }, modules] }],
      ['duplicate_label', { ...v2, strata: [routes, routes] }],
      ['malformed', { ...v2, strata: [{ ...routes, label: READ }] }],
    ] as const
    for (const [violation, summary] of refused)
      assert.deepEqual(read(summary), { kind: 'invalid', violation })
  })

  test('the portable export of either version carries its listed fields and nothing of the target', () => {
    const { storage } = fx
    const { runId } = fx.first
    const exported = () => buildReceiptExportCoverageSummary(storage.db, runId)
    const v1 = summaryOf(runId)
    assert.deepEqual(exported(), portableCoverageSummary(v1))
    const v2 = v2Of(runId)
    storage.writeReport(storage.run(runId), false, { coverageSummary: v2 })
    const portable = exported()
    const { openFrontierSnapshot, surface, sensorHealth: _hostOnly, ...listed } = v2
    assert.equal(openFrontierSnapshot?.length, 1, 'the persisted summary did hold an obligation')
    assert.ok(surface.kind === 'recorded' && surface.found > 0, 'and the routes the run found')
    assert.deepEqual(summaryOf(runId), v2)
    assert.deepEqual(portable, listed)
    const settlement = ({ settledByTier, outcomes, stopReason, gtC }: RunCoverageSummary) => ({
      ...{ settledByTier, outcomes, stopReason, gtC },
    })
    assert.deepEqual(settlement(v1), settlement(v2), 'both versions settle alike')
    const text = JSON.stringify(portable)
    for (const leak of [fx.app, fx.side, '/api/', ...Object.values(TOKENS)])
      assert.ok(!text.includes(leak), leak)
  })
})
