/**
 * Rung-1 (<5s, no network, no LLM): what the post-loop review never argues.
 *   1. a board lead whose question the recorded wire refuted on its operation (`refuted_on_wire`), while a setup gap, an
 *      unserved probe or another operation / question leaves it open;
 *   2. a case an earlier close acquitted `label_intentionally_open` on the same evidence (`already_acquitted`), under any
 *      host draw, while new evidence, a new commit or an operator re-verify earns a fresh review.
 * Store, selector, intake, runner and git intake are the real ones; only the model behind `AttorneyPort` is scripted.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import { startTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { SealedEffectSource } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import {
  kx,
  ORIGIN,
  rejectedAs,
  ROTATE,
  strippedSnapshotRow,
} from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { leadWitness, evidenceOf, leadWitnessesOf } from './helpers/lead-witness.ts'

const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
const UNSETTLED = 'INSUFFICIENT_EVIDENCE'
const RBAC = 'intra_tenant_rbac'

const verdictArgs = (label: string) => ({
  violationCase: 'The handler runs with no check.',
  steelmanDefense: 'Members are meant to call it.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label,
  citations: [],
})

const stripped = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
/** SYNTHETIC: the same attempt, whose anonymous control was served the operation. */
const publicTwin: KernelInputSnapshotV1 = {
  ...stripped,
  facts: stripped.facts.map(f =>
    f.exchangeId === 'denied'
      ? { ...kx('denied', 6, 'POST', ROTATE, null, 200, { ok: true }), seq: 6 }
      : f,
  ),
}
const withProbeStatus = (status: number): KernelInputSnapshotV1 => ({
  ...stripped,
  facts: stripped.facts.map(f => (f.exchangeId === stripped.claims.probe ? { ...f, status } : f)),
})
const post = (over: Partial<BoardLeadPost> = {}): BoardLeadPost => ({
  id: 'post-1',
  area: 'src',
  route: `POST ${ROTATE}`,
  origin: null,
  routePath: null,
  oracle: RBAC,
  text: 'No role check.',
  ...over,
})

test('the selector vetoes an operation only where a strict wire fact left no lead', () => {
  const refuting = rejectedAs(stripped, 'actor_role_not_below_required')
  const vetoes = (...snapshots: KernelInputSnapshotV1[]) =>
    selectWireLeads({
      rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
      confirmed: [],
    }).wireVetoes.map(v => `${v.operationKey} ${v.vulnClass}`)
  const vetoed = [`POST ${ROTATE} access_control`]
  assert.deepEqual(vetoes(publicTwin), vetoed)
  assert.deepEqual(vetoes(refuting, stripped), vetoed)
  // An admitted attempt, an unserved probe and an inadmissible reject class veto nothing.
  assert.deepEqual(vetoes(stripped), [])
  assert.deepEqual(vetoes(withProbeStatus(409)), [])
  assert.deepEqual(vetoes(rejectedAs(stripped, 'throttled_429')), [])
  // The refuted persona's attempt is dropped, another persona's admitted one keeps the claim open.
  const viewer = {
    ...stripped,
    facts: stripped.facts.map(f =>
      f.exchangeId === stripped.claims.probe ? { ...f, actorPersona: 'viewer_a' } : f,
    ),
  }
  assert.deepEqual(vetoes(refuting, stripped, viewer), [])
})

/** The board post's decision (an untyped one's access-control review) beside one sealed lead on the operation. */
function besideLead(
  snapshot: KernelInputSnapshotV1,
  board: BoardLeadPost,
  effects: SealedEffectSource = WIRE_ONLY,
): string {
  const [wire] = selectWireLeads({
    rows: [{ id: 'kis-1', snapshot: stripped }],
    confirmed: [],
  }).leads
  const intake = selectUnifiedReviewCandidates(
    {
      leads: [storedLeadOf('veto', wire!)],
      witnessesOf: () => leadWitnessesOf([leadWitness(storedLeadOf('veto', wire!), snapshot)]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], boardLeads: [board] },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  const decided = intake[1]!
  return decided.kind === 'excluded' ? decided.reason : decided.kind
}

test('a wire-refuted lead takes the board post of its question along; a setup gap never does', () => {
  // SYNTHETIC: a DB sensor that bracketed the write cleanly and saw it change no row.
  const noop: SealedEffectSource = {
    runId: 'run',
    port: {
      kind: 'bound',
      effectForProbe: (_run, probeExchangeId) => ({
        kind: 'db_row_noop',
        probeExchangeId,
        plane: 'db_row',
        custody: 'bracketed_clean',
        captureIntegrity: 'complete',
        attestationSha256: 'b'.repeat(64),
      }),
    },
  }
  assert.equal(besideLead(publicTwin, post()), 'refuted_on_wire')
  assert.equal(besideLead(stripped, post(), noop), 'refuted_on_wire')
  assert.equal(besideLead(publicTwin, post({ oracle: null })), 'refuted_on_wire')
  for (const open of [
    besideLead(withProbeStatus(409), post()),
    besideLead(publicTwin, post({ oracle: 'xss_stored' })),
    besideLead(publicTwin, post({ oracle: 'bola' })),
    besideLead(publicTwin, post({ route: 'POST /api/other' })),
  ])
    assert.equal(open, 'source_review')
})

test('a sealed acquittal is keyed on its evidence, never on the draw', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-acquittal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
  const snapshot = g4SnapshotOf(item)
  const [wire] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  const lead = storedLeadOf('acquittal', wire!)
  const repo = await stageAppRepo(item.app, dir)
  const run = async (
    acquitted: ReadonlySet<string>,
    opts: {
      seed?: number
      label?: string
      lead?: Partial<StoredVerificationLead>
      sha?: string
    } = {},
  ) => {
    const packets: AttorneyBrief[] = []
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo: { ...repo, intakeHeadSha: opts.sha ?? repo.intakeHeadSha },
      leads: [{ ...lead, ...opts.lead }],
      snapshotOf: () => snapshot,
      observedDenialsOf: () => [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(item.app)], acquitted },
      attorney: {
        argue: async brief => {
          packets.push(brief)
          return { kind: 'submitted', args: verdictArgs(opts.label ?? OPEN) }
        },
        spanClaims: SCRIPTED_SPAN_CLAIMS,
      },
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      record: () => assert.fail('nothing convicts'),
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: opts.seed ?? 1 },
      secrets: [],
      lanes: 1,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    const [abstention] = summary.abstentions
    return { summary, abstention, packets }
  }
  const first = await run(new Set())
  const other = await run(new Set(), { seed: 7 })
  const key = first.abstention!.acquittalKey
  assert.ok(key !== null)
  assert.equal(other.abstention!.acquittalKey, key)
  assert.notEqual(
    other.abstention!.assessment.packetSha256,
    first.abstention!.assessment.packetSha256,
  )
  const cached = new Set([key])
  const again = await run(cached, { seed: 9 })
  assert.equal(again.summary.argued, 0)
  assert.deepEqual(again.summary.outcomes, { 'source_excluded.already_acquitted': 1 })
  // New evidence, a new commit or an operator re-verify is argued again.
  for (const opts of [
    { lead: { kisSnapshotId: 'kis-new' } },
    { sha: 'f'.repeat(40) },
    { lead: { operatorDisposition: 'reverify_requested' as const } },
  ])
    assert.equal((await run(cached, opts)).summary.argued, 1)
  // Only an acquittal is cached.
  assert.equal((await run(new Set(), { label: UNSETTLED })).abstention!.acquittalKey, null)
})

/** A real run session over a mounted repo; `close` runs one Phase 2 and returns its settled event and argued cases. */
async function liveRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-veto-resume-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/docs.js'), 'export const read = (req, db) => db.get(req.id)\n')
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const graph = composeRun(
    {
      storage,
      broker,
      backend: stubWorkerBackend(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  const board = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  const claim = (route: string, oracle: string, text: string): void =>
    void board({
      ...{ source: 'board_lead', workerId: 'w1', area: 'src', targetArea: null, mode: 'child' },
      ...{ boardSeq: 1, attachedFrom: null },
      ...{ route, origin: null, routePath: null, oracle, text },
    })
  const close = async () => {
    let argued = 0
    const argue: AttorneyPort['argue'] = async () => {
      argued += 1
      return { kind: 'submitted', args: verdictArgs(OPEN) }
    }
    const review = startPostLoopReview(
      session,
      {
        timeline: UNRECORDED_REVIEW,
        leadSet: { kind: 'reconciled', leads: storage.listVerificationLeadsForRun(runId) },
        evidence: evidenceOf(session.graph, runId),
      },
      (s, plan, intake, wall) =>
        startTier2JudgedPass(s, plan, intake, wall, () => ({
          kind: 'bound',
          model: 'scripted',
          port: { argue, spanClaims: SCRIPTED_SPAN_CLAIMS },
          close: async () => undefined,
          spendUsd: () => 0,
        })),
      brandPhase2AbortSignal(graph.signal),
      Promise.resolve(),
    )
    assert.ok(review !== null)
    await review
    const settled = storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'policy.tier2_judged.settled')
      .at(-1)
    return { argued, outcomes: (settled?.detail as { outcomes: unknown }).outcomes }
  }
  return { storage, runId, graph, claim, close }
}

test('live close: a vetoed post is never argued, and a resumed run never re-argues an acquittal', async t => {
  const { storage, runId, graph, claim, close } = await liveRun(t)
  assert.ok(saveKernelInputSnapshot(storage, publicTwin, { runId }).saved)
  claim(`POST ${ROTATE}`, RBAC, 'No role check.')
  claim('GET /api/docs/{id}', 'bola', 'The read has no owner check.')
  assert.deepEqual(await close(), {
    argued: 1,
    outcomes: {
      'source_excluded.refuted_on_wire': 1,
      'source_abstain.label_intentionally_open': 1,
    },
  })
  assert.deepEqual(await close(), {
    argued: 0,
    outcomes: { 'source_excluded.refuted_on_wire': 1, 'source_excluded.already_acquitted': 1 },
  })
  assert.equal(graph.trace.get('policy.review.excluded.refuted_on_wire'), 2)
  assert.equal(graph.trace.get('policy.review.excluded.already_acquitted'), 1)
  // A new claim on the operation is new evidence.
  claim('GET /api/docs/{id}', 'bola', 'The list leaks other tenants too.')
  assert.equal((await close()).argued, 1)
})
