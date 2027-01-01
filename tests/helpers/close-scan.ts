/**
 * A run closed for real, for the lead pipeline tests: the production `closeRunSession` over a composed run session, the
 * real `Store`, sealed capsules, recorded exchanges and a git intake. Only the attorney (the external model edge) is scripted.
 */
import { brokerHeaderFields } from '../../src/server/boundary/transport/broker-types.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { CANONICAL_UNIVERSE } from '../../src/server/core/ids/exchange-universe.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  TIER2_JUDGED_EVENT,
} from '../../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import { recordWireExchange } from '../../src/server/verify/exchange-recorder.ts'
import type {
  AttorneyBrief,
  AttorneyPort,
  AttorneyInvocation,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { setupApprovedRun, type ApprovedRunPersona } from '../v4-tier-helpers.ts'
import { kx, ORIGIN, ROTATE, strippedSnapshotRow } from './review-lead-premise-fixture.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'
import { withEnv } from './with-env.ts'
import { placeRun } from './place-run.ts'

export const REVOKE = '/api/orgs/org-a/api-keys/revoke'

export const stripped = (): KernelInputSnapshotV1 => JSON.parse(strippedSnapshotRow().snapshotJson)
export const onPath = (s: KernelInputSnapshotV1, path: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.path === ROTATE ? { ...f, path } : f)),
})
/** The same rejected attempt probed by another persona: a distinct witness of the same lead. */
export const probedBy = (s: KernelInputSnapshotV1, persona: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f =>
    f.exchangeId === s.claims.probe ? { ...f, exchangeId: 'prb-2', actorPersona: persona } : f,
  ),
  claims: { ...s.claims, probe: 'prb-2' },
})
/** A later attempt that recorded an anonymous serve of the very object: it is public. */
export const provenPublic = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  facts: [
    ...s.facts,
    kx('anon-served', 20, 'POST', ROTATE, null, 200, { id: 'k1', label: 'public key label' }),
  ] as KernelInputSnapshotV1['facts'],
})

export type Argue = (brief: AttorneyBrief, signal: AbortSignal) => Promise<AttorneyInvocation>
export type RunStatus = Parameters<typeof closeRunSession>[1]['runStatus']

/** A reviewer reply that finds the operation open by design. */
export const ACQUITS: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    violationCase: 'Any signed-in member is served.',
    steelmanDefense: 'The operation may be open to every member.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [{ path: 'src/keys.js', startLine: 1, endLine: 1, role: 'unguarded_path' }],
  },
}

/** One recorded broker exchange. */
export interface RecordedHit {
  readonly who: string | null
  readonly status: number
  readonly method: string
  readonly path: string
  readonly request?: string
  readonly response: string
  /** Absent: the live target; `null`: no attested universe. */
  readonly forkId?: string | null
}
const JSON_TYPE = brokerHeaderFields({ 'content-type': 'application/json' })

/** The committed source: an unguarded handler (line 1) and a sibling that restricts the same entity (line 2). */
const SOURCE =
  'export const rotate = (req, res) => res.json({})\n' +
  "export const list = (req, res) => (req.user.role === 'owner' ? res.json(keys) : res.status(403).end())\n"

/** The committed `SOURCE` repo, built once by real git; every scan gets its own copy. */
let sourceRepo: string | null = null

function sourceRepoTemplate(): string {
  // A warm runner process removes each file's TMPDIR, so a template from an earlier file may be gone.
  if (sourceRepo !== null && existsSync(sourceRepo)) return sourceRepo
  const dir = storeScratchDir('kovo-clead-repo-tpl-')
  process.once('exit', () => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), SOURCE)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  sourceRepo = repo
  return repo
}

/** One approved run over a real store and git intake: seal or record evidence, open sessions, close them. */
export async function closeScan(
  t: TestContext,
  { personas = [] }: { readonly personas?: readonly ApprovedRunPersona[] } = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = storeScratchDir('kovo-clead-reconcile-')
  const storage = openPrimedStore(dir)
  const {
    run,
    runId,
    repoDir: repo,
  } = await setupApprovedRun(storage, {
    seeds: [ORIGIN],
    personas: [...personas],
  })
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  rmSync(repo, { recursive: true, force: true }) // the whole checkout is the committed tree: nothing untracked beside it
  cpSync(sourceRepoTemplate(), repo, { recursive: true, verbatimSymlinks: true })

  /** `signal`: the operator's own abort of the session's run. */
  const compose = (
    deadline: 'ahead' | 'passed' = 'ahead',
    signal: AbortSignal = new AbortController().signal,
    /** The reviewer's outer edges; without a backend a session streams no review. */
    edges: Pick<Parameters<typeof composeRun>[0], 'backend' | 'profiles'> = { profiles: [] },
  ) => {
    placeRun(storage, runId, { status: 'running', phase: 'investigation' })
    return composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: new CanaryBroker({ storage }),
        ...edges,
        signal,
        maxDurationMs: 60_000,
        permitted: () => true,
        ...(deadline === 'passed'
          ? { hardStop: { hardStopMs: Date.now(), wrapReserveMs: 1_000 } }
          : {}),
      },
      storage.run(runId),
    )
  }
  const open = (...edges: Parameters<typeof compose>) =>
    openRunSession(compose(...edges), storage.run(runId), createLlmTurnSource())
  /** Closes `session`; returns the lead ids argued, and the close's own `v9.lead.settled` detail (`null`: none). */
  const close = async (
    session: ReturnType<typeof open>,
    runStatus: RunStatus,
    argue: Argue = async () => ({ kind: 'no_verdict', detail: 'scripted abstain' }),
    /** The default checks no source-only conviction, so none is ever stored. */
    spanClaims: AttorneyPort['spanClaims'] = SCRIPTED_SPAN_CLAIMS,
    asReviewEnds: (review: Promise<void> | null) => Promise<void> | null = review => review,
  ) => {
    const argued: string[] = []
    const cursor = storage.eventsAfter(runId, 0).length
    await closeRunSession(
      session,
      {
        ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
        ...{ partialReport: true, runStatus, threatModel: null, sweep: null },
      },
      () => undefined,
      null,
      (s, leads, parent, released) =>
        asReviewEnds(
          startPostLoopReview(
            s,
            leads,
            (rs, plan, intake, wall) =>
              startTier2JudgedPass(rs, plan, intake, wall, () => ({
                kind: 'bound',
                model: 'scripted',
                port: {
                  spanClaims,
                  argue: (brief, signal) => {
                    argued.push(brief.leadId)
                    return argue(brief, signal)
                  },
                },
                close: async () => undefined,
                spendUsd: () => 0,
              })),
            parent,
            released,
          ),
        ),
    )
    const events = storage.eventsAfter(runId, 0).slice(cursor)
    assert.deepEqual(
      events.filter(e => e.kind === 'seam.close.step_failed').map(e => e.detail),
      [],
    )
    return { argued, settled: events.find(e => e.kind === 'v9.lead.settled')?.detail ?? null }
  }
  const seal = (s: KernelInputSnapshotV1): string => {
    const saved = saveKernelInputSnapshot(storage, s, { runId })
    assert.ok(saved.saved)
    return saved.row.id
  }
  let explorer: string | null = null
  /** Records `hits` as the run's next broker exchanges; returns their ids. */
  const record = (hits: readonly RecordedHit[]): string[] => {
    explorer ??= storage.makeWorker(
      run,
      'investigation',
      run.candidates[0]!,
      'Explore',
      'Explore',
    ).id
    const idsOf = () => storage.findingsRepo.listRunBrokerOriginRows(runId).map(r => r.id)
    const before = idsOf().length
    for (const h of hits)
      recordWireExchange(storage, {
        run,
        assignmentId: explorer,
        secrets: [],
        exchange: {
          ...{ origin: ORIGIN, method: h.method, pathAndQuery: h.path, personaHandle: h.who },
          ...{ status: h.status, reqHeaders: JSON_TYPE, respHeaders: JSON_TYPE },
          ...{ mediaType: 'application/json', body: h.response, bodyTruncated: false },
          reqBody:
            h.request === undefined
              ? null
              : { text: h.request, truncated: false, wireBytes: Buffer.byteLength(h.request) },
        },
      })
    const ids = idsOf().slice(before)
    const universe = storage.client.prepare('UPDATE broker_exchanges SET fork_id = ? WHERE id = ?')
    hits.forEach((h, i) =>
      universe.run(h.forkId === undefined ? CANONICAL_UNIVERSE : h.forkId, ids[i]!),
    )
    return ids
  }
  /**
   * The operator pauses the run. A review that settles just then is kept, but its session no longer owns the run and does
   * not end it: this is how a run comes to have a second review after its resume.
   */
  const pause = (): void => {
    storage.command({ requestId: randomUUID(), runId, action: 'pause' })
  }
  /** The operator pauses the run as `review` ends. A close that opens no review leaves no moment for it. */
  const pauseAfter = (review: Promise<void> | null): Promise<void> => {
    assert.ok(review !== null, 'this close opens no review')
    return review.finally(pause)
  }
  /** Closes `session` as `close` does, but the run ends paused, so a resume can review it again. */
  const closePaused = async (session: ReturnType<typeof open>, argue?: Argue) => {
    const closed = await close(session, 'complete', argue, undefined, pauseAfter)
    assert.equal(storage.run(runId).status, 'paused')
    return closed
  }
  const leads = () => storage.listVerificationLeadsForRun(runId, { includeSuperseded: true })
  const abstained = () =>
    storage.eventsAfter(runId, 0).filter(e => e.kind === TIER2_JUDGED_EVENT.leadAbstained)
  return {
    ...{ storage, runId, compose, open, close, closePaused, pause, pauseAfter },
    ...{ seal, record, leads, abstained },
  }
}
