/**
 * The live Tier 2 **Judged** pass at run close: advisory, CI exit `0`, strictly BEFORE teardown.
 *
 * `closeRunSession` starts it right after `settleRunSessionLeads` persisted the run's open `verification_leads` and
 * BEFORE `dispose_clones` / `stop_refreshers` / `release_live_claim` / `settle_run_status`, so persona clones and
 * refreshers are still live while it runs; the close tail waits for it, bounded by the pass's own registered wall
 * (`resolveTier2JudgedWallMs(session.maxDurationMs, leads)`: Phase 1 already spent the run wall). The pass records its deadline
 * on `policy.tier2_judged.started`, so the outer poller extends its stop past it. Every lead runs one uncaged
 * Defense-Attorney conversation concurrently on the coding-swarm runtime (`createSeamLlmPort` over a turn driver
 * whose tool surface is `bash` + `submit_verdict`):
 *   - `bash` runs in the attorney's own sandbox (`createSeamSandbox`: `/repos` read-only, a fresh `/kovo-scratch`,
 *     `/kovo-shared/kovo.d.ts` + `docs/*.md`), never `kovo-board`; when the scan completed, its live broker stays open
 *     READ-ONLY past `engine.run` (the post-worker adjudicator, disposed by `closeRunSession` once the pass settled)
 *     and a plain `kovo-run` call is one `GET` / `HEAD`-only explore round over it (`liveReadOnlyKovoRun`); the prompt
 *     and tool text say `There is no network.` only when no live broker is bound (`AttorneyNetwork`);
 *   - `/repos` is an export of the pinned intake commit, never the live checkout (`intake-pin.ts`);
 *   - the conversation ends at a `submit_verdict` that is its turn's only tool call (or a text-only turn / refused
 *     turn: abstain, never Judged);
 *   - once the pass wall enters its wrap-up window (`tier2WrapUpNoticeOf`), ONE `[host notice]` user message is
 *     appended (earlier turns untouched) asking for `submit_verdict` now; no turn count is ever capped.
 * Each case file also carries the run's host-recorded same-origin observed denials (`judged-observed-denials.ts`: the
 * probe actor refused 401/403 on a sibling route an object another persona was served 2xx; raw broker facts only).
 * Phase 2 starts on a fresh run provider circuit (Phase 1's cooldowns are not inherited) and its stall-credited horizon
 * is hard-stopped at the pass wall, so no provider wait can outlive `maxWallMs`. Each lead settles on its own: a lead
 * still arguing at the wall never erases a sibling's persisted verdict.
 * The model is operator-configurable (`KOVO_TIER2_ATTORNEY_PROFILE`, any provider family). Every citation is
 * resolved at the run's pinned intake commit; ONLY a `judged` verdict is persisted (`policy_corroborated_assessments`);
 * each `abstain` is one advisory `policy.tier2_judged.lead_abstained` run event (reason, detail, reply, packet hash).
 * A fault is recorded as `policy.tier2_judged.failed` and swallowed here: Tier 2 never changes the CLI exit code.
 */
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import { readTier2AttorneyConfig, type Tier2AttorneyConfig } from '../core/config/index.ts'
import { assertTier2AttorneyNotAnthropic } from '../core/config/schema.ts'
import {
  resolvePoolMinContextWindow,
  resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import { resolveSwarmContextBudget } from '../engine/swarm-worker.ts'
import { LEXICAL_SPAN_LIVENESS } from '../verify/policy-corroboration/lexical-liveness.ts'
import { createStallCreditedRunTimeHorizon } from '../engine/coding-swarm/seam-contracts.ts'
import { createSeamLlmPort } from '../engine/coding-swarm/seam-llm-port.ts'
import { createSeamSandbox } from '../engine/coding-swarm/seam-workspace.ts'
import { attorneyBashPiToolOf, attorneyBashToolDefOf } from '../engine/coding-swarm/tool-surface.ts'
import { parseCodingSwarmCommand } from '../engine/coding-swarm/builtin-command-parser.ts'
import { kovoRunScriptOf } from '../engine/coding-swarm/kovo-run-inline.ts'
import {
  kovoRunRouteUsageError,
  parseKovoRunArgv,
  renderExploreRun,
} from '../engine/coding-swarm/kovo-run-render.ts'
import { scriptCallsKovoProve } from '../verify/coding-prove/kovo-run-unified-route.ts'
import {
  POST_RUN_SEALED_EVENT,
  type PostWorkerAdjudicator,
} from '../core/ports/post-worker-adjudicator.ts'
import type { SwarmSandboxPort } from '../engine/coding-swarm/run-artifacts.ts'
import type { SwarmLlmMessage, SwarmLlmToolDef } from '../engine/coding-swarm/swarm-llm-types.ts'
import { bootstrapV9Routes, type V9LiveMetrics } from '../engine/live-bootstrap.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { assertRunLimit, checkRunLimit } from '../engine/live-egress.ts'
import { createV9TurnDriver } from '../engine/live-turn-driver.ts'
import { createWorkerShellPool } from '../engine/worker-shell-pool.ts'
import { releaseRunProviderCircuit } from '../engine/run-provider-circuit.ts'
import { resolveTier2JudgedBudget, resolveTier2JudgedWallMs } from '../run-safety-budgets.ts'
import type {
  AttorneyNetwork,
  ObservedDenialFact,
} from '../verify/policy-corroboration/case-file.ts'
import { personaLabelOf } from '../engine/coding-swarm/seam-surface.ts'
import { attorneyCommandOf, runSandboxCommand } from './judged-attorney-shell.ts'
import { observedDenialIndexOf } from './judged-observed-denials.ts'
import { liveSpanClaimCheckOf } from './run-session-span-claims.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { leadSnapshotSource } from './judged-lead-snapshots.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
  type AttorneyPort,
  type LeadAbstention,
} from '../verify/policy-corroboration/attorney-runner.ts'
import {
  exportPinnedTree,
  pinRepoIntake,
  releaseRepoIntake,
  type PinnedRepo,
} from '../verify/policy-corroboration/intake-pin.ts'
import { submitTurnVerdict } from '../verify/policy-corroboration/judged-turn-verdict-guard.ts'
import {
  createPostRunRecorder,
  POST_RUN_NOTICE,
} from '../verify/policy-corroboration/post-run-exchanges.ts'
import { createVerdictSubmissions } from '../verify/policy-corroboration/verdict-submissions.ts'
import type { JudgedAssessment } from '../verify/policy-corroboration/verdict.ts'
import {
  SUBMIT_VERDICT_TOOL_NAME,
  type SubmitVerdictToolSchema,
} from '../verify/policy-corroboration/submit-verdict.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { RunSession } from './run-session.ts'

/** Why the pass did not run (every open lead stays Tier 3 Suspected; recorded on `policy.tier2_judged.skipped`). */
export type Tier2SkipReason =
  | 'no_mounted_repo'
  | 'repo_unpinned'
  | 'no_open_leads'
  | 'attorney_off'
  | 'llm_disabled'
  | 'no_sandbox_backend'
  | 'attorney_profile_unavailable'

/** The run session facts the pass reads (a strict subset of `RunSession`). */
export type Tier2JudgedSession = Pick<
  RunSession,
  | 'run'
  | 'assignment'
  | 'repoDir'
  | 'intakeSnapshotParent'
  | 'secrets'
  | 'turnSource'
  | 'routes'
  | 'personas'
  | 'maxDurationMs'
> & {
  readonly graph: Pick<
    RunSession['graph'],
    'storage' | 'signal' | 'backend' | 'profiles' | 'runtime'
  >
}

/** What a binder hands the pass: a bound attorney (closed after the pass), or why none can run. */
export type Tier2AttorneyBinding =
  | {
      readonly kind: 'bound'
      readonly port: AttorneyPort
      /** What the attorney's `bash` reaches beyond its sandbox (picks the prompt + tool network text). */
      readonly network: AttorneyNetwork
      readonly close: () => Promise<void>
      readonly spendUsd: () => number
    }
  | {
      readonly kind: 'unavailable'
      readonly reason: Exclude<Tier2SkipReason, 'attorney_profile_unavailable'>
    }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'attorney_profile_unavailable'
      /** The pinned `KOVO_TIER2_ATTORNEY_PROFILE` id (`null`: the run's tactical pool resolved empty). */
      readonly requestedProfileId: string | null
      /** Resolved model profiles the run graph holds (a stale pinned UUID reads `> 0` here). */
      readonly availableProfiles: number
    }

export interface Tier2AttorneyBindInput {
  readonly session: Tier2JudgedSession
  readonly config: Tier2AttorneyConfig
  /** The pinned intake commit `runTier2JudgedPass` resolves citations at (the attorney's one span resubmission). */
  readonly repo: PinnedRepo
  readonly leadCount: number
  readonly signal: AbortSignal
  readonly deadlineMs: number
  readonly maxWallMs: number
}

export type Tier2AttorneyBinder = (input: Tier2AttorneyBindInput) => Tier2AttorneyBinding

/**
 * The pass's run event kinds. `started` carries `{ deadlineMs, maxWallMs }` (the pass wall) and is followed by
 * a `settled` or `failed` once the pass ends; outer pollers read the pair (`scripts/lib/tier2-poll-deadline.ts`).
 */
export const TIER2_JUDGED_EVENT = {
  started: 'policy.tier2_judged.started',
  settled: 'policy.tier2_judged.settled',
  failed: 'policy.tier2_judged.failed',
  skipped: 'policy.tier2_judged.skipped',
  leadAbstained: 'policy.tier2_judged.lead_abstained',
  leadJudged: 'policy.tier2_judged.lead_judged',
} as const

/** Durable run event; a closed store is reported as one process warning (never silently dropped). */
function judgedEvent(
  session: Tier2JudgedSession,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  try {
    session.graph.storage.event(session.run.id, kind, message, detail)
  } catch (err) {
    process.emitWarning(`${kind} not recorded (${err instanceof Error ? err.name : typeof err}).`, {
      code: 'KOVO_SESSION_CLOSE',
    })
  }
}

type PassSummary = Awaited<ReturnType<typeof runTier2JudgedPass>>

/**
 * One `policy.tier2_judged.lead_abstained` event per abstained lead (advisory telemetry: never a finding, CI exit `0`).
 * Returns the summary without `abstentions`, so the pass end event carries counts only.
 */
function recordAbstentions(
  session: Tier2JudgedSession,
  summary: PassSummary,
  denialCounts: ReadonlyMap<string, number>,
): Omit<PassSummary, 'abstentions'> {
  const { abstentions, ...counts } = summary
  for (const a of abstentions)
    judgedEvent(session, TIER2_JUDGED_EVENT.leadAbstained, 'Tier 2 Judged lead abstained.', {
      ...abstainDetailOf(a),
      // An empty denial index is visible per lead (`null`: the lead's case file was never built).
      observedDenialCount: denialCounts.get(a.lead.id) ?? null,
    })
  return counts
}

/**
 * The routes the denial index joins against, read at pass time: the session-open routes (Phase-0 catalogs) plus every
 * route persisted since (live surface probing), deduplicated by `routeKey` with the session-open route kept.
 */
function judgedRoutesOf(session: Tier2JudgedSession): readonly GridRoute[] {
  const byKey = new Map(session.routes.map(r => [r.routeKey, r]))
  for (const r of bootstrapV9Routes(session.graph.storage, session.run))
    if (!byKey.has(r.routeKey)) byKey.set(r.routeKey, r)
  return [...byKey.values()]
}

const abstainDetailOf = ({ lead, assessment, reply }: LeadAbstention): Record<string, unknown> => ({
  leadId: lead.id,
  operation: assessment.operation,
  reason: assessment.reason,
  detail: assessment.detail,
  packetSha256: assessment.packetSha256,
  label: reply?.label ?? null,
  violationCase: reply?.violationCase ?? null,
  platformGlobalAuthority: reply?.platformGlobalAuthority ?? null,
  executedBranchData: reply?.executedBranchData ?? null,
  executedBranchPolicy: reply?.executedBranchPolicy ?? null,
  restrictionBasis: reply?.restrictionBasis ?? null,
  steelmanDefense: reply?.steelmanDefense ?? null,
  citations: reply?.citations ?? null,
  ciExitPolicy: assessment.ciExitPolicy,
})

type PassEnd =
  | { readonly kind: 'settled'; readonly summary: PassSummary }
  | { readonly kind: 'faulted'; readonly error: unknown }
  | { readonly kind: 'lead_faulted'; readonly summary: PassSummary }
  | { readonly kind: 'wall_exhausted'; readonly summary: PassSummary }

/** A settled pass's end: unsettled leads (the wall aborted them) outrank per-lead faults, then a clean settle. */
const passEndOf = (summary: PassSummary): PassEnd =>
  summary.wallExhausted > 0
    ? { kind: 'wall_exhausted', summary }
    : summary.faulted > 0
      ? { kind: 'lead_faulted', summary }
      : { kind: 'settled', summary }

/** The wrap-up window: the last 15% of the pass wall, never less than one minute. */
const TIER2_WRAP_UP_WALL_FRACTION = 0.15
const TIER2_WRAP_UP_MIN_MS = 60_000

/**
 * The one `[host notice]` appended once the pass wall's remaining time enters the wrap-up window (`null` before it).
 * It reports the raw remaining wall and asks for `submit_verdict`; it never ends the conversation or caps a turn.
 */
export function tier2WrapUpNoticeOf(f: {
  readonly nowMs: number
  readonly deadlineMs: number
  readonly maxWallMs: number
}): string | null {
  const remainingMs = f.deadlineMs - f.nowMs
  const windowMs = Math.max(TIER2_WRAP_UP_MIN_MS, f.maxWallMs * TIER2_WRAP_UP_WALL_FRACTION)
  if (remainingMs > windowMs) return null
  const left = Math.max(0, Math.round(remainingMs / 1000))
  return (
    `[host notice] wall=${left}s/${Math.round(f.maxWallMs / 1000)}s remaining. The pass aborts at the wall and an ` +
    `unsubmitted verdict is discarded: call ${SUBMIT_VERDICT_TOOL_NAME} now with the evidence you already have.`
  )
}

/**
 * Start the Judged pass. Returns `null` when it does not run (the skip is recorded synchronously, so the close tail
 * continues at once); otherwise a promise that settles within `resolveTier2JudgedWallMs`. The intake
 * is sealed here, lazily and off the event loop, under the pass wall: an unpinnable intake, or a seal still running at
 * the wall, settles it with the `repo_unpinned` skip. The pass deletes its sealed store once it settles.
 */
export function startTier2JudgedPass(
  session: Tier2JudgedSession,
  binder: Tier2AttorneyBinder,
): Promise<void> | null {
  const skip = (reason: Tier2SkipReason, diag: Record<string, unknown> = {}): null => {
    judgedEvent(session, TIER2_JUDGED_EVENT.skipped, 'Tier 2 Judged pass skipped.', {
      reason,
      ...diag,
    })
    return null
  }
  const repoDir = session.repoDir
  if (repoDir === null) return skip('no_mounted_repo')
  const budget = resolveTier2JudgedBudget({ runWorkload: session.routes.length })
  // Every lead the operator has not dismissed: an operator Re-verify (`reverify_requested`) asks for MORE scrutiny, so
  // it must never starve the lead out of Defense-Attorney corroboration (repeat upserts keep the disposition).
  const open = session.graph.storage
    .listVerificationLeadsForRun(session.run.id)
    .filter(l => l.operatorDisposition !== 'dismissed')
  // Sealed-capsule leads first; an `explore_unproved` lead (no capsule) is argued over its cited raw wire rows
  // (`judged-lead-snapshots.ts`), under the run's own state pollution, and must still pass the host wire gate before
  // any attorney call.
  const judgeable = [
    ...open.filter(l => l.kisSnapshotId !== null),
    ...open.filter(l => l.kisSnapshotId === null && l.admitClass === 'explore_unproved'),
  ]
  if (judgeable.length === 0) return skip('no_open_leads')
  const leads = judgeable.slice(0, budget.maxCalls)
  const wall = new AbortController()
  const signal = AbortSignal.any([session.graph.signal, wall.signal])
  // The pass wall: registered, proportional to the run wall and the passed lead count (no separate Judged wall knob).
  const maxWallMs = resolveTier2JudgedWallMs(session.maxDurationMs, leads.length)
  const deadlineMs = session.graph.runtime.wallNow() + maxWallMs
  const wallSpent = 'Tier 2 Judged wall budget (resolveTier2JudgedWallMs) exhausted'
  const timer = session.graph.runtime.schedule(
    maxWallMs,
    () => wall.abort(new Error(wallSpent)),
    'ref',
  )
  const endWall = (): void => {
    timer.dispose()
    wall.abort(new Error('Tier 2 Judged pass ended'))
  }
  const sealed = async (): Promise<void> => {
    const intake = await pinRepoIntake(repoDir, session.intakeSnapshotParent, signal)
    if (intake.kind !== 'pinned') {
      const sealAborted = signal.aborted // read before `endWall()`, which aborts `signal` itself
      endWall()
      skip('repo_unpinned', { sealAborted, detail: intake.detail })
      return
    }
    try {
      const judged = judgeOver(intake.repo)
      if (judged === null) endWall()
      else await judged
    } finally {
      releaseRepoIntake(intake)
    }
  }
  // A fault the store cannot even record rejects: the close tail reports it as its `settle_tier2_judged` step.
  return sealed().catch((err: unknown) => {
    endWall()
    judgedEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
      errorName: err instanceof Error ? err.name : typeof err,
      ciExitPolicy: 0,
    })
  })
  /** The pass over the sealed intake: `null` when no attorney binds (the skip or failure is already recorded). */
  function judgeOver(repo: PinnedRepo): Promise<void> | null {
    let binding: Tier2AttorneyBinding
    try {
      binding = binder({
        session,
        config: readTier2AttorneyConfig(),
        repo,
        leadCount: leads.length,
        signal,
        deadlineMs,
        maxWallMs,
      })
    } catch (err) {
      judgedEvent(
        session,
        TIER2_JUDGED_EVENT.failed,
        'Tier 2 Judged attorney could not be bound.',
        {
          errorName: err instanceof Error ? err.name : typeof err,
          ciExitPolicy: 0,
        },
      )
      return null
    }
    if (binding.kind === 'unavailable') {
      // Fail closed, self-diagnosing: the requested profile id and the graph's profile count ride the skip event.
      const { kind: _kind, reason, ...diag } = binding
      return skip(reason, diag)
    }
    judgedEvent(session, TIER2_JUDGED_EVENT.started, 'Tier 2 Judged pass started.', {
      deadlineMs,
      maxWallMs,
      leads: leads.length,
      network: binding.network.kind,
    })
    let recording = true
    const snapshots = leadSnapshotSource({
      storage: session.graph.storage,
      runId: session.run.id,
      leads,
      personas: session.personas,
    })
    // Built once, on first use inside the pass (a store fault settles the pass `failed`), released at its end.
    let denialsOf: ((lead: StoredVerificationLead) => readonly ObservedDenialFact[]) | null = null
    const denialCounts = new Map<string, number>()
    const observedDenialsOf = (lead: StoredVerificationLead): readonly ObservedDenialFact[] => {
      const facts = (denialsOf ??= observedDenialIndexOf({
        rows: session.graph.storage.findingsRepo.listRunBrokerOriginRows(session.run.id),
        routes: judgedRoutesOf(session),
        personas: session.personas,
      }))(lead)
      denialCounts.set(lead.id, facts.length)
      return facts
    }
    const record = (lead: StoredVerificationLead, verdict: JudgedAssessment): void => {
      // A verdict arriving after the wall budget closed the pass is dropped (the lead stays Tier 3), never persisted late.
      if (!recording) return
      session.graph.storage.recordPolicyCorroboratedAssessment(session.run.id, lead, verdict)
      // The conviction's argued case and branch facts, keyed to its `(runId, leadId)` row (`lead_abstained` carries the
      // same reply fields).
      judgedEvent(session, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
        leadId: lead.id,
        operation: verdict.operation,
        packetSha256: verdict.packetSha256,
        violationCase: verdict.violationCase,
        platformGlobalAuthority: verdict.platformGlobalAuthority,
        executedBranchData: verdict.executedBranchData,
        executedBranchPolicy: verdict.executedBranchPolicy,
        restrictionBasis: verdict.restrictionBasis,
        ciExitPolicy: verdict.ciExitPolicy,
      })
    }
    const pass = runTier2JudgedPass({
      repo,
      leads,
      snapshotOf: snapshots.snapshotOf,
      observedDenialsOf,
      personaLabelOf: handle => {
        const persona = session.personas.get(handle)
        return persona === undefined
          ? null
          : personaLabelOf(persona.roleLabel, [persona.secret, ...(persona.secretHistory ?? [])])
      },
      record,
      attorney: binding.port,
      network: binding.network,
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'crypto' },
      secrets: session.secrets,
      signal,
    }).then(passEndOf, (error: unknown): PassEnd => ({ kind: 'faulted', error }))
    // The pass resolves at the wall abort itself (every lead races the signal): completed verdicts are already persisted.
    return pass.then(async end => {
      recording = false
      snapshots.dispose()
      denialsOf = null
      endWall()
      const common = {
        leadsTruncated: judgeable.length - leads.length,
        maxWallMs,
        intakeHeadSha: repo.intakeHeadSha,
        intakeStore: repo.store,
        spendUsd: binding.spendUsd(),
        observedDenialCount: [...denialCounts.values()].reduce((a, b) => a + b, 0),
        ciExitPolicy: 0,
      }
      switch (end.kind) {
        case 'settled':
          judgedEvent(session, TIER2_JUDGED_EVENT.settled, 'Tier 2 Judged pass settled.', {
            ...recordAbstentions(session, end.summary, denialCounts),
            ...common,
          })
          break
        case 'faulted':
          judgedEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged pass failed.', {
            errorName: end.error instanceof Error ? end.error.name : typeof end.error,
            ...common,
          })
          break
        case 'lead_faulted':
          judgedEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged lead settlement failed.', {
            errorName: 'Tier2JudgedLeadFault',
            ...recordAbstentions(session, end.summary, denialCounts),
            ...common,
          })
          break
        case 'wall_exhausted':
          judgedEvent(
            session,
            TIER2_JUDGED_EVENT.failed,
            'Tier 2 Judged pass hit its wall budget.',
            {
              errorName: 'Tier2JudgedWallBudgetExhausted',
              ...recordAbstentions(session, end.summary, denialCounts),
              ...common,
            },
          )
          break
        default:
          assertNever(end, 'PassEnd')
      }
      try {
        await binding.close()
      } catch (err) {
        judgedEvent(session, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged attorney teardown failed.', {
          errorName: err instanceof Error ? err.name : typeof err,
          ...common,
        })
      }
    })
  }
}

/**
 * The attorney's model pool: the run's tactical pool, or the operator's pinned profile. Throws
 * `TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN` when any resolved profile is an Anthropic model (Flash-only policy).
 */
export function attorneyPoolOf(
  config: Extract<Tier2AttorneyConfig, { kind: 'run_pool' | 'profile' }>,
  profiles: readonly ResolvedModelProfile[],
): readonly ResolvedModelProfile[] {
  let pool: readonly ResolvedModelProfile[]
  switch (config.kind) {
    case 'run_pool':
      pool = resolveProfilePoolForRole('tactical', profiles)
      break
    case 'profile':
      pool = profiles.filter(p => p.id === config.profileId)
      break
    default:
      return assertNever(config, 'Tier2AttorneyConfig')
  }
  for (const p of pool)
    assertTier2AttorneyNotAnthropic(`profile ${p.id}`, p.id, p.model, p.endpoint)
  return pool
}

const verdictToolDefOf = (t: SubmitVerdictToolSchema): SwarmLlmToolDef => ({
  type: 'function',
  function: { name: t.name, description: t.description, parameters: t.parameters },
})

/** One attorney conversation's read-only `kovo-run` context (its lead, cancellation and remaining pass wall). */
export interface AttorneyKovoRunCall {
  readonly argv: readonly string[]
  readonly stdin: string | undefined
  /** The conversation's explore script id (`r<N>`), the rendered table's header. */
  readonly scriptId: string
  readonly leadId: string
  readonly signal: AbortSignal
  /** The Judged pass wall's epoch deadline: the round's wall clock and the adjudicator egress run limit. */
  readonly passDeadlineMs: number
  readonly nowMs: () => number
}

const ATTORNEY_KOVO_RUN_DISPOSED =
  "kovo-run: the live application is no longer reachable (the scan's broker is closed); no request was sent. " +
  'Judge from the source and the case file.'

/**
 * The attorney's `kovo-run`: ONE read-only explore round over the post-worker adjudicator (`GET` / `HEAD` only; the
 * seam send refuses anything else before the wire), rendered as the scan workers' explore table. `--prove`, `--premise`
 * and `kovo.prove(...)` scripts are refused (an attorney never settles); a disposed broker sends zero requests.
 */
export async function liveReadOnlyKovoRun(
  adjudicator: Extract<PostWorkerAdjudicator, { kind: 'live' }>,
  call: AttorneyKovoRunCall,
): Promise<string> {
  const args = parseKovoRunArgv(call.argv)
  if (typeof args === 'string') return args
  const source = kovoRunScriptOf(args.inline, call.stdin)
  if ('usage' in source) return source.usage
  const settles = args.prove !== undefined || scriptCallsKovoProve(source.script ?? '')
  if (settles || args.premise !== undefined)
    return 'kovo-run: read-only: only explore scripts are served here (--prove, --premise, kovo.prove(...) are not).'
  const routeUsage = kovoRunRouteUsageError(args, 'explore')
  if (routeUsage !== null) return routeUsage
  if (source.script === undefined)
    return "kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF)"
  try {
    const res = await adjudicator.explore({
      script: source.script,
      args: args.args ?? null,
      leadId: call.leadId,
      signal: call.signal,
      timeoutMs: Math.max(1, call.passDeadlineMs - call.nowMs()),
      passDeadlineMs: call.passDeadlineMs,
    })
    switch (res.kind) {
      case 'ran':
        return `${POST_RUN_NOTICE}\n${renderExploreRun(call.scriptId, res.outcome)}`
      case 'disposed':
        return ATTORNEY_KOVO_RUN_DISPOSED
      default:
        return assertNever(res, 'AdjudicatorExploreResult')
    }
  } catch (err) {
    return `kovo-run: host error: ${err instanceof Error ? err.message : String(err)}`
  }
}

/**
 * One attorney `bash` call: offline, every command runs in the attorney's own sandbox; with a live adjudicator a plain
 * `kovo-run` invocation is the read-only explore round (`liveReadOnlyKovoRun`) and `kovo-board` is never served.
 */
async function runAttorneyBash(
  sandbox: Pick<SwarmSandboxPort, 'execBash'>,
  rawArguments: string,
  adjudicator: PostWorkerAdjudicator,
  call: Omit<AttorneyKovoRunCall, 'argv' | 'stdin'>,
): Promise<string> {
  const parsedArgs = attorneyCommandOf(rawArguments)
  if (typeof parsedArgs === 'string') return parsedArgs
  const { command } = parsedArgs
  if (adjudicator.kind === 'unavailable') return runSandboxCommand(sandbox, command, call.nowMs())
  const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
  switch (parsed.kind) {
    case 'shell':
      return runSandboxCommand(sandbox, command, call.nowMs())
    case 'error':
      return parsed.message
    case 'relay':
      return 'bash: run kovo-run as the whole command line (no pipes or chaining); post-process its output in a later call.'
    case 'builtin':
      return parsed.builtin === 'kovo-run'
        ? liveReadOnlyKovoRun(adjudicator, { ...call, argv: parsed.argv, stdin: parsed.stdin })
        : `${parsed.builtin}: not served to the attorney`
    default:
      return assertNever(parsed, 'ParsedCodingSwarmCommand')
  }
}

/**
 * Production binder: one fresh sandbox + coding-swarm LLM conversation per lead, torn down after the pass. A `live`
 * adjudicator (the scan's broker, read-only) serves the attorney's `kovo-run`; the session's close disposes it.
 */
export function bindLiveAttorney(
  input: Tier2AttorneyBindInput,
  adjudicator: PostWorkerAdjudicator,
): Tier2AttorneyBinding {
  const { session, config, signal } = input
  const { graph, run } = session
  if (config.kind === 'off') return { kind: 'unavailable', reason: 'attorney_off' }
  if (session.turnSource === 'null') return { kind: 'unavailable', reason: 'llm_disabled' }
  if (graph.backend === null) return { kind: 'unavailable', reason: 'no_sandbox_backend' }
  const pool = attorneyPoolOf(config, graph.profiles)
  if (pool.length === 0)
    return {
      kind: 'unavailable',
      reason: 'attorney_profile_unavailable',
      requestedProfileId: config.kind === 'profile' ? config.profileId : null,
      availableProfiles: graph.profiles.length,
    }
  // Phase 1 is over: its cooled profiles are not the attorney's health evidence. The turn drivers below lazily open a
  // fresh run circuit that the attorneys share among themselves.
  releaseRunProviderCircuit(run.id)
  const runtime = resolveProviderRuntimePolicy(pool[0], {
    role: 'tactical',
    purpose: 'worker',
    poolMinContextWindow: resolvePoolMinContextWindow(pool),
  })
  // `/repos` is the pinned intake commit itself, never the live checkout: what is read is what a citation resolves to.
  const mounted = exportPinnedTree(input.repo)
  const shells = createWorkerShellPool({
    backend: graph.backend,
    assignmentId: `${session.assignment.id}-tier2-attorney`,
    runId: run.id,
    reposDir: mounted.dir,
    capacity: input.leadCount,
    onCloseFailed: err =>
      judgedEvent(
        session,
        'policy.tier2_judged.sandbox_close_failed',
        'Attorney sandbox close failed.',
        { errorName: err instanceof Error ? err.name : typeof err },
      ),
  })
  // `runScratchDir: null`: a fresh plane per pass, never the scan's (`wire-index`, worker scratch stay unseen).
  const sandbox = createSeamSandbox({
    pool: shells,
    runSignal: signal,
    bump: () => undefined,
    seedSharedPlane: () => undefined,
    runScratchDir: null,
  })
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt: graph.runtime.wallNow(),
    terminationReason: 'completed',
  }
  // Hard-stopped at the pass wall: credited stalls, cooldown and Retry-After waits all stay inside `maxWallMs`.
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: input.deadlineMs,
    maxDurationMs: input.maxWallMs,
    signal,
    hardStop: { hardStopMs: input.deadlineMs, wrapReserveMs: 0 },
    runtime: graph.runtime,
  })
  const { runtime: hostRuntime, storage } = graph
  const limits = { signal, storage, runtime: hostRuntime }
  const deadline = (): number => horizon.deadlineMs
  const network: AttorneyNetwork =
    adjudicator.kind === 'live' ? { kind: 'live_read_only' } : { kind: 'offline' }
  const bashTool = attorneyBashToolDefOf(network)
  const bashPiTool = attorneyBashPiToolOf(bashTool)
  /** One LLM port over the attorney pool whose turn driver declares exactly `tools` (attorney or span-claim check). */
  const llmOf = (
    tools: Parameters<typeof createV9TurnDriver>[0]['tools'],
    callSignal: AbortSignal,
  ): ReturnType<typeof createSeamLlmPort> =>
    createSeamLlmPort(
      {
        turnDriver: createV9TurnDriver({
          storage,
          runtime: hostRuntime,
          signal: callSignal,
          run,
          pool,
          secrets: session.secrets,
          metrics,
          horizon,
          maxDurationMs: input.maxWallMs,
          tools,
          checkRunLimit: () => checkRunLimit(limits, run.id, metrics, deadline),
          assertRunLimit: () => assertRunLimit(limits, run.id, metrics, deadline),
        }),
        model: runtime.model,
        contextWindow: resolveSwarmContextBudget(runtime.contextBudget).effectiveContextWindow,
      },
      [],
      () => undefined,
    )
  const argue = async (
    brief: AttorneyBrief,
    callSignal: AbortSignal,
  ): Promise<AttorneyInvocation> => {
    const llm = llmOf([bashPiTool, brief.verdictTool], callSignal)
    const workspace = await sandbox.openWorkspace(`tier2-attorney-${brief.leadId}`, callSignal)
    try {
      const messages: SwarmLlmMessage[] = [
        { role: 'system', content: brief.system },
        { role: 'user', content: brief.caseFile },
      ]
      const conversationId = `tier2-attorney.${brief.leadId}`
      let wrapUpNoticed = false
      const submissions = createVerdictSubmissions(brief, {
        repo: input.repo,
        liveness: LEXICAL_SPAN_LIVENESS,
      })
      const live = createPostRunRecorder(adjudicator, session.secrets, seal =>
        judgedEvent(session, POST_RUN_SEALED_EVENT, 'Attorney live round sealed.', { ...seal }),
      )
      let exploreSeq = 0
      for (let turn = 0; ; turn++) {
        const notice = wrapUpNoticed
          ? null
          : tier2WrapUpNoticeOf({
              nowMs: hostRuntime.wallNow(),
              deadlineMs: input.deadlineMs,
              maxWallMs: input.maxWallMs,
            })
        if (turn > 0 && notice !== null) {
          messages.push({ role: 'user', content: notice })
          wrapUpNoticed = true
        }
        const res = await llm.complete({
          messages: [...messages],
          tools: [bashTool, verdictToolDefOf(brief.verdictTool)],
          conversation: { id: conversationId, turn },
          signal: callSignal,
        })
        messages.push({
          role: 'assistant',
          content: res.text,
          tool_calls: res.toolCalls,
          ...(res.reasoning ? { reasoning: res.reasoning } : {}),
        })
        if (res.toolCalls.length === 0) return live.settle(submissions.unfinished())
        for (const call of res.toolCalls) {
          const { name, arguments: raw } = call.function
          let content: string
          if (name === SUBMIT_VERDICT_TOOL_NAME) {
            // A rejected verdict is the tool result (the model resubmits); only a valid one ends the conversation.
            const checked = submitTurnVerdict(submissions, res.toolCalls.length, raw)
            if (checked.kind === 'accepted') return live.settle(checked.invocation)
            content = checked.toolResult
          } else
            content =
              name === bashTool.function.name
                ? await runAttorneyBash(workspace.sandbox, raw, live.adjudicator, {
                    scriptId: `r${++exploreSeq}`,
                    leadId: brief.leadId,
                    signal: callSignal,
                    passDeadlineMs: input.deadlineMs,
                    nowMs: hostRuntime.wallNow,
                  })
                : `unknown tool ${name}: use bash or ${SUBMIT_VERDICT_TOOL_NAME}`
          messages.push({ role: 'tool', tool_call_id: call.id, content })
        }
      }
    } finally {
      await workspace.release()
    }
  }
  return {
    kind: 'bound',
    port: { argue, spanClaims: liveSpanClaimCheckOf((tool, s) => llmOf([tool], s)) },
    network,
    spendUsd: () => metrics.costUsd,
    close: async () => {
      try {
        await sandbox.dispose()
        await shells.close()
      } finally {
        mounted.release()
      }
    },
  }
}

/**
 * The close step's entry point: the live binder over the operator's attorney config and the scan's post-worker
 * adjudicator (the caller, `closeRunSession`, disposes it once the returned pass settled).
 */
export const startLiveTier2JudgedPass = (
  session: Tier2JudgedSession,
  adjudicator: PostWorkerAdjudicator,
): Promise<void> | null =>
  startTier2JudgedPass(session, input => bindLiveAttorney(input, adjudicator))
