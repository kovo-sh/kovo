/**
 * Council 15 Phase 2A composition-root port: the ONE per-run service graph.
 *
 * `app/compose/compose-run.ts:composeRun` is the only producer of a `RunGraph`; it constructs every run-scoped
 * service exactly once (credential provenance, canary registry, origin breaker, frontier store, finding sink,
 * exchange recorder, persona object ledger, run scope, seam trace). `orchestration/run-session.ts:openRunSession` consumes it for BOTH
 * `agentic` and `--no-llm` runs. `core` cannot name `Store` / `RequestBroker`, so the concrete service types are
 * bound through the `RunGraphBindings` type map (the engine's `LiveRunGraph`).
 *
 * Invariant (locked by `tests/run-graph-composition-root.test.ts` and `check-architecture-ratchets` G3): `RunGraph`
 * has ZERO optional `?` members — a missing service fails at composition time, never as a silent `?? new X()`.
 */
import type { Phase1AbortSignal } from '../lifecycle/phase-signals.ts'
import type { ContractScope } from '../contracts/index.ts'
import type { HostRuntime } from '../fx/host-runtime.ts'
import type { RunScope as NativeRunScope } from '../fx/run-scope.ts'
import type { NamedSecret } from '../redact/redact-types.ts'

/** C22 LLM runtime seam edges (profile resolution, wire compat, prompt budget, tool-result bytes). */
const C22_LLM_SEAM_COUNTERS = [
  'llm.runtime_profile.resolved',
  'llm.wire_compat.cache_policy_applied',
  'llm.turn.context_rows',
  'swarm.prompt_budget.allocated',
  'llm.tool_result.bytes_recorded',
] as const

/** C29 + C30 swarm scheduler, unit coalescing and blueprint-gate seam edges. */
const C29_C30_SWARM_SEAM_COUNTERS = [
  'swarm.scheduler.lane_admitted',
  'swarm.scheduler.lane_admitted.leads',
  'swarm.scheduler.lane_admitted.surface',
  'swarm.worker.lease_yielded',
  'swarm.unit_coalesce.autorize_groups_created',
  'swarm.blueprint_gate.evaluated',
  'swarm.blueprint_gate.refuted_patterns_recorded',
] as const
/**
 * C32: same-tenant `LiveRoleDenialLedger` counters (pair recorded / ceiling truncation), the dynamic RBAC premise kernel
 * evaluation (`--no-llm` Plane-1 + agentic `verify_finding`), and CAM guard anchor host verification.
 */
/** EP-W0 M4a: browser hops' pre-send spans on the run dispatch-order ledger (`live-browser-visit-recorder.ts`). */
const EP_W0_DISPATCH_LEDGER_SEAM_COUNTERS = [
  'dispatch_ledger.browser_dispatch_opened',
  'dispatch_ledger.browser_dispatch_recorded_unadmitted',
  // EP-W1 M4c: live egress telemetry stamps (`live-egress-witness-fields.ts`; never verdict inputs).
  'fact_log.origin_kind.stamped',
  'fact_log.origin_kind.unstamped',
  'fact_log.historical_credential_fp.stamped',
] as const

/**
 * EP-PROBE-ISO host seam edges E5-E11 (E10 retired with `kovo.seed`): the prove host's tenancy kernel inputs each exploration-poisoning move reads
 * (telemetry only, never verdict inputs). Bumped through the prove host's `onCounter`; the coding-swarm bridge forwards
 * every registered seam counter onto this trace (`seam-runtime-bridge.ts`), once per settlement-level bump.
 *   E5  M1 / M2a  `ep_probe_iso.round_view.projected`: a tenancy round kernel view bound (`prove-derived-copy-plan.ts`)
 *   E6  M2b       `ep_probe_iso.round_view.credential_vault_bound`: a hop's view stamped with its fact's vault custody
 *   E7  M3        `ep_probe_iso.prior_run_grants.projected`: run-log prior-run grant candidates projected
 *   E8  M4        `ep_probe_iso.prior_run_grants.run_axis_stamped`: candidates stamped on the run-wide dispatch axis
 *   E9  M5        `ep_probe_iso.quiesce_window.run_window_minted`: run-window origin quiescence minted (`prove-quiet-window.ts`)
 *   E11 P0-2      `ep_probe_iso.prior_run_grants.custody_snapshot_read`: a grant's exchange-time credential snapshot read
 * The fail-closed siblings (`credential_wire_attested`, `credential_unattested`, `custody_snapshot_unrecorded`) surface
 * hops that carry no vault binding / no recorded snapshot.
 */
const EP_PROBE_ISO_SEAM_COUNTERS = [
  'ep_probe_iso.round_view.projected',
  'ep_probe_iso.round_view.credential_vault_bound',
  'ep_probe_iso.round_view.credential_wire_attested',
  'ep_probe_iso.round_view.credential_unattested',
  'ep_probe_iso.prior_run_grants.projected',
  'ep_probe_iso.prior_run_grants.run_axis_stamped',
  'ep_probe_iso.quiesce_window.run_window_minted',
  'ep_probe_iso.prior_run_grants.custody_snapshot_read',
  'ep_probe_iso.prior_run_grants.custody_snapshot_unrecorded',
] as const

/**
 * PGI Wave 0 host seam edges (telemetry only, never verdict inputs): E1 prior-run inputs carrying a projected broker
 * wire-auth custody plane / persona `pre_run_vault` atoms attested, and E2 the settling probe persona's identity
 * attestation (attested or fail-closed unattested), and the personas whose identities a round's capsule seals.
 */
const PGI_W0_SEAM_COUNTERS = [
  'coding_prove.prior_run.wire_auth_custody_projected',
  'coding_prove.vault.pre_run_atoms_attested',
  'coding_prove.run_grant_isolation.prober_identity_attested',
  'coding_prove.run_grant_isolation.prober_identity_unattested',
  'coding_prove.run_grant_isolation.persona_identities_sealed',
] as const

/**
 * DJBLH W0-C lab-scoped P6A physical sensor edges (`orchestration/run-lab-sensors.ts`; telemetry only, never verdict
 * inputs): the run's binding kind, each host-held secret the lab journal watches, and the end-of-run envelope admission.
 */
const W0C_LAB_SENSOR_SEAM_COUNTERS = [
  'lab.physical_sensor.bound',
  'lab.physical_sensor.unbound_lab',
  'lab.physical_sensor.unavailable_non_lab',
  'lab.physical_sensor.secrets_watched',
  'coding_prove.p6a.envelope_admitted',
  'coding_prove.p6a.envelope_rejected',
] as const

const C32_RBAC_SEAM_COUNTERS = [
  'rbac.live_denial_ledger.pairs_recorded',
  'rbac.live_denial_ledger.truncated',
  // C2-W0 M1 (E1): a fork-dialed exchange kept out of the canonical live role-denial ledger.
  'rbac.live_denial_ledger.fork_excluded',
  'kernel.intra_tenant_rbac.dynamic_premise_evaluated',
  'rbac.cam_guard_anchor.host_verified',
] as const

/** Structured seam-edge counters (blueprint §5 E7–E9) recorded on `RunGraph.trace`. */
const SEAM_COUNTERS = [
  'seam.compose.run',
  'seam.session.personas',
  'seam.frontier.persisted',
  'seam.frontier.resumed',
  'seam.coverage_summary.persisted',
  'seam.breaker.observed',
  'seam.session.closed',
  // The run session drove under its own contract scope (`core/contracts`).
  'contract.scope.bound',
  'seam.scope.registered',
  'seam.scope.disposed',
  'swarm.exchange.host_id_passthrough',
  'swarm.turn.assistant_text_preserved',
  'swarm.working_set.turns_guarded',
  'swarm.repl.scripts_executed',
  'swarm.repl.broker_exchanges_recorded',
  'swarm.verify_finding.witness_replays_executed',
  'swarm.verify_finding.host_premises_attested',
  'swarm.verify_finding.kernel_evaluations',
  'swarm.knowledge_index.built',
  'autorize.handoff.tier0_units_scheduled',
  'autorize.repl.template_replays',
  'swarm.workers.async_spawned',
  'swarm.durable_transcript.turns_written',
  'swarm.sibling_sweep.spawned',
  // C19 W1 review-lead escrow seam edges (C19-E1..E7).
  'seam.lead.unreadable',
  'seam.lead.explore_request_unreadable',
  'seam.lead.wire_rows_decoded',
  'seam.lead.evaluated',
  'seam.lead.admitted',
  'seam.lead.persisted',
  'seam.lead.retracted',
  'seam.lead.refuted',
  'seam.lead.host_gap_evaluated',
  'seam.lead.confirmed_observed',
  'seam.lead.settled',
  'seam.lead.event_dropped',
  // The run's recorded exchanges decoded once for its close (`run-evidence.ts`).
  'seam.evidence.index_built',
  'seam.evidence.close_reading_faulted',
  'seam.evidence.capsules_decoded',
  // Post-loop review: leads argued per host-sealed effect, and the sandboxes open at once.
  'policy.review.effect.state_delta',
  'policy.review.effect.disclosure',
  'policy.review.effect.authority_gain',
  'policy.review.effect.credential_takeover',
  'policy.review.effect.minted_credential_reach',
  'policy.review.effect.stored_sink_execution',
  'policy.review.effect.cross_site_redirect_open',
  'policy.review.effect.accepted_write',
  'policy.review.effect.admin_equals_member_identical_body',
  'policy.review.effect.db_row',
  'policy.review.mint_carrier.opaque_bytes',
  'policy.review.mint_carrier.sealed_delivery',
  'policy.review.source_only',
  'policy.review.surfaced.high',
  // Settled replies by the confidence the reviewer stated; only `high` can surface.
  'policy.review.stated.high',
  'policy.review.stated.medium',
  'policy.review.stated.low',
  'policy.review.stated.open',
  'policy.review.sibling_spans.reopened',
  // Reviews the scan started, those the close used, and those a Tier 1 confirmation voided.
  'policy.review.streamed.opened',
  'policy.review.streamed.claimed',
  'policy.review.streamed.superseded',
  'policy.tier2_live_verified.persisted',
  'policy.review.candidates_argued',
  'policy.review.witnesses_settled',
  'policy.review.observed_denials',
  'policy.review.duplicate_probe_exchange',
  'policy.review.actor_identity_reads',
  'policy.review.owner_identity_reads',
  'policy.review.suspected_grants_shown',
  'policy.review.excluded.already_acquitted',
  'policy.review.excluded.already_judged',
  'policy.review.excluded.highest_ranked_actor_only',
  'policy.review.excluded.state_pollution',
  'policy.review.excluded.unwitnessed_source_only',
  'policy.review.pollution_fork_scoped',
  'policy.blind_judge.offline_only',
  'policy.review.peak_sandboxes',
  'finding.cvss_v31.calibrated',
  ...C22_LLM_SEAM_COUNTERS,
  ...C29_C30_SWARM_SEAM_COUNTERS,
  ...C32_RBAC_SEAM_COUNTERS,
  ...EP_W0_DISPATCH_LEDGER_SEAM_COUNTERS,
  ...EP_PROBE_ISO_SEAM_COUNTERS,
  ...PGI_W0_SEAM_COUNTERS,
  ...W0C_LAB_SENSOR_SEAM_COUNTERS,
] as const
export type SeamCounter = (typeof SEAM_COUNTERS)[number]
const SEAM_COUNTER_SET: ReadonlySet<string> = new Set(SEAM_COUNTERS)
export const isSeamCounter = (name: string): name is SeamCounter => SEAM_COUNTER_SET.has(name)
type SeamTraceSnapshot = Readonly<Record<SeamCounter, number>>

export interface SeamTrace {
  count(counter: SeamCounter, by?: number): void
  get(counter: SeamCounter): number
  snapshot(): SeamTraceSnapshot
}

/** Fresh zeroed counter set (one per composed run). */
export function createSeamTrace(): SeamTrace {
  const counts = new Map<SeamCounter, number>(SEAM_COUNTERS.map(c => [c, 0]))
  return {
    count(counter, by = 1) {
      if (Number.isFinite(by) && by > 0)
        counts.set(counter, (counts.get(counter) ?? 0) + Math.floor(by))
    },
    get: counter => counts.get(counter) ?? 0,
    snapshot: () => Object.freeze(Object.fromEntries(counts)) as SeamTraceSnapshot,
  }
}

export interface RunScopeDrainReport {
  readonly registered: number
  readonly disposed: number
  readonly errors: readonly string[]
}

/** Run-owned LIFO teardown (`RunGraph.scope`): a child of the run's native scope, drained by `RunSession.close`. */
export interface RunScope {
  readonly signal: AbortSignal
  /** Native scope for `use` / `acquire` adopters (the `repo_bash` pool, the browser seam). */
  readonly native: NativeRunScope
  defer(name: string, cleanup: () => void | Promise<void>): void
  drainAndDispose(): Promise<RunScopeDrainReport>
}

/**
 * Wrap a native scope as the run's `RunScope` port. Every `defer` and every disposed cleanup is counted on `trace`
 * (`seam.scope.registered` / `seam.scope.disposed`); a failing cleanup never skips later ones.
 */
export function createRunScopePort(native: NativeRunScope, trace: SeamTrace): RunScope {
  let registered = 0
  let disposed = 0
  const errors: string[] = []
  let drained: Promise<RunScopeDrainReport> | null = null
  return {
    get signal() {
      return native.signal
    },
    native,
    defer(name, cleanup) {
      native.defer(async () => {
        try {
          await cleanup()
        } catch (err) {
          errors.push(`${name}: ${err instanceof Error ? err.message : String(err)}`.slice(0, 400))
        } finally {
          disposed += 1
          trace.count('seam.scope.disposed')
        }
      })
      registered += 1
      trace.count('seam.scope.registered')
    },
    drainAndDispose() {
      drained ??= native.dispose().then(
        () => ({ registered, disposed, errors: [...errors] }),
        (err: unknown) => ({
          registered,
          disposed,
          errors: [...errors, err instanceof Error ? err.message : String(err)],
        }),
      )
      return drained
    },
  }
}

/** C24 W0-A wire transport family of a captured exchange (`jsonrpc` / `ws` fold into `rest`). */
export type CapturedWireTransport = 'rest' | 'trpc' | 'graphql' | 'next-action' | 'form'

/**
 * Plane-1 scrub contract: body / query field keys whose VALUES the vault (and the Plane-2 catalog) always redact.
 * Every other field keeps its verbatim value and JSON type.
 */
export const CAPTURED_WIRE_SECRET_FIELD_KEY_RE =
  /(?:password|passwd|secret|token|apikey|api_key|cookie|authorization|bearer|jwt|private_key|signing_key|hmac|salt|csrf|xsrf|credential|signature)/i

/** One verified HTTP exchange as the host saw it (input to the Plane-1 vault; raw, never persisted as-is). */
export interface CapturedWireInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseStatus: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly personaLabel?: string
  /** Host `broker_exchanges.id` when the exchange was recorded by the broker. */
  readonly hostExchangeId?: string
  readonly secrets?: readonly NamedSecret[]
}

/**
 * Plane-1 host-only lossless capture: concrete path/query, every non-credential request header (tenant-context and
 * protocol headers verbatim), verbatim bodies (only secret-keyed fields / registered secrets scrubbed). Credential
 * headers (`cookie`, `authorization`, `proxy-authorization`, `x-api-key`, CSRF values) are never retained; the CSRF
 * header NAME is kept in `csrfHeaderName` so a replay can re-mint it from the persona's own session.
 */
export interface CapturedWireFrame {
  readonly captureId: string
  readonly persona: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly pathTruncated: boolean
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly csrfHeaderName: string | null
  readonly rawRequestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseMediaType: string
  readonly rawResponseBody: string | null
  readonly responseBodyTruncated: boolean
  readonly hostExchangeId: string | null
  readonly transport: CapturedWireTransport
  readonly operationKey: string
  readonly isMutation: boolean
  /** Concrete non-secret entity ids seen in the path, request body, and (JSON or Flight) response body. */
  readonly entityIds: readonly string[]
  readonly capturedAtMs: number
}

export interface CapturedWireFilter {
  readonly origin?: string
  readonly persona?: string
  readonly method?: string
  readonly transport?: CapturedWireTransport
  readonly operationKey?: string
  readonly pathTemplate?: string
  readonly limit?: number
}

export interface CapturedWireVaultCounters {
  readonly 'autorize.vault.bound': number
  readonly 'autorize.harvest.wire_frames_captured': number
  readonly 'autorize.vault.frames_retained': number
  readonly 'autorize.vault.frames_evicted': number
  readonly 'autorize.vault.frames_rejected': number
  readonly 'autorize.vault.bytes_retained': number
}

/** Structural port of the run's Plane-1 `CapturedWireVault` (engine implementation; `core` names no engine type). */
export interface CapturedWireVaultPort {
  readonly boundRunId: string | null
  record(input: CapturedWireInput): CapturedWireFrame | null
  onRecord(listener: (frame: CapturedWireFrame) => void): () => void
  getById(captureId: string): CapturedWireFrame | undefined
  listReplayable(filter?: CapturedWireFilter): readonly CapturedWireFrame[]
  listTemplates(filter?: CapturedWireFilter): readonly CapturedWireFrame[]
  snapshotCounters(): CapturedWireVaultCounters
}

/** Concrete service types a layer binds into `RunGraph` (the engine binds `LiveRunGraphBindings`). */
interface RunGraphBindings {
  readonly config: unknown
  readonly storage: unknown
  readonly broker: unknown
  readonly browser: unknown
  readonly personaAuth: unknown
  readonly canaryBroker: unknown
  readonly backend: unknown
  readonly profiles: unknown
  readonly run: unknown
  readonly assignment: unknown
  readonly quarantine: unknown
  readonly coverageRecorder: unknown
  readonly originBudgetBreaker: unknown
  readonly frontierStore: unknown
  readonly findingSink: unknown
  readonly exchangeRecorder: unknown
}

/** The frozen, zero-optional per-run service graph built once by `composeRun`. */
export interface RunGraph<T extends RunGraphBindings> {
  readonly runId: string
  /** The run's ONE clock + timer source: its broker's, so barrier holds, pacing and proof rounds share a timebase. */
  readonly runtime: HostRuntime
  readonly config: T['config']
  readonly storage: T['storage']
  readonly broker: T['broker']
  readonly browser: T['browser']
  readonly personaAuth: T['personaAuth']
  readonly canaryBroker: T['canaryBroker']
  readonly backend: T['backend']
  readonly profiles: T['profiles']
  /** The run's own signal: a deadline stop aborts it, so no Phase-2 seam takes it. */
  readonly signal: Phase1AbortSignal
  readonly permitted: (run: T['run'], origin: string) => boolean
  readonly claimLiveAssignment: (assignment: T['assignment']) => (() => void) | null
  readonly priorQuarantine: (run: T['run']) => readonly T['quarantine'][]
  readonly recordCoverage: T['coverageRecorder']
  readonly originBudgetBreaker: T['originBudgetBreaker']
  readonly frontierStore: T['frontierStore']
  readonly findingSink: T['findingSink']
  readonly exchangeRecorder: T['exchangeRecorder']
  /** C24 W0-A: the run's ONE Plane-1 lossless wire capture store (shared by browser, broker, and replay lanes). */
  readonly capturedWireVault: CapturedWireVaultPort
  readonly scope: RunScope
  readonly trace: SeamTrace
  /** The run's ONE contract scope: `runRunSession` binds it, and every trip is a `contract.violation` run event. */
  readonly contracts: ContractScope
}
