/**
 * Two-round isolated HTTP contract-verification host (`layer: verify`, rank 5).
 *
 * Executes supplied JS verification scripts in two isolated `node:vm` rounds with:
 *   - opaque host-substituted mint handles (`__KOVO_MINT_<hex>__`) swapped on egress;
 *   - an exclusive origin quiesce lease per proof round and origin (`OriginQuiesceBarrier`, C47-MWPI W1-S3a), so
 *     concurrent rounds on one origin serialize and a timed-out round's in-flight writes retire as uncertain;
 *   - mandatory anonymous controls and untouched confirmation-kernel settlement.
 *
 * Round machinery lives in cohesive siblings: `prove-host-core.ts` (run config + personas),
 * `prove-round-state.ts` (round state), `prove-host-mints.ts`, `prove-host-dispatch.ts`,
 * `prove-host-settlement.ts`, `prove-host-sandbox.ts` and `prove-round-runner.ts` (one isolated round + its quiet-window
 * replay).
 */
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofCleanupWarning,
  type ProofScriptInput,
  type ProofScriptOutcome,
  type RbacPremiseQuery,
  type RbacPremiseQueryResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { preflightScriptFactsOf } from './prove-ts-typecheck.ts'
import { freshPeerTenancyProofOf, queryRbacPremiseOnHost } from './prove-authz-peer-retarget.ts'
import {
  probeExchangeOf as probeExchange,
  rejectedProofOutcome,
  renderPreflightDiagnostic,
  roundRejection,
  type CodingProveRejection,
  type RecordedProveExchange as RecordedRoundExchange,
  type RejectedProofRounds,
} from './prove-rejection-diagnostics.ts'
import { proveRejectionDetailOf } from './prove-rejection-detail.ts'
import { ProveHttpTransportError, retryAfterNoteOf } from './prove-transport-error.ts'
import {
  compileProveScript,
  lineSuffixOf,
  scriptLineOf,
  runExploreRound,
  type ProveExploreInput,
  type ProveExploreOutcome,
} from './prove-explore.ts'
import { refusedExploreOutcome } from './prove-explore-refused.ts'
import { releaseExploreFork } from './prove-fork-universe.ts'
import {
  CANONICAL_PROVE_ORACLES,
  oracleNotRoutableHint,
  resolveOracleRoute,
  type OracleCapabilityStatus,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import {
  buildProveHostCore,
  isRoutableOracle,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  inferPathTemplate,
  hostReasonCodeOf,
  scrubMintedSecretsFromBody,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  lintProofScriptBeforeRun,
  ORACLE_CAPABILITY_UNAVAILABLE,
  proofRegistryContractOf,
  tenantCountOf,
} from './prove-script-preflight.ts'
import { peerPairTenantCountOf } from './prove-peer-tier-topology.ts'
import {
  evaluateOracleAvailability,
  type RunCapabilityManifest,
} from '../../kernel/support/oracle-availability.ts'
import { ROUTE_ORACLE_SPECS, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { V8_PERSONAS } from './oracle-spec-v8-rows.ts'
import { buildRunCapabilityManifest } from './run-capability-manifest.ts'
import {
  fileBoundaryModeCapability,
  fileBoundaryOracleCapability,
} from './projector/builders/file-boundary.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { dispatchIdentityOf, protocolOpOf } from './prove-request-targets.ts'
import { receiptExchangeIdsOf, receiptProbeExchangeIdOf } from './prove-receipt-probe.ts'
import { settledRoundTwo, settleRound, verdictOracleOf } from './prove-host-settlement.ts'
import { withExploreAutoMatrixRows } from './prove-explore-auto-matrix.ts'
import { ExploreReplayLedger } from './wire-replay-matrix.ts'
import { autoSettleOfExploreRound } from './prove-auto-settle.ts'
import type { DiffCallRecord } from './prove-diff.ts'
import { mintedRedirectCanaryOrigins } from './prove-explore-redirect-canary.ts'
import { ownedPersonaCanariesOf, ownedPlantedCanariesOf } from './prove-explore-foreign-canary.ts'
import {
  roundRecordOf,
  runRoundInQuietWindow,
  type ProveRoundAttempt,
  type ProveRoundRunner,
} from './prove-round-runner.ts'
import { quietWindowRefusalOf } from './prove-quiet-window.ts'
import { withheldPageWriteOf } from './prove-live-page-write-seal.ts'
import type { Context } from 'node:vm'
import { proveSandboxMisuseOf } from '../leads/reject-lattice.ts'
import {
  isProveTimeoutError,
  postProbeMutationError,
  adjudicatedProbeMutationOf,
  postProbeMutationOf,
  ProveRoundCancelledError,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import { ExploreStateError } from './prove-explore-state.ts'
import { describeRejection, type VmRejectionScope } from './vm-rejection-scope.ts'
import { ProveAdoptUnusableResponseError } from './prove-explicit-bindings.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import {
  autoRefusedThenDoneOfRound,
  withAutoRefusedThenDoneRows,
} from './prove-auto-refused-then-done.ts'
import {
  HOST_PROMISE_HOOKS_ACTIVE,
  HOST_PROMISE_HOOKS_ACTIVE_HINT,
  promiseHooksActive,
} from './prove-realm-microtasks.ts'
import {
  ORACLE_AVAILABLE,
  capabilityPersonaFactsOf,
  disableConcurrentV8Recompilation,
} from './prove-host-helpers.ts'
export {
  personaCapabilityVerdicts,
  disableConcurrentV8Recompilation,
} from './prove-host-helpers.ts'

export const DEFAULT_PROVE_ROUND_TIMEOUT_MS = 30_000

export type { CodingProveRejection, CodingProveHostOptions, CodingProvePersonaInfo }

/** Per-call `runProofScript` options: `dryRun` runs the static preflight + registry contract listing only (0 sends). */
export interface ProveRunOptions {
  readonly dryRun: boolean
}
const PROVE_FOR_REAL: ProveRunOptions = Object.freeze({ dryRun: false })

/** Attach the rounds' `afterEach` cleanup failures to an outcome (none: the outcome unchanged). */
const withCleanupWarnings = <T extends object>(
  out: T,
  warnings: readonly ProofCleanupWarning[],
): T => (warnings.length === 0 ? out : { ...out, cleanupWarnings: warnings })

/**
 * Run `read` (host classification of a script-controlled failure reason) as a realm job through `scope.call`, under
 * the round clock re-armed with `timeoutMs` (explore mode reads its outcome the same way): script code the read
 * reaches runs inside a watchdog-bounded drain, never on the host stack. A read that spins to the deadline or throws
 * fails the round closed (never a verdict); its host promise never rejects.
 */
function readRoundFailureInRealm(
  scope: VmRejectionScope,
  clock: ProveRoundClock,
  timeoutMs: number,
  read: () => RoundExecutionResult,
  pathTemplate: () => string | undefined,
  onCounter: ProveHostCore['onCounter'],
): Promise<RoundExecutionResult> {
  return new Promise<RoundExecutionResult>(resolve => {
    const unread = (errorClass: 'sandbox_timeout' | 'script_error', hint: string) =>
      resolve({
        confirmed: false,
        pathTemplate: pathTemplate(),
        failedStage: errorClass,
        reasonCode: errorClass,
        errorClass,
        hint,
      })
    clock.arm(timeoutMs, () => {
      onCounter?.('coding_prove.failure_reason_read_timeout')
      unread('sandbox_timeout', `script failure reason unreadable within ${timeoutMs}ms`)
    })
    void scope
      .call(read, [])
      .then(o =>
        o.ok
          ? resolve(o.value as RoundExecutionResult)
          : unread('script_error', `${o.name}: ${o.message}`),
      )
  }).finally(() => clock.end())
}

/**
 * Run the round's script to completion, then halt it (`roundAbort`); returns a rejecting result on script failure (or
 * a refused quiet window or page request), else null. The failure reason is script-controlled (getters, `toString`, Proxy traps), so it is classified only by
 * {@link readRoundFailureInRealm}, after the halt: never on the host stack, and a getter it reaches cannot send.
 */
/**
 * T2/T3 for a tag-free round: once its settlement adjudicated the probe (`prove-round-probe.ts`), a script write to the
 * probed route after every adjudicated slot fails the round closed exactly like the tagged pre-settlement guard.
 */
function adjudicatedLaunderingReject(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  settled: RoundExecutionResult,
): RoundExecutionResult {
  const laundered = adjudicatedProbeMutationOf(state.exchanges)
  if (laundered === null) return settled
  core.onCounter?.(`coding_prove.round${state.round}.post_probe_mutation_before_settlement`)
  const err = postProbeMutationError(laundered)
  const path = inferPathTemplate(input, state.exchanges)
  const rejection = rejectedSettlement(path, err.reasonCode, `${err.reasonCode}: ${err.message}`)
  return { ...rejection, failedStage: 'sandbox_api_misuse', errorClass: 'script_error' }
}

async function runRoundScriptPhase(
  core: ProveHostCore,
  round: 1 | 2,
  input: ProofScriptInput,
  state: RoundState,
  vmContext: Context,
  scope: VmRejectionScope,
  opts: {
    readonly roundAbort: AbortController
    readonly timeoutMs: number
    readonly cancel: AbortSignal | null
  },
): Promise<RoundExecutionResult | null> {
  const { roundAbort, timeoutMs, cancel } = opts
  const filename = `kovo-prove-r${round}.js`
  let read: (() => RoundExecutionResult) | null = null
  let unregisteredMisuse = false
  try {
    const { script } = compileProveScript(input.script, filename, false)
    await runRoundScriptWithTimeout({
      round,
      timeoutMs,
      start: () => script.runInContext(vmContext, { timeout: timeoutMs }),
      scope,
      abort: roundAbort,
      driven: { realm: vmContext, clock: state.clock },
      cancel,
      onCounter: core.onCounter,
    })
    const floating = scope.unhandled()
    if (floating) {
      read = () => ({
        confirmed: false,
        pathTemplate: inferPathTemplate(input, state.exchanges),
        failedStage: 'script_execution',
        reasonCode: 'unhandled_script_rejection',
        errorClass: 'script_error',
        hint: `Unawaited promise rejected: ${describeRejection(floating.reason)}; await every kovo.* call`,
      })
    }
  } catch (err) {
    read = () => scriptFailureOf(err)
  } finally {
    roundAbort.abort(new Error('verification script phase ended'))
  }
  // T2/T3: a script write to the probed route after its probe (a `finally` restore) fails closed before settlement.
  const laundered = read === null ? postProbeMutationOf(state.exchanges) : null
  if (laundered !== null) {
    core.onCounter?.(`coding_prove.round${round}.post_probe_mutation_before_settlement`)
    const err = postProbeMutationError(laundered)
    read = () => scriptFailureOf(err)
  }
  // C96 SC-1: a refused quiet window rejects the round whatever the script did with its failed hop. So does a page
  // request the host withheld: every later read of the round would show a target that write never reached.
  const refusal = quietWindowRefusalOf(core, state.session) ?? withheldPageWriteOf(state)
  if (refusal !== null) read = () => scriptFailureOf(refusal)
  if (read === null) return null
  const failure = await readRoundFailureInRealm(
    scope,
    state.clock,
    timeoutMs,
    read,
    () => inferPathTemplate(input, state.exchanges),
    core.onCounter,
  )
  if (unregisteredMisuse) core.onCounter?.('coding_prove.misuse_code_unregistered')
  return failure

  /** Classification of a thrown script-phase value (runs only as a realm job, see `readRoundFailureInRealm`). */
  function scriptFailureOf(err: unknown): RoundExecutionResult {
    const pathTemplate = inferPathTemplate(input, state.exchanges)
    const msg = `${err instanceof Error ? err.message : String(err)}${lineSuffixOf(err, filename)}`
    if (err instanceof ProveRoundCancelledError) {
      // The run's upstream cancellation aborted mid-round: never a verdict, never a script-quality signal.
      const code = 'run_aborted'
      return {
        confirmed: false,
        pathTemplate,
        failedStage: code,
        reasonCode: code,
        errorClass: 'script_error',
        hint: msg,
      }
    }
    if (isProveTimeoutError(err)) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'sandbox_timeout',
        reasonCode: 'sandbox_timeout',
        errorClass: 'sandbox_timeout',
        hint: msg,
      }
    }
    if (err instanceof ProveSandboxApiMisuseError) {
      // An unregistered misuse code fails closed to `sandbox_api_misuse` (a script defect, never `refuted`).
      const { known, reasonCode, environment } = proveSandboxMisuseOf(err.reasonCode)
      unregisteredMisuse = !known
      // A host/lab capability gap (`fork_unavailable`, `burst_not_quiesced`) or an adopt content miss is its own stage,
      // never the call-shape `sandbox_api_misuse` bucket (no API call repair fixes either).
      const ownStage = environment || err instanceof ProveAdoptUnusableResponseError
      return {
        confirmed: false,
        pathTemplate,
        failedStage: ownStage ? reasonCode : 'sandbox_api_misuse',
        // The specific misuse (`browser_unavailable`, ...) stays the code; the coarse bucket is `errorClass`.
        reasonCode,
        errorClass: 'script_error',
        hint: err.reasonCode === 'sandbox_api_misuse' ? msg : `${err.reasonCode}: ${msg}`,
        errorLine: scriptLineOf(err, filename),
      }
    }
    if (err instanceof ProveHttpTransportError) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'http_error',
        reasonCode: err.reasonCode,
        errorClass: 'http_error',
        hint: `${err.reasonCode}: ${msg}${retryAfterNoteOf(err)}`,
        errorLine: scriptLineOf(err, filename),
      }
    }
    const code = err instanceof ExploreStateError ? err.reasonCode : 'script_error'
    return {
      confirmed: false,
      pathTemplate,
      failedStage: code,
      reasonCode: code,
      errorClass: 'script_error',
      hint: msg,
      errorLine: scriptLineOf(err, filename),
    }
  }
}

export class CodingProveHost {
  private readonly core: ProveHostCore
  private readonly defaultRoundTimeoutMs: number
  private readonly onRejected: CodingProveHostOptions['onRejected']
  private readonly onOutcome: CodingProveHostOptions['onOutcome']
  private sessionSeq = 0
  /** The proof-round runner over this host's run-scoped state (`prove-round-runner.ts`). */
  private readonly rounds: ProveRoundRunner
  /** Run ledger of SETTLED explore matrix rows: the run seam marks it at settlement (`wire-replay-matrix.ts`). */
  readonly exploreReplay = new ExploreReplayLedger(() => this.core.personaMap)
  /** Run-scoped: auto refused-then-done candidates whose kernel confirmation was already filed. */
  private readonly autoRefusedThenDoneFiled = new Set<string>()

  constructor(opts: CodingProveHostOptions) {
    this.core = buildProveHostCore(opts)
    this.rounds = {
      core: this.core,
      nextSessionSeq: () => ++this.sessionSeq,
      autoRefusedThenDoneFiled: this.autoRefusedThenDoneFiled,
      scriptPhase: runRoundScriptPhase,
      // Every proof round settles through the shared settlement core (sys-contract-canary 5d pin).
      settle: async (core, state, input, used) =>
        adjudicatedLaunderingReject(
          core,
          state,
          input,
          await settleRound(core, state, input, used),
        ),
    }
    this.defaultRoundTimeoutMs = Math.max(
      DEFAULT_PROVE_ROUND_TIMEOUT_MS,
      opts.defaultRoundTimeoutMs ?? DEFAULT_PROVE_ROUND_TIMEOUT_MS,
    )
    this.onRejected = opts.onRejected
    this.onOutcome = opts.onOutcome
  }

  /**
   * Canonical routable oracles (`ORACLE_ROUTES`) plus registered kernel v8 families — every name routes — minus those
   * this host's runtime capabilities cannot settle in ANY mode (`file_boundary` without a single settleable mode).
   */
  listOracles(): readonly string[] {
    const v8 = [...this.core.kernel.terminalOracles.listRegisteredV8Families()].sort()
    const names = [...new Set([...CANONICAL_PROVE_ORACLES, ...v8])]
    const fileBoundary = fileBoundaryOracleCapability(this.core.fsSentinels).available
    const settles = (name: string) =>
      fileBoundary || resolveOracleRoute(name)?.settlement !== 'file_boundary'
    return Object.freeze(names.filter(settles))
  }

  /**
   * Whether this host can settle one `(oracle, mode)` call (`mode` absent = the route default) with its actual
   * runtime capabilities. Only `file_boundary` is capability-gated, per mode (`projector/builders/file-boundary.ts`):
   * FS-sentinel modes need a target-reachable mount. Every other route is host-settleable.
   */
  oracleCapabilityStatus(oracle: string, mode: string | undefined): OracleCapabilityStatus {
    if (resolveOracleRoute(oracle)?.settlement !== 'file_boundary') return ORACLE_AVAILABLE
    return fileBoundaryModeCapability(mode, this.core.fsSentinels)
  }

  /** The preflight routability decision for `oracle`: route table, registered v8 family, or kernel vulnClass. */
  routesOracle(oracle: string): boolean {
    return isRoutableOracle(this.core, oracle, resolveOracleRoute(oracle))
  }

  /** `kovo-run --premise`: the `intra_tenant_rbac` premise cascade on a synthetic probe (zero requests, no round). */
  queryRbacPremise(query: RbacPremiseQuery): RbacPremiseQueryResult {
    return queryRbacPremiseOnHost(this.core, query)
  }

  /**
   * Validate args, routability and the V8 compile (`lintProofScriptBeforeRun`) BEFORE any round runs, the broker or
   * a quiesce lease is touched; apply the route's default `mode`. `scriptOptional` (a `--dry-run` only) admits an
   * empty script: the dry run lists the registry contract either way.
   */
  private preflightProofScript(
    input: ProofScriptInput,
    scriptOptional: boolean,
  ):
    | { readonly rejected: ProofScriptOutcome }
    | { readonly input: ProofScriptInput; readonly route: ProveOracleRoute | null } {
    const reject = (
      reasonCode: string,
      hint: string,
    ): { readonly rejected: ProofScriptOutcome } => ({
      rejected: {
        confirmed: false,
        oracle: typeof input?.oracle === 'string' ? input.oracle : String(input?.oracle),
        round: 1,
        failedStage: reasonCode,
        reasonCode,
        hint,
        preflightRefused: true,
      },
    })
    if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
      return reject(
        'invalid_args',
        `oracle must be a non-empty string. ${oracleNotRoutableHint(input?.oracle)}`,
      )
    }
    const emptyAdmitted = scriptOptional && input.script === ''
    if (typeof input.script !== 'string' || (input.script.trim().length === 0 && !emptyAdmitted)) {
      return reject(
        'invalid_args',
        'script must be a non-empty string of async JS using kovo.http / kovo.mint / afterEach / console.log.',
      )
    }
    const lint = lintProofScriptBeforeRun(input, {
      routesOracle: name => this.routesOracle(name),
      oracleCapabilityStatus: (name, mode) => this.oracleCapabilityStatus(name, mode),
      tenantCount: tenantCountOf(this.core.personaMap.values()),
      peerPairTenantCount: peerPairTenantCountOf(this.core.personaMap.values()),
    })
    if (lint) {
      const { diagnostic: d } = lint
      if (d.code === ORACLE_CAPABILITY_UNAVAILABLE)
        this.core.onCounter?.('coding_prove.preflight.oracle_capability_unavailable')
      const { rejected } = reject(d.code, renderPreflightDiagnostic(d, this.core.onCounter))
      const facts = preflightScriptFactsOf(input.script, d, lint.scriptError, this.core.onCounter)
      return { rejected: { ...rejected, ...facts } }
    }
    const route = resolveOracleRoute(input.oracle)
    // An alias that IS a declared mode of its route (`self_role_grant`) names that contract, never the route default.
    const named = input.oracle.trim().toLowerCase()
    const aliasMode = route?.spec.modes.find(m => m.mode === named)?.mode
    const mode = input.mode ?? aliasMode ?? route?.defaultMode
    return { input: mode === undefined ? input : { ...input, mode }, route }
  }

  private roundTimeoutOf(requested: number | undefined): number {
    return typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.floor(requested)
      : this.defaultRoundTimeoutMs
  }

  /**
   * Explore mode: ONE zero-custody sandbox round (`kovo.round === 0`) with the proof rounds' capabilities
   * (`kovo.http` / `ws` / `mint`, `afterEach`, buffered `console`) and timeout; `afterEach` cleanups always
   * run. Its mints come from a private ephemeral oracle (`kovo_exp_*`), no exchange is custody-stamped, and each hop
   * enters the origin quiesce barrier on the transport's own per-hop lease. It NEVER settles: no kernel, no finding;
   * its admitted planted owner readbacks are only listed (`autoMatrix`) for the run seam's two-round proof path.
   */
  async runExploreScript(
    input: ProveExploreInput,
    /** The caller's upstream cancellation (as {@link runProofScriptDecisive}); recorded exchanges still settle. */
    cancel: AbortSignal | null = null,
  ): Promise<ProveExploreOutcome> {
    if (await promiseHooksActive()) {
      this.core.onCounter?.(`coding_prove.explore.failed.${HOST_PROMISE_HOOKS_ACTIVE}`)
      return refusedExploreOutcome({
        name: 'Error',
        message: HOST_PROMISE_HOOKS_ACTIVE_HINT,
        errorClass: 'sandbox_timeout',
        reasonCode: HOST_PROMISE_HOOKS_ACTIVE,
      })
    }
    const timeoutMs = this.roundTimeoutOf(input?.timeoutMs)
    // The round reads only its args and host-stamped caller (C93 M1: its hops ride the caller's broker assignment).
    const roundInput = {
      ...(input?.args ? { args: input.args } : {}),
      ...(input?.caller ? { caller: input.caller } : {}),
    }
    let opened: RoundState | undefined
    let diffCalls: readonly DiffCallRecord[] = []
    // One plaintext ledger for the round's script mints (window-disjoint draws).
    const usedPlaintexts = new Set<string>()
    // The round's jar key is released once the round has fully drained (cleanups included).
    const out = runExploreRound(
      input,
      io => {
        const [notes, exchanges] = [
          new Map<string, ProveScriptNote>(),
          [] as RecordedRoundExchange[],
        ]
        const { state, roundAbort, vmContext, scope, cleanupWarnings, ...sandbox } =
          openRoundSandbox(
            this.core,
            this.rounds.nextSessionSeq(),
            0,
            roundInput,
            usedPlaintexts,
            notes,
            exchanges,
            io,
            cancel,
          )
        opened = state
        diffCalls = sandbox.diffCalls
        return {
          vmContext,
          clock: state.clock,
          scope,
          roundAbort,
          deferred: state.deferred,
          cleanupWarnings,
          notes,
          exchanges,
          consoleSnapshot: () => state.console.snapshot(),
          redirectCanaryOrigins: () => mintedRedirectCanaryOrigins(state.mints.values()),
          personaCanaries: () => [
            ...ownedPersonaCanariesOf(state.canaries, this.core.personaMap.values()),
            ...ownedPlantedCanariesOf(this.core.personaMap.values()),
          ],
          scrub: t => scrubMintedSecretsFromBody(t, state),
        }
      },
      {
        timeoutMs,
        cancel,
        onCounter: this.core.onCounter,
        reasonCodeOf: err =>
          err instanceof ProveRoundCancelledError ? 'run_aborted' : hostReasonCodeOf(err),
        errorClassOf: err =>
          err instanceof ProveHttpTransportError ? 'http_error' : 'script_error',
      },
    )
    // Admitted planted owner readbacks: rows the run seam settles through its two-round proof path.
    try {
      const listed = withExploreAutoMatrixRows(this.core, opened, await out, this.exploreReplay)
      if (opened === undefined) return listed
      if (listed.ok && !listed.cleanupWarnings?.length)
        this.core.warmExploreForks.noteSettledClean(opened.fork)
      const rows = autoRefusedThenDoneOfRound(this.core, opened, this.autoRefusedThenDoneFiled)
      // The round's `kovo.diff` reading: the worker promotes a `promote` into its own `--prove` (never settled here).
      const round = { ok: listed.ok, cleanupWarnings: listed.cleanupWarnings?.length ?? 0 }
      const autoSettle = autoSettleOfExploreRound(this.core, opened, round, diffCalls)
      return { ...withAutoRefusedThenDoneRows(listed, rows), autoSettle }
    } finally {
      if (opened !== undefined) {
        this.core.wire.endSession(opened.session)
        // DJBLH S1: the round drained (cleanups included): give up its explore fork (kept warm only if read-only).
        await releaseExploreFork(opened, this.core)
      }
    }
  }

  /** Run close, after every round settled: dispose each worker's idle explore fork. */
  closeExploreForks(): Promise<void> {
    return this.core.warmExploreForks.close()
  }

  /**
   * Execute a verification script in two strictly isolated rounds.
   * Confirmed ONLY when BOTH Round 1 and Round 2 independently confirm via the confirmation kernel.
   * `{ dryRun: true }` stops after the static preflight and returns the oracle's registry contract instead.
   */
  async runProofScript(
    rawInput: ProofScriptInput,
    opts: ProveRunOptions = PROVE_FOR_REAL,
  ): Promise<ProofScriptOutcome> {
    if (opts.dryRun) return this.dryRunProofScript(rawInput)
    const { outcome, probeExchangeId } = await this.runProofScriptDecisive(rawInput)
    this.onOutcome?.(outcome, probeExchangeId)
    return outcome
  }

  /**
   * Dry run: the same preflight a real call runs, then the `ORACLE_SPEC_REGISTRY` mode contracts of the
   * (oracle, mode) call, verbatim (never checked against the script text). No round, sandbox, mint, broker session,
   * quiesce lease or request; never a verdict (always `confirmed: false`, never tapped to `onOutcome`).
   */
  private dryRunProofScript(rawInput: ProofScriptInput): ProofScriptOutcome {
    this.core.onCounter?.('coding_prove.dry_run')
    const preflight = this.preflightProofScript(rawInput, true)
    if ('rejected' in preflight) return preflight.rejected
    const { input } = preflight
    const contract = proofRegistryContractOf(input)
    const capabilities = this.capabilityLines(input.oracle)
    const reasonCode = contract.ready ? 'dry_run_ready' : 'dry_run_contract_gaps'
    const lead =
      input.script === ''
        ? 'dry run (no script): call shape passed; the registry contract below is what a proof round settles on'
        : 'dry run: call shape and compile passed; no round ran, no request sent; registry contract (unchecked):'
    return {
      confirmed: false,
      oracle: input.oracle,
      round: 1,
      failedStage: PROVE_DRY_RUN_STAGE,
      reasonCode,
      hint: [lead, ...contract.lines, ...capabilities].join('\n'),
    }
  }

  /** The run's capability manifest: `kovo.personas` view, the OOB carriers the custody port attests, the browser kind. */
  private capabilityManifest(): RunCapabilityManifest {
    const oob = this.core.oobCustody
    return buildRunCapabilityManifest({
      personas: capabilityPersonaFactsOf(this.core.personaMap.values()),
      oobCarriers:
        oob.kind === 'unavailable'
          ? []
          : oob.internalSentinel().kind === 'bound'
            ? ['live', 'imds']
            : ['live'],
      browser: this.core.browser.kind,
    })
  }

  /** Dry-run capability fact of a registry oracle: typed missing keys only, never a gate or a verdict. */
  private capabilityLines(oracle: string): readonly string[] {
    const canonical = resolveOracleRoute(oracle)?.canonical
    const spec =
      v8FamilySpecOf(oracle) ?? ROUTE_ORACLE_SPECS.find(s => s.canonicalName === canonical)
    if (!spec) return []
    const v = evaluateOracleAvailability(spec, this.capabilityManifest(), V8_PERSONAS)
    return [v.available ? 'capability: available' : `capability: missing ${v.missing.join(', ')}`]
  }

  /** The verdict + decisive probe exchange WITHOUT the `onOutcome` tap (a re-settling caller taps its final verdict). */
  async runProofScriptDecisive(
    rawInput: ProofScriptInput,
    /** The caller's upstream run cancellation; `null`: the round timeout is the only bound. */
    cancel: AbortSignal | null = null,
  ): Promise<{ readonly outcome: ProofScriptOutcome; readonly probeExchangeId: string | null }> {
    const decisive: { probe: string | null } = { probe: null }
    const outcome = await this.settleProofScript(rawInput, decisive, cancel)
    return { outcome, probeExchangeId: decisive.probe }
  }

  private async settleProofScript(
    rawInput: ProofScriptInput,
    decisive: { probe: string | null },
    cancel: AbortSignal | null,
  ): Promise<ProofScriptOutcome> {
    this.core.onCounter?.('coding_prove.calls')
    const preflight = this.preflightProofScript(rawInput, false)
    if ('rejected' in preflight) {
      this.core.onCounter?.(`coding_prove.rejected.${preflight.rejected.reasonCode}`)
      return preflight.rejected
    }
    const { input } = preflight
    // The V8 round watchdog can abort the whole process under promise hooks: refuse before any realm opens.
    if (await promiseHooksActive()) {
      this.core.onCounter?.(`coding_prove.rejected.${HOST_PROMISE_HOOKS_ACTIVE}`)
      return {
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        failedStage: HOST_PROMISE_HOOKS_ACTIVE,
        reasonCode: HOST_PROMISE_HOOKS_ACTIVE,
        errorClass: 'sandbox_timeout',
        hint: HOST_PROMISE_HOOKS_ACTIVE_HINT,
        preflightRefused: true,
      }
    }
    const timeoutMs = this.roundTimeoutOf(input.timeoutMs)
    const usedPlaintexts = new Set<string>()
    const rejected = (
      r: RoundExecutionResult,
      notes: Map<string, ProveScriptNote>,
      rounds: RejectedProofRounds,
    ) => {
      const { exchanges } = rounds.round === 2 ? rounds.round2 : rounds.round1
      this.core.onCounter?.(`coding_prove.rejected.${r.reasonCode}`)
      decisive.probe = probeExchange(exchanges)?.exchangeId ?? null
      this.onRejected?.(roundRejection(input, rounds.round, r, exchanges))
      return rejectedProofOutcome({
        ...rounds,
        input,
        result: r,
        notes,
        onCounter: this.core.onCounter,
        evidence: this.core.evidence,
        detail: proveRejectionDetailOf({
          result: r,
          exchanges,
          evidence: this.core.evidence,
        }),
      })
    }
    const attempt1 = await runRoundInQuietWindow(
      this.rounds,
      1,
      input,
      usedPlaintexts,
      timeoutMs,
      cancel,
    )
    const { result: r1, exchanges: ex1 } = attempt1
    const round1 = roundRecordOf(ex1, attempt1.out)
    const autoRows = (...a: ProveRoundAttempt[]) => a.flatMap(x => x.out.autoRefusedThenDone)
    const cleanupRows = (...a: ProveRoundAttempt[]) => a.flatMap(x => x.out.cleanupWarnings)
    if (!r1.confirmed) {
      const settledR1 = rejected(r1, attempt1.notes, { round: 1, round1 })
      // C93 M4: an RBAC peer pivot on bound peer owner custody re-proves as a FRESH 2-round tenancy proof.
      const fresh = freshPeerTenancyProofOf(rawInput, r1, n => this.core.onCounter?.(n))
      if (fresh === null)
        return withCleanupWarnings(
          withAutoRefusedThenDoneRows(settledR1, autoRows(attempt1)),
          cleanupRows(attempt1),
        )
      const re = await this.settleProofScript(fresh, decisive, cancel)
      return withCleanupWarnings(
        withAutoRefusedThenDoneRows(re, [...autoRows(attempt1), ...(re.autoRefusedThenDone ?? [])]),
        [...cleanupRows(attempt1), ...(re.cleanupWarnings ?? [])],
      )
    }

    const attempt2 = await runRoundInQuietWindow(
      this.rounds,
      2,
      input,
      usedPlaintexts,
      timeoutMs,
      cancel,
    )
    const r2 = settledRoundTwo(input.oracle, r1, attempt2.result)
    if (!r2.confirmed) {
      const round2 = roundRecordOf(attempt2.exchanges, attempt2.out)
      return withCleanupWarnings(
        withAutoRefusedThenDoneRows(
          rejected(r2, attempt2.notes, { round: 2, round1, round2 }),
          autoRows(attempt1, attempt2),
        ),
        cleanupRows(attempt1, attempt2),
      )
    }
    this.core.onCounter?.('coding_prove.confirmed')
    decisive.probe = receiptProbeExchangeIdOf(attempt2.exchanges, r2.receipt)
    const receiptProbe = attempt2.exchanges.find(e => e.exchangeId === decisive.probe)
    const resolvedPath = r2.pathTemplate ?? r1.pathTemplate
    // The hop tap's identity of the same sent request: the route ledger settles the operation it sighted.
    const identity = receiptProbe === undefined ? null : dispatchIdentityOf(receiptProbe)
    const receiptExchangeIds = [r1.receipt, r2.receipt].flatMap(r => [...receiptExchangeIdsOf(r)])
    const confirmed = withAutoRefusedThenDoneRows<ProofScriptOutcome>(
      {
        confirmed: r1.confirmed && r2.confirmed,
        oracle: verdictOracleOf(input.oracle, r2),
        round: 2,
        ...(resolvedPath !== undefined ? { pathTemplate: resolvedPath } : {}),
        probeMethod: identity?.method ?? null,
        probeDispatch: identity?.dispatch ?? null,
        probeProtocolOp: receiptProbe === undefined ? null : protocolOpOf(receiptProbe),
        reasonCode: r2.reasonCode,
        // Same id scheme as the adapter's exchange-evidence `prove` receipts: `<runId>:<exchangeIds>`.
        receiptId: `${this.core.runId}:${[...new Set(receiptExchangeIds)].join('+')}`,
        receipt: {
          round1: r1.receipt ?? null,
          round2: r2.receipt ?? null,
        },
      },
      autoRows(attempt1, attempt2),
    )
    return withCleanupWarnings(confirmed, cleanupRows(attempt1, attempt2))
  }
}

export function createCodingProveHost(opts: CodingProveHostOptions): CodingProveHost {
  disableConcurrentV8Recompilation()
  return new CodingProveHost(opts)
}
