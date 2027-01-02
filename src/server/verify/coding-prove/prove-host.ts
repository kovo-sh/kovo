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
 * `prove-host-settlement.ts`, `prove-host-sandbox.ts`, `prove-round-runner.ts` (one isolated round + its quiet-window
 * replay), `prove-explore-script.ts` (explore mode) and `prove-dry-run-capabilities.ts` (dry-run capability facts).
 */
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofCleanupWarning,
  type ProofScriptInput,
  type ProofScriptOutcome,
  type RbacPremiseQuery,
  type RbacPremiseQueryResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isDecisiveEntropy } from '../../core/ports/fork-entropy.ts'
import { type DecisiveProof, type DecisiveSlot } from './prove-host-gap.ts'
import { preflightScriptFactsOf } from './prove-ts-typecheck.ts'
import { queryRbacPremiseOnHost } from './choreography/families/rbac.choreography.ts'
import { proveOnOneVaultAtom, withVaultAtomCandidates } from './prove-vault-atom-isolation.ts'
import { proveOnTemporalSubset } from './prove-temporal-ablation.ts'
import { freshPeerTenancyProofOf } from './oracles/intra-tenant-rbac/tenant-wide.variant.ts'
import {
  probeExchangeOf as probeExchange,
  candidateRejectsOf,
  rejectedProofOutcome,
  renderPreflightDiagnostic,
  roundRejection,
  type CodingProveRejection,
  type RejectedProofRounds,
  type RejectedRoundRecord,
} from './prove-rejection-diagnostics.ts'
import { capabilityLinesOf } from './prove-dry-run-capabilities.ts'
import { runHostExploreScript } from './prove-explore-script.ts'
import { proveRejectionDetailOf } from './prove-rejection-detail.ts'
import {
  ProveHttpTransportError,
  circuitFactsOf,
  retryAfterNoteOf,
  roundTimeoutHintOf,
} from './prove-transport-error.ts'
import {
  compileProveScript,
  lineSuffixOf,
  scriptLineOf,
  type ProveExploreInput,
  type ProveExploreOutcome,
} from './prove-explore.ts'
import {
  CANONICAL_PROVE_ORACLES,
  oracleNotRoutableHint,
  resolveOracleRoute,
  type OracleCapabilityStatus,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { phaseAttributionFactsOf } from './prove-sandbox-misuse.ts'
import {
  buildProveHostCore,
  isRoutableOracle,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
  type VaultAtomReads,
} from './prove-round-state.ts'
import {
  lintProofScriptBeforeRun,
  preflightAdvisoriesOf,
  ORACLE_CAPABILITY_UNAVAILABLE,
  proofRegistryContractOf,
  type ProvePreflightOracles,
  tenantCountOf,
} from './prove-script-preflight.ts'
import type { KovoPersonaBinding } from './sdk-persona-ids.ts'
import { peerPairTenantCountOf } from './prove-peer-tier-topology.ts'
import {
  fileBoundaryModeCapability,
  fileBoundaryOracleCapability,
} from './projector/builders/file-boundary.ts'
import { attestedOwnersOf } from './prove-probe-owners.ts'
import { confirmedReadbacksOf } from './out-of-root-readback.ts'
import { settledProofRounds, settleRound } from './prove-host-settlement.ts'
import {
  confirmedClaimsOf,
  confirmedOraclesOf,
  type ConfirmedRound,
} from './prove-confirmed-claims.ts'
import type { ScriptPhaseOutcome } from './prove-script-phase-outcome.ts'
import {
  roundRecordOf,
  runRoundInQuietWindow,
  type ProveRoundAttempt,
  type ProveRoundRunner,
} from './prove-round-runner.ts'
import { quietWindowRefusalOf } from './prove-quiet-window.ts'
import { retirePinnedProof } from './prove-disposable-pool.ts'
import { withheldPageWriteOf } from './prove-live-page-write-seal.ts'
import type { Context } from 'node:vm'
import { proveSandboxMisuseOf } from '../leads/reject-lattice.ts'
import {
  isProveTimeoutError,
  postProbeMutationError,
  postProbeMutationOf,
  ProveRoundCancelledError,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import { scriptFaultCodeOf } from './prove-script-fault.ts'
import { describeRejection, type VmRejectionScope } from './vm-rejection-scope.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import {
  HOST_PROMISE_HOOKS_ACTIVE,
  HOST_PROMISE_HOOKS_ACTIVE_HINT,
  promiseHooksActive,
  settleFromRealm,
} from './prove-realm-microtasks.ts'
import { missingBodyReaderNote } from './prove-sdk-misuse-hints.ts'
import { runHarmlessSiblingPass } from './prove-browser-exec-sibling-replay.ts'
import { roundRenderSweepOf } from './prove-browser-exec-settlement.ts'
import { runRaceTwinPasses } from './prove-twin-race.ts'
import { ORACLE_AVAILABLE } from './prove-host-helpers.ts'
import { disableConcurrentV8Recompilation } from './v8-recompilation.ts'
export { personaCapabilityVerdicts } from './prove-host-helpers.ts'

import {
  DEFAULT_PROVE_ROUND_TIMEOUT_MS,
  MAX_PROVE_ROUND_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
export { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../run-safety-budgets.ts'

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
      unread(
        'sandbox_timeout',
        roundTimeoutHintOf(`script failure reason unreadable within ${timeoutMs}ms`),
      )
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

/** The round's own end, a misused `kovo.*` call or a hop nothing answered (read in the realm: `err` is script-controlled). */
const isHostRefusal = (err: unknown): boolean =>
  err instanceof ProveRoundCancelledError ||
  isProveTimeoutError(err) ||
  err instanceof ProveSandboxApiMisuseError ||
  err instanceof ProveHttpTransportError

/**
 * Run the round's script to completion, then halt it (`roundAbort`), and say how it ended ({@link ScriptPhaseOutcome}: a
 * refused quiet window or page request is a refusal whatever the script did). The failure reason is script-controlled (getters, `toString`, Proxy traps), so it is classified only by
 * {@link readRoundFailureInRealm}, after the halt: never on the host stack, and a getter it reaches cannot send.
 */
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
    readonly clearTimers: () => void
  },
): Promise<ScriptPhaseOutcome> {
  const { roundAbort, timeoutMs, cancel } = opts
  const filename = `kovo-prove-r${round}.js`
  // Counted after the read: a read that fails, or runs out of time, past such a code still counts it.
  let unregisteredMisuse = false
  // Set once the failure was read: one whose read fails or runs out of time stays a refusal.
  let isScriptFault = false
  try {
    const { script } = compileProveScript(input.script, filename, false)
    const runScript = (): unknown => script.runInContext(vmContext, { timeout: timeoutMs })
    const { raceTwins, sibling } = state.fork
    // One pass of a replay: every hop of it lands before its fork is disposed.
    const runPass = async (): Promise<void> => {
      try {
        await settleFromRealm(vmContext, runScript())
      } finally {
        opts.clearTimers()
        await scope.drain()
      }
    }
    const start = (): unknown => {
      if (raceTwins.kind === 'replaying') return runRaceTwinPasses(core, state, raceTwins, runPass)
      if (sibling.kind !== 'harmless_sibling') return runScript()
      const sweepOf = () => roundRenderSweepOf(core, state)
      return runHarmlessSiblingPass(core, state, sibling, sweepOf, runPass)
    }
    await runRoundScriptWithTimeout({
      round,
      timeoutMs,
      start,
      scope,
      abort: roundAbort,
      driven: { realm: vmContext, clock: state.clock },
      cancel,
      onCounter: core.onCounter,
    })
  } catch (err) {
    return haltAndRead(() => scriptFailureOf(err), { err })
  }
  const floating = scope.unhandled()
  if (floating) {
    return haltAndRead(
      () => ({
        confirmed: false,
        pathTemplate: inferPathTemplate(input, state),
        failedStage: 'script_execution',
        reasonCode: 'unhandled_script_rejection',
        errorClass: 'script_error',
        hint: `Unawaited promise rejected: ${describeRejection(floating.reason)}; await every kovo.* call`,
      }),
      { err: floating.reason },
    )
  }
  return haltAndRead(null, null)

  /** Halt the script, then read the failure that counts: a refusal, else the script's own (`ran`), else a late write. */
  async function haltAndRead(
    ran: (() => RoundExecutionResult) | null,
    thrown: { readonly err: unknown } | null,
  ): Promise<ScriptPhaseOutcome> {
    roundAbort.abort(new Error('verification script phase ended'))
    const own = ran ?? lateWriteFailure()
    // C96 SC-1: a refused quiet window rejects the round whatever the script did with its failed hop. So does a page
    // request the host withheld: every later read of the round would show a target that write never reached.
    const refusal = quietWindowRefusalOf(core, state.session) ?? withheldPageWriteOf(state)
    const read = refusal === null ? own : () => scriptFailureOf(refusal)
    if (read === null) return { kind: 'completed' }
    const failure = await readRoundFailureInRealm(
      scope,
      state.clock,
      timeoutMs,
      () => {
        const result = read()
        isScriptFault = refusal === null && thrown !== null && !isHostRefusal(thrown.err)
        return result
      },
      () => inferPathTemplate(input, state),
      core.onCounter,
    )
    if (unregisteredMisuse) core.onCounter?.('coding_prove.misuse_code_unregistered')
    return { kind: isScriptFault ? 'script_fault' : 'refused', result: failure }
  }

  /** T2/T3: a script write to the probed route after its probe (a `finally` restore) fails closed before settlement. */
  function lateWriteFailure(): (() => RoundExecutionResult) | null {
    const laundered = postProbeMutationOf(state)
    if (laundered === null) return null
    core.onCounter?.(`coding_prove.round${round}.post_probe_mutation_before_settlement`)
    const err = postProbeMutationError(laundered)
    return () => scriptFailureOf(err)
  }

  /** Classification of a thrown script-phase value (runs only as a realm job, see `readRoundFailureInRealm`). */
  function scriptFailureOf(err: unknown): RoundExecutionResult {
    const pathTemplate = inferPathTemplate(input, state)
    const text = err instanceof Error ? err.message : String(err)
    const msg = `${text}${lineSuffixOf(err, filename)}`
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
        hint: roundTimeoutHintOf(msg),
      }
    }
    if (err instanceof ProveSandboxApiMisuseError) {
      // An unregistered misuse code fails closed to `sandbox_api_misuse` (a script defect, never `refuted`).
      const { known, reasonCode, environment } = proveSandboxMisuseOf(err.reasonCode)
      unregisteredMisuse = !known
      // A host/lab capability gap (`fork_unavailable`, `burst_not_quiesced`) is its own stage,
      // never the call-shape `sandbox_api_misuse` bucket (no API call repair fixes it).
      return {
        confirmed: false,
        pathTemplate,
        failedStage: environment ? reasonCode : 'sandbox_api_misuse',
        // The specific misuse (`browser_unavailable`, ...) stays the code; the coarse bucket is `errorClass`.
        reasonCode,
        errorClass: 'script_error',
        hint: err.reasonCode === 'sandbox_api_misuse' ? msg : `${err.reasonCode}: ${msg}`,
        facts: phaseAttributionFactsOf(err),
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
        facts: circuitFactsOf(err),
        errorLine: scriptLineOf(err, filename),
      }
    }
    const code = scriptFaultCodeOf(err)
    return {
      confirmed: false,
      pathTemplate,
      failedStage: code,
      reasonCode: code,
      errorClass: 'script_error',
      hint: `${msg}${missingBodyReaderNote(text, state.proveCalls.length > 0)}`,
      errorLine: scriptLineOf(err, filename),
    }
  }
}

/**
 * Whether a confirmed Round 1 is the verdict: its whole wire ran on one clean `S_0` fork, so no other traffic or stale
 * state could have made it confirm. On a template clone a predicted id or token still needs Round 2: the clone draws the
 * same ones as its siblings, whatever the target's own scheme. A verdict no route names is not known to be free of that
 * claim, and every claim of the round has to be.
 */
function roundOneDecides(oracle: string, { result, attempt }: ConfirmedRound): boolean {
  if (attempt.out.forkIsolation === null) return false
  if (attempt.out.served.every(isDecisiveEntropy)) return true
  return confirmedOraclesOf(oracle, result).every(name => {
    const settled = resolveOracleRoute(name)
    return settled !== null && settled.spec.predictsTargetIds !== true
  })
}

export class CodingProveHost {
  private readonly core: ProveHostCore
  private readonly defaultRoundTimeoutMs: number
  private readonly onRejected: CodingProveHostOptions['onRejected']
  private readonly onOutcome: CodingProveHostOptions['onOutcome']
  /** The proof-round runner over this host's run-scoped state (`prove-round-runner.ts`). */
  private readonly rounds: ProveRoundRunner

  constructor(opts: CodingProveHostOptions) {
    this.core = buildProveHostCore(opts)
    this.rounds = {
      core: this.core,
      vaultAtomReads: { kind: 'whole_login' },
      scriptPhase: runRoundScriptPhase,
      // Every proof round settles through the shared settlement core (sys-contract-canary 5d pin).
      settle: async (core, state, input, used) =>
        withVaultAtomCandidates(core, state, input, await settleRound(core, state, input, used)),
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
  private async preflightProofScript(
    input: ProofScriptInput,
    scriptOptional: boolean,
  ): Promise<
    | { readonly rejected: ProofScriptOutcome }
    | { readonly input: ProofScriptInput; readonly route: ProveOracleRoute | null }
  > {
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
        'script must be a non-empty string of async JS using user.fetch / kovo.mint / afterEach / console.log.',
      )
    }
    const oracles: ProvePreflightOracles = {
      routesOracle: name => this.routesOracle(name),
      oracleCapabilityStatus: (name, mode) => this.oracleCapabilityStatus(name, mode),
      tenantCount: tenantCountOf(this.core.personaMap.values()),
      peerPairTenantCount: peerPairTenantCountOf(this.core.personaMap.values()),
      personas: this.personaBinding(),
    }
    const lint = await lintProofScriptBeforeRun(input, oracles, this.core.onCounter)
    if (lint) {
      const { diagnostic: d } = lint
      if (d.code === ORACLE_CAPABILITY_UNAVAILABLE)
        this.core.onCounter?.('coding_prove.preflight.oracle_capability_unavailable')
      const { rejected } = reject(d.code, renderPreflightDiagnostic(d, this.core.onCounter))
      const facts = preflightScriptFactsOf(input.script, lint, this.core.onCounter)
      return { rejected: { ...rejected, ...facts } }
    }
    const route = resolveOracleRoute(input.oracle)
    // An alias that IS a declared mode of its route (`self_role_grant`) names that contract, never the route default.
    const named = input.oracle.trim().toLowerCase()
    const aliasMode = route?.spec.modes.find(m => m.mode === named)?.mode
    const mode = input.mode ?? aliasMode ?? route?.defaultMode
    return { input: mode === undefined ? input : { ...input, mode }, route }
  }

  private personaBinding(): KovoPersonaBinding {
    return { kind: 'run', ids: [...this.core.personaMap.keys()] }
  }

  private roundTimeoutOf(requested: number | undefined): number {
    return typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.floor(Math.min(requested, MAX_PROVE_ROUND_TIMEOUT_MS)) // the registered physical ceiling
      : this.defaultRoundTimeoutMs
  }

  /**
   * Explore mode: ONE zero-custody sandbox round (`kovo.round === 0`) with the proof rounds' capabilities
   * (`kovo.http` / `ws` / `mint`, `afterEach`, buffered `console`) and timeout; `afterEach` cleanups always
   * run. Its mints come from a private ephemeral oracle (`kovo_exp_*`; an `oobCanary` is a real
   * callback URL of the run's broker), its sensors are read before `afterEach` (`ExploreScriptOutcome.sensors`), no exchange is custody-stamped, and each hop
   * enters the origin quiesce barrier on the transport's own per-hop lease. It NEVER settles: no kernel, no finding.
   */
  runExploreScript(
    input: ProveExploreInput,
    /** The caller's upstream cancellation (as {@link runProofScriptDecisive}); recorded exchanges still settle. */
    cancel: AbortSignal | null = null,
  ): Promise<ProveExploreOutcome> {
    return runHostExploreScript(
      this.core,
      {
        personaBinding: () => this.personaBinding(),
        roundTimeoutOf: requested => this.roundTimeoutOf(requested),
      },
      input,
      cancel,
    )
  }

  /**
   * Execute a verification script in strictly isolated rounds. Confirmed ONLY when the confirmation kernel confirms
   * Round 1 on an attested clean fork ({@link roundOneDecides}), or else BOTH Round 1 and Round 2 independently.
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
  private async dryRunProofScript(rawInput: ProofScriptInput): Promise<ProofScriptOutcome> {
    this.core.onCounter?.('coding_prove.dry_run')
    const preflight = await this.preflightProofScript(rawInput, true)
    if ('rejected' in preflight) return preflight.rejected
    const { input } = preflight
    const contract = proofRegistryContractOf(input)
    const capabilities = capabilityLinesOf(this.core, input.oracle)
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

  /** Keep what a persisted confirmation attests for the later proofs that name it with `--parent-receipt`. */
  recordConfirmedReceipt(receiptId: string, outcome: ProofScriptOutcome): void {
    const readbacks = confirmedReadbacksOf(outcome)
    if (readbacks.length > 0) this.core.outOfRootReadbacks.set(receiptId, readbacks)
  }

  /** The verdict + decisive probe exchange WITHOUT the `onOutcome` tap (a re-settling caller taps its final verdict). */
  async runProofScriptDecisive(
    rawInput: ProofScriptInput,
    /** The caller's upstream run cancellation; `null`: the round timeout is the only bound. */
    cancel: AbortSignal | null = null,
  ): Promise<DecisiveProof> {
    const decisive: DecisiveSlot = { probe: null, hostGap: null, additional: [] }
    const outcome = await this.settleProofScript(rawInput, decisive, cancel)
    const { probe: probeExchangeId, hostGap, additional } = decisive
    return { outcome, probeExchangeId, hostGap, additional }
  }

  private async settleProofScript(
    rawInput: ProofScriptInput,
    decisive: DecisiveSlot,
    cancel: AbortSignal | null,
    rounds: ProveRoundRunner = this.rounds,
  ): Promise<ProofScriptOutcome> {
    decisive.hostGap = null // a fresh re-proof supersedes the rejection it retries
    decisive.additional = []
    this.core.onCounter?.('coding_prove.calls')
    const preflight = await this.preflightProofScript(rawInput, false)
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
    // The proof call's identity: its rounds and their replays share it, and its pinned disposable account ends with it.
    const usedPlaintexts = new Set<string>()
    try {
      return await this.settleProofRounds(rawInput, input, decisive, cancel, rounds, usedPlaintexts)
    } finally {
      retirePinnedProof(this.core.disposablePool, usedPlaintexts, name =>
        this.core.onCounter?.(name),
      )
    }
  }

  /** The proof call's rounds over a preflighted `input` (its caller owns the proof scope `usedPlaintexts`). */
  private async settleProofRounds(
    rawInput: ProofScriptInput,
    input: ProofScriptInput,
    decisive: DecisiveSlot,
    cancel: AbortSignal | null,
    rounds: ProveRoundRunner,
    usedPlaintexts: Set<string>,
  ): Promise<ProofScriptOutcome> {
    const timeoutMs = this.roundTimeoutOf(input.timeoutMs)
    const rejected = async (
      r: RoundExecutionResult,
      { notes, hostGap, out }: ProveRoundAttempt,
      record: RejectedProofRounds,
    ): Promise<ProofScriptOutcome> => {
      const recorded = record.round === 2 ? record.round2 : record.round1
      const { exchanges, probeAdjudication } = recorded
      this.core.onCounter?.(`coding_prove.rejected.${r.reasonCode}`)
      const probe = probeExchange(recorded)
      decisive.probe = probe?.exchangeId ?? hostGap?.claims.probe ?? null
      decisive.hostGap = hostGap
      // A re-proof on part of the login that fails leaves round 1's rejection, already reported, as the answer.
      if (rounds.vaultAtomReads.kind === 'whole_login')
        this.onRejected?.(roundRejection(input, record.round, r, recorded))
      const { onCounter } = this.core
      const personas = this.personaBinding()
      const rejection = rejectedProofOutcome({
        ...record,
        input,
        result: r,
        notes,
        onCounter: this.core.onCounter,
        detail: [
          ...(await preflightAdvisoriesOf(input.script, r.reasonCode, personas, onCounter)),
          ...proveRejectionDetailOf({
            result: r,
            exchanges,
            probeAdjudication,
            evidence: this.core.evidence,
          }),
        ],
      })
      const attestedOwners = attestedOwnersOf(exchanges, probe?.actorPersona, out.victimHandles)
      return { ...rejection, attestedOwners, ...(out.copiesOnly ? { copiesOnly: true } : {}) }
    }
    const attempt1 = await runRoundInQuietWindow(
      rounds,
      { round: 1 },
      input,
      usedPlaintexts,
      timeoutMs,
      cancel,
    )
    const { result: r1, exchanges: ex1 } = attempt1
    const round1 = roundRecordOf(ex1, attempt1.out)
    const cleanupRows = (...a: ProveRoundAttempt[]) => a.flatMap(x => x.out.cleanupWarnings)
    if (!r1.confirmed) {
      const settledR1 = await rejected(r1, attempt1, { round: 1, round1 })
      // C93 M4: an RBAC peer pivot on bound peer owner custody re-proves as a FRESH 2-round tenancy proof.
      const count = (n: string) => this.core.onCounter?.(n)
      const fresh = freshPeerTenancyProofOf(rawInput, r1, count)
      const alone = (vaultAtomReads: VaultAtomReads) =>
        this.settleProofScript(rawInput, decisive, cancel, { ...rounds, vaultAtomReads })
      const re = fresh
        ? await this.settleProofScript(fresh, decisive, cancel)
        : ((await proveOnOneVaultAtom(r1, settledR1, decisive, alone, count)) ??
          (await proveOnTemporalSubset(r1, settledR1, decisive, alone, count)))
      if (re === null) return withCleanupWarnings(settledR1, cleanupRows(attempt1))
      return withCleanupWarnings(re, [...cleanupRows(attempt1), ...(re.cleanupWarnings ?? [])])
    }

    const first: ConfirmedRound = { result: r1, attempt: attempt1, record: round1 }
    if (roundOneDecides(input.oracle, first))
      return withCleanupWarnings(
        this.confirmedOutcome(input, decisive, first, null),
        cleanupRows(attempt1),
      )

    const attempt2 = await runRoundInQuietWindow(
      rounds,
      { round: 2, priorRound1: attempt1 },
      input,
      usedPlaintexts,
      timeoutMs,
      cancel,
    )
    const { r1: kept1, r2 } = settledProofRounds(input.oracle, { r1, r2: attempt2.result }, name =>
      this.core.onCounter?.(name),
    )
    const round2 = roundRecordOf(attempt2.exchanges, attempt2.out)
    if (!r2.confirmed) {
      return withCleanupWarnings(
        await rejected(r2, attempt2, { round: 2, round1, round2 }),
        cleanupRows(attempt1, attempt2),
      )
    }
    const second: ConfirmedRound = { result: r2, attempt: attempt2, record: round2 }
    return withCleanupWarnings(
      this.confirmedOutcome(input, decisive, { ...first, result: kept1 }, second),
      cleanupRows(attempt1, attempt2),
    )
  }

  /** The verdict of a confirmed proof: Round 2 decides it, or Round 1 alone (`second`: `null`). */
  private confirmedOutcome(
    input: ProofScriptInput,
    decisive: DecisiveSlot,
    first: ConfirmedRound,
    second: ConfirmedRound | null,
  ): ProofScriptOutcome {
    const { onCounter } = this.core
    onCounter?.('coding_prove.confirmed')
    const rounds = second === null ? [first] : [first, second]
    const [own, ...additional] = confirmedClaimsOf(
      ...([input.oracle, this.core.runId, first, second] as const),
      evidenceFactLog(this.core.evidence),
    )
    decisive.probe = own.probeExchangeId
    decisive.additional = additional
    const candidateRejects = rounds.flatMap(r => candidateRejectsOf(r.result, r.record, onCounter))
    return {
      ...own.outcome,
      ...(additional.length > 0 ? { additionalConfirmations: additional.map(c => c.outcome) } : {}),
      ...(candidateRejects.length > 0 ? { candidateRejects } : {}),
    }
  }
}

export function createCodingProveHost(opts: CodingProveHostOptions): CodingProveHost {
  disableConcurrentV8Recompilation()
  return new CodingProveHost(opts)
}
