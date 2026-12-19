/**
 * Prove-host extra settlement (`layer: verify`): routes round-recorded exchanges to five untouched
 * confirmation-kernel evaluators (`auth_state_machine`, `header_contract`, `missing_authentication`,
 * `signed_url_upload_policy`, `egress_exfil`) plus the shared `file_boundary` relay / hint helpers and the Plane-1 seal
 * (`prove-file-boundary-settlement.ts` owns the `file_boundary` mode gate). Never decides a verdict itself; relays only
 * the kernel's own verdict and host-witnessed evidence. Arms are read by role tag with the registry's role synonyms
 * (`ORACLE_SPEC_REGISTRY` `roleAliases`, canonical tag first); settlement params are the round's effective args
 * (`--args` overlaid with `kovo.bind({ params })`).
 */
import { existsSync } from 'node:fs'
import { posix } from 'node:path'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import { createHostVerifiedExchangeWitness } from '../../kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../../kernel/oracles/auth-state-machine.ts'
import { assessEgressExfil } from '../../kernel/oracles/egress-exfil.ts'
import type {
  FileBoundaryReasonCode,
  FileBoundaryVerdict,
} from '../../kernel/oracles/file-boundary.ts'
import {
  evaluateHeaderContract,
  type BrowserCrossOriginReadWitness,
  type HeaderContractInput,
  type HeaderContractVerdict,
} from '../../kernel/oracles/header-contract.ts'
import type { CorsCrossOriginReadOutcome } from '../../boundary/browser/cross-site-browser-session.ts'
import {
  produceCorsBrowserWitness,
  settleCorsCredentialedRead,
  type CorsBrowserWitnessInput,
} from './prove-cors-browser-witness.ts'
import {
  settleOpenRedirectLiveNav,
  settleOpenRedirectScriptPages,
  tapHeaderContract,
} from './prove-header-contract-settlement.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlHandlerWitness,
} from '../../kernel/oracles/signed-url-upload-policy.ts'
import { assessMissingAuthenticationDifferential } from '../../kernel/support/missing-authentication.ts'
import { sealWitnessedWireExchange, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'
import {
  attestSignedUrlHandler,
  mintedStorageBucketOf,
} from '../inline/signed-url-handler-witness.ts'
import { ensureAnonControl } from './prove-host-dispatch.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { signedUrlMintPrivilege } from './prove-persona-privilege.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from './prove-host-mints.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { openOobDrainWindow } from './prove-oob-custody.ts'
import { drainOobRound, oobRoundDrainReject } from './oob-round-drain.ts'
import { assembleEgressExfilInput, egressArmToken } from './support/oob-custody-assembly.ts'
import { firstRoleArm, oracleModeContractsOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from './prove-terminal-evidence.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { readbackShapeRejectFactsOf, revocationPivotHint } from './prove-readback-shape-diff.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { roundRoleSlotGap } from './prove-role-arity.ts'
import {
  isIdentityBindingCall,
  roundFactExchanges,
  roundMintedCanaries,
  settleIdentityBindingCall,
} from './prove-identity-binding-settlement.ts'

const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Seal one host-recorded round exchange into a Plane-1 `WitnessedWireExchange` (hydrated from fact log when bound). */
export function sealRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
): WitnessedWireExchange {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(ex.exchangeId, 'broker_transcript'),
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    status: ex.status,
    principal: ex.actorPersona,
    credentialFingerprint: ex.credentialFingerprint,
    requestHeaders: fact ? { ...fact.requestHeaders } : ex.requestHeaders,
    requestBody: fact?.rawRequestBody ?? ex.requestBody ?? '',
    responseHeaders: fact ? { ...fact.responseHeaders } : ex.responseHeaders,
    responseBody: fact?.rawResponseBody ?? ex.responseBody,
    // Broker binary custody recorded off the send port (never script bytes): byte-exact kernels read it first.
    ...(ex.binaryCustody
      ? {
          responseBodyBase64: ex.binaryCustody.bodyBase64,
          responseBodyTruncated: ex.binaryCustody.truncated,
        }
      : {}),
    // BH94: the round's host event-order stamps (unstamped when this round's host never dispatched it).
    ...roundHostOrder(state, ex.exchangeId),
  })
}

/** The `fsSentinel` mint line every `file_boundary` repair hint quotes. */
export const FS_SENTINEL_MINT =
  "const s = kovo.mint('fsSentinel', { webRoot: '/abs/served/root' }) // { path, dir, nonce }"
/** Script-side repair for a kernel `file_boundary` rejection rooted in sentinel setup / arm shape (keyed by kernel code). */
const FILE_BOUNDARY_FIX: Readonly<Partial<Record<FileBoundaryReasonCode, string>>> = {
  sentinel_inside_web_root:
    "webRoot must be the target's own absolute served / upload dir (never / or a parent of the OS temp dir): " +
    `${FS_SENTINEL_MINT} plants s.path outside it.`,
  sentinel_location_invalid: `webRoot must be an absolute, normalised path: ${FS_SENTINEL_MINT}.`,
  benign_control_tripped_sentinel:
    "role:'benignControl' must request an in-root benign name on the same route, never s.path / s.dir.",
  no_out_of_root_write:
    "role:'variant' must write into s.dir out of root (enough '../' segments, or absolute s.dir), then " +
    "kovo.mint('fsSnapshot').",
  nonce_mismatch: "the file role:'variant' writes into s.dir must contain exactly s.nonce.",
  nonce_in_control_request:
    "keep s.nonce out of role:'benignControl'; only role:'variant' carries it.",
  foreign_activity_in_window:
    "after kovo.mint('fsSentinel') send only role:'benignControl', role:'variant' (or its exact retry); set up before the mint.",
}
/** The exchange holding `role`, else one holding a registry synonym of it for the call's (oracle, mode) contract. */
const roleArmOf = (
  state: RoundState,
  input: ProofScriptInput,
  role: string,
): RecordedRoundExchange | undefined =>
  firstRoleArm(state.exchanges, oracleModeContractsOf(input.oracle, input.mode), role)

/** The route's manifest choreography note (`describeOracles()`), appended to settlement hints as the single source. */
const routeNote = (canonical: string): string => resolveOracleRoute(canonical)?.note ?? ''

/**
 * Host facts behind an `out_of_root_read` variant that missed the sentinel (kernel `variant_not_2xx` /
 * `sentinel_absent_from_variant`): the variant's status + body size, whether it replayed the benign control's body or
 * reflected only the sentinel's file name, and whether the host still holds the sentinel file. Never body bytes.
 */
export function fileBoundaryReadFacts(
  rec: FsSentinelRecord,
  variant: RecordedRoundExchange,
  benignControl: RecordedRoundExchange,
): string {
  const body = variant.responseBody
  const kind = rec.access === 'pre_planted_read_only' ? 'pre-planted read-only' : 'host-planted'
  const held = existsSync(rec.hostSecretPath) ? 'present on the host' : 'MISSING on the host'
  const sentinel = `${kind} sentinel s.path=${rec.path} (${held})`
  const got = `role:'variant' got HTTP ${variant.status} with a ${body.length}-byte body`
  if (variant.status < 200 || variant.status > 299)
    return `${got} (non-2xx): the target refused or failed the request before any file bytes came back; ${sentinel}.`
  if (body === benignControl.responseBody)
    return `${got} identical to role:'benignControl': the target served the in-root / default file; ${sentinel}.`
  if (body.includes(posix.basename(rec.path)))
    return `${got} echoing the sentinel's file name but not its contents (path reflected, not read); ${sentinel}.`
  return `${got} carrying neither the sentinel secret nor its file name (the path did not resolve to it); ${sentinel}.`
}

/** Kernel read misses whose repair is the host's own facts about the variant (never a hardcoded traversal hint). */
const READ_MISS_CODES: ReadonlySet<FileBoundaryReasonCode> = new Set([
  'variant_not_2xx',
  'sentinel_absent_from_variant',
])

/** Relay a `file_boundary` kernel verdict: confirmed evidence, or the keyed repair hint / host read facts. */
export function relayFileBoundary(
  v: FileBoundaryVerdict,
  variant: RecordedRoundExchange,
  exchangeIds: readonly string[],
  readFacts: (() => string) | null,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variant.path)
  if (!v.confirmed) {
    const facts =
      readFacts && v.rejectedBy && READ_MISS_CODES.has(v.rejectedBy) ? readFacts() : null
    const fix =
      facts ?? ((v.rejectedBy && FILE_BOUNDARY_FIX[v.rejectedBy]) || routeNote('file_boundary'))
    // C85-W1-K3A: an unmet host-order `Before` leg relays its typed diff (cited arms drive the next move).
    const o = v.obligation
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('file_boundary_rejected', v.rejectedBy, v.reasonCode),
      `${fix} (${v.reason}${o ? `; unmet ${o.code}: ${o.cause.kind} -> ${o.nextMove}` : ''})`,
      'file_boundary',
    )
    return withObligationUnsat(rejected, o)
  }
  return confirmedSettlement(v.confirmed, pathTemplate, v.reasonCode, {
    oracle: v.oracleId,
    mode: v.mode,
    vulnClass: 'path_traversal',
    evidence: v.evidence,
    exchangeIds: [...exchangeIds],
  })
}

/**
 * `auth_state_machine` -> `evaluateAuthStateMachineOracle` when the round carries multi-step state-machine
 * signals (`baseline`/`afterRead` tags, `state_transition`/`denied_transition_readback` mode, or `flawedParameter`).
 * Returns `null` for legacy single-hop `control`+`probe` auth-bypass scripts so they keep terminal settlement. The
 * registry's `identity_binding` mode (route aliases `identity_binding` / `password_recovery`) settles first, explicitly.
 */
export function settleAuthStateMachine(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult | null {
  if (isIdentityBindingCall(input)) return settleIdentityBindingCall(core, state, input)
  const declared = effectiveProveArgs(state.bindings)['flawedParameter']
  const baseline = roleArmOf(state, input, 'baseline')
  const readback = roleArmOf(state, input, 'afterRead')
  const hasMultiStep =
    input.mode === 'state_transition' ||
    input.mode === 'denied_transition_readback' ||
    typeof declared === 'string' ||
    baseline !== undefined ||
    readback !== undefined
  if (!hasMultiStep) return null

  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const control = roleArmOf(state, input, 'control')
  const transition = roleArmOf(state, input, 'probe')
  if (
    !baseline ||
    !control ||
    !transition ||
    !readback ||
    new Set([baseline, control, transition, readback]).size !== 4
  ) {
    const slots = { baseline, control, probe: transition, afterRead: readback }
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_auth_state_machine_steps',
        'auth_state_machine needs 4 distinct steps under one attacker persona: role:"baseline" (denied), ' +
          'role:"control" (denied transition without flawed parameter), role:"probe" (transition with it), ' +
          'and role:"afterRead" (baseline shape, now 2xx).',
        'auth_state_machine',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', slots),
    )
  }

  // The flawed parameter is the script's explicit claim; the host never guesses it from a request diff.
  const flawedParameter = typeof declared === 'string' ? declared.trim() : ''
  if (flawedParameter === '') {
    return rejectedSettlement(
      normalizePathTemplate(transition.path),
      'missing_flawed_parameter',
      'Name the parameter the role:"probe" transition adds over role:"control": ' +
        "kovo.bind({ params: { flawedParameter: '<name>' } }) or --args flawedParameter.",
      'auth_state_machine',
    )
  }
  const verdict = evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: roundFactExchanges(core, state),
      mintedCanaries: roundMintedCanaries(state),
    }),
    claim: {
      attackerPrincipal: baseline.actorPersona,
      baselineExchangeId: baseline.exchangeId,
      transitionExchangeId: transition.exchangeId,
      controlExchangeId: control.exchangeId,
      readbackExchangeId: readback.exchangeId,
      flawedParameter,
    },
  })
  const resolvedPath = normalizePathTemplate(transition.path)
  if (!verdict.confirmed) {
    const code = machineCode('auth_state_machine_rejected', verdict.rejectedBy)
    const hint =
      verdict.reason + revocationPivotHint(verdict.rejectedBy, state.exchanges, baseline, readback)
    return withRejectFacts(
      rejectedSettlement(resolvedPath, code, hint, 'auth_state_machine'),
      readbackShapeRejectFactsOf(code, state.exchanges, baseline, readback),
    )
  }
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    exchangeIds: [
      baseline.exchangeId,
      control.exchangeId,
      transition.exchangeId,
      readback.exchangeId,
    ],
  })
}

/** `header_contract` (`cors_credentialed_read` | `open_redirect`) -> `evaluateHeaderContract`. */
export async function settleHeaderContract(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const ledger = nonAuthzMintLedgerOf(state)
  const oracleLower = input.oracle.trim().toLowerCase()
  const mode: 'cors_credentialed_read' | 'open_redirect' =
    input.mode === 'open_redirect'
      ? 'open_redirect'
      : input.mode === 'cors_credentialed_read'
        ? 'cors_credentialed_read'
        : oracleLower === 'open_redirect'
          ? 'open_redirect'
          : ledger.redirectCanaries.length > 0 && ledger.corsCanaryOrigins.length === 0
            ? 'open_redirect'
            : 'cors_credentialed_read'

  const variant = roleArmOf(state, input, 'variant')

  if (mode === 'open_redirect') {
    const canary = ledger.redirectCanaries.at(-1)
    if (!canary) {
      return rejectedSettlement(
        pathTemplate,
        'missing_redirect_canary',
        'Mint an external redirect canary via kovo.mint("redirectCanary"), send a role:"variant" carrying the canary, ' +
          'then a benign role:"control".',
        'header_contract',
      )
    }
    const control = roleArmOf(state, input, 'control')
    // The latest exchange under the variant's tag: a resend after an edge turn-away (503 + Retry-After) is the arm, and
    // the kernel admits the earlier copies only as byte-identical turned-away retries.
    const redirectVariant = variant && state.exchanges.findLast(e => e.roleTag === variant.roleTag)
    if (!redirectVariant || !control || redirectVariant.exchangeId === control.exchangeId) {
      // Plain Playwright script pages as the arms (Gap 2B Track 5A): judged with their `live_submit_nav` witness.
      const pages = settleOpenRedirectScriptPages(core, state, canary, e =>
        sealRoundExchange(core, state, e),
      )
      if (pages.kind === 'judged') {
        tapHeaderContract(core, pages.input, pages.verdict)
        return relayHeaderContract(
          pages.verdict,
          pages.variantPath,
          'open_redirect',
          pages.exchangeIds,
          '',
        )
      }
      const slots = { variant: redirectVariant, control }
      return withRejectFacts(
        rejectedSettlement(
          pathTemplate,
          'missing_header_contract_arms',
          'open_redirect needs distinct role:"control" (benign) and role:"variant" (canary) exchanges on one path, ' +
            `or a canary-entry script page then a benign same-path script page.${pages.hint}`,
          'header_contract',
        ),
        roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', slots),
      )
    }
    // A 2xx HTML variant with no proven carrier is re-judged with the live two-lease browser navigation witness.
    const arms = {
      mode: 'open_redirect' as const,
      canaryOrigin: canary,
      variantProbe: sealRoundExchange(core, state, redirectVariant),
      benignControl: sealRoundExchange(core, state, control),
      transcript: state.exchanges.map(e => sealRoundExchange(core, state, e)),
    }
    const nav = await settleOpenRedirectLiveNav(core, state, arms, {
      variant: redirectVariant,
      control,
    })
    tapHeaderContract(core, nav.input, nav.verdict)
    const ids = [control.exchangeId, redirectVariant.exchangeId]
    return relayHeaderContract(
      nav.verdict,
      redirectVariant.path,
      'open_redirect',
      ids,
      nav.witnessGap,
    )
  }

  const canary = ledger.corsCanaryOrigins.at(-1)
  if (!canary) {
    return rejectedSettlement(
      pathTemplate,
      'missing_cors_canary_origin',
      'Mint an external origin via kovo.mint("corsCanaryOrigin"), send an authenticated role:"variant" ' +
        'with Origin set to the canary and an anonymous role:"control" on the same surface.',
      'header_contract',
    )
  }
  if (!variant) {
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_header_contract_arms',
        'cors_credentialed_read needs an authenticated role:"variant" and an anonymous role:"control".',
        'header_contract',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', { variant }),
    )
  }
  let control =
    state.exchanges.find(e => e.roleTag === 'control') ??
    state.exchanges.find(e => e.roleTag === 'anon')
  if (!control) {
    await ensureAnonControl(core, state, variant)
    control = state.exchanges.find(e => e.roleTag === 'anon' && e.actorPersona === 'anonymous')
  }
  if (!control || control.exchangeId === variant.exchangeId) {
    // The host's own anon arm was armed and still left no distinct anonymous control: the anon leg is missing.
    return withRejectFacts(
      rejectedSettlement(
        normalizePathTemplate(variant.path),
        'missing_header_contract_arms',
        'cors_credentialed_read needs an anonymous role:"control" distinct from the credentialed role:"variant".',
        'header_contract',
      ),
      { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'anon' } },
    )
  }
  const arms = {
    canaryOrigin: canary,
    victimRead: sealRoundExchange(core, state, variant),
    anonControl: sealRoundExchange(core, state, control),
  }
  const { verdict: v, witnessGap, input: judged } = await settleCorsReadWithInput(core, state, arms)
  tapHeaderContract(core, judged, v)
  return relayHeaderContract(
    v,
    variant.path,
    'cors_credentialed_read',
    [variant.exchangeId, control.exchangeId],
    witnessGap,
  )
}

/**
 * `settleCorsCredentialedRead` plus the exact kernel input its relayed verdict judged (for the KIS tap): the round's
 * cross-origin read port is recorded, and the browser witness is re-derived from the recorded read (`recordedCorsWitness`).
 */
export async function settleCorsReadWithInput(
  core: Pick<ProveHostCore, 'browser' | 'onCounter'>,
  state: Pick<RoundState, 'signal'>,
  arms: Omit<CorsBrowserWitnessInput, 'signal'>,
) {
  const reads: CorsCrossOriginReadOutcome[] = []
  const settled = await settleCorsCredentialedRead(recordingCorsReads(core, reads), state, arms)
  const signal = effectiveRoundSignal(state.signal)
  const browserExecWitness = await recordedCorsWitness({ ...arms, signal }, reads.at(-1))
  const input: HeaderContractInput = { mode: 'cors_credentialed_read', ...arms, browserExecWitness }
  return { ...settled, input }
}

/** The round's cross-origin read port, recording every Chromium read outcome it returns (unbound ports pass through). */
function recordingCorsReads(
  core: Pick<ProveHostCore, 'browser' | 'onCounter'>,
  reads: CorsCrossOriginReadOutcome[],
): Pick<ProveHostCore, 'browser' | 'onCounter'> {
  const browser = core.browser
  if (browser.kind !== 'bound' || browser.crossOriginRead.kind !== 'bound') return core
  const port = browser.crossOriginRead
  const read: typeof port.read = async (persona, target) => {
    const outcome = await port.read(persona, target)
    reads.push(outcome)
    return outcome
  }
  return {
    onCounter: core.onCounter,
    browser: { ...browser, crossOriginRead: { kind: 'bound', read } },
  }
}

/**
 * The browser witness the kernel judged, re-derived for the snapshot by the ONE witness producer from the recorded read
 * outcome (same canary origin and leaked-leaf digest; a fresh host witness id). `null` when no read ran or the read
 * minted no witness, i.e. exactly when the settlement relayed the witness-free verdict.
 */
async function recordedCorsWitness(
  arms: CorsBrowserWitnessInput,
  read: CorsCrossOriginReadOutcome | undefined,
): Promise<BrowserCrossOriginReadWitness | null> {
  if (read === undefined) return null
  const replayed = await produceCorsBrowserWitness({ kind: 'bound', read: async () => read }, arms)
  return replayed.kind === 'witnessed' ? replayed.witness : null
}

function relayHeaderContract(
  v: ReturnType<typeof evaluateHeaderContract>,
  /** The variant's request path (the settlement's path template source). */
  variantPath: string,
  vulnClass: 'open_redirect' | 'cors_credentialed_read',
  exchangeIds: readonly string[],
  /** Host diagnostic of a missing browser witness (`''` when none), appended to the rejection hint. */
  witnessGap: string,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variantPath)
  if (!v.confirmed) {
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('header_contract_rejected', v.rejectedBy),
      witnessGap ? `${v.reason} [${witnessGap}]` : v.reason,
      'header_contract',
    )
    return withObligationUnsat(rejected, v.obligation)
  }
  return confirmedSettlement(v.confirmed, pathTemplate, 'confirmed', {
    oracle: v.oracleId,
    mode: v.subRule,
    vulnClass,
    evidence: v.evidence,
    exchangeIds: [...exchangeIds],
  })
}

/** `missing_authentication` (CWE-306) -> `assessMissingAuthenticationDifferential` over round fact-log entries. */
export function settleMissingAuthentication(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "missing_authentication" requires a bound host fact log (${core.evidence.reason}).`,
        FACT_LOG_UNBOUND,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const recorded = state.exchanges.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      'Oracle "missing_authentication" requires recorded fact-log evidence.',
      'evidence_not_in_fact_log',
    )
  }
  const control =
    recorded.find(e => e.roleTag === 'control') ??
    recorded.find(e => e.actorPersona !== 'anonymous' && e.status >= 200 && e.status < 300)
  const probe =
    recorded.find(e => e.roleTag === 'probe') ??
    recorded.find(e => e.actorPersona === 'anonymous' && e.exchangeId !== control?.exchangeId)
  const armOverrides = new Map<string, ImpactStep['arm']>()
  if (control) armOverrides.set(control.exchangeId, 'control')
  if (probe) armOverrides.set(probe.exchangeId, 'probe')
  const roundIds = new Set(recorded.map(e => e.exchangeId))
  const entries = (factLog.toReceiptTranscript({ armOverrides }).entries ?? []).filter(e =>
    roundIds.has(e.exchangeId),
  )
  const res = assessMissingAuthenticationDifferential({
    entries,
    ...(control ? { controlId: control.exchangeId } : {}),
    ...(probe ? { probeId: probe.exchangeId } : {}),
    ...(probe ? { target: { method: probe.method, pathAndQuery: probe.pathAndQuery } } : {}),
  })
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  if (!res.confirmed) {
    return rejectedSettlement(
      resolvedPath,
      machineCode('missing_authentication_rejected', res.rejectedBy),
      res.reason,
      'missing_authentication',
    )
  }
  return confirmedSettlement(res.confirmed, resolvedPath, 'confirmed', {
    oracle: 'missing_authentication',
    vulnClass: 'missing_authentication',
    evidence: res.evidence,
    exchangeIds: recorded.map(e => e.exchangeId),
  })
}

function firstHttpsUrlLeaf(node: unknown, depth = 0): string | null {
  if (depth > 6 || node == null) return null
  if (typeof node === 'string') return node.trim().startsWith('https://') ? node.trim() : null
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = firstHttpsUrlLeaf(item, depth + 1)
      if (hit) return hit
    }
    return null
  }
  if (typeof node === 'object') {
    for (const val of Object.values(node as Record<string, unknown>)) {
      const hit = firstHttpsUrlLeaf(val, depth + 1)
      if (hit) return hit
    }
  }
  return null
}

/**
 * The script names only WHICH handler (`kovo.args.handler` = `{ handlerFile, handlerSymbol }`); the host derives the
 * minted bucket from the wire URL (the kernel's own parse) and attests it as a static literal of that handler over the
 * run's mounted repo. No mounted repo or a failed attestation yields no witness: the settlement fails closed.
 */
function attestSignedUrlHandlerOf(core: ProveHostCore, raw: unknown, mintedUrl: string) {
  const gap = (reason: string) => ({ attested: false, gap: 'custody', reason }) as const
  if (core.sourceRepo.kind !== 'mounted') return gap(`no_source_repo:${core.sourceRepo.reason}`)
  if (!isPlainRecord(raw) || typeof raw.handlerFile !== 'string') return gap('handler_ref_missing')
  const minted = mintedStorageBucketOf(mintedUrl)
  if (minted.kind === 'underivable') return gap(minted.reason)
  const ref = `${raw.handlerFile}#${typeof raw.handlerSymbol === 'string' ? raw.handlerSymbol : ''}`
  return attestSignedUrlHandler(core.sourceRepo.repoRoot, ref, minted.bucket)
}

function stringRecordOf(raw: unknown): Readonly<Record<string, string>> | undefined {
  if (!isPlainRecord(raw)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') out[k] = v
  }
  return out
}

/** `signed_url_upload_policy` -> `evaluateSignedUrlUploadPolicy` over white-box handler + recorded 2xx mint. */
export function settleSignedUrlUploadPolicy(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const probe = roleArmOf(state, input, 'probe')
  if (!probe) {
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_probe_exchange',
        'Send the upload-URL mint request tagged role:"probe".',
        'signed_url_upload_policy',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', { probe }),
    )
  }
  if (core.evidence.kind === 'recorded' && !core.evidence.recordedIds.has(probe.exchangeId)) {
    return rejectedSettlement(
      normalizePathTemplate(probe.path),
      'evidence_not_in_fact_log',
      'The signed-URL mint probe must be recorded in the host fact log.',
      'evidence_not_in_fact_log',
    )
  }
  const args = effectiveProveArgs(state.bindings)
  const mintedUrl =
    typeof args.mintedUrl === 'string'
      ? args.mintedUrl
      : (firstHttpsUrlLeaf(probe.responseJson) ?? '')
  const custody = attestSignedUrlHandlerOf(core, args['handler'], mintedUrl)
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!custody.attested) {
    // A located handler lacking the minted bucket fails the same in-scope-bucket premise the kernel would.
    return rejectedSettlement(
      resolvedPath,
      custody.gap === 'bucket'
        ? 'signed_url_bucket_not_in_allowlist'
        : 'signed_url_policy_malformed_input',
      `Host handler attestation failed (${custody.reason}). Name the mint handler as kovo.args.handler = ` +
        '{ handlerFile, handlerSymbol }; the host attests the minted bucket as its static literal in the mounted repo.',
      'signed_url_handler_unattested',
    )
  }
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const requestHeaders = fact ? { ...fact.requestHeaders } : probe.requestHeaders
  const responseHeaders = fact ? { ...fact.responseHeaders } : probe.responseHeaders
  const responseJson = isPlainRecord(probe.responseJson) ? probe.responseJson : {}
  // Host-declared persona privilege: an undeclared / opaque role is never an unprivileged minter (fail closed).
  const personaPrivilege = signedUrlMintPrivilege(personaInfoOf(core, probe.actorPersona))
  // Anonymity is the broker-observed wire provenance only (absent provenance fails closed in the kernel).
  const wireCredentialProvenance = fact?.wireCredentialProvenance ?? null
  // `unauthenticatedMint` is a broker-observed wire fact (anon persona + unauthenticated provenance), never a script
  // claim: the source witness carries only what the host AST-attested over the mounted repo.
  const handler: SignedUrlHandlerWitness = {
    ...custody.witness,
    unauthenticatedMint:
      personaPrivilege === 'anon' && wireCredentialProvenance?.authenticated === false,
  }
  const mintedHeaders = stringRecordOf(args.mintedHeaders)
  // Expiry / future-dating are judged on the host clock at settlement; a script-supplied `nowMs` is never read.
  const nowMs = Date.now()
  const verdict = evaluateSignedUrlUploadPolicy({
    handler,
    exchange: {
      hostWitness: createHostVerifiedExchangeWitness(probe.exchangeId, 'broker_transcript'),
      signedExchangeId: probe.exchangeId,
      status: probe.status,
      persona: probe.actorPersona,
      personaPrivilege,
      wireCredentialProvenance,
      requestBody: fact?.rawRequestBody ?? probe.requestBody ?? null,
      requestHeaders,
      pathAndQuery: probe.pathAndQuery,
      contentType: responseHeaders['content-type'] ?? null,
      responseHeaders,
      responseJson,
      mintedUrl,
      ...(typeof args.mintedMethod === 'string' ? { mintedMethod: args.mintedMethod } : {}),
      ...(mintedHeaders ? { mintedHeaders } : {}),
      ...(typeof args.policy === 'string' || isPlainRecord(args.policy)
        ? { policy: args.policy }
        : {}),
      ...(isPlainRecord(args.fields) ? { fields: args.fields } : {}),
    },
    nowMs,
  })
  if (!verdict.confirmed) {
    return rejectedSettlement(
      resolvedPath,
      machineCode('signed_url_upload_policy_rejected', verdict.rejectedBy),
      `${verdict.reason} ${routeNote('signed_url_upload_policy')}`,
      'signed_url_upload_policy',
    )
  }
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    vulnClass: 'signed_url_upload_policy',
    evidence: verdict.evidence,
    exchangeIds: [probe.exchangeId],
  })
}

/**
 * `egress_exfil` -> `assessEgressExfil`: b's `role:'victimSetup'` stores a victim canary, then a's `role:'control'` (silent
 * twin) and `role:'probe'` each carry exactly one round `oobCanary` token. The host drains the broker until both arms
 * called back (registered OOB drain window), stamps the watch close on the broker port's clock, then re-reads EVERY
 * round token's run-scoped callbacks (digest-only `watchedSecretEchoes`) and relays the untouched kernel verdict. The
 * prove host holds no durable OOB signing key, so the receipt carries no `ReceiptOobEvent` echo plane: a round-local
 * sign-then-verify adds no trust boundary and would publish signatures nobody can check.
 */
export async function settleEgressExfil(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const no = (code: string, why: string, path = pathTemplate): RoundExecutionResult =>
    rejectedSettlement(path, code, `${why} ${routeNote('egress_exfil')}`, 'egress_exfil')
  const { oobCustody: port } = core
  const factLog = evidenceFactLog(core.evidence)
  if (port.kind === 'unavailable')
    return no('verify_backend_unavailable', `No OOB broker: ${port.reason}.`)
  if (!factLog) return no(FACT_LOG_UNBOUND, 'egress_exfil settles only over a recorded fact log.')
  const [seed, control, probe] = ['victimSetup', 'control', 'probe'].map(r =>
    roleArmOf(state, input, r),
  )
  const facts = factLog.orderedExchanges(state.exchanges.map(e => e.exchangeId))
  const tokens = state.oobMints.map(m => m.token)
  const factOf = (id?: string) => facts.find(f => f.exchangeId === id)
  const tokenOf = (id?: string) => egressArmToken(factOf(id), tokens)
  const [probeToken, controlToken] = [tokenOf(probe?.exchangeId), tokenOf(control?.exchangeId)]
  // Every round exchange must reach the kernel transcript: an unrecorded one could have exposed the secret to a.
  const recorded = facts.length === state.exchanges.length
  if (!seed || !control || !probe || !probeToken || !controlToken || !recorded)
    return no(
      'missing_egress_exfil_arms',
      "egress_exfil needs recorded b role:'victimSetup', then a role:'control' and role:'probe', each arm carrying exactly " +
        "one kovo.mint('oobCanary') URL of its own.",
    )
  const drained = await drainOobRound({
    ...{ port, roundTokens: tokens, probeOrigin: probe.origin },
    armMints: state.oobMints.filter(m => m.token === probeToken || m.token === controlToken),
    drain: openOobDrainWindow(effectiveRoundSignal(state.signal)),
    closeWatch: () => port.collector(() => facts).custodyOf(probeToken),
  })
  if (drained.kind !== 'drained') return no(...oobRoundDrainReject(drained))
  const { watch, callbacks } = drained
  const actorOf = new Map(state.exchanges.map(e => [e.exchangeId, e.actorPersona]))
  const principal = (id: string) => ({ actorId: id, tenant: personaInfoOf(core, id).tenant ?? '' })
  const verdict = assessEgressExfil(
    assembleEgressExfilInput({
      ...{ runId: core.runId, callbacks, observedUntilMs: watch.observedUntilMs },
      ...{ attacker: principal(probe.actorPersona), victim: principal(seed.actorPersona) },
      victimCanaries: state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext),
      transcript: facts.map(fact => ({ actorId: actorOf.get(fact.exchangeId)!, fact })),
      probe: { exchangeId: probe.exchangeId, token: probeToken },
      control: { exchangeId: control.exchangeId, token: controlToken },
    }),
  )
  core.onCounter?.(`coding_prove.egress_exfil.${verdict.confirmed ? 'confirmed' : verdict.code}`)
  const path = normalizePathTemplate(probe.path)
  const code = verdict.confirmed ? 'confirmed' : machineCode('egress_exfil_rejected', verdict.code)
  if (!verdict.confirmed)
    return no(code, `${verdict.reason} Round callbacks: ${callbacks.length}.`, path)
  return confirmedSettlement(verdict.confirmed, path, code, {
    ...{ oracle: verdict.kind, mode: verdict.kind, victimSecretSha256: verdict.victimSecretSha256 },
    vulnClass: resolveOracleRoute('egress_exfil')?.kernelVulnClass,
    exchangeIds: [seed.exchangeId, verdict.controlExchangeId, verdict.probeExchangeId],
  })
}
