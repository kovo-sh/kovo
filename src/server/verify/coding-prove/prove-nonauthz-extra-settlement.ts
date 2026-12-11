/**
 * Prove-host extra non-AuthZ settlement (`layer: verify`): routes round-recorded exchanges to five
 * untouched confirmation-kernel evaluators (`file_boundary`, `auth_state_machine`, `header_contract`,
 * `missing_authentication`, `signed_url_upload_policy`). Never decides a verdict itself; relays only
 * the kernel's own verdict and host-witnessed evidence. Arms are read by role tag with the registry's role synonyms
 * (`ORACLE_SPEC_REGISTRY` `roleAliases`, canonical tag first); settlement params are the round's effective args
 * (`--args` overlaid with `kovo.bind({ params })`).
 */
import { existsSync } from 'node:fs'
import { posix } from 'node:path'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { createHostVerifiedExchangeWitness } from '../../kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../../kernel/oracles/auth-state-machine.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryMode,
  type FileBoundaryReasonCode,
} from '../../kernel/oracles/file-boundary.ts'
import { evaluateHeaderContract } from '../../kernel/oracles/header-contract.ts'
import { settleCorsCredentialedRead } from './prove-cors-browser-witness.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlHandlerWitness,
} from '../../kernel/oracles/signed-url-upload-policy.ts'
import { assessMissingAuthenticationDifferential } from '../../kernel/support/missing-authentication.ts'
import { sealWitnessedWireExchange, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'
import { attestSignedUrlHandler } from '../inline/non-authz-dispatch.ts'
import { ensureAnonControl } from './prove-host-dispatch.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { signedUrlMintPrivilege } from './prove-persona-privilege.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from './prove-host-mints.ts'
import {
  evidenceFactLog,
  FACT_LOG_UNBOUND,
  FS_SENTINEL_READ_ONLY,
  FS_SENTINEL_UNAVAILABLE,
} from './prove-host-ports.ts'
import { isFsSentinelWriteMode } from './prove-fs-sentinel-site.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-preflight-linter.ts'

const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Seal one host-recorded round exchange into a Plane-1 `WitnessedWireExchange` (hydrated from fact log when bound). */
export function sealRoundExchange(
  core: ProveHostCore,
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
  })
}

const FS_SENTINEL_MINT =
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

/** `file_boundary` (`out_of_root_read` | `out_of_root_write` | `archive_slip`) -> `evaluateFileBoundaryOracle`. */
export function settleFileBoundary(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode: FileBoundaryMode =
    input.mode === 'out_of_root_write' || input.mode === 'archive_slip'
      ? input.mode
      : 'out_of_root_read'
  // No target-reachable sentinel mount: refused even when the script swallowed the mint's own refusal (fail closed).
  if (core.fsSentinels.kind === 'unavailable') {
    const why = `no target-reachable FS sentinel mount backs this prove host (${core.fsSentinels.reason})`
    return rejectedSettlement(pathTemplate, FS_SENTINEL_UNAVAILABLE, why, 'file_boundary')
  }
  // A read-only lab mount carries only its pre-planted read sentinel: write modes fail closed (never a host temp dir).
  if (core.fsSentinels.kind === 'mounted_lab_read_only' && isFsSentinelWriteMode(mode)) {
    const why = `${mode} needs a host-writable sentinel dir; this run's lab sentinel mount is read-only (out_of_root_read only)`
    return rejectedSettlement(pathTemplate, FS_SENTINEL_READ_ONLY, why, 'file_boundary')
  }
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) {
    return rejectedSettlement(
      pathTemplate,
      'missing_fs_sentinel',
      `Mint the host out-of-root sentinel BEFORE the arms: ${FS_SENTINEL_MINT}; role:'variant' then targets s.path ` +
        "(read: enough '../' segments or absolute) or s.dir (write modes).",
      'file_boundary',
    )
  }
  const benignControl = roleArmOf(state, input, 'benignControl')
  const variant = roleArmOf(state, input, 'variant')

  if (mode === 'out_of_root_read') {
    const baseline = roleArmOf(state, input, 'baseline')
    if (
      !baseline ||
      !benignControl ||
      !variant ||
      new Set([baseline, benignControl, variant]).size !== 3
    ) {
      return rejectedSettlement(
        pathTemplate,
        'missing_file_boundary_arms',
        'out_of_root_read needs distinct role:"baseline", role:"benignControl", and role:"variant" exchanges.',
        'file_boundary',
      )
    }
    const sentinel = attestFileBoundarySentinel({
      kind: 'read_secret',
      value: rec.secret,
      runId: core.runId,
      origin: variant.origin,
      path: rec.path,
      webRoot: rec.webRoot,
      mintedSeq: rec.mintedSeq,
    })
    const v = evaluateFileBoundaryOracle({
      mode: 'out_of_root_read',
      sentinel,
      baseline: sealRoundExchange(core, baseline),
      benignControl: sealRoundExchange(core, benignControl),
      variant: sealRoundExchange(core, variant),
    })
    return relayFileBoundary(
      v,
      variant,
      [baseline.exchangeId, benignControl.exchangeId, variant.exchangeId],
      () => fileBoundaryReadFacts(rec, variant, benignControl),
    )
  }

  if (!benignControl || !variant || benignControl.exchangeId === variant.exchangeId) {
    return rejectedSettlement(
      pathTemplate,
      'missing_file_boundary_arms',
      `${mode} needs distinct role:"benignControl" and role:"variant" exchanges.`,
      'file_boundary',
    )
  }
  const snapBefore = rec.snapshots.filter(s => s.seq < benignControl.seq).at(-1)
  const snapAfterCtl = rec.snapshots.find(s => s.seq > benignControl.seq && s.seq < variant.seq)
  const snapAfterProbe = rec.snapshots.find(s => s.seq > variant.seq)
  if (!snapBefore || !snapAfterCtl || !snapAfterProbe) {
    return rejectedSettlement(
      normalizePathTemplate(variant.path),
      'missing_fs_snapshots',
      'Call kovo.mint("fsSnapshot") before role:"benignControl", between benignControl and variant, and after variant.',
      'file_boundary',
    )
  }
  const attestSnap = (s: (typeof rec.snapshots)[number]) =>
    attestFileBoundaryDirSnapshot({
      runId: core.runId,
      dir: rec.dir,
      seq: s.seq,
      entries: s.entries,
    })
  const sentinel = attestFileBoundarySentinel({
    kind: 'write_nonce',
    value: rec.nonce,
    runId: core.runId,
    origin: variant.origin,
    path: rec.dir,
    webRoot: rec.webRoot,
    mintedSeq: rec.mintedSeq,
  })
  const v = evaluateFileBoundaryOracle({
    mode,
    sentinel,
    snapshotBefore: attestSnap(snapBefore),
    benignControl: sealRoundExchange(core, benignControl),
    snapshotAfterControl: attestSnap(snapAfterCtl),
    variant: sealRoundExchange(core, variant),
    snapshotAfterProbe: attestSnap(snapAfterProbe),
  })
  return relayFileBoundary(v, variant, [benignControl.exchangeId, variant.exchangeId], null)
}

/**
 * Host facts behind an `out_of_root_read` variant that missed the sentinel (kernel `variant_not_2xx` /
 * `sentinel_absent_from_variant`): the variant's status + body size, whether it replayed the benign control's body or
 * reflected only the sentinel's file name, and whether the host still holds the sentinel file. Never body bytes.
 */
function fileBoundaryReadFacts(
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

function relayFileBoundary(
  v: ReturnType<typeof evaluateFileBoundaryOracle>,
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
    return rejectedSettlement(
      pathTemplate,
      machineCode('file_boundary_rejected', v.rejectedBy, v.reasonCode),
      `${fix} (${v.reason})`,
      'file_boundary',
    )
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
 * Returns `null` for legacy single-hop `control`+`probe` auth-bypass scripts so they keep terminal settlement.
 */
export function settleAuthStateMachine(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult | null {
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
    return rejectedSettlement(
      pathTemplate,
      'missing_auth_state_machine_steps',
      'auth_state_machine needs 4 distinct steps under one attacker persona: role:"baseline" (denied), ' +
        'role:"control" (denied transition without flawed parameter), role:"probe" (transition with it), ' +
        'and role:"afterRead" (baseline shape, now 2xx).',
      'auth_state_machine',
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
  const factLog = evidenceFactLog(core.evidence)
  const rawExchanges: RawFactExchangeInput[] = state.exchanges.map(ex => {
    const fact = factLog?.getExchange(ex.exchangeId)
    return {
      exchangeId: ex.exchangeId,
      seq: ex.seq,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.actorPersona,
      status: ex.status,
      requestHeaders: fact ? { ...fact.requestHeaders } : ex.requestHeaders,
      requestBody: fact?.rawRequestBody ?? ex.requestBody ?? null,
      responseHeaders: fact ? { ...fact.responseHeaders } : ex.responseHeaders,
      responseBody: fact?.rawResponseBody ?? ex.responseBody,
    }
  })
  const verdict = evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges: rawExchanges }),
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
    return rejectedSettlement(
      resolvedPath,
      machineCode('auth_state_machine_rejected', verdict.rejectedBy),
      verdict.reason + revocationPivotHint(verdict.rejectedBy, state.exchanges, baseline, readback),
      'auth_state_machine',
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

/**
 * Hint only (verdict unchanged): a 2xx baseline, a 2xx state-changing arm, then a 2xx readback is the shape of a
 * credential that kept working after a revocation, which `temporal_revocation` `same_surface_reuse` settles.
 */
function revocationPivotHint(
  rejectedBy: string | null,
  exchanges: readonly RecordedRoundExchange[],
  baseline: RecordedRoundExchange,
  readback: RecordedRoundExchange,
): string {
  if (rejectedBy !== 'baseline_already_authorized') return ''
  if (!isHttp2xx(baseline.status) || !isHttp2xx(readback.status)) return ''
  const mutated = exchanges.some(
    e =>
      e.seq > baseline.seq &&
      e.seq < readback.seq &&
      isStateChangingMethod(e.method) &&
      isHttp2xx(e.status),
  )
  return mutated
    ? " Pivot: a credential still read 2xx after a 2xx state-changing step (e.g. logout) is oracle: 'temporal_revocation'," +
        " mode: 'same_surface_reuse'."
    : ''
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
      return rejectedSettlement(
        pathTemplate,
        'missing_header_contract_arms',
        'open_redirect needs distinct role:"control" (benign) and role:"variant" (canary) exchanges on one path.',
        'header_contract',
      )
    }
    const v = evaluateHeaderContract({
      mode: 'open_redirect',
      canaryOrigin: canary,
      variantProbe: sealRoundExchange(core, redirectVariant),
      benignControl: sealRoundExchange(core, control),
      transcript: state.exchanges.map(e => sealRoundExchange(core, e)),
    })
    return relayHeaderContract(
      v,
      redirectVariant,
      'open_redirect',
      [control.exchangeId, redirectVariant.exchangeId],
      '',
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
    return rejectedSettlement(
      pathTemplate,
      'missing_header_contract_arms',
      'cors_credentialed_read needs an authenticated role:"variant" and an anonymous role:"control".',
      'header_contract',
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
    return rejectedSettlement(
      normalizePathTemplate(variant.path),
      'missing_header_contract_arms',
      'cors_credentialed_read needs an anonymous role:"control" distinct from the credentialed role:"variant".',
      'header_contract',
    )
  }
  const { verdict: v, witnessGap } = await settleCorsCredentialedRead(core, state, {
    canaryOrigin: canary,
    victimRead: sealRoundExchange(core, variant),
    anonControl: sealRoundExchange(core, control),
  })
  return relayHeaderContract(
    v,
    variant,
    'cors_credentialed_read',
    [variant.exchangeId, control.exchangeId],
    witnessGap,
  )
}

function relayHeaderContract(
  v: ReturnType<typeof evaluateHeaderContract>,
  variant: RecordedRoundExchange,
  vulnClass: 'open_redirect' | 'cors_credentialed_read',
  exchangeIds: readonly string[],
  /** Host diagnostic of a missing CORS browser witness (`''` when none), appended to the rejection hint. */
  witnessGap: string,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variant.path)
  if (!v.confirmed) {
    return rejectedSettlement(
      pathTemplate,
      machineCode('header_contract_rejected', v.rejectedBy),
      witnessGap ? `${v.reason} [${witnessGap}]` : v.reason,
      'header_contract',
    )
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
 * The script names only WHICH handler (`kovo.args.handler` = `{ handlerFile, handlerSymbol }`); the witness itself
 * (symbol presence, literal buckets, size-bound premise) is host-attested over the run's mounted repo. No mounted repo
 * or a failed attestation yields no witness, so the settlement fails closed before the kernel runs.
 */
type SignedUrlHandlerCustody =
  | { readonly kind: 'attested'; readonly witness: SignedUrlHandlerWitness }
  | { readonly kind: 'unattested'; readonly reason: string }

function attestSignedUrlHandlerOf(core: ProveHostCore, raw: unknown): SignedUrlHandlerCustody {
  if (core.sourceRepo.kind !== 'mounted') {
    return { kind: 'unattested', reason: `no_source_repo:${core.sourceRepo.reason}` }
  }
  if (!isPlainRecord(raw) || typeof raw.handlerFile !== 'string') {
    return { kind: 'unattested', reason: 'handler_ref_missing' }
  }
  const symbol = typeof raw.handlerSymbol === 'string' ? raw.handlerSymbol : ''
  const att = attestSignedUrlHandler(core.sourceRepo.repoRoot, `${raw.handlerFile}#${symbol}`)
  return att.attested
    ? { kind: 'attested', witness: att.witness }
    : { kind: 'unattested', reason: att.reason }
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
    return rejectedSettlement(
      pathTemplate,
      'missing_probe_exchange',
      'Send the upload-URL mint request tagged role:"probe".',
      'signed_url_upload_policy',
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
  const custody = attestSignedUrlHandlerOf(core, args['handler'])
  const resolvedPath = normalizePathTemplate(probe.path)
  if (custody.kind === 'unattested') {
    return rejectedSettlement(
      resolvedPath,
      'signed_url_policy_malformed_input',
      `Host handler attestation failed (${custody.reason}). Name the mint handler as kovo.args.handler = ` +
        '{ handlerFile, handlerSymbol } (repo-relative file + symbol); the host AST-attests it over the mounted repo.',
      'signed_url_handler_unattested',
    )
  }
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const requestHeaders = fact ? { ...fact.requestHeaders } : probe.requestHeaders
  const responseHeaders = fact ? { ...fact.responseHeaders } : probe.responseHeaders
  const responseJson = isPlainRecord(probe.responseJson) ? probe.responseJson : {}
  const mintedUrl =
    typeof args.mintedUrl === 'string'
      ? args.mintedUrl
      : (firstHttpsUrlLeaf(probe.responseJson) ?? '')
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
