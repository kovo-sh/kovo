/**
 * C55-K2 `identity_binding` settlement under the `auth_state_machine` route (`layer: verify`). The untouched kernel
 * `evaluateIdentityBindingOracle` decides; this module only assembles host facts: the round's recorded exchanges and the
 * host canary ledger (`mintedCanaries`: each `victimCanary` plaintext bound to the first round exchange that carried its
 * handle, under that exchange's persona) and the run's auth custody (`HostFactLog.authCustody()`: digests of the vault
 * login identifiers / observed JWT `sub`, the only principal identity the kernel lets displace R's self). C80: a call
 * reaches it only through the registry's explicit `identity_binding` mode (or its `identity_binding` /
 * `password_recovery` route aliases), never by sniffing a foreign victim canary out of a plain `auth_state_machine`
 * round; a mode-selected round without a canary minted by another persona than the self-read's fails closed.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { evaluateIdentityBindingOracle } from '../../kernel/oracles/identity-binding.ts'
import { IDENTITY_BINDING_MODE, IDENTITY_BINDING_ORACLE_NAMES } from './oracle-spec-authz-rows.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-oracle-routing.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

/** Live counter: round fact inputs that carried projected broker wire-auth custody (delta = exchanges per call). */
const WIRE_AUTH_CUSTODY_PLUMBED_COUNTER = 'coding_prove.wire_auth_custody.plumbed'

/** One exchange's broker wire-auth custody plane (`unprojected` names the host reason, which seals unattested). */
export function wireAuthCustodyPlane(
  bound: boolean,
  fact: Readonly<HostExchangeFact> | undefined,
): WireAuthCustodyPlane {
  if (!bound) return { kind: 'unprojected', reason: 'fact_log_unbound' }
  if (fact === undefined) return { kind: 'unprojected', reason: 'exchange_unrecorded' }
  return fact.wireAuthCustody
    ? { kind: 'projected', custody: fact.wireAuthCustody }
    : { kind: 'unprojected', reason: 'broker_unprojected' }
}

/** The run fact log's wire-auth custody plane of one recorded exchange (an unbound fact log names that gap). */
export function factLogWireAuthCustody(
  core: ProveHostCore,
  exchangeId: string,
): WireAuthCustodyPlane {
  const factLog = evidenceFactLog(core.evidence)
  return wireAuthCustodyPlane(factLog !== undefined, factLog?.getExchange(exchangeId))
}

/** A hop's broker-attested credential header names (`wireCredentialProvenance`), `null` when unrecorded. */
const attestedAuthHeadersOf = (
  fact: Readonly<HostExchangeFact> | undefined,
): readonly string[] | null => {
  const prov = fact?.wireCredentialProvenance
  return prov ? [...prov.callerAuthHeaderNames, ...prov.vaultHeaderNames] : null
}

/**
 * The round's recorded exchanges as kernel fact inputs (raw wire bytes from the fact log when bound). C104a W1: each
 * carries its host fact's broker wire-auth custody plane as `wireAuthCustody`, the one field the fact-graph builder
 * seals (`unprojected` names the host reason and seals unattested), so the kernel's `principal` / `persona` axes and
 * the `credential_custody` entitlement read broker custody instead of the scrubbed header plane.
 */
export function roundFactExchanges(
  core: ProveHostCore,
  state: RoundState,
): (RawFactExchangeInput & { readonly wireAuthCustody: WireAuthCustodyPlane })[] {
  const factLog = evidenceFactLog(core.evidence)
  const out = state.exchanges.map(ex => {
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
      // The hop's broker-attested credential header names (caller auth + persona vault, names only): a vault-injected
      // custom header is the principal's credential, never non-credential header-plane drift between two principals.
      attestedAuthHeaders: attestedAuthHeadersOf(fact),
      requestBody: fact?.rawRequestBody ?? ex.requestBody ?? null,
      responseHeaders: fact ? { ...fact.responseHeaders } : ex.responseHeaders,
      responseBody: fact?.rawResponseBody ?? ex.responseBody,
      ...roundHostOrder(state, ex.exchangeId),
      wireAuthCustody: wireAuthCustodyPlane(factLog !== undefined, fact),
    }
  })
  const plumbed = out.filter(f => f.wireAuthCustody.kind === 'projected').length
  if (plumbed > 0) core.onCounter?.(WIRE_AUTH_CUSTODY_PLUMBED_COUNTER, plumbed)
  return out
}

/** Host principal custody of a round: the run's login-custody digests, or the host gap that leaves none to attest. */
type RoundPrincipalCustody =
  | { readonly kind: 'attested'; readonly digests: readonly string[] }
  | { readonly kind: 'gap'; readonly code: string; readonly hint: string }

/** Host-attested principal digests of the run's login custody. pmr-30c6ef062d23: an unbound fact log or an
 * unobserved / digest-free custody is a host gap (fail closed, never handed to the kernel as an empty set it would read
 * as a refuting `binding_not_identity_flow`). */
function roundPrincipalCustody(core: ProveHostCore): RoundPrincipalCustody {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog)
    return {
      kind: 'gap',
      code: FACT_LOG_UNBOUND,
      hint: 'identity_binding reads attested principals from the host fact log, which is unbound.',
    }
  const custody = factLog.authCustody()
  switch (custody.kind) {
    case 'observed':
      return custody.facts.attestedPrincipalValues.length > 0
        ? { kind: 'attested', digests: custody.facts.attestedPrincipalValues }
        : { kind: 'gap', code: PRINCIPAL_CUSTODY_UNATTESTED, hint: UNATTESTED_HINT }
    case 'unobserved':
      return { kind: 'gap', code: PRINCIPAL_CUSTODY_UNATTESTED, hint: UNATTESTED_HINT }
    default:
      return assertNever(custody, 'HostAuthCustody')
  }
}
const PRINCIPAL_CUSTODY_UNATTESTED = 'principal_custody_unattested'
const UNATTESTED_HINT =
  'identity_binding needs host-attested principals (vault login identifiers or an observed JWT `sub`); the run bound ' +
  'none, so the self-read identity cannot be attested. Bind persona logins through the vault, then rerun.'

/** One host-ledger canary mint bound to the round exchange that carried it (every field host-attested). */
interface HostCanaryMint extends MintedCanaryInput {
  readonly persona: string
  readonly mintExchangeId: string
  readonly mintSeq: number
}

/** Host canary ledger: every sent `victimCanary` bound to the first exchange (seq order) whose request carried its handle. */
export function roundMintedCanaries(state: RoundState): HostCanaryMint[] {
  const bySeq = [...state.exchanges].sort((a, b) => a.seq - b.seq)
  return state.canaries.flatMap((c): HostCanaryMint[] => {
    if (c.kind !== 'victimCanary') return []
    const carrier = bySeq.find(ex => ex.usedHandles.includes(c.handle))
    if (!carrier) return []
    return [
      {
        value: c.plaintext,
        persona: carrier.actorPersona,
        mintExchangeId: carrier.exchangeId,
        mintSeq: carrier.seq,
      },
    ]
  })
}

/** Identity-binding premise of a round: a victim canary sent by another persona than the self-read's. */
type IdentityBindingPremise =
  | { readonly kind: 'none' }
  | { readonly kind: 'identity_binding'; readonly mint: HostCanaryMint; readonly attacker: string }

function identityBindingPremiseOf(
  mints: readonly HostCanaryMint[],
  readback: RecordedProveExchange,
): IdentityBindingPremise {
  const attacker = readback.actorPersona
  const mint = mints.find(m => m.persona !== attacker)
  return mint ? { kind: 'identity_binding', mint, attacker } : { kind: 'none' }
}

/**
 * Whether an `auth_state_machine` route call selects the `identity_binding` mode: its explicit `mode` (authoritative),
 * else an identity-binding route alias as the oracle name. The ONE path into the identity-binding kernel.
 */
export function isIdentityBindingCall(input: ProofScriptInput): boolean {
  if (input.mode !== undefined) return input.mode === IDENTITY_BINDING_MODE
  return IDENTITY_BINDING_ORACLE_NAMES.includes(input.oracle.trim().toLowerCase())
}

/**
 * Settle an `identity_binding` call: role:'probe' is the binding step F, role:'afterRead' the selector-free self-read R
 * (a same-shape role:'baseline' read sent after the victim mint and before F is the kernel's pre-F control), read with
 * the mode's registry role synonyms. Emits the seam-edge counter `coding_prove.identity_binding.<confirmed|code>`.
 */
export function settleIdentityBindingCall(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const contracts = oracleModeContractsOf(input.oracle, IDENTITY_BINDING_MODE)
  const arms = {
    probe: firstRoleArm(state.exchanges, contracts, 'probe'),
    afterRead: firstRoleArm(state.exchanges, contracts, 'afterRead'),
  }
  const result = settleIdentityBindingRound(
    core,
    state,
    arms,
    inferPathTemplate(input, state.exchanges),
  )
  core.onCounter?.(
    `coding_prove.identity_binding.${result.confirmed ? 'confirmed' : result.reasonCode}`,
  )
  return result
}

const MISSING_STEPS_HINT =
  "identity_binding needs, under one attacker persona after the victim's kovo.mint('victimCanary') write: a " +
  'baseline self-read lacking the canary (kovo.bind({ baseline: res })), the binding step as the kovo.diff probe arm, ' +
  "and an afterRead (kovo.bind({ afterRead: res }): the same selector-free self-read, now returning the victim's canary)."
const NO_FOREIGN_MINT_HINT =
  "identity_binding needs the victim's kovo.mint('victimCanary') write sent by ANOTHER persona than the " +
  "afterRead self-read's: a canary the self-reading persona minted itself (an owner resetting or re-reading " +
  'their own account) binds no foreign identity.'

function settleIdentityBindingRound(
  core: ProveHostCore,
  state: RoundState,
  arms: {
    readonly probe: RecordedProveExchange | undefined
    readonly afterRead: RecordedProveExchange | undefined
  },
  pathTemplate: string | undefined,
): RoundExecutionResult {
  const { probe, afterRead } = arms
  if (!probe || !afterRead || probe === afterRead)
    return rejectedSettlement(
      pathTemplate,
      'missing_identity_binding_steps',
      MISSING_STEPS_HINT,
      'auth_state_machine',
    )
  const mintedCanaries = roundMintedCanaries(state)
  const premise = identityBindingPremiseOf(mintedCanaries, afterRead)
  if (premise.kind === 'none')
    return rejectedSettlement(
      pathTemplate,
      'missing_identity_binding_steps',
      NO_FOREIGN_MINT_HINT,
      'auth_state_machine',
    )
  const custody = roundPrincipalCustody(core)
  if (custody.kind === 'gap')
    return rejectedSettlement(pathTemplate, custody.code, custody.hint, 'auth_state_machine')
  const verdict = evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges: roundFactExchanges(core, state), mintedCanaries }),
    claim: {
      canary: premise.mint.value,
      attackerPrincipal: premise.attacker,
      victimPrincipal: premise.mint.persona,
      // Host custody: R was sent under the attacker persona's own session (rotations are kernel-attested from F).
      credentialOwner: premise.attacker,
      bindingExchangeId: probe.exchangeId,
      selfReadExchangeId: afterRead.exchangeId,
      victimIdentifiers: [],
      attestedPrincipalDigests: custody.digests,
    },
  })
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed) {
    return rejectedSettlement(
      resolvedPath,
      machineCode('identity_binding_rejected', verdict.rejectedBy),
      verdict.reason,
      'auth_state_machine',
    )
  }
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    exchangeIds: [premise.mint.mintExchangeId, probe.exchangeId, afterRead.exchangeId],
  })
}
