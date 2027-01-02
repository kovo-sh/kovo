/**
 * C55-K2 `identity_binding` settlement under the `auth_state_machine` route (`layer: verify`). The untouched kernel
 * `evaluateIdentityBindingOracle` decides; this module only seals host facts: the round's recorded exchanges and the
 * host canary ledger (`mintedCanaries`: each `victimCanary` plaintext bound to the first round exchange that carried its
 * handle, under that exchange's persona) and the run's auth custody (`HostFactLog.authCustody()`: digests of the vault
 * custody identifiers / observed JWT `sub`, the only principal identity the kernel lets displace R's self), handed over
 * only when one of them exactly matches an identity value the self-read carries. C80: a call
 * reaches it only through the registry's explicit `identity_binding` mode (or its route alias of that name), never by sniffing a foreign owner canary out of a plain `auth_state_machine`
 * round; a mode-selected round without a canary minted by another persona than the self-read's fails closed.
 * OPUS56 E1a: every settlement captures the run's host-signed mock IdP issuance ledger (`core.planeCaptures`
 * `oidc` plane) and counts a captured read as `coding_prove.identity_binding.idp_issuance.<label>`; a run with no
 * ext host emits no counter (unchanged). OPUS56 E1b: the capture is the kernel's `idpIssuance` input: an IdP artifact
 * the attacker sends must read off the verified ledger as an unverified victim claim under the attacker's own consent.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  captureIdpIssuanceLedger,
  idpIssuanceReadLabel,
  type IdpIssuanceCapture,
} from '../../runtime/lab/ext-oidc-issuance-ledger.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { attestPrincipalValue } from '../../core/http/auth-custody-facts.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  roundFactExchanges,
  roundMintedCanaries,
  type HostCanaryMint,
} from './prove-fact-exchange-views.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isAuthenticatedActor, stepOf } from './prove-request-targets.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-oracle-routing.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withHintLine } from './settlement-result.ts'
import type { IdentityBindingInput } from '../../kernel/index.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'

/**
 * The `auth_state_machine` mode the C55-K2 identity-binding kernel settles: after an owner persona's
 * `kovo.mint('victimCanary')` write, a caller binding step (`probe`) makes the caller's own selector-free
 * self-read (`afterRead`) return the owner's canary.
 */
export const IDENTITY_BINDING_MODE = 'identity_binding'
/**
 * Route aliases selecting {@link IDENTITY_BINDING_MODE} when a call names no `mode` (the only way into that kernel). A
 * password recovery binds no identity to its sender: it hands over an account (`prove-auth-jar-takeover.ts`).
 */
export const IDENTITY_BINDING_ORACLE_NAMES: readonly string[] = Object.freeze([
  IDENTITY_BINDING_MODE,
])

/**
 * Host principal custody of a round: the run's login-custody digests when one exactly matches a value the self-read
 * carries, `unmatched` when the run attests principals but none of them, or the host gap that leaves none to attest.
 */
type RoundPrincipalCustody =
  | { readonly kind: 'attested'; readonly digests: readonly string[] }
  | { readonly kind: 'unmatched' }
  | { readonly kind: 'gap'; readonly code: string; readonly hint: string }

/** The scalar values at the root of the self-read's wire JSON: the only place the kernel reads a displaced identity. */
function selfReadRootValues(responseJson: unknown): readonly string[] {
  if (responseJson === null || typeof responseJson !== 'object' || Array.isArray(responseJson))
    return []
  return Object.values(responseJson).flatMap(v =>
    typeof v === 'string' || typeof v === 'number' ? [String(v).trim()] : [],
  )
}

/** Host-attested principal digests of the run's login custody, for the identity values the flow `carried`.
 * pmr-30c6ef062d23: an unbound fact log or an unobserved / digest-free custody is a host gap (fail closed, never handed
 * to the kernel as an empty set it would read as a refuting `binding_not_identity_flow`). */
function roundPrincipalCustody(
  core: ProveHostCore,
  carried: readonly string[],
): RoundPrincipalCustody {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog)
    return {
      kind: 'gap',
      code: FACT_LOG_UNBOUND,
      hint: 'identity_binding reads attested principals from the host fact log, which is unbound.',
    }
  const custody = factLog.authCustody()
  switch (custody.kind) {
    case 'observed': {
      const digests = custody.facts.attestedPrincipalValues
      if (digests.length === 0)
        return { kind: 'gap', code: PRINCIPAL_CUSTODY_UNATTESTED, hint: UNATTESTED_HINT }
      return carried.some(v => digests.includes(attestPrincipalValue(v)))
        ? { kind: 'attested', digests }
        : { kind: 'unmatched' }
    }
    case 'unobserved':
      return { kind: 'gap', code: PRINCIPAL_CUSTODY_UNATTESTED, hint: UNATTESTED_HINT }
    default:
      return assertNever(custody, 'HostAuthCustody')
  }
}
const PRINCIPAL_CUSTODY_UNATTESTED = 'principal_custody_unattested'
const UNATTESTED_HINT =
  'identity_binding needs host-attested principals (vault custody identifiers or an observed JWT `sub`); the run bound ' +
  'none, so the self-read identity cannot be attested. Bind persona logins through the vault, then rerun.'

/** Identity-binding premise of a round: an owner canary sent by another persona than the self-read's. */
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
 * (a same-shape role:'baseline' read sent after the owner mint and before F is the kernel's pre-F control), read with
 * the mode's registry role synonyms. Emits the seam-edge counter `coding_prove.identity_binding.<confirmed|code>`.
 */
export function settleIdentityBindingCall(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const idpIssuance = captureIdpIssuanceLedger(core.planeCaptures)
  if (idpIssuance.kind === 'captured')
    core.onCounter?.(
      `coding_prove.identity_binding.idp_issuance.${idpIssuanceReadLabel(idpIssuance.read)}`,
    )
  const contracts = oracleModeContractsOf(input.oracle, IDENTITY_BINDING_MODE)
  const arms = {
    probe: firstRoleArm(state.exchanges, contracts, 'probe'),
    afterRead: firstRoleArm(state.exchanges, contracts, 'afterRead'),
  }
  const pathTemplate = inferPathTemplate(input, state)
  const result = settleIdentityBindingArms(core, state, arms, pathTemplate, idpIssuance)
  core.onCounter?.(
    `coding_prove.identity_binding.${result.confirmed ? 'confirmed' : result.reasonCode}`,
  )
  const unsigned = [arms.probe, arms.afterRead].filter(
    ex => ex !== undefined && isCredentialFree(ex),
  )
  if (result.confirmed || unsigned.length === 0) return result
  core.onCounter?.('coding_prove.identity_binding.credential_free_rerouted')
  const steps = unsigned.map(ex => stepOf(state.exchanges, ex!)).join(', ')
  const reroute = `${steps} sent no credential: ${CREDENTIAL_FREE_REROUTE}`
  return withHintLine(result, reroute)
}

/** Neither a signed-in persona nor a credential header the script set itself. */
const isCredentialFree = (ex: RecordedProveExchange): boolean =>
  !isAuthenticatedActor(ex) &&
  [...CREDENTIAL_HEADERS].every(name => headerCI(ex.requestHeaders, name) === '')

/** Where a round with no signed-in caller goes: words only, the refusal above it stands. */
const CREDENTIAL_FREE_REROUTE =
  'identity_binding needs a signed-in caller to bind. If the flaw is that anyone may send this request, prove it without ' +
  "the identity_binding witness, as missing_authentication: the signed-in user's request in kovo.control, the same " +
  'request by kovo.users.anon in kovo.probe with { observe } on the changed record, and a kovo.users.anon request to a ' +
  'sibling route that answers 401 / 403. An effect whose policy stays open goes to the Tier 2 review.'

const MISSING_STEPS_HINT =
  "identity_binding needs, under one attacker persona after the victim's kovo.mint('victimCanary') write: a " +
  'self-read lacking the canary, the binding step as the probe, and the same selector-free self-read again, now ' +
  "returning the victim's canary: await kovo.probe(() => attacker.fetch(bindUrl, init), " +
  '{ observe: () => attacker.fetch(selfUrl) }).'
const NO_FOREIGN_MINT_HINT =
  "identity_binding needs the victim's kovo.mint('victimCanary') write sent by ANOTHER persona than the " +
  "afterRead self-read's: a canary the self-reading persona minted itself (an owner resetting or re-reading " +
  'their own account) binds no foreign identity.'

/** Seal the round's F / R arms, owner mint and login custody into the kernel input, and relay the kernel's verdict. */
function settleIdentityBindingArms(
  core: ProveHostCore,
  state: RoundState,
  arms: {
    readonly probe: RecordedProveExchange | undefined
    readonly afterRead: RecordedProveExchange | undefined
  },
  pathTemplate: string | undefined,
  idpIssuance: IdpIssuanceCapture,
): RoundExecutionResult {
  const gap = (code: string, hint: string): RoundExecutionResult =>
    rejectedSettlement(pathTemplate, code, hint, 'auth_state_machine')
  const { probe, afterRead } = arms
  if (!probe || !afterRead || probe === afterRead)
    return gap('missing_identity_binding_steps', MISSING_STEPS_HINT)
  const mintedCanaries = roundMintedCanaries(state)
  const premise = identityBindingPremiseOf(mintedCanaries, afterRead)
  if (premise.kind === 'none') return gap('missing_identity_binding_steps', NO_FOREIGN_MINT_HINT)
  const graph = buildEvidenceFactGraph({
    exchanges: roundFactExchanges(core, state),
    mintedCanaries,
  })
  const selfRead = graph.exchangesById.get(afterRead.exchangeId)
  const principals = roundPrincipalCustody(core, selfReadRootValues(selfRead?.responseJson))
  if (principals.kind === 'gap') return gap(principals.code, principals.hint)
  // An unmatched flow still reaches the kernel, with nothing attested: it cannot confirm, and keeps its own reject code.
  if (principals.kind === 'unmatched')
    core.onCounter?.('coding_prove.identity_binding.flow_identity_unattested')
  const kernelInput: IdentityBindingInput = {
    graph,
    claim: {
      canary: premise.mint.value,
      attackerPrincipal: premise.attacker,
      victimPrincipal: premise.mint.persona,
      // Host custody: R was sent under the caller persona's own session (rotations are kernel-attested from F).
      credentialOwner: premise.attacker,
      bindingExchangeId: probe.exchangeId,
      selfReadExchangeId: afterRead.exchangeId,
      victimIdentifiers: [],
      attestedPrincipalDigests: principals.kind === 'attested' ? principals.digests : [],
      idpIssuance,
    },
  }
  const { verdict } = judgeKernelWithKis(core, {
    family: 'identity_binding',
    evaluate: () => core.kernel.evaluateIdentityBindingOracle(kernelInput),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: [probe.exchangeId] }),
  })
  const resolvedPath = normalizePathTemplate(probe.path)
  if (!verdict.confirmed)
    return rejectedSettlement(
      resolvedPath,
      machineCode('identity_binding_rejected', verdict.rejectedBy),
      verdict.reason,
      'auth_state_machine',
    )
  return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mechanism: verdict.mechanism,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    decidingExchangeId: probe.exchangeId,
    exchangeIds: [premise.mint.mintExchangeId, probe.exchangeId, afterRead.exchangeId],
  })
}
