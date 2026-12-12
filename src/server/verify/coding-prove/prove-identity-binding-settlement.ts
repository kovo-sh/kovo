/**
 * C55-K2 `identity_binding` settlement under the `auth_state_machine` route (`layer: verify`). The untouched kernel
 * `evaluateIdentityBindingOracle` decides; this module only assembles host facts: the round's recorded exchanges and the
 * host canary ledger (`mintedCanaries`: each `victimCanary` plaintext bound to the first round exchange that carried its
 * handle, under that exchange's persona) and the run's auth custody (`HostFactLog.authCustody()`: digests of the vault
 * login identifiers / observed JWT `sub`, the only principal identity the kernel lets displace R's self). A round whose
 * victim canary was sent by another persona than the self-read's is an identity-binding round (attacker-owned C, binding
 * step F, selector-free self-read R returning the victim's c).
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { evaluateIdentityBindingOracle } from '../../kernel/oracles/identity-binding.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

/** The round's recorded exchanges as kernel fact inputs (raw wire bytes from the fact log when bound). */
export function roundFactExchanges(core: ProveHostCore, state: RoundState): RawFactExchangeInput[] {
  const factLog = evidenceFactLog(core.evidence)
  return state.exchanges.map(ex => {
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
      ...roundHostOrder(state, ex.exchangeId),
    }
  })
}

/** Host-attested principal digests of the run's login custody (`[]` when none was bound: the kernel fails closed). */
function roundAttestedPrincipals(core: ProveHostCore): readonly string[] {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return []
  const custody = factLog.authCustody()
  switch (custody.kind) {
    case 'observed':
      return custody.facts.attestedPrincipalValues
    case 'unobserved':
      return []
    default:
      return assertNever(custody, 'HostAuthCustody')
  }
}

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
  readback: RecordedProveExchange | undefined,
): IdentityBindingPremise {
  const attacker = readback?.actorPersona
  const mint = attacker === undefined ? undefined : mints.find(m => m.persona !== attacker)
  return mint && attacker !== undefined
    ? { kind: 'identity_binding', mint, attacker }
    : { kind: 'none' }
}

/**
 * Settle an identity-binding round: role:'probe' is the binding step F, role:'afterRead' the selector-free self-read R
 * (a same-shape role:'baseline' read sent after the victim mint and before F is the kernel's pre-F control). Returns
 * `null` when the round has no foreign victim canary (a plain `auth_state_machine` round).
 */
export function settleIdentityBindingRound(
  core: ProveHostCore,
  state: RoundState,
  arms: {
    readonly probe: RecordedProveExchange | undefined
    readonly afterRead: RecordedProveExchange | undefined
  },
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  const mintedCanaries = roundMintedCanaries(state)
  const premise = identityBindingPremiseOf(mintedCanaries, arms.afterRead)
  if (premise.kind === 'none') return null
  const { probe, afterRead } = arms
  if (!probe || !afterRead || probe === afterRead) {
    return rejectedSettlement(
      pathTemplate,
      'missing_identity_binding_steps',
      "identity_binding needs, under one attacker persona after the victim's kovo.mint('victimCanary') write: a " +
        "role:'baseline' self-read lacking the canary, role:'probe' (the binding step) and role:'afterRead' " +
        "(the same selector-free self-read, now returning the victim's canary).",
      'auth_state_machine',
    )
  }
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
      attestedPrincipalDigests: roundAttestedPrincipals(core),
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
