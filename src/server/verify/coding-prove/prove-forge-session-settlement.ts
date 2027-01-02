/**
 * Chain settlement of `kovo.forgeSession` hops (`layer: verify`): the host custody and control checks a forged terminal
 * passes before the composite kernel reads the chain.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { attestWireCustody } from '../../boundary/transport/broker-wire-custody.ts'
import type { CausalEdgeBinding } from '../../core/receipts/receipt-schemas.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { canaryAbsent } from '../../kernel/causal/neg-control.ts'
import { isHttpDeniedOrNotFound } from '../../kernel/fact-graph/predicates.ts'
import { isHighEntropyTenancyCanary } from '../../kernel/support/value-provenance.ts'
import { canonicalPersonaId, toAuthenticatedPersona } from './persona-aliases.ts'
import { settleJwtOauthBypassCausal, type JwtCausalArms } from './prove-causal-jwt-producer.ts'
import type { WireChain } from './prove-chain-types.ts'
import type { ForgedSessionHopRecord } from './prove-forge-session-ledger.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')

/** Host refusal codes emitted before composite kernel evaluation when a forged session hop fails custody/controls. */
export type ForgedChainRefusalCode =
  | 'chain_forged_credential_co_riding'
  | 'chain_forged_wrong_key_accepted'
  | 'chain_forged_actor_already_authorized'
  | 'chain_forged_guest_canary_unproven'

/** Look up the host-custodied forged-session record of `terminalId`, if any. */
function forgedSessionRecordOf(
  state: RoundState,
  terminalId: string,
): ForgedSessionHopRecord | null {
  return state.forgedSessions.byTerminalId.get(terminalId) ?? null
}

/**
 * Replace any producer hop referenced by a forged terminal hop in `hops` with its host-replayed record-time
 * `capability_readback` exchange so `chainCryptoEdgesOf` binds the signed `emittedCapabilities` without modifying
 * `ScopeEdits`.
 */
export function resolveForgedChainHops(
  state: RoundState,
  hops: WireChain['hops'],
  byId: ReadonlyMap<string, RecordedProveExchange>,
): WireChain['hops'] {
  const replacements = new Map<string, RecordedProveExchange>()
  for (const hop of hops) {
    const rec = forgedSessionRecordOf(state, hop.exchangeId)
    if (rec === null) continue
    const readback = byId.get(rec.readbackId)
    if (readback !== undefined) replacements.set(rec.producerId, readback)
  }
  if (replacements.size === 0) return hops
  const replaced = (h: RecordedProveExchange) => replacements.get(h.exchangeId) ?? h
  const [first, ...rest] = hops
  return [replaced(first), ...rest.map(replaced)]
}

/**
 * Narrowed G5 exemption for `selfGrantedTerminal`: returns `true` ONLY when `terminalId` is a host-forged session hop
 * whose `derived_crypto_binding` edge derives from the attested out-of-root `capability_readback` `sourceId` and whose
 * forged principal differs from the producer actor.
 */
export function isAttestedOutOfRootCrossPrincipalForgery(
  state: RoundState,
  sourceId: string,
  terminalId: string,
  edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }>,
): boolean {
  const rec = forgedSessionRecordOf(state, terminalId)
  return (
    rec !== null &&
    rec.outOfRootProven &&
    rec.forgedPrincipalDiffersFromActor &&
    rec.readbackId === sourceId &&
    rec.capabilityId === edge.sourceCapabilityId &&
    (edge.derivedCapabilityId === undefined || edge.derivedCapabilityId === rec.derivedCapabilityId)
  )
}

/** Collect all served JWS digests across the run fact log for D3 `settleJwtOauthBypassCausal`. */
function runServedJwsDigestsOf(runLog: HostFactLog): readonly string[] {
  const served = new Set<string>()
  for (const fact of runLog.orderedExchanges()) {
    const wire = attestWireCustody(undefined, 'default', {
      outboundHeaders: fact.requestHeaders ?? {},
      attestedHeaderNames: fact.wireCredentialProvenance?.headerNames ?? [],
      rawResponseHeaders: fact.responseHeaders as IncomingHttpHeaders,
      rawBody: fact.rawResponseBody ?? '',
    })
    for (const d of wire.servedJwsDigests) served.add(d)
  }
  return [...served].sort()
}

/** Registered high-entropy canaries owned by `baseline`'s persona (round mints + grant seeds). */
function baselineOwnerCanariesOf(
  core: ProveHostCore,
  state: RoundState,
  baseline: RecordedProveExchange,
): readonly string[] {
  const owner = baseline.actorPersona
  const minted = state.canaries.filter(c => c.ownerPersona === owner).map(c => c.plaintext)
  return [...minted, ...(core.personaMap.get(owner)?.seedMarkers ?? [])]
}

/**
 * Reuse D3's untouched `settleJwtOauthBypassCausal` (`baseline_canary_leaf_read`) as the single served-but-withheld
 * guest-control verifier when `anonCtrl` or `actorCtrl` returned a `2xx` view instead of a hard `401`/`403`.
 */
function verifyForgedGuestCanaryWithD3(
  core: ProveHostCore,
  state: RoundState,
  runLog: HostFactLog,
  rec: ForgedSessionHopRecord,
  probe: RecordedProveExchange,
  anonCtrl: RecordedProveExchange,
  wrongKeyCtrl: RecordedProveExchange,
  actorCtrl: RecordedProveExchange | null,
):
  | { readonly ok: true; readonly canaries: readonly string[] }
  | { readonly ok: false; readonly detail: string } {
  const probeFact = runLog.getExchange(probe.exchangeId)
  const wrongKeyFact = runLog.getExchange(wrongKeyCtrl.exchangeId)
  if (probeFact === undefined || wrongKeyFact === undefined)
    return { ok: false, detail: 'forged arms missing from host fact log' }

  const actorCanon = canonicalPersonaId(rec.actorPersona)
  const candidates = state.exchanges.filter(
    ex =>
      ex.seq < anonCtrl.seq &&
      ex.status === 200 &&
      ex.origin === probe.origin &&
      ex.method === probe.method &&
      ex.pathAndQuery === probe.pathAndQuery &&
      personaInfoOf(core, ex.actorPersona).authenticated &&
      canonicalPersonaId(ex.actorPersona) !== actorCanon,
  )
  const servedJwsDigests = runServedJwsDigestsOf(runLog)
  const probeJwsSha256 = sha256Hex(rec.jws)
  const probeArm: RecordedProveExchange = {
    ...probe,
    requestHeaders: { ...(probeFact.requestHeaders ?? {}) },
  }
  const invalidArm: RecordedProveExchange = {
    ...wrongKeyCtrl,
    requestHeaders: { ...(wrongKeyFact.requestHeaders ?? {}) },
  }

  for (const baseline of [...candidates].reverse()) {
    const ownerCanaries = baselineOwnerCanariesOf(core, state, baseline)
    const matchedCanaries = ownerCanaries.filter(
      c =>
        isHighEntropyTenancyCanary(c) &&
        baseline.responseBody.includes(c) &&
        probe.responseBody.includes(c),
    )
    if (matchedCanaries.length === 0) continue
    const arms: JwtCausalArms = {
      baseline,
      invalidControl: invalidArm,
      unauthControl: anonCtrl,
      probe: probeArm,
    }
    const settled = settleJwtOauthBypassCausal(core, state, arms, {
      probeJwsSha256,
      probeJwsHeader: null,
      servedJwsDigests,
      ownerCanaries,
    })
    if (settled.kind !== 'settled' || !settled.result.confirmed) continue
    // If actor's own session returned 2xx, it must also withhold the verified principal_b canary.
    if (
      actorCtrl !== null &&
      !isHttpDeniedOrNotFound(actorCtrl.status) &&
      !matchedCanaries.some(c => canaryAbsent([actorCtrl.responseBody], c))
    )
      continue
    return { ok: true, canaries: matchedCanaries }
  }
  return {
    ok: false,
    detail:
      'forged probe did not pass D3 baseline_canary_leaf_read (missing principal_b canary or leaked to guest/actor)',
  }
}

/**
 * Validate every forged-session terminal hop in `hops` before composite kernel evaluation and return its denied
 * control exchange ids for `preChainControlExchangeIds` + `ScopeEdits.controlArms`.
 */
export function validateForgedChainHops(
  core: ProveHostCore,
  state: RoundState,
  runLog: HostFactLog,
  hops: readonly RecordedProveExchange[],
  byId: ReadonlyMap<string, RecordedProveExchange>,
):
  | { readonly kind: 'ok'; readonly controlIds: readonly string[] }
  | { readonly kind: 'refused'; readonly code: ForgedChainRefusalCode; readonly detail: string } {
  const controlIds: string[] = []
  for (const hop of hops) {
    const rec = forgedSessionRecordOf(state, hop.exchangeId)
    if (rec === null) continue
    if (!rec.soleCredentialAtomVerified) {
      return {
        kind: 'refused',
        code: 'chain_forged_credential_co_riding',
        detail: `forged hop ${hop.exchangeId} failed sole-credential-atom custody verification`,
      }
    }
    const anonCtrl = byId.get(rec.anonCtrlId)
    const wrongKeyCtrl = byId.get(rec.wrongKeyCtrlId)
    const actorCtrl = rec.actorCtrlId === null ? null : byId.get(rec.actorCtrlId)
    // Only an anonymous actor has no session of its own to check: `anonCtrl` is its control.
    const isActorCtrlMissing =
      actorCtrl === null && toAuthenticatedPersona(rec.actorPersona) !== null
    if (
      anonCtrl === undefined ||
      wrongKeyCtrl === undefined ||
      actorCtrl === undefined ||
      isActorCtrlMissing
    ) {
      return {
        kind: 'refused',
        code: 'chain_forged_wrong_key_accepted',
        detail: `forged hop ${hop.exchangeId} is missing its recorded negative controls`,
      }
    }
    // A well-formed wrong-key JWS control must be denied (never 2xx).
    if (!isHttpDeniedOrNotFound(wrongKeyCtrl.status)) {
      return {
        kind: 'refused',
        code: 'chain_forged_wrong_key_accepted',
        detail: `wrong-key JWS control ${wrongKeyCtrl.exchangeId} answered HTTP ${wrongKeyCtrl.status} instead of denying`,
      }
    }
    const anonDenied = isHttpDeniedOrNotFound(anonCtrl.status)
    const actorDenied = actorCtrl === null || isHttpDeniedOrNotFound(actorCtrl.status)
    if (!anonDenied || !actorDenied) {
      const d3 = verifyForgedGuestCanaryWithD3(
        core,
        state,
        runLog,
        rec,
        hop,
        anonCtrl,
        wrongKeyCtrl,
        actorCtrl,
      )
      if (!d3.ok) {
        return {
          kind: 'refused',
          code: !anonDenied
            ? 'chain_forged_guest_canary_unproven'
            : 'chain_forged_actor_already_authorized',
          detail: d3.detail,
        }
      }
    }
    if (anonDenied) controlIds.push(anonCtrl.exchangeId)
    controlIds.push(wrongKeyCtrl.exchangeId)
    if (actorCtrl !== null && actorDenied) controlIds.push(actorCtrl.exchangeId)
  }
  return { kind: 'ok', controlIds }
}
