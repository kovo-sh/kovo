/**
 * Host preparation of `terminal` (`layer: verify`), routed or unrouted: every host leg the round's settlement still needs.
 *   - `temporal_revocation` `same_surface_reuse`: the subject's missing post-revocation effect read goes out first (its
 *     ordered replay re-send with it), then a `kovo.prove`-anchored round's host legs (Hook 2 anonymous control, ordered
 *     replay after every effect read), then a replay of several credentials' ablation (`prove-temporal-ablation.ts`);
 *   - a planted `cryptographic_scope_replay` / `parser_cache_differential` round (`prove-v8-adapter-wiring.ts`): the
 *     probe's anonymous replay, then its standing as an open policy across a proven tenant line, else its disclosure
 *     citation's host binding (which may send one third-tenant control);
 *   - a cross-site browser route: its open pages drain (`prove-cross-site-settlement.ts`);
 *   - live `economic_conservation` race twins: nothing;
 *   - an out-of-band round: the host's OOB custody attestation (with host arms);
 *   - every other round: nothing (its receipt rule settles it).
 */
import { isOk } from '../../../core/fx/result.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { SECRET_READBACK_REPLY } from '../../../boundary/transport/canary-broker-readback-reply.ts'
import type { ReadbackReplyBody } from '../../../boundary/transport/canary-broker-types.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { storedSinkPersonasOf } from '../choreography/stored-sink.ts'
import { armTemporalDiffSynthesis, armTemporalEffect } from '../prove-temporal-diff-synthesis.ts'
import { armTemporalCredentialAblation } from '../prove-temporal-ablation.ts'
import type { ArmPrepare, ProjectorSettlementContext } from '../oracle-module-contract.ts'
import type { TerminalEvidence } from '../projector/builders/terminal.ts'
import { settlesLiveConservation } from '../prove-conservation-producer.ts'
import { drainCrossSiteRound, settlesCrossSite } from '../prove-cross-site-settlement.ts'
import { credentialFingerprintOf, type ProveHostCore } from '../prove-host-core.ts'
import { dispatchExchange } from '../prove-host-dispatch.ts'
import { kernelVulnClassOf } from '../prove-oracle-routing.ts'
import { roundHostOrder } from '../prove-host-order.ts'
import { roundPersonasOf } from '../prove-host-persona-sessions.ts'
import { internalSentinelOf, type ProveOobMint } from '../prove-host-ports.ts'
import { mintRoundOobCanary } from '../oob/carrier-mint.ts'
import { roundOobPortOf } from '../oob/fork-target-scope.ts'
import { replaySilentDrainLive } from '../prove-auto-fork.ts'
import {
  attestOobRoundWithHostArms,
  attestRoundOobCustody,
  isOobReceiptClass,
  NO_OOB_ATTESTATION,
  type OobHostArmPort,
  openOobDrainWindow,
} from '../oob/custody-session.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'
import { bindSensitiveDisclosureSpec } from '../prove-causal-disclosure-producer.ts'
import { armPlannedAnonReplay } from '../choreography/neg-controls.ts'
import { settleUnrefusedSecret } from '../prove-unrefused-foreign-read.ts'
import {
  crossesTenantLine,
  personaBoundedClaimOf,
  V8_DISCLOSURE_CALL,
  v8AdapterRouteOf,
} from '../prove-v8-adapter-wiring.ts'

/** The round's OOB host-arm port: the kernel attestation over the round as it stands, plus host mint / dispatch. */
function oobHostArmPort(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): OobHostArmPort {
  const port = roundOobPortOf(core.oobCustody, state.fork)
  // The round's ONE drain window, opened at round close: the plain attest, the brokered inert control re-attest and
  // every escalation rung settle inside it (never a fresh window per attest).
  const drain = openOobDrainWindow(effectiveRoundSignal(state.signal))
  const scriptMintOf = (mint: ProveOobMint) =>
    [...state.mints.values()].find(m => m.kind === 'oobCanary' && m.plaintext === mint.value)
  // What each carrier the host minted for this round serves, by token.
  const hostReplies = new Map<string, ReadbackReplyBody>()
  const replyOf = (mint: ProveOobMint): ReadbackReplyBody =>
    hostReplies.get(mint.token) ?? scriptMintOf(mint)?.reply ?? SECRET_READBACK_REPLY
  return {
    internalSentinel: () => internalSentinelOf(port),
    addressClass: () =>
      port.kind === 'bound'
        ? port.snapshot([], []).addressClass()
        : { externalIsPrivate: null, internalIsPrivate: null },
    exchanges: () => state.exchanges,
    mints: () => state.oobMints,
    handleOf: mint => scriptMintOf(mint)?.handle ?? null,
    mint: (carrier, inPlaceOf) => {
      // A target that checks the document's shape must be served that shape again. A plain reply attests no secret, so
      // its re-run serves the default secret document.
      const served = inPlaceOf === null ? SECRET_READBACK_REPLY : replyOf(inPlaceOf)
      const reply = served.kind === 'declared_with_secret' ? served : SECRET_READBACK_REPLY
      const m = mintRoundOobCanary(port, carrier, reply)
      if (isOk(m)) {
        state.oobMints.push(m.value)
        hostReplies.set(m.value.token, reply)
      }
      return m
    },
    dispatch: (persona, req) => dispatchExchange(core, state, persona, req),
    attest: rung =>
      attestRoundOobCustody({
        ...{
          port,
          evidence: core.evidence,
          runId: core.runId,
          oracle: input.oracle,
          mode: input.mode,
        },
        ...{ mints: state.oobMints, recordedRefs: state.exchanges.map(e => e.exchangeId) },
        readbackRefs: state.exchanges.filter(e => e.roleTag === 'afterRead').map(e => e.exchangeId),
        ...{ drain, rung },
        causalCore: core,
        hostOrder: id => roundHostOrder(state, id),
        binaryCustody: id => state.exchanges.find(e => e.exchangeId === id)?.binaryCustody ?? null,
        onCounter: core.onCounter,
      }),
    sinkPersonasOf: actor =>
      storedSinkPersonasOf(
        { run: [...core.personaMap.values()], round: roundPersonasOf(core, state) },
        actor,
        p => credentialFingerprintOf(core, p),
      ),
    onCounter: name => core.onCounter?.(name),
  }
}

/** Needs no resolved plan: an unrouted round has none. */
export async function prepareTerminalRound({
  core,
  state,
  input,
}: ProjectorSettlementContext): Promise<TerminalEvidence> {
  const route = v8AdapterRouteOf(input, state.exchanges)
  switch (route.kind) {
    case 'temporal_revocation':
      await armTemporalEffect(core, state, input)
      await armTemporalDiffSynthesis(core, state)
      return {
        kind: 'temporal_same_surface',
        ablation: await armTemporalCredentialAblation(core, state, input),
      }
    case 'persona_bounded': {
      const claim = personaBoundedClaimOf(core, state, route)
      if (claim.kind === 'gap') return { kind: 'v8_persona_bounded', round: claim }
      await armPlannedAnonReplay(core, state, V8_DISCLOSURE_CALL, claim.probe)
      const { adapter, probe, plant, spec } = claim
      if (crossesTenantLine(core, probe.actorPersona, plant.actorPersona)) {
        const path = normalizePathTemplate(probe.path)
        const result = await settleUnrefusedSecret(core, state, spec, path)
        if (result !== null)
          return { kind: 'v8_persona_bounded', round: { kind: 'standing', adapter, result } }
      }
      const bound = await bindSensitiveDisclosureSpec(core, state, spec)
      return { kind: 'v8_persona_bounded', round: { kind: 'bound', claim, bound } }
    }
    case 'no_adapter':
      break
    default:
      return assertNever(route, 'V8AdapterRoute')
  }
  if (settlesCrossSite(input)) {
    return { kind: 'cross_site', drained: await drainCrossSiteRound(state, input) }
  }
  if (settlesLiveConservation(input, state)) return { kind: 'live_conservation' }
  const vulnClass = kernelVulnClassOf(core, input.oracle)
  const attestation =
    vulnClass !== null && isOobReceiptClass(vulnClass)
      ? await attestOobRoundWithHostArms(oobHostArmPort(core, state, input))
      : NO_OOB_ATTESTATION
  if (attestation.kind === 'rejected' || attestation.kind === 'drain_rejected')
    replaySilentDrainLive(core, state)
  return attestation.kind === 'none'
    ? { kind: 'terminal_receipt' }
    : { kind: 'oob_attestation', attestation }
}

export const prepare: ArmPrepare<TerminalEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await prepareTerminalRound(ctx),
})
