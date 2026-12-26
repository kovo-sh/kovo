/**
 * Host preparation of `terminal` (`layer: verify`), routed or unrouted: every host leg the round's settlement still needs.
 *   - `temporal_revocation` `same_surface_reuse`: the subject's missing post-revocation effect read goes out first (its
 *     ordered replay re-send with it), then a `kovo.prove`-anchored round's host legs (Hook 2 anonymous control, ordered
 *     replay after every effect read);
 *   - a cross-site browser route: its open pages drain (`prove-cross-site-settlement.ts`);
 *   - live `economic_conservation` race twins: nothing;
 *   - every other round: the host's OOB custody attestation (with host arms), then the auth-contract causal ablation
 *     replays the kernel's R4-H-7 ablation and value-gated stages read (never after a refused attestation).
 */
import { SECRET_READBACK_REPLY } from '../../../boundary/transport/canary-broker-readback-reply.ts'
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { storedSinkPersonasOf } from '../choreography/stored-sink.ts'
import { armTemporalDiffSynthesis, armTemporalEffect } from '../prove-temporal-diff-synthesis.ts'
import type { ArmPrepare, ProjectorSettlementContext } from '../oracle-module-contract.ts'
import type { TerminalEvidence } from '../projector/builders/terminal.ts'
import { ensureAuthContractCausalArms } from '../prove-auth-contract-arms.ts'
import { settlesLiveConservation } from '../prove-conservation-producer.ts'
import { drainCrossSiteRound, settlesCrossSite } from '../prove-cross-site-settlement.ts'
import {
  credentialFingerprintOf,
  kernelVulnClassOf,
  type ProveHostCore,
} from '../prove-host-core.ts'
import { dispatchExchange } from '../prove-host-dispatch.ts'
import { roundHostOrder } from '../prove-host-order.ts'
import { roundPersonasOf } from '../prove-host-persona-sessions.ts'
import { internalSentinelOf } from '../prove-host-ports.ts'
import { mintRoundOobCanary, OOB_MINT_USAGE } from '../oob/carrier-mint.ts'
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
import { ProveSandboxApiMisuseError } from '../prove-sandbox-api.ts'
import { settlesTemporalSameSurface } from '../prove-temporal-revocation-settlement.ts'

/** The round's OOB host-arm port: the kernel attestation over the round as it stands, plus host mint / dispatch. */
function oobHostArmPort(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): OobHostArmPort {
  const port = core.oobCustody
  // The round's ONE drain window, opened at round close: the plain attest, the brokered inert control re-attest and
  // every escalation rung settle inside it (never a fresh window per attest).
  const drain = openOobDrainWindow(effectiveRoundSignal(state.signal))
  return {
    internalSentinel: () => internalSentinelOf(port),
    addressClass: () =>
      port.kind === 'bound'
        ? port.snapshot([], []).addressClass()
        : { externalIsPrivate: null, internalIsPrivate: null },
    exchanges: () => state.exchanges,
    mints: () => state.oobMints,
    handleOf: mint =>
      [...state.mints.values()].find(m => m.kind === 'oobCanary' && m.plaintext === mint.value)
        ?.handle ?? null,
    mint: carrier => {
      const m = mintRoundOobCanary(port, carrier, SECRET_READBACK_REPLY)
      if (m.kind === 'unbacked')
        throw new ProveSandboxApiMisuseError(
          `no host OOB broker backs this round (${m.reason})`,
          OOB_MINT_USAGE,
        )
      state.oobMints.push(m.mint)
      return m.mint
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
  if (settlesTemporalSameSurface(input)) {
    await armTemporalEffect(core, state, input)
    await armTemporalDiffSynthesis(core, state)
    return { kind: 'temporal_same_surface' }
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
  if (attestation.kind === 'none' || attestation.kind === 'attested')
    await ensureAuthContractCausalArms(core, state, input)
  return { kind: 'oob_attestation', attestation }
}

export const prepare: ArmPrepare<TerminalEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await prepareTerminalRound(ctx),
})
