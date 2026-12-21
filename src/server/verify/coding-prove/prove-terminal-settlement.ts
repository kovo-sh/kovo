/**
 * Terminal / OOB settlement (`layer: verify`; the `terminal` fallback of `oracles/terminal.settle.ts`): a round no richer
 * arm owns settles through the kernel's terminal oracle, after the host's OOB custody attestation (with host arms) and
 * the auth-contract causal ablation replays. The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { SECRET_READBACK_REPLY } from '../../boundary/transport/canary-broker-readback-reply.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { baselineReadbackRejectFactsOf } from './prove-readback-shape-diff.ts'
import { ensureAuthContractCausalArms } from './prove-auth-contract-arms.ts'
import { internalSentinelOf } from './prove-host-ports.ts'
import {
  machineCode,
  rejectedSettlement,
  settleTerminalOracle,
  withObligationUnsat,
} from './prove-terminal-evidence.ts'
import {
  attestRoundOobCustody,
  isOobReceiptClass,
  mintRoundOobCanary,
  NO_OOB_ATTESTATION,
  OOB_MINT_USAGE,
  openOobDrainWindow,
  type ProveOobRoundAttestation,
} from './prove-oob-custody.ts'
import { attestOobRoundWithHostArms, type OobHostArmPort } from './prove-oob-escalation.ts'
import { storedSinkPersonasOf } from './auto-armer/families/stored-sink.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { oobRoundDrainReject } from './oob-round-drain.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import {
  credentialFingerprintOf,
  kernelVulnClassOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'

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
        ? port.collector(() => []).addressClass()
        : { externalIsPrivate: null, internalIsPrivate: null },
    exchanges: () => state.exchanges,
    mints: () => state.oobMints,
    handleOf: mint =>
      [...state.mints.values()].find(m => m.kind === 'oobCanary' && m.plaintext === mint.value)
        ?.handle ?? null,
    mint: carrier => {
      const m = mintRoundOobCanary(port, carrier, SECRET_READBACK_REPLY)
      if (!m)
        throw new ProveSandboxApiMisuseError('no host OOB broker backs this round', OOB_MINT_USAGE)
      state.oobMints.push(m)
      return m
    },
    dispatch: (persona, req) => dispatchExchange(core, state, persona, req),
    attest: () =>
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
        drain,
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

/**
 * A rejected OOB custody attestation as the round's settlement. A kernel causal miss resting on an unmet obligation
 * relays its typed UNSAT diff (and its arm citations) verbatim onto the rejection, so it reaches the structured
 * rejection facts (`witness.kind: 'obligation'`) instead of surviving only as hint prose; a host gate, an unarmed
 * round or a family gate miss carries no obligation diff.
 */
export function oobCustodyRejection(
  pathTemplate: string | undefined,
  oob: Extract<ProveOobRoundAttestation, { readonly kind: 'rejected' }>,
): RoundExecutionResult {
  const reasonCode = machineCode('oob_custody_rejected', oob.reasonCode)
  const rejection = rejectedSettlement(pathTemplate, reasonCode, oob.hint, 'oob_custody')
  const w = oob.witness
  const unsat = w.kind === 'settled' && !w.result.ok ? w.result.unsat : undefined
  return withObligationUnsat(rejection, unsat !== undefined && 'cause' in unsat ? unsat : undefined)
}

export async function settleTerminalFallback(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    kernel: core.kernel,
    evidence: core.evidence,
    runId: core.runId,
    kernelVulnClassOf: (oracle: string) => kernelVulnClassOf(core, oracle),
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = kernelVulnClassOf(core, input.oracle)
  const oob = await (vulnClass !== null && isOobReceiptClass(vulnClass)
    ? attestOobRoundWithHostArms(oobHostArmPort(core, state, input))
    : NO_OOB_ATTESTATION)
  if (oob.kind === 'drain_rejected') {
    const [code, hint] = oobRoundDrainReject(oob.witness)
    const reasonCode = machineCode('oob_custody_rejected', code)
    return rejectedSettlement(pathTemplate, reasonCode, `${hint} ${OOB_MINT_USAGE}`, 'oob_custody')
  }
  if (oob.kind === 'rejected') return oobCustodyRejection(pathTemplate, oob)
  const cited = oob.kind === 'attested' ? oob : null
  // Host bare anonymous ablation + wrong-value replays: the kernel's R4-H-7 ablation and value-gated stages read them.
  await ensureAuthContractCausalArms(core, state, input)
  const settled = settleTerminalOracle(deps, input, state.exchanges, pathTemplate, cited)
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  return withRejectFacts(
    settled,
    baselineReadbackRejectFactsOf(settled.reasonCode, state.exchanges, modes),
  )
}
