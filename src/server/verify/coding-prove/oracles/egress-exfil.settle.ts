/**
 * `egress_exfil` route settlement (`layer: verify`): drains the round's OOB broker callbacks over the registered drain
 * window and relays the untouched kernel `assessEgressExfil` verdict over the recorded fact-log transcript.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { assessEgressExfil } from '../../../kernel/oracles/egress-exfil.ts'
import { drainOobRound, oobRoundDrainReject } from '../oob-round-drain.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import { personaInfoOf, type ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from '../prove-host-ports.ts'
import { openOobDrainWindow } from '../prove-oob-custody.ts'
import { firstRoleArm, oracleModeContractsOf, resolveOracleRoute } from '../prove-oracle-routing.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { assembleOutboundCanaryInput } from '../support/outbound-canary-assembly.ts'
import { egressArmToken } from '../support/oob-custody-assembly.ts'

/**
 * p2 (QA 12c462955): the persona the broker put on one recorded hop's wire (`HostPersonaBinding`, C104a W0-A1), never the
 * script's `actorPersona` label. `null` when the hop carried no persona-vault credential atom or no broker custody.
 */
function egressBoundPersonaOf(
  fact: Pick<HostExchangeFact, 'wireAuthCustody'> | undefined,
): string | null {
  const binding = fact?.wireAuthCustody?.hostPersonaBinding
  return binding?.kind === 'persona' && binding.atomHmacs.length > 0 ? binding.personaHandle : null
}

export const settle: RouteSettle = ({ core, state, input }) => settleEgressExfil(core, state, input)

/**
 * `egress_exfil` -> `assessEgressExfil`: b's `role:'victimSetup'` stores a victim canary, then a's `role:'control'` (silent
 * twin) and `role:'probe'` each carry exactly one round `oobCanary` token. The host drains the broker until both arms
 * called back (registered OOB drain window), stamps the watch close on the broker port's clock, then re-reads EVERY
 * round token's run-scoped callbacks (digest-only `watchedSecretEchoes`) and relays the untouched kernel verdict. The
 * prove host holds no durable OOB signing key, so the receipt carries no `ReceiptOobEvent` echo plane: a round-local
 * sign-then-verify adds no trust boundary and would publish signatures nobody can check.
 */
async function settleEgressExfil(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const no = (code: string, why: string, path = pathTemplate): RoundExecutionResult =>
    rejectedSettlement(
      path,
      code,
      `${why} ${resolveOracleRoute('egress_exfil')?.note ?? ''}`,
      'egress_exfil',
    )
  const { oobCustody: port } = core
  const factLog = evidenceFactLog(core.evidence)
  if (port.kind === 'unavailable')
    return no('verify_backend_unavailable', `No OOB broker: ${port.reason}.`)
  if (!factLog) return no(FACT_LOG_UNBOUND, 'egress_exfil settles only over a recorded fact log.')
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const [seed, control, probe] = ['victimSetup', 'control', 'probe'].map(r =>
    firstRoleArm(state.exchanges, contracts, r),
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
      'egress_exfil needs recorded b kovo.bind({ victimSetup: res }), then kovo.diff control and probe arms, each arm ' +
        "carrying exactly one kovo.mint('oobCanary') URL of its own.",
    )
  // Attacker vs victim comes from the broker-stamped persona binding of each recorded hop, never the actorPersona label:
  // a label the vault did not back (anonymous, caller-minted, jar-only) must not cast either principal.
  const bound = facts.flatMap(fact => {
    const persona = egressBoundPersonaOf(fact)
    return persona === null ? [] : [{ actorId: persona, fact }]
  })
  const unbound = facts.filter(f => egressBoundPersonaOf(f) === null).map(f => f.exchangeId)
  const [attackerId, victimId] = [probe, seed].map(arm =>
    egressBoundPersonaOf(factOf(arm.exchangeId)),
  )
  if (unbound.length > 0 || !attackerId || !victimId)
    return no(
      'egress_exfil_persona_unattested',
      `egress_exfil casts attacker and victim only from broker-stamped persona custody; recorded exchanges without a ` +
        `persona-vault binding: ${unbound.join(', ') || 'none'}. Send every arm as a configured authenticated persona.`,
    )
  const drained = await drainOobRound({
    ...{ port, roundTokens: tokens, probeOrigin: probe.origin },
    armMints: state.oobMints.filter(m => m.token === probeToken || m.token === controlToken),
    drain: openOobDrainWindow(effectiveRoundSignal(state.signal)),
    closeWatch: () => port.collector(() => facts).custodyOf(probeToken),
    settle: { run: () => null, pendingMs: () => null },
  })
  if (drained.kind !== 'drained') return no(...oobRoundDrainReject(drained))
  const { watch, callbacks } = drained
  const principal = (id: string) => ({ actorId: id, tenant: personaInfoOf(core, id).tenant ?? '' })
  const verdict = assessEgressExfil(
    assembleOutboundCanaryInput({
      ...{ runId: core.runId, callbacks, observedUntilMs: watch.observedUntilMs },
      targetScope: port.targetScope,
      ...{ attacker: principal(attackerId), victim: principal(victimId) },
      victimCanaries: state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext),
      transcript: bound,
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
