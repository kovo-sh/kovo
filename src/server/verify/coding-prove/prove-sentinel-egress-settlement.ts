/**
 * `egress_exfil` `fs_sentinel_egress` settlement (`layer: verify`; Audit 12 unlock 2): the round's freshly planted
 * `kovo.mint('fsSentinel')` secret is watched by the OOB broker (`watchRunSecret`), so a broker callback on the probe's
 * own `oobCanary` token whose pre-redaction echo digest joins it is the target reading an out-of-root file nobody sent
 * and sending it out (blind file read, XML external entity, `file://` fetch, command output exfiltration). The host
 * drains both arms' callbacks over the registered drain window (`drainEgressArms`, shared with the cross-principal
 * mode) and relays the untouched kernel `assessSentinelEgress` verdict over the whole recorded transcript.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assessSentinelEgress } from '../../kernel/oracles/egress-exfil.ts'
import { drainOobRound, oobRoundDrainReject } from './oob-round-drain.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND, type ProveOobCustodyPort } from './prove-host-ports.ts'
import { openOobDrainWindow } from './prove-oob-custody.ts'
import { firstRoleArm, oracleModeContractsOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { egressHitsOf, egressTranscriptOf } from './support/outbound-canary-assembly.ts'
import { egressArmToken } from './support/oob-custody-assembly.ts'

/** The `egress_exfil` mode whose watched secret is the round's host-planted fs sentinel. */
export const FS_SENTINEL_EGRESS_MODE = 'fs_sentinel_egress'

/**
 * Drains the broker until both arms called back (registered OOB drain window), stamps the watch close on the broker
 * port's clock, then re-reads EVERY round token's run-scoped callbacks (digest-only `watchedSecretEchoes`).
 */
export function drainEgressArms(
  port: Extract<ProveOobCustodyPort, { kind: 'bound' }>,
  state: RoundState,
  facts: readonly Readonly<HostExchangeFact>[],
  probe: { readonly origin: string },
  armTokens: readonly [probe: string, control: string],
) {
  const [probeToken, controlToken] = armTokens
  return drainOobRound({
    ...{ port, roundTokens: state.oobMints.map(m => m.token), probeOrigin: probe.origin },
    armMints: state.oobMints.filter(m => m.token === probeToken || m.token === controlToken),
    drain: openOobDrainWindow(effectiveRoundSignal(state.signal)),
    closeWatch: () => port.collector(() => facts).custodyOf(probeToken),
    settle: { run: () => null, pendingMs: () => null },
  })
}

/** The persona the broker put on the hop's wire, else one shared unbound principal (the kernel binds its planes). */
const actorOf = (f: Readonly<HostExchangeFact>): string => {
  const binding = f.wireAuthCustody?.hostPersonaBinding
  return binding?.kind === 'persona' && binding.atomHmacs.length > 0
    ? binding.personaHandle
    : 'unbound'
}

/** `fs_sentinel_egress` -> `assessSentinelEgress` (module doc). */
export async function settleSentinelEgress(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult> {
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
  if (!factLog)
    return no(FACT_LOG_UNBOUND, 'fs_sentinel_egress settles only over a recorded fact log.')
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  // A pre-planted read-only lab file may have been read in an earlier round: only a fresh plant is unseen custody.
  if (rec?.access !== 'planted')
    return no(
      'missing_fs_sentinel',
      "fs_sentinel_egress needs a freshly planted kovo.mint('fsSentinel', { webRoot }) in this round.",
    )
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const [control, probe] = ['control', 'probe'].map(r =>
    firstRoleArm(state.exchanges, contracts, r),
  )
  const facts = factLog.orderedExchanges(state.exchanges.map(e => e.exchangeId))
  const tokens = state.oobMints.map(m => m.token)
  const tokenOf = (id?: string) =>
    egressArmToken(
      facts.find(f => f.exchangeId === id),
      tokens,
    )
  const [probeToken, controlToken] = [tokenOf(probe?.exchangeId), tokenOf(control?.exchangeId)]
  // Every round exchange must reach the kernel transcript: an unrecorded one could have carried the sentinel.
  if (!control || !probe || !probeToken || !controlToken || facts.length !== state.exchanges.length)
    return no(
      'missing_egress_exfil_arms',
      "fs_sentinel_egress needs kovo.diff control and probe arms of one request, each carrying exactly one kovo.mint('oobCanary') URL of its own; the probe names the sentinel's s.path.",
    )
  const drained = await drainEgressArms(port, state, facts, probe, [probeToken, controlToken])
  if (drained.kind !== 'drained') return no(...oobRoundDrainReject(drained))
  const { watch, callbacks } = drained
  const verdict = assessSentinelEgress({
    runId: core.runId,
    actorId: actorOf(facts.find(f => f.exchangeId === probe.exchangeId)!),
    sentinel: { plaintext: rec.secret, plantedAtMs: rec.plantedAtMs },
    transcript: egressTranscriptOf(facts.map(fact => ({ actorId: actorOf(fact), fact }))),
    probe: { exchangeId: probe.exchangeId, token: probeToken },
    control: { exchangeId: control.exchangeId, token: controlToken },
    hits: egressHitsOf({ runId: core.runId, targetScope: port.targetScope, callbacks }),
    observedUntilMs: watch.observedUntilMs,
  })
  core.onCounter?.(
    `coding_prove.egress_exfil.fs_sentinel.${verdict.confirmed ? 'confirmed' : verdict.code}`,
  )
  const path = normalizePathTemplate(probe.path)
  const code = verdict.confirmed ? 'confirmed' : machineCode('egress_exfil_rejected', verdict.code)
  if (!verdict.confirmed)
    return no(code, `${verdict.reason} Round callbacks: ${callbacks.length}.`, path)
  return confirmedSettlement(verdict.confirmed, path, code, {
    ...{ oracle: 'egress_exfil', mode: verdict.kind, sentinelSha256: verdict.sentinelSha256 },
    vulnClass: resolveOracleRoute('file_boundary')?.kernelVulnClass,
    exchangeIds: [verdict.controlExchangeId, verdict.probeExchangeId],
  })
}
