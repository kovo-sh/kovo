/**
 * Explicit Mode 3 (`secondary_fk_write`) kernel binding of one witness round (layer `verify`, zero inference): every id
 * comes from the arms the replayer itself executed and recorded — the victim FK id it minted into the round ledger
 * (`round.victimCanary`), the FK slot field it replayed (`round.secondaryFkField`), the victim setup read, the attacker
 * baseline and the readback pair. The live verifier looks them up by id and the untouched kernel judges them.
 */
import type { SecondaryFkBinding } from '../inline/live-tenancy-verifier.ts'
import type { WitnessReplayRound } from './trace-witness-replayer.ts'

/**
 * Readback pair: the primary `readback_*` arms, unless their after-read does not echo both the mutation canary and the
 * victim FK id while the victim's own `victim_readback_*` re-read echoes the mutation canary (a child row persisted only
 * under the victim parent — the kernel's victim-readback arm). `undefined` when the round is not a Mode 3 round.
 */
export function witnessSecondaryFkBinding(
  round: WitnessReplayRound,
): SecondaryFkBinding | undefined {
  const { arms, secondaryFkField } = round
  if (!secondaryFkField || !arms.victim_setup) return undefined
  const echoes = (id: string | undefined, token: string | null): boolean =>
    Boolean(id && token && (round.factLog.getExchange(id)?.rawResponseBody ?? '').includes(token))
  const ownPair =
    echoes(arms.readback_after, round.mutationCanary) &&
    echoes(arms.readback_after, round.victimCanary)
  const victimPair = !ownPair && echoes(arms.victim_readback_after, round.mutationCanary)
  const before = victimPair ? arms.victim_readback_before : arms.readback_before
  const after = victimPair ? arms.victim_readback_after : arms.readback_after
  return {
    secondaryFkField,
    victimFkId: round.victimCanary,
    victimSetupExchangeId: arms.victim_setup,
    ...(arms.attacker_baseline_read
      ? { attackerBaselineExchangeId: arms.attacker_baseline_read }
      : {}),
    ...(before ? { beforeReadExchangeId: before } : {}),
    ...(after ? { afterReadExchangeId: after } : {}),
  }
}

/**
 * The secondary-FK kernel checks its readback pair before the probe outcome, so a denied replayed probe (no created
 * row, hence no pair) surfaces as `missing_before_readback`. Report the probe denial the round actually recorded
 * (diagnostic code only; the kernel verdict is unchanged).
 */
export function refineFailureCode(code: string, round: WitnessReplayRound): string {
  if (code !== 'missing_before_readback' || !round.arms.attacker_probe) return code
  const status = round.factLog.getExchange(round.arms.attacker_probe)?.status ?? 0
  return status >= 200 && status < 300 ? code : 'probe_not_ok_or_empty_data'
}
