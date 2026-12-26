/**
 * L9-05 K1: the one reading of session custody for clean-session credit. A stamp on a raw transcript entry is a claim:
 * `CustodyOf` is backed by the verified host fact log (`HostFactLog.sessionCustodyOf`), and a raw stamp that log did not
 * verify reads `unattested`, never `clean`.
 */
import type { SessionCustody } from '../../core/ports/session-custody-port.ts'

/** The verified custody of one exchange; `undefined` = the log recorded no stamp for it. */
export type CustodyOf = (exchangeId: string) => Readonly<SessionCustody> | undefined

/** The entry fields a custody reading needs. A raw `sessionCustody` counts only by its presence, never by its value. */
export interface CustodyArm {
  readonly exchangeId: string
  readonly cleanSession?: boolean | undefined
}

export type AblationCustody = 'poisoned' | 'unattested' | 'attested_clean' | 'legacy_clean'

const UNBOUND: Readonly<SessionCustody> = Object.freeze({
  kind: 'unattested',
  reason: 'fact_log_unbound',
})

/** A raw stamp the log did not verify is `unattested`; `undefined` means a wholly legacy arm. */
const stampOf = (e: CustodyArm, custodyOf: CustodyOf): Readonly<SessionCustody> | undefined =>
  custodyOf(e.exchangeId) ?? (Object.hasOwn(e, 'sessionCustody') ? UNBOUND : undefined)

/** Single-arm credit: it can only remove credit that `cleanSession === true` gives alone. */
export const creditsClean = (e: CustodyArm, custodyOf: CustodyOf): boolean => {
  const stamp = stampOf(e, custodyOf)
  return e.cleanSession === true && (stamp === undefined || stamp.kind === 'clean')
}

/**
 * The custody of an ablation `ab` against its terminal `t`. A poisoned terminal beats a legacy-clean ablation, and
 * `legacy_clean` is reachable only when NEITHER arm carries a stamp. An unstamped `t.cleanSession === false` is not
 * folded in: the replay gate judges it.
 */
export function ablationCustodyOf(
  ab: CustodyArm,
  t: CustodyArm,
  custodyOf: CustodyOf,
): AblationCustody {
  const a = stampOf(ab, custodyOf)
  const term = stampOf(t, custodyOf)
  if (a?.kind === 'poisoned') return 'poisoned'
  if (term?.kind === 'poisoned') return 'poisoned'
  if (ab.cleanSession === false) return 'poisoned'
  if (a === undefined && term === undefined)
    return ab.cleanSession === true ? 'legacy_clean' : 'unattested'
  if (a?.kind === 'clean' && term?.kind === 'clean') return 'attested_clean'
  return 'unattested'
}
