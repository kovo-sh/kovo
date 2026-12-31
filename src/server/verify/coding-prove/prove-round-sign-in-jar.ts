/** The standing of the `kovo.jar()` a round's probe signed in (`layer: verify`), read off the run's sealed wire custody. */
import type { ProveHostCore } from './prove-host-core.ts'
import { roundAuthJarIdOf } from './prove-auth-jar-transition.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  preProbeJarStandingOf,
  type JarHopCustody,
  type PreProbeJarStanding,
} from './prove-pre-probe-jar-standing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { sameTarget, soleArm, wasDenied, wasServed } from './prove-sealed-round-facts.ts'

/** The round's recorded hops of the jar `exchangeId` rode, in jar order (`[]`: it rode none). */
export function roundJarHopsOf(
  state: RoundState,
  exchangeId: string,
): readonly RecordedProveExchange[] {
  const jarId = roundAuthJarIdOf(state, exchangeId)
  return jarId === null
    ? []
    : state.exchanges.filter(e => roundAuthJarIdOf(state, e.exchangeId) === jarId)
}

export const jarHopCustodyOf = (
  core: Pick<ProveHostCore, 'evidence'>,
  { exchangeId }: Pick<RecordedProveExchange, 'exchangeId'>,
): JarHopCustody => ({
  exchangeId,
  custody: evidenceFactLog(core.evidence)?.getExchange(exchangeId)?.wireAuthCustody ?? null,
})

/**
 * What the jar held before the probe signed it in. `null`: the round's one probe rode no jar, it opened nothing (no read
 * refused before it was served after it on a cookie it set), or the jar has no {@link preProbeJarStandingOf}.
 */
export function signedInJarOf(
  core: Pick<ProveHostCore, 'evidence'>,
  state: RoundState,
): PreProbeJarStanding | null {
  const probe = soleArm(state, 'probe')
  if (probe === null) return null
  const hops = roundJarHopsOf(state, probe.exchangeId)
  const at = hops.indexOf(probe)
  if (at < 0) return null
  const sealed = (e: RecordedProveExchange) => jarHopCustodyOf(core, e)
  const { custody } = sealed(probe)
  if (custody === null) return null
  const denied = hops.slice(0, at).filter(e => wasDenied(e) && isReadOperationRequest(e))
  const held = new Set<string>(custody.wireCredentialAtoms.map(a => a.valueHmac))
  const issued = new Set<string>(
    custody.setCookieTransitions.flatMap(t =>
      t.kind === 'minted' && !held.has(t.valueHmac) ? [t.valueHmac] : [],
    ),
  )
  const isOpened = (read: RecordedProveExchange): boolean =>
    wasServed(read) &&
    denied.some(d => sameTarget(d, read)) &&
    sealed(read).custody?.wireCredentialAtoms.some(a => issued.has(a.valueHmac)) === true
  if (!hops.slice(at + 1).some(isOpened)) return null
  return preProbeJarStandingOf(
    custody.wireCredentialAtoms,
    hops.map(sealed),
    denied.map(sealed),
  )
}
