/**
 * DJ-AFL S2.5 wire-custody adapter (`layer: verify`, host-only): projects the host fact log's broker wire custody
 * (`HostWireAuthCustody`, CSRF wire binding, `Set-Cookie` truncation, host timing) of a host-driven `anti_abuse_parity`
 * form-login drive into the kernel's `AntiAbuseWireParityFacts` (`kernel/support/anti-abuse-wire-parity.ts`).
 *
 * 1. Arms: the pre-control, every guess (send order) and the post-control, each on its named host drive jar. An arm
 *    without broker wire custody is left out (the kernel then fails closed on it).
 * 2. Jar state: a drive jar's incarnation moves after every arm of it whose response may have moved its cookies (any
 *    `Set-Cookie` transition, a cut `Set-Cookie` plane, or no broker custody at all), so two arms read the same
 *    incarnation only when no attested write landed between them.
 * 3. Ambient carriers: a cookie atom counts as same-round only when its run-scoped value HMAC is the value an earlier
 *    arm of the SAME drive jar minted under that name (a guest anti-forgery cookie the first guess was handed, say);
 *    every other atom (persona header, query, foreign or pre-round cookie) counts toward `wireCredentialAtomsCount`.
 * 4. Exclusive interval: no exchange of the run on the target origin overlaps the pre-control .. post-control window,
 *    except the drive's own arms and its round-owned `preControlReadback` bracket arms; an unwindowed one never
 *    proves exclusivity (fail closed).
 */
import { computeNonCookieContextHeaderDigest } from '../../boundary/transport/broker-jar-incarnation.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type {
  AntiAbuseArmWireCustody,
  AntiAbuseWireParityFacts,
} from '../../kernel/support/anti-abuse-wire-parity.ts'

/** One host-driven parity arm: its recorded exchange id and the host drive jar label it rode. */
export interface AntiAbuseDriveArm {
  readonly id: string
  readonly jar: string
}

export interface ProjectAntiAbuseWireParityInput {
  readonly factLog: Pick<HostFactLog, 'getExchange' | 'getExchangeTiming' | 'orderedExchanges'>
  readonly preControl: AntiAbuseDriveArm
  /** Every guess, in host send order. */
  readonly burst: readonly AntiAbuseDriveArm[]
  readonly postControl: AntiAbuseDriveArm
  /** The round-owned `preControlReadback` bracket arms: host-sent inside the interval, never foreign traffic. */
  readonly preControlReadbackArmIds: readonly string[]
  /** The run's broker wire-value HMAC (`ProveHostCore.bindWireValue`). */
  readonly hmac: (value: string) => WireBindingHmac
}

/** Project the drive's broker wire custody into the kernel's wire-parity facts (see module doc). */
export function projectAntiAbuseWireParityFacts(
  params: ProjectAntiAbuseWireParityInput,
): AntiAbuseWireParityFacts {
  const { factLog, preControl, burst, postControl, hmac } = params
  const incarnation = new Map<string, number>()
  /** Per drive jar: cookie name -> the value HMAC an earlier arm of that jar minted (cleared names dropped). */
  const mintedOn = new Map<string, Map<string, WireBindingHmac>>()
  const arms = new Map<string, AntiAbuseArmWireCustody>()
  for (const { id, jar } of [preControl, ...burst, postControl]) {
    const atSend = incarnation.get(jar) ?? 0
    const minted = mintedOn.get(jar) ?? new Map<string, WireBindingHmac>()
    mintedOn.set(jar, minted)
    const fact = factLog.getExchange(id)
    const wire = fact?.wireAuthCustody
    if (!fact || !wire) {
      incarnation.set(jar, atSend + 1) // unknown server effect: the jar state after it is unattested
      continue
    }
    const truncated = fact.responseSetCookieHeaderTruncated === true
    const sameRound = (a: (typeof wire.wireCredentialAtoms)[number]): boolean =>
      a.carrier === 'cookie' && minted.get(a.name) === a.valueHmac
    arms.set(id, {
      exchangeId: id,
      setCookieTransitions: wire.setCookieTransitions,
      responseSetCookieHeaderTruncated: truncated,
      nonCookieContextHeaderDigest: computeNonCookieContextHeaderDigest({
        headers: fact.requestHeaders,
        requestOrigin: fact.origin,
        browserOriginated: false,
        injectedCsrfHeaderName: fact.csrfWireBinding?.headerName ?? undefined,
        hmac,
      }),
      csrfWireBinding: fact.csrfWireBinding ?? null,
      jarId: jar,
      incarnationAtSend: atSend,
      hostPersonaBindingKind: wire.hostPersonaBinding.kind === 'persona' ? 'bound' : 'unbound',
      wireCredentialAtomsCount: wire.wireCredentialAtoms.filter(a => !sameRound(a)).length,
      sentCookieSourcesInRound: wire.wireCredentialAtoms
        .filter(a => a.carrier === 'cookie')
        .every(sameRound),
      actorTenant: fact.actorTenant,
      timingWindowed: factLog.getExchangeTiming(id)?.kind === 'windowed',
    })
    if (truncated || wire.setCookieTransitions.length > 0) incarnation.set(jar, atSend + 1)
    for (const t of wire.setCookieTransitions)
      if (t.kind === 'minted') minted.set(t.name, t.valueHmac)
      else minted.delete(t.name)
  }
  return { arms: Object.fromEntries(arms), intervalExclusive: intervalExclusive(params) }
}

/** No other exchange of the run on the target origin overlaps the pre-control send .. post-control landing window. */
function intervalExclusive(params: ProjectAntiAbuseWireParityInput): boolean {
  const { factLog, preControl, postControl } = params
  const own = new Set([
    preControl.id,
    postControl.id,
    ...params.burst.map(b => b.id),
    ...params.preControlReadbackArmIds,
  ])
  const lo = factLog.getExchangeTiming(preControl.id)
  const hi = factLog.getExchangeTiming(postControl.id)
  const origin = factLog.getExchange(postControl.id)?.origin
  if (lo?.kind !== 'windowed' || hi?.kind !== 'windowed' || origin === undefined) return false
  return !factLog.orderedExchanges().some(f => {
    if (own.has(f.exchangeId) || f.origin !== origin) return false
    const w = factLog.getExchangeTiming(f.exchangeId)
    return (
      w?.kind !== 'windowed' || (w.startedAtMs <= hi.endedAtMs && w.endedAtMs >= lo.startedAtMs)
    )
  })
}
