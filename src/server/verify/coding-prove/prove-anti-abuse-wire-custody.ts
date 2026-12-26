/**
 * DJ-AFL S2.5 wire-custody adapter (`layer: verify`, host-only): projects the host fact log's broker wire custody
 * (`HostWireAuthCustody`, CSRF wire binding, `Set-Cookie` truncation, host timing) of a host-driven `anti_abuse_parity`
 * form-login drive into the kernel's `AntiAbuseWireParityFacts` (`kernel/support/anti-abuse-wire-parity.ts`).
 *
 * 1. Arms: the pre-control, every guess (send order) and the post-control, each on its named host drive jar. An arm
 *    without broker wire custody is left out (the kernel then fails closed on it).
 * 2. Jar state: a drive jar's incarnation moves after every hop of it (its priming `GET`, then its arms) whose response
 *    may have moved its cookies (any `Set-Cookie` transition, a cut `Set-Cookie` plane, or no broker custody at all), so
 *    two arms read the same incarnation only when no attested write landed between them. A priming hop seeds jar state
 *    only: it is never a kernel arm.
 * 3. Ambient carriers: a cookie atom counts as same-round only when its run-scoped value HMAC is the value an earlier
 *    hop of the SAME fresh drive jar minted under that name (the anti-forgery cookie its priming `GET` was handed, say);
 *    every other atom (persona header, query, foreign or pre-round cookie) counts toward `wireCredentialAtomsCount`.
 * 4. Exclusive interval: no exchange of the run on the target origin overlaps the pre-control .. post-control window,
 *    except the drive's own hops (arms, priming `GET`s and its round-owned pre- and post-control readback bracket
 *    arms); an unwindowed one never proves exclusivity (fail closed).
 */
import { computeNonCookieContextHeaderDigest } from '../../boundary/transport/broker-jar-incarnation.ts'
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type {
  AntiAbuseArmWireCustody,
  AntiAbuseWireParityFacts,
} from '../../kernel/support/anti-abuse-wire-parity.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'

/**
 * The binding the parity oracle compares: `null` when the binder touched nothing. The explicit empty record reads as
 * `null`, so it never equals a hop whose only custody is a literal placeholder.
 */
const boundCsrfOf = (b: Readonly<WireCsrfBinding> | undefined): Readonly<WireCsrfBinding> | null =>
  b === undefined ||
  (b.headerName === null &&
    b.mirroredCookie === null &&
    b.bodyFields.length === 0 &&
    !b.literalPlaceholderCarriers?.length)
    ? null
    : b

/** One host-driven parity arm: its recorded exchange id and the host drive jar label it rode. */
export interface AntiAbuseDriveArm {
  readonly id: string
  readonly jar: string
}

export interface ProjectAntiAbuseWireParityInput {
  readonly factLog: Pick<HostFactLog, 'getExchange' | 'getExchangeTiming' | 'orderedExchanges'>
  /** The host jar priming `GET`s, in send order before the pre-control: jar-state seeds, never kernel arms. */
  readonly primes: readonly AntiAbuseDriveArm[]
  readonly preControl: AntiAbuseDriveArm
  /** Every guess, in host send order. */
  readonly burst: readonly AntiAbuseDriveArm[]
  readonly postControl: AntiAbuseDriveArm
  /** The round-owned `preControlReadback` bracket arms: host-sent inside the interval, never foreign traffic. */
  readonly preControlReadbackArmIds: readonly string[]
  /**
   * The round-owned post-burst `tokenReadback` bracket arms: host-sent once the post-control landed (the ms-inclusive
   * clock may still touch its window; the kernel judges their host order), never foreign traffic.
   */
  readonly postControlReadbackArmIds: readonly string[]
  /** The run's broker wire-value HMAC (`ProveHostCore.bindWireValue`). */
  readonly hmac: (value: string) => WireBindingHmac
}

/** Project the drive's broker wire custody into the kernel's wire-parity facts (see module doc). */
export function projectAntiAbuseWireParityFacts(
  params: ProjectAntiAbuseWireParityInput,
): AntiAbuseWireParityFacts {
  const { factLog, primes, preControl, burst, postControl, hmac } = params
  const incarnation = new Map<string, number>()
  /** Per drive jar: cookie name -> the value HMAC an earlier hop of that jar minted (cleared names dropped). */
  const mintedOn = new Map<string, Map<string, WireBindingHmac>>()
  const arms = new Map<string, AntiAbuseArmWireCustody>()
  const primeIds = new Set(primes.map(p => p.id))
  for (const { id, jar } of [...primes, preControl, ...burst, postControl]) {
    const atSend = incarnation.get(jar) ?? 0
    const minted = mintedOn.get(jar) ?? new Map<string, WireBindingHmac>()
    mintedOn.set(jar, minted)
    const fact = factLog.getExchange(id)
    const wire = fact?.wireAuthCustody
    // systemic-7f3a7c1298: an unrecorded request header plane has no context digest: the hop is unattested.
    if (!fact || !wire || fact.requestHeaders === null) {
      incarnation.set(jar, atSend + 1) // unknown server effect: the jar state after it is unattested
      continue
    }
    const truncated = fact.responseSetCookieHeaderTruncated === true
    if (primeIds.has(id)) {
      advanceJar(incarnation, minted, jar, atSend, truncated, wire.setCookieTransitions)
      continue
    }
    const sameRound = (a: (typeof wire.wireCredentialAtoms)[number]): boolean =>
      a.carrier === 'cookie' && minted.get(a.name) === a.valueHmac
    arms.set(id, {
      exchangeId: id,
      setCookieTransitions: wire.setCookieTransitions,
      responseSetCookieHeaderTruncated: truncated,
      nonCookieContextHeaderDigest: computeNonCookieContextHeaderDigest({
        headers: Object.entries(fact.requestHeaders),
        requestOrigin: fact.origin,
        browserOriginated: false,
        injectedCsrfHeaderName: fact.csrfWireBinding?.headerName ?? undefined,
        hmac,
      }),
      csrfWireBinding: boundCsrfOf(fact.csrfWireBinding),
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
    advanceJar(incarnation, minted, jar, atSend, truncated, wire.setCookieTransitions)
  }
  return { arms: Object.fromEntries(arms), intervalExclusive: intervalExclusive(params) }
}

/** One custody-bearing hop's effect on its drive jar: incarnation moves on any write, minted names tracked. */
function advanceJar(
  incarnation: Map<string, number>,
  minted: Map<string, WireBindingHmac>,
  jar: string,
  atSend: number,
  truncated: boolean,
  transitions: readonly SetCookieTransition[],
): void {
  if (truncated || transitions.length > 0) incarnation.set(jar, atSend + 1)
  for (const t of transitions)
    if (t.kind === 'minted') minted.set(t.name, t.valueHmac)
    else minted.delete(t.name)
}

/** No other target-origin exchange of the run that may reach the arms' universe overlaps pre-control send .. post-control landing. */
function intervalExclusive(params: ProjectAntiAbuseWireParityInput): boolean {
  const { factLog, preControl, postControl } = params
  const own = new Set([
    ...params.primes.map(p => p.id),
    preControl.id,
    postControl.id,
    ...params.burst.map(b => b.id),
    ...params.preControlReadbackArmIds,
    ...params.postControlReadbackArmIds,
  ])
  const lo = factLog.getExchangeTiming(preControl.id)
  const hi = factLog.getExchangeTiming(postControl.id)
  const origin = factLog.getExchange(postControl.id)?.origin
  if (lo?.kind !== 'windowed' || hi?.kind !== 'windowed' || origin === undefined) return false
  const dispatches = originDispatchLedgerOf(factLog)
  const universes = dispatches.universesOf([...own].map(exchangeId => ({ exchangeId })))
  return !factLog.orderedExchanges().some(f => {
    if (own.has(f.exchangeId) || f.origin !== origin || !dispatches.mayReach(f, universes))
      return false
    const w = factLog.getExchangeTiming(f.exchangeId)
    return (
      w?.kind !== 'windowed' || (w.startedAtMs <= hi.endedAtMs && w.endedAtMs >= lo.startedAtMs)
    )
  })
}
