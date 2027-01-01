/**
 * Which request parameters a prove round tested, off the host's own record of its exchanges: what its decisive probe sent
 * with another value than its own round's nearest control on the same operation and universe, else the one parameter the probe sent at all.
 * Never the script's word, and never a guess: a round that tested a path segment, or whose record cannot tell, is
 * `unattributed`.
 */
import type {
  AnonymousCarrierFootprint,
  ProbedInput,
  RequestAuthCarrier,
} from '../../core/coverage/surface-ledger-types.ts'
import {
  isNonCredentialShapingHeader,
  isRfcShapingHeader,
} from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  changedParamsOf,
  type CustodiedRequest,
  type RequestCustody,
  sentParamsOf,
} from '../../protocol/sent-params.ts'
import { factCredentialCustodyOf } from '../../verify/fact-credential-custody.ts'
import { universeStampOf } from '../../verify/coding-prove/prove-prior-run-grants.ts'
import { receiptExchangeIdsOf } from '../../verify/coding-prove/prove-receipt-probe.ts'
import { sameUniverse } from '../../verify/policy-corroboration/fork-universe-scope.ts'
import { isRecord } from '../../protocol/wire-error.ts'

const UNATTRIBUTED: ProbedInput = Object.freeze({ kind: 'unattributed' })

/** The cookies and headers of one recorded exchange that carried the sender's session. */
export function requestCustodyOf(
  fact: Pick<HostExchangeFact, 'wireCredentialProvenance'> | null | undefined,
): RequestCustody {
  const held = fact?.wireCredentialProvenance
  if (held === undefined) return { kind: 'unattested' }
  return {
    kind: 'attested',
    cookieNames: new Set([...held.vaultCookieNames, ...held.jarCookieNames]),
    headerNames: new Set(held.vaultHeaderNames),
  }
}

/**
 * What signed one recorded exchange in. An anti-forgery header the vault holds signs nobody in, so a cookie session that
 * sends one stays `cookie_only`; any other header the vault or the script signed in with is a credential of its own.
 */
export function requestAuthCarrierOf(
  fact: Readonly<HostExchangeFact> | null | undefined,
): RequestAuthCarrier {
  if (!fact) return 'unattested'
  const held = fact.wireCredentialProvenance
  if (held === undefined) {
    // A signed-out hop's fact carries no provenance; only its own custody record tells it from one nobody recorded.
    const custody = factCredentialCustodyOf(fact)
    const isSignedOut = custody.kind === 'recorded' && custody.snapshot.kind === 'anonymous'
    return isSignedOut ? 'anonymous' : 'unattested'
  }
  const hasCookie = held.vaultCookieNames.length > 0 || held.jarCookieNames.length > 0
  const hasHeader = [...held.vaultHeaderNames, ...held.callerAuthHeaderNames].some(
    name => !isNonCredentialShapingHeader(name),
  )
  if (hasCookie) return hasHeader ? 'mixed' : 'cookie_only'
  return hasHeader ? 'non_cookie' : 'anonymous'
}

/**
 * What one recorded signed-out exchange presented (`null`: no record of its headers). A header counts whatever its name,
 * as an app may read a key from any. The cookie counts unless the broker stamped every one of its values as a guest's.
 */
export function anonymousCarriersOf(
  fact: Pick<HostExchangeFact, 'requestHeaders' | 'wireAuthCustody'> | null | undefined,
): AnonymousCarrierFootprint | null {
  if (!fact || fact.requestHeaders === null) return null
  const atoms = fact.wireAuthCustody?.wireCredentialAtoms ?? []
  const guest = new Set<string>(fact.wireAuthCustody?.guestAtomHmacs ?? [])
  const cookies = atoms.filter(a => a.carrier === 'cookie')
  const isGuestCookie = cookies.length > 0 && cookies.every(a => guest.has(a.valueHmac))
  const names = [
    ...Object.keys(fact.requestHeaders).map(name => name.trim().toLowerCase()),
    ...atoms.map(a => (a.carrier === 'cookie' ? 'cookie' : a.name.toLowerCase())),
  ].filter(
    name =>
      !isVolatileTransportHeader(name) &&
      !isRfcShapingHeader(name) &&
      !(name === 'cookie' && isGuestCookie),
  )
  return names.length === 0
    ? { kind: 'bare' }
    : { kind: 'presented', carrierNames: [...new Set(names)].toSorted() }
}

const requestOf = (fact: HostExchangeFact): CustodiedRequest => ({
  request: {
    ...{ origin: fact.origin, method: fact.method, path: fact.pathAndQuery },
    headers: fact.requestHeaders ?? {},
    ...(fact.rawRequestBody === null ? {} : { body: fact.rawRequestBody }),
  },
  custody: requestCustodyOf(fact),
})

const pathOf = ({ pathAndQuery }: HostExchangeFact): string => pathAndQuery.split('?', 1)[0]!

/**
 * The exchanges the host recorded for the one round that sent `probeExchangeId`. A confirmed proof ran its script twice with
 * fresh mints, so the other round's requests differ from the probe in values nobody tested.
 */
function roundExchangeIdsOf(
  { timeline, receipt }: ProofScriptOutcome,
  probeExchangeId: string,
): ReadonlySet<string> {
  const rounds = [
    new Set((timeline ?? []).map(e => e.exchangeId)),
    ...[receipt?.['round1'], receipt?.['round2']].filter(isRecord).map(receiptExchangeIdsOf),
  ]
  return rounds.find(ids => ids.has(probeExchangeId)) ?? new Set()
}

export function probedInputOf(
  outcome: ProofScriptOutcome,
  probeExchangeId: string,
  factLog: HostFactLog,
): ProbedInput {
  const probe = factLog.getExchange(probeExchangeId)
  if (!probe) return UNATTRIBUTED
  const { operationKey } = probe.operation
  const universeOf = (fact: HostExchangeFact) => universeStampOf(factLog, fact).stateUniverse
  const probeUniverse = universeOf(probe)
  const controls = [...roundExchangeIdsOf(outcome, probeExchangeId)]
    .filter(id => id !== probeExchangeId)
    .flatMap(id => factLog.getExchange(id) ?? [])
    .filter(e => e.origin === probe.origin && e.operation.operationKey === operationKey)
    .filter(e => sameUniverse(universeOf(e), probeUniverse))
  const sent = requestOf(probe)
  const onPath = controls.filter(e => pathOf(e) === pathOf(probe))
  const [nearest] = onPath
    .flatMap(control => {
      const changed = changedParamsOf(sent, requestOf(control))
      return changed === null || changed.length === 0 ? [] : [changed]
    })
    .toSorted((a, b) => a.length - b.length)
  if (nearest !== undefined) return { kind: 'params', params: nearest }
  // No control says what the round varied: a path segment may be it, unless the operation has none.
  const isPathVaried = onPath.length < controls.length || operationKey.includes(':id')
  const entries = sentParamsOf(sent.request, sent.custody)
  const params = entries.flatMap(({ names }) => names)
  const isSole = params.length === 1 && entries.every(({ unread }) => !unread)
  return isSole && !isPathVaried ? { kind: 'params', params } : UNATTRIBUTED
}
