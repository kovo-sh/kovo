/**
 * Which request parameters a prove round tested, off the host's own record of its exchanges: what its decisive probe sent
 * with another value than the round's nearest control on the same operation, else the one parameter the probe sent at all.
 * Never the script's word, and never a guess: a round that tested a path segment, or whose record cannot tell, is
 * `unattributed`.
 */
import type { ProbedInput } from '../../core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  changedParamsOf,
  type CustodiedRequest,
  type RequestCustody,
  sentParamsOf,
} from '../../protocol/sent-params.ts'
import { receiptExchangeIdsOf } from '../../verify/coding-prove/prove-receipt-probe.ts'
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

const requestOf = (fact: HostExchangeFact): CustodiedRequest => ({
  request: {
    ...{ origin: fact.origin, method: fact.method, path: fact.pathAndQuery },
    headers: fact.requestHeaders ?? {},
    ...(fact.rawRequestBody === null ? {} : { body: fact.rawRequestBody }),
  },
  custody: requestCustodyOf(fact),
})

const pathOf = ({ pathAndQuery }: HostExchangeFact): string => pathAndQuery.split('?', 1)[0]!

/** Every exchange the host recorded for the verdict's rounds. */
function roundExchangeIdsOf({ timeline, receipt }: ProofScriptOutcome): ReadonlySet<string> {
  const rounds = [receipt?.['round1'], receipt?.['round2']].filter(isRecord)
  return new Set([
    ...(timeline ?? []).map(e => e.exchangeId),
    ...rounds.flatMap(round => [...receiptExchangeIdsOf(round)]),
  ])
}

export function probedInputOf(
  outcome: ProofScriptOutcome,
  probeExchangeId: string,
  factLog: Pick<HostFactLog, 'getExchange'>,
): ProbedInput {
  const probe = factLog.getExchange(probeExchangeId)
  if (!probe) return UNATTRIBUTED
  const { operationKey } = probe.operation
  const controls = [...roundExchangeIdsOf(outcome)]
    .filter(id => id !== probeExchangeId)
    .flatMap(id => factLog.getExchange(id) ?? [])
    .filter(e => e.origin === probe.origin && e.operation.operationKey === operationKey)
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
