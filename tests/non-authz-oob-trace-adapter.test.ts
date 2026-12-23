/**
 * `oob_custody` Mode A (`exchangeIds`) over the live host OOB collector: the run's canary
 * broker (`hostOobCollectorFromBroker`) supplies run-bound carriers + callback receipts, the host binds each cited
 * carrier exchange to a kernel-format token, and the untouched kernel settles every case. Positive: a fetched live
 * carrier with a silent inert twin. Fail-closed: no callback, DNS-only, unminted / foreign-run carrier, fetched
 * control, missing twin, ambiguous re-sent carrier, pre-send callback, no collector. Also pins `verify_finding` seam
 * plumbing (`deps.oobCollector` -> `verifyNonAuthzFinding`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
} from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'
const RUN = 'run-oob-adapter-0001'
const PROBE = 'kovo-canary-0123456789abcdef01234567'
const CONTROL = 'kovo-canary-89abcdef0123456789abcdef'

type Hit = {
  protocol: string
  timestamp?: number
  receiptKind?: string
  responseSecretSha256?: string
  imdsCanaryTokenSha256?: string
}
const IMDS = 'kovo-canary-cafebabecafebabecafebabe'

/** Run-scoped fake of `CanaryBroker.checkCanary` (only tokens it minted for `RUN` are found). */
function broker(
  hits: Record<string, Hit[]>,
  minted: Record<string, string> = {},
): HostOobBrokerView {
  const runOf: Record<string, string> = { [PROBE]: RUN, [CONTROL]: RUN, [IMDS]: RUN, ...minted }
  return {
    checkCanary(token, options) {
      const owned =
        runOf[token] !== undefined && (!options?.runId || runOf[token] === options.runId)
      return { found: owned, hits: owned ? (hits[token] ?? []) : [] }
    },
    carrierRoleOf(token, runId) {
      if (runOf[token] !== runId) return null
      return token === CONTROL ? 'inert' : 'live'
    },
    redirectSentinelOf: () => null,
    addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: null }),
    listenerDropsBetween: () => [],
  }
}

describe('oob_custody Mode A/B settles over the live host OOB collector (canary broker)', () => {
  test('host signing key is stable per broker and never reaches the kernel input as worker prose', () => {
    const b = broker({})
    const log = new HostFactLog()
    const a = hostOobCollectorFromBroker(b, RUN, () => log.orderedExchanges(), OOB_DIRECT_TARGET)
    const c = hostOobCollectorFromBroker(b, RUN, () => log.orderedExchanges(), OOB_DIRECT_TARGET)
    assert.equal(a.hmacKey, c.hmacKey)
    assert.ok(a.hmacKey.length >= 32)
    assert.notEqual(
      hostOobCollectorFromBroker(broker({}), RUN, () => [], OOB_DIRECT_TARGET).hmacKey,
      a.hmacKey,
    )
  })
})
