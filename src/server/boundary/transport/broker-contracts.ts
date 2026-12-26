/**
 * Runtime contracts of the brokered wire (`layer: boundary`): states only a host bug can produce, each checked at the
 * last point before the hop leaves or its answer becomes evidence. A breach is recorded and thrown, so the hop fails.
 */
import {
  bindContractSnapshot,
  defineContract,
  invariant,
  post,
  pre,
  tokenFact,
} from '../../core/contracts/index.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { BrowserRequestGuard } from '../browser/wire-tap-request-guard.ts'
import { sameIpAddress, stripBracketsAndZone } from '../egress/gateway-address.ts'

const PINNED_DIAL = defineContract('boundary.egress.pinned_dial_matches_policy', 'soundness')
const FORK_ISOLATED = defineContract('boundary.broker.fork_host_and_jar_isolated', 'soundness')
const SHARED_WRITE_JUDGED = defineContract(
  'boundary.egress.mutating_shared_hop_judged',
  'soundness',
)
const WITHHELD_WRITE = defineContract(
  'boundary.browser.withheld_write_never_evidenced',
  'soundness',
)

/** The answering socket's peer (`undefined`: no TCP socket) is an address the egress policy validated for the hop. */
export function assertPinnedPeer(
  socket: { readonly remoteAddress?: string | undefined } | null | undefined,
  pinned: readonly { readonly address: string }[],
): void {
  if (socket?.remoteAddress === undefined) return
  const peer = stripBracketsAndZone(socket.remoteAddress)
  const matches = pinned.some(p => sameIpAddress(stripBracketsAndZone(p.address), peer))
  post(PINNED_DIAL, matches, { pinnedAddresses: pinned.length })
}

/** Separates a fork's id from the rest of its jars' assignment key (`broker-jar-key.ts`). */
export const FORK_JAR_SCOPE = '\0fork:'

/** A fork hop dials its own forwarder and rides its own fork's jar; a live hop rides no fork's. `null`: no jar. */
export function assertForkHopIsolated(
  dial: Pick<RuntimeForkDial, 'forkId' | 'loopbackOrigin' | 'canonicalOrigin'> | null,
  jarAssignmentKey: string | null,
): void {
  const hostIsolated = dial === null || dial.loopbackOrigin !== dial.canonicalOrigin
  const jarIsolated =
    jarAssignmentKey === null ||
    (dial === null
      ? !jarAssignmentKey.includes(FORK_JAR_SCOPE)
      : jarAssignmentKey.endsWith(`${FORK_JAR_SCOPE}${dial.forkId}`))
  pre(FORK_ISOLATED, hostIsolated && jarIsolated, {
    forkDialed: dial !== null,
    hostIsolated,
    jarIsolated,
  })
}

const LIVE_ADMISSIONS = ['repeated', 'no_concern', 'unforkable'] as const
/** Why the judge admits a hop to the live target: it repeats the round's own write, or nothing forbids it. */
export type LiveAdmission = (typeof LIVE_ADMISSIONS)[number]

/** A hop that may change the shared live target leaves only through an open judge of a sealed run. */
export function assertSharedWriteJudged(hop: {
  readonly mutating: boolean
  readonly sealed: boolean
  readonly judgeOpen: boolean
  readonly basis: LiveAdmission
}): void {
  const { mutating, sealed, judgeOpen, basis } = hop
  invariant(SHARED_WRITE_JUDGED, !mutating || (sealed && judgeOpen), {
    sealed,
    judgeOpen,
    basis: tokenFact(LIVE_ADMISSIONS, basis),
  })
}

/**
 * The page requests one lease's guard withheld. None of them reached the target, so an answer recorded for one would be
 * evidence of nothing. Its check keeps the opener's contract scope: Playwright calls back outside of it.
 */
export class WithheldPageRequests {
  readonly #withheld = new WeakSet<object>()
  readonly assertAnswerable = bindContractSnapshot((request: object | undefined): void => {
    const withheld = request !== undefined && this.#withheld.has(request)
    invariant(WITHHELD_WRITE, !withheld, { withheld })
  })

  /** `guard`, with every request it refuses noted; `current` names the page request being judged. */
  watch(guard: BrowserRequestGuard, current: () => object | undefined): BrowserRequestGuard {
    if (guard.kind !== 'admitted') return guard
    return {
      ...guard,
      admit: async hop => {
        try {
          await guard.admit(hop)
        } catch (err) {
          const request = current()
          if (request !== undefined) this.#withheld.add(request)
          throw err
        }
      },
    }
  }
}
