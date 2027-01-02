/**
 * Cross-site WebSocket settlement (`layer: verify`): judges the WebSocket Chromium itself opened from one `kovo.diff`
 * cross-site call's pages (`boundary/browser/cross-site-ws-recorder.ts`) through the untouched `evaluateBrowserCswsh`
 * kernel oracle, for the `browser_cswsh` route.
 *
 * Kernel input: the probe page's ONE target-origin socket as principal_b's session, the control page's ONE
 * target-origin socket as the credential-free twin, and the authority evidence the round recorded: each host-minted
 * canary (frame disclosure, every frame scanned host-side, plaintext never handed over) and, when `observe` bracketed
 * both arms, the readbacks scanned for each canary the round minted (state mutation). The session cookie is never chosen by the script: each persona cookie
 * whose `SameSite` custody attested AND whose value rode the probe handshake is judged in custody order. The first
 * kernel confirmation stands; otherwise the first rejection is relayed unchanged. A page with zero, several or an
 * unsettled target socket is an explicit fail-closed gap, never a guess.
 *
 * Round traffic (`cswshRoundTraffic`): every other HTTP exchange of the round on the host clock, so the kernel credits
 * the socket only when nothing else reached the server inside the evidence: each ledger hop the host dispatched (its
 * round ticks' clock) and every request a round page issued off its own host-served origin, read from the page's CDP
 * log (any resource type, sealed or not; its enrolled `crossSiteCdp` ledger copies are not counted twice). A request
 * the host clock never placed, or one the page's wire log dropped past its record ceiling (`overflow`), makes the log
 * `unplaced` (the kernel fails closed).
 */
import {
  wsHttpOrigin,
  type HostSpanRecord,
  type RoundRequest,
  type RoundTraffic,
  type SealedBrowserStackCustody,
  type SealedWsHandle,
} from '../../kernel/support/browser-stack-custody.ts'
import { type CswshEvidence, type CswshSocketSession } from '../../kernel/oracles/browser-cswsh.ts'
import type { CrossSiteRecordedWireExchange } from '../../core/ports/browser-witness.ts'
import type { CrossSiteSessionCookie } from '../../boundary/browser/cross-site-browser-session.ts'
import { assertNever } from '../../run-status.ts'
import {
  sealCrossSiteWsSession,
  type CrossSiteWsCapture,
} from '../../boundary/browser/cross-site-ws-recorder.ts'
import { isWsSettled } from '../../boundary/browser/browser-ws-witness.ts'
import type { CrossSiteDiffInput } from './prove-diff.ts'
import { CROSS_SITE_CDP_TAG } from './prove-explicit-binding-keys.ts'
import type {
  CrossSiteKernelJudge,
  CrossSitePageRecord,
  CrossSiteStateReadback,
} from './prove-cross-site-round-records.ts'
import type { CrossSiteWindowBreach } from './prove-cross-site-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import { evaluateBrowserCswsh } from '../../kernel/index.ts'

/** The settlement's host-order readers and kernel judge, passed in (this module never imports the settlement at runtime). */
export interface CrossSiteCswshDeps {
  readonly judge: CrossSiteKernelJudge
  readonly readbackOf: (
    ex: RecordedProveExchange,
    canary: string | null,
  ) => CrossSiteStateReadback | null
  /** The round's own host mints: the only values a state mutation is attributed by (never a persona's seed marker). */
  readonly mutationCanaries: readonly string[]
  readonly windowBreach: (input: CrossSiteDiffInput) => CrossSiteWindowBreach | null
  /** Every other HTTP exchange of the round on the host clock (`cswshRoundTraffic`). */
  readonly roundTraffic: () => RoundTraffic
}

/**
 * The round's other HTTP traffic: ledger hops (CDP copies excluded) plus every page's own off-origin requests, minus the
 * page entries `ownOf` names (the judged request itself and what it alone caused; none for a socket).
 */
export function cswshRoundTraffic(
  ledger: readonly RecordedProveExchange[],
  pages: readonly CrossSitePageRecord[],
  clockSpanOf: (ex: RecordedProveExchange) => HostSpanRecord | null,
  ownOf: (
    page: CrossSitePageRecord,
    exchanges: readonly CrossSiteRecordedWireExchange[],
  ) => ReadonlySet<CrossSiteRecordedWireExchange> = () => new Set(),
): RoundTraffic {
  const requests: RoundRequest[] = []
  let unplaced = 0
  const place = (span: HostSpanRecord | null) => {
    if (span !== null && Number.isFinite(span.sent) && Number.isFinite(span.done))
      requests.push({ hostSpan: { sent: span.sent, done: span.done } })
    else unplaced += 1
  }
  for (const ex of ledger) if (ex.roleTag !== CROSS_SITE_CDP_TAG) place(clockSpanOf(ex))
  for (const page of new Set(pages)) {
    const log = page.session.wireLog()
    switch (log.kind) {
      case 'lossless':
        break
      case 'overflow':
        // Requests past the recorder's ceiling were never kept: each is one the host clock cannot place.
        unplaced += log.omitted
        break
      case 'incomplete':
        // A popup or frame nobody witnessed: what it sent is just as unplaceable.
        unplaced += log.gaps.length
        break
      default:
        assertNever(log, 'CrossSiteWireLog')
    }
    const own = ownOf(page, log.exchanges)
    for (const entry of log.exchanges) {
      if (own.has(entry)) continue
      const { exchange } = entry
      const url = URL.parse(exchange.url)
      // The host-served canary page's own origin (and non-network schemes) never reaches the application.
      if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:')) continue
      if (url.origin !== page.origin) place(exchange.hostSpan)
    }
  }
  return unplaced > 0 ? { kind: 'unplaced', count: unplaced } : { kind: 'lossless', requests }
}

/** The kernel's oracle / code / reason for one recording, relayed unchanged. */
export type CrossSiteCswshJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_cswsh'
  readonly reasonCode: string
  readonly reason: string
}

export type CrossSiteCswshOutcome =
  | {
      readonly kind: 'incomplete'
      readonly reasonCode: string
      readonly reason: string
      readonly readbackExchangeIds: readonly string[]
    }
  | {
      readonly kind: 'judged'
      readonly judgement: CrossSiteCswshJudgement
      readonly mode: CswshEvidence['kind']
      readonly wsUrl: string
      /** principal_b's judged socket (`SealedWebSocketSession.handle`): the host-attested identity of the endpoint. */
      readonly socketHandle: SealedWsHandle
      readonly targetOrigin: string
      readonly canaryOrigin: string
      readonly readbackExchangeIds: readonly string[]
    }

/** The boundary's sealed socket as the kernel's branded record (the host recorder minted its handle). */
export function sealedCswshSession(
  capture: CrossSiteWsCapture,
  canary: string | null,
): CswshSocketSession {
  const sealed = sealCrossSiteWsSession(capture, canary)
  return { ...sealed, handle: sealed.handle as SealedWsHandle }
}

/** The http(s) origin (the kernel's own `wsHttpOrigin` reading) and path a `ws(s)` URL's handshake reaches, else `null`. */
export function wsEndpointOf(
  wsUrl: string,
): { readonly origin: string; readonly path: string } | null {
  const origin = wsHttpOrigin(wsUrl)
  return origin === null ? null : { origin, path: new URL(wsUrl).pathname }
}

type Socket =
  | { readonly kind: 'one'; readonly capture: CrossSiteWsCapture }
  | { readonly kind: 'gap'; readonly reasonCode: string; readonly reason: string }

/** The page's ONE settled target-origin socket, or the gap (overflow, zero, several, unsettled or still live). */
function targetSocketOf(page: CrossSitePageRecord, arm: string): Socket {
  const records = page.session.webSockets()
  if (records.some(r => r.kind === 'overflow'))
    return {
      kind: 'gap',
      reasonCode: 'cswsh_socket_overflow',
      reason: `${arm} page opened more sockets than the recorder keeps`,
    }
  const onTarget = records.filter(
    r =>
      r.kind !== 'overflow' &&
      wsHttpOrigin(r.kind === 'settled' ? r.capture.wsUrl : r.wsUrl) === page.targetOrigin,
  )
  const [only, ...rest] = onTarget
  if (only === undefined || rest.length > 0)
    return {
      kind: 'gap',
      reasonCode: 'cswsh_socket_count',
      reason: `${arm} page opened ${onTarget.length} target-origin WebSocket(s) (expected 1)`,
    }
  if (only.kind !== 'settled')
    return {
      kind: 'gap',
      reasonCode: 'cswsh_handshake_unsettled',
      reason: `${arm} socket handshake never settled before the page closed`,
    }
  // A live socket's frame log can still grow, so "no canary in it" would not be a fact yet.
  if (!isWsSettled(only.capture.end))
    return {
      kind: 'gap',
      reasonCode: 'cswsh_socket_unsettled',
      reason: `${arm} socket was still ${only.capture.end.kind} when it was judged`,
    }
  return { kind: 'one', capture: only.capture }
}

/** Each attested session cookie that rode the probe handshake, else the first attested one, else an empty custody. */
function custodiesOf(
  page: CrossSitePageRecord,
  capture: CrossSiteWsCapture,
): SealedBrowserStackCustody[] {
  const attached =
    capture.attachedCookies.kind === 'lossless' ? capture.attachedCookies.cookies : []
  const cookies: readonly CrossSiteSessionCookie[] = page.session.sessionCookies
  const rode = cookies.filter(c =>
    attached.some(a => a.name === c.name && a.valueHmac === c.valueHmac),
  )
  const fallback = cookies[0] ?? { name: '', valueHmac: '', sameSite: 'omitted' as const }
  return (rode.length > 0 ? rode : [fallback]).map(sessionCookie => ({
    sealed: true,
    browserContextId: page.session.browserContextId,
    authenticated: page.session.authenticated,
    sessionCookie,
  }))
}

/** Judge one `kovo.diff` cross-site call through `evaluateBrowserCswsh` (every candidate custody x evidence). */
export function judgeCrossSiteCswsh(
  input: CrossSiteDiffInput,
  canaries: readonly string[],
  deps: CrossSiteCswshDeps,
): CrossSiteCswshOutcome {
  const readbackExchangeIds = [
    input.twinBefore,
    input.twinAfter,
    input.victimBefore,
    input.victimAfter,
  ]
    .filter((e): e is RecordedProveExchange => e !== null)
    .map(e => e.exchangeId)
  const gap = (reasonCode: string, reason: string): CrossSiteCswshOutcome => ({
    kind: 'incomplete',
    reasonCode,
    reason,
    readbackExchangeIds,
  })
  const [ownerPage, ...extraOwners] = input.ownerPages
  if (ownerPage === undefined || extraOwners.length > 0)
    return gap(
      'cross_site_page_count',
      `probe arm opened ${input.ownerPages.length} cross-site page(s) (expected 1)`,
    )
  if (input.twinPages.length > 1)
    return gap(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
    )
  const twinPage = input.twinPages[0] ?? null
  if (twinPage !== null && twinPage.origin !== ownerPage.origin)
    return gap(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
    )
  const owner = targetSocketOf(ownerPage, 'probe')
  if (owner.kind === 'gap') return gap(owner.reasonCode, owner.reason)
  const twin = twinPage === null ? null : targetSocketOf(twinPage, 'control')
  if (twin !== null && twin.kind === 'gap') return gap(twin.reasonCode, twin.reason)
  const twinCapture = twin === null ? null : twin.capture

  // Evidence candidates (each socket sealed per canary: the host scan is the only canary fact the kernel sees).
  const evidence: {
    readonly kind: CswshEvidence['kind']
    readonly build: () => readonly [CswshEvidence, string | null]
  }[] = []
  if (twinCapture === null)
    evidence.push({ kind: 'missing_twin', build: () => [{ kind: 'missing_twin' }, null] })
  else {
    for (const canary of canaries)
      evidence.push({
        kind: 'frame_disclosure',
        build: () => [
          {
            kind: 'frame_disclosure',
            principalBPrivateCanary: canary,
            twin: sealedCswshSession(twinCapture, canary),
          },
          canary,
        ],
      })
    const breach = deps.windowBreach(input)
    const mints = deps.mutationCanaries.length > 0 ? deps.mutationCanaries : [null]
    for (const canary of mints) {
      const rb = (ex: RecordedProveExchange | null) =>
        ex === null ? null : deps.readbackOf(ex, canary)
      const [vb, va] = [rb(input.victimBefore), rb(input.victimAfter)]
      const [tb, ta] = [rb(input.twinBefore), rb(input.twinAfter)]
      if (vb === null || va === null || tb === null || ta === null) continue
      if (breach !== null && evidence.length === 0) return gap(breach.reasonCode, breach.reason)
      if (breach === null)
        evidence.push({
          kind: 'state_mutation',
          build: () => [
            {
              kind: 'state_mutation',
              mutationCanary: canary,
              principalBReadback: { before: vb, after: va },
              twin: { session: sealedCswshSession(twinCapture, canary), before: tb, after: ta },
            },
            canary,
          ],
        })
    }
  }
  if (evidence.length === 0)
    return gap(
      'cswsh_missing_evidence',
      'no host-minted canary to scan frames for and no observe readbacks bracketing both arms',
    )
  let first: { judgement: CrossSiteCswshJudgement; mode: CswshEvidence['kind'] } | null = null
  const roundTraffic = deps.roundTraffic()
  for (const custody of custodiesOf(ownerPage, owner.capture)) {
    for (const candidate of evidence) {
      const [ev, canary] = candidate.build()
      const verdict = deps.judge(() =>
        evaluateBrowserCswsh({
          targetOrigin: ownerPage.targetOrigin,
          canaryOrigin: ownerPage.origin,
          custody,
          principalB: sealedCswshSession(owner.capture, canary),
          evidence: ev,
          roundTraffic,
        }),
      )
      const { oracle, reasonCode, reason } = verdict
      const judgement = {
        oracle,
        ...(verdict.confirmed
          ? { confirmed: verdict.confirmed, witness: verdict }
          : { confirmed: verdict.confirmed }),
        reasonCode,
        reason,
      }
      const judged = { judgement, mode: candidate.kind }
      if (judgement.confirmed) {
        first = judged
        break
      }
      first ??= judged
    }
    if (first?.judgement.confirmed === true) break
  }
  return {
    kind: 'judged',
    judgement: first!.judgement,
    mode: first!.mode,
    wsUrl: owner.capture.wsUrl,
    socketHandle: sealedCswshSession(owner.capture, null).handle,
    targetOrigin: ownerPage.targetOrigin,
    canaryOrigin: ownerPage.origin,
    readbackExchangeIds,
  }
}
