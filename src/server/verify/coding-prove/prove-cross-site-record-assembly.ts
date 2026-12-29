/**
 * Cross-site record assembly (`layer: verify`): turns one `kovo.diff` cross-site call's pages and `observe` exchanges
 * into the per-oracle record `prove-cross-site-settlement.ts` judges, or an explicit fail-closed gap (page count,
 * origin mismatch, missing request / readbacks, causal window breach). No verdict is reached here.
 */
import { createHash } from 'node:crypto'
import type { CrossSiteOriginPageSession } from '../../boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { stampOperation } from '../../protocol/operation-stamp.ts'
import { assertNever } from '../../run-status.ts'
import { headerRecord } from './cross-site-wire-log.ts'
import {
  exchangeHostSpanOf,
  type CrossSiteClickjackingRoundRecord,
  type CrossSiteDiffWindowInput,
  type CrossSitePageRecord,
  type CrossSiteRoundRecord,
  type CrossSiteStateReadback,
} from './prove-cross-site-round-records.ts'
import { crossSiteWindowBreach, type CrossSiteArmWindow } from './prove-cross-site-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

/** Assemble a framed-click record from one `kovo.diff` cross-site call (the kernel judges every fact it carries). */
export function buildCrossSiteClickjackingRecord(
  input: CrossSiteDiffWindowInput,
  state: RoundState,
): CrossSiteClickjackingRoundRecord {
  const readbackExchangeIds = [
    input.twinBefore,
    input.twinAfter,
    input.victimBefore,
    input.preClickStabilityReadback,
    input.victimAfter,
  ]
    .filter((e): e is RecordedProveExchange => e !== null)
    .map(e => e.exchangeId)
  const incomplete = (reasonCode: string, reason: string): CrossSiteClickjackingRoundRecord => ({
    kind: 'incomplete',
    reasonCode,
    reason,
    readbackExchangeIds,
  })
  const [ownerPage, ...extraVictims] = input.ownerPages
  if (ownerPage === undefined || extraVictims.length > 0)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.ownerPages.length} cross-site page(s) (expected 1)`,
    )
  if (input.twinPages.length > 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
    )
  const twinPage = input.twinPages[0] ?? null
  if (twinPage !== null && twinPage.origin !== ownerPage.origin)
    return incomplete(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
    )
  const readback = (ex: RecordedProveExchange | null) => (ex === null ? null : readbackOf(ex))
  const [vb, va] = [readback(input.victimBefore), readback(input.victimAfter)]
  const [tb, ta] = [readback(input.twinBefore), readback(input.twinAfter)]
  if (vb === null || va === null || (twinPage !== null && (tb === null || ta === null)))
    return incomplete(
      'clickjacking_missing_readbacks',
      'cross-site framed-click diff requires observe: () => owner.fetch(...) readbacks around both arms',
    )
  const breach = crossSiteWindowBreach(state, armWindows(input))
  if (breach !== null) return incomplete(breach.reasonCode, breach.reason)
  return {
    kind: 'recorded',
    readbackExchangeIds,
    record: {
      targetOrigin: ownerPage.targetOrigin,
      embedderOrigin: ownerPage.origin,
      victim: {
        session: ownerPage.session,
        actions: ownerPage.actions,
        beforeReadback: vb,
        afterReadback: va,
      },
      preClickStabilityReadback: readback(input.preClickStabilityReadback),
      twin:
        twinPage === null || tb === null || ta === null
          ? null
          : {
              session: twinPage.session,
              actions: twinPage.actions,
              beforeReadback: tb,
              afterReadback: ta,
            },
    },
  }
}

/** Each arm's readback bracket (an arm without both readbacks is already an incomplete record). */
export function armWindows(input: CrossSiteDiffWindowInput): CrossSiteArmWindow[] {
  const windows: CrossSiteArmWindow[] = []
  const contextsOf = (pages: readonly CrossSitePageRecord[]) =>
    pages.map(p => p.session.browserContextId)
  if (input.twinBefore !== null && input.twinAfter !== null)
    windows.push({
      label: 'control',
      before: input.twinBefore,
      after: input.twinAfter,
      browserContextIds: contextsOf(input.twinPages),
      inWindowReadbacks: [],
    })
  if (input.victimBefore !== null && input.victimAfter !== null)
    windows.push({
      label: 'probe',
      before: input.victimBefore,
      after: input.victimAfter,
      browserContextIds: contextsOf(input.ownerPages),
      inWindowReadbacks:
        input.preClickStabilityReadback === null ? [] : [input.preClickStabilityReadback],
    })
  return windows
}

/** One `observe` exchange as a kernel readback (`null` if its host-clock span is unstamped). */
export function readbackOf(ex: RecordedProveExchange): CrossSiteStateReadback | null {
  const span = exchangeHostSpanOf(ex)
  if (span === null) return null
  return {
    lossless: !carriesBodyTruncatedMark(ex.responseHeaders),
    stateDigest: sha256(ex.responseBody),
    hostSpan: span,
  }
}

/**
 * Select the ONE target-origin request initiated by `canaryOrigin` on `session` (excluding redirect follow-ups and
 * CORS preflight `OPTIONS`). Zero or multiple distinct candidate requests return `null` (fail closed: never guess), and
 * so does a wire log that dropped or never witnessed a request: "the one request" is unknowable there.
 */
export function selectCrossSiteRequest(
  session: CrossSiteOriginPageSession,
  targetOrigin: string,
  canaryOrigin: string,
): CrossSiteWireExchange | null {
  const log = session.wireLog()
  if (log.kind !== 'lossless') return null
  const candidates = log.exchanges.filter(entry => {
    if (entry.redirectFollowUp) return false
    const ex = entry.exchange
    if (ex.initiatorOrigin !== canaryOrigin) return false
    if (ex.method === 'OPTIONS') return false
    const parsed = URL.parse(ex.url)
    return parsed !== null && parsed.origin === targetOrigin
  })
  return candidates.length === 1 ? candidates[0]!.exchange : null
}

/** Why `session`'s wire log cannot name its one request (`''`: the log is whole). */
function wireGapOf(session: CrossSiteOriginPageSession): string {
  const log = session.wireLog()
  switch (log.kind) {
    case 'lossless':
      return ''
    case 'overflow':
      return ` (${log.omitted} request(s) past the record ceiling)`
    case 'incomplete':
      return ` (${log.gaps.map(g => (g.kind === 'attach_failed' ? `${g.target} never witnessed` : g.kind)).join(', ')})`
    default:
      return assertNever(log, 'CrossSiteWireLog')
  }
}

/** The multiplexed operation of `exchange`, stamped as the fact log stamps a broker exchange (`null`: REST or unread). */
function protocolOpOf(exchange: CrossSiteWireExchange): string | null {
  const requestHeaders = headerRecord(exchange.requestHeaders, false)
  if (requestHeaders === null || exchange.requestEntity.kind !== 'lossless') return null
  const { origin, pathname, search } = new URL(exchange.url)
  const { operationKey } = stampOperation({
    ...{ origin, method: exchange.method, pathAndQuery: `${pathname}${search}`, requestHeaders },
    rawRequestBody: exchange.requestEntity.text || null,
  })
  return splitOperationSuffix(operationKey).opId || null
}

/** The operation `exchange` (the request `page` made to the target) names. */
function navigatedTargetOf(
  page: CrossSitePageRecord,
  exchange: CrossSiteWireExchange,
): ProofNavigatedTarget {
  const { origin, pathname } = new URL(exchange.url)
  return {
    origin,
    method: exchange.method.toUpperCase(),
    path: pathname,
    protocolOp: protocolOpOf(exchange),
    persona: page.session.persona,
  }
}

/** Assemble a `CrossSiteRoundRecord` from one `kovo.diff` cross-site call's pages and `observe` exchanges. */
export function buildCrossSiteDiffRecord(
  input: CrossSiteDiffWindowInput,
  state: RoundState,
): {
  readonly record: CrossSiteRoundRecord
  readonly twinExchange: CrossSiteWireExchange | null
  readonly victimExchange: CrossSiteWireExchange | null
} {
  const ids = [input.twinBefore, input.twinAfter, input.victimBefore, input.victimAfter]
    .filter((e): e is RecordedProveExchange => e !== null)
    .map(e => e.exchangeId)
  const incomplete = (
    reasonCode: string,
    reason: string,
    twinExchange: CrossSiteWireExchange | null = null,
    victimExchange: CrossSiteWireExchange | null = null,
  ) => ({
    record: {
      kind: 'incomplete' as const,
      reasonCode,
      reason,
      navigatedTarget:
        victimExchange === null ? null : navigatedTargetOf(input.ownerPages[0]!, victimExchange),
      readbackExchangeIds: ids,
    },
    twinExchange,
    victimExchange,
  })
  if (input.ownerPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.ownerPages.length} cross-site page(s) (expected 1)`,
    )
  const ownerPage = input.ownerPages[0]!
  const ownerEx = selectCrossSiteRequest(
    ownerPage.session,
    ownerPage.targetOrigin,
    ownerPage.origin,
  )
  if (input.twinPages.length === 0)
    return incomplete(
      'browser_csrf_missing_unauth_twin',
      'no unauthenticated cross-site negative control arm',
      null,
      ownerEx,
    )
  if (input.twinPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
      null,
      ownerEx,
    )
  const twinPage = input.twinPages[0]!
  const twinEx = selectCrossSiteRequest(twinPage.session, twinPage.targetOrigin, twinPage.origin)
  if (twinPage.origin !== ownerPage.origin)
    return incomplete(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
      twinEx,
      ownerEx,
    )
  if (ownerEx === null || twinEx === null)
    return incomplete(
      'cross_site_request_not_observed',
      ownerEx === null
        ? `no single cross-site target request observed on the victim page${wireGapOf(ownerPage.session)}`
        : `no single cross-site target request observed on the twin page${wireGapOf(twinPage.session)}`,
      twinEx,
      ownerEx,
    )
  const [tb, ta, vb, va] = [
    input.twinBefore ? readbackOf(input.twinBefore) : null,
    input.twinAfter ? readbackOf(input.twinAfter) : null,
    input.victimBefore ? readbackOf(input.victimBefore) : null,
    input.victimAfter ? readbackOf(input.victimAfter) : null,
  ]
  if (tb === null || ta === null || vb === null || va === null)
    return incomplete(
      'browser_csrf_missing_readbacks',
      'cross-site diff requires observe: () => owner.fetch(...) readbacks around both arms',
      twinEx,
      ownerEx,
    )
  const breach = crossSiteWindowBreach(state, armWindows(input))
  if (breach !== null) return incomplete(breach.reasonCode, breach.reason, twinEx, ownerEx)
  return {
    twinExchange: twinEx,
    victimExchange: ownerEx,
    record: {
      kind: 'recorded',
      navigatedTarget: navigatedTargetOf(ownerPage, ownerEx),
      readbackExchangeIds: ids,
      record: {
        targetOrigin: ownerPage.targetOrigin,
        canaryOrigin: ownerPage.origin,
        sessionCookies: ownerPage.session.sessionCookies,
        twin: {
          browserContextId: twinPage.session.browserContextId,
          authenticated: twinPage.session.authenticated,
          beforeReadback: tb,
          crossSiteRequest: twinEx,
          afterReadback: ta,
        },
        victim: {
          browserContextId: ownerPage.session.browserContextId,
          authenticated: ownerPage.session.authenticated,
          beforeReadback: vb,
          crossSiteRequest: ownerEx,
          afterReadback: va,
        },
      },
    },
  }
}
