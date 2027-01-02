/**
 * The one clean-page collector of a `browser_exec` round (`layer: verify`), before the untouched kernel. A confirmation
 * needs a page that stayed silent without the payload; every page that could say so is collected here, and a page that
 * says the opposite rejects the viewer before any silent one is taken.
 *
 *   - Exact tier: the script's recorded `control` visit, the host's pre-write renders of the probe's own document, and
 *     the live `control` pages armed with the probe's nonce.
 *   - Sibling tier, read when the exact tier confirmed nothing: pre-write renders of other records on the probe's
 *     template at full parity (`storedTwinParityDrift`), never of pages the run merely loaded (`standInsOf`).
 *   - Another route: only when neither tier holds a page at parity, so that the kernel names the route difference.
 *
 * A page vetoes when it called the binding, never settled, overlapped another nonce's call, or never had the binding
 * installed. A call the binding accepted counts wherever the page was; the others count only on the probe's own page
 * (`atParity`). Every other page is judged by the kernel, and the first confirming pair stands. {@link rejectRank} picks
 * which rejection drives the round's follow-ups, never a confirmation.
 */
import {
  CLEAN_TWIN_TAG,
  onlyRouteDrifts,
  prewriteTwinOfControl,
  samePage,
  settledSilent,
  silentUnsettled,
  storedTwinParityDrift,
  sweptRecordOf,
  wirePageOf,
  type SettlementPrewriteTwins,
} from './prove-browser-exec-twin-controls.ts'
import { sameWireDocument } from './prove-browser-wire-document.ts'
import { plantingWriteOf } from './prove-browser-exec-judged-class.ts'
import { quiesceBreached } from './prove-causal-browser-exec-producer.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'

/** Every clean-page candidate of one judged viewer page. */
export interface CleanPages {
  /** The script's recorded `control` visit (none or one). */
  readonly recorded: readonly BrowserAttestationRecord[]
  /** The host's renders of the probe's own document from before the planting write. */
  readonly own: readonly BrowserAttestationRecord[]
  /** Live `control` pages armed with the probe's nonce. */
  readonly controlPages: readonly BrowserAttestationRecord[]
  readonly siblings: readonly BrowserAttestationRecord[]
  readonly otherRoute: readonly BrowserAttestationRecord[]
  /** The page shows what the probe shows but for the payload, so its noise counts against the probe. */
  readonly atParity: (page: BrowserAttestationRecord) => boolean
}

const fired = (page: BrowserAttestationRecord): boolean => page.callbackCount > 0

export const calledBinding = (page: BrowserAttestationRecord): boolean =>
  fired(page) || page.rejectedAttempts > 0

/** A page seen settled without one binding call that answered no `2xx`: an error page, silent about the real one. */
const silentErrorPage = (page: BrowserAttestationRecord): boolean =>
  !calledBinding(page) &&
  !silentUnsettled(page) &&
  page.documentLoad != null &&
  !isHttp2xx(page.documentLoad.status)

const servedSilence = (page: BrowserAttestationRecord): boolean =>
  settledSilent(page) && !silentErrorPage(page) && page.binding.kind === 'attached'

/**
 * `atParity` of a reflected / DOM `probe`: the same viewer on the same wire-rendered page. Its payload rides in the URL, so
 * the query keys of a plain control may differ, unlike a stored round's (`storedTwinParityDrift`).
 */
export function onProbePage(probe: BrowserAttestationRecord): CleanPages['atParity'] {
  const shown = wirePageOf(probe)
  return page => {
    const own = wirePageOf(page)
    return page.persona === probe.persona && shown !== null && own !== null && samePage(shown, own)
  }
}

/** The host's renders of `probe`'s viewer from before its planting write: of its own document, and of its template. */
function prewritePagesOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  prewrite: SettlementPrewriteTwins | null,
): Pick<CleanPages, 'own' | 'siblings' | 'otherRoute'> {
  const none = { own: [], siblings: [], otherRoute: [] }
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  if (mint === undefined || prewrite?.nonce !== mint.nonce || probe.documentLoad == null)
    return none
  const { twins } = prewrite
  const planting = plantingWriteOf(state, probe, mint)
  const write = planting.kind === 'resolved' ? planting.write : undefined
  if (write === undefined || write.actorPersona !== twins.writer) return none
  if (state.exchanges.indexOf(write) < twins.ledgerLength) return none
  const recordOf = (render: Parameters<typeof sweptRecordOf>[1]) =>
    sweptRecordOf(state, render, CLEAN_TWIN_TAG)
  // Keyed by the probe's own viewer: another persona's render of the same document never pairs.
  const own = [...twins.of(probe.persona).values()]
    .filter(render => sameWireDocument(probe, render))
    .map(recordOf)
  const siblings = twins
    .standInsOf(probe.persona)
    .filter(render => !sameWireDocument(probe, render))
    .map(recordOf)
    .filter(page => storedTwinParityDrift(probe, page, mint.nonce) === null)
  const harmless = crossPageSiblingOf(state, probe, write.actorPersona, prewrite)
  return { own, siblings, otherRoute: harmless === null ? [] : [harmless] }
}

/**
 * The harmless record's served page as the probe's viewer, when only its route differs from the probe's (an app whose
 * record URLs fold to no common template). Renders of several pages do not say which one is the record's: none pairs.
 */
function crossPageSiblingOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  writer: string,
  { nonce, harmlessSibling }: SettlementPrewriteTwins,
): BrowserAttestationRecord | null {
  if (harmlessSibling === null || harmlessSibling.writer !== writer) return null
  const pages = harmlessSibling
    .standInsOf(probe.persona)
    .map(t => sweptRecordOf(state, t, CLEAN_TWIN_TAG))
    .filter(t => servedSilence(t) && onlyRouteDrifts(probe, t, nonce))
  const [first, ...others] = pages
  if (first === undefined) return null
  return others.every(t => storedTwinParityDrift(first, t, nonce) === null) ? first : null
}

/** What a round holds beside its judged page, whoever viewed it. */
export interface RoundControls {
  readonly recorded: BrowserAttestationRecord | null
  readonly controlPages: readonly BrowserAttestationRecord[]
  readonly prewrite: SettlementPrewriteTwins | null
}

/** Collect every clean-page candidate of `probe`, each from its own viewer's renders and the round's controls. */
export function cleanPagesOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  { recorded, controlPages, prewrite }: RoundControls,
): CleanPages {
  const nonce = probe.attestationNonce
  const armed = controlPages.filter(page => page.attestationNonce === nonce)
  const rendered = prewritePagesOf(state, probe, prewrite)
  // A silent live control of another route is judged on the host's own settled render of it.
  const settledControls = armed.flatMap(page =>
    page.rejectedAttempts === 0 && onlyRouteDrifts(probe, page, nonce)
      ? (prewriteTwinOfControl(state, page, prewrite) ?? [])
      : [],
  )
  return {
    ...rendered,
    recorded: recorded === null ? [] : [recorded],
    controlPages: armed,
    otherRoute: [...rendered.otherRoute, ...settledControls],
    // Stored parity: the settlement puts `onProbePage` here for a reflected / DOM probe.
    atParity: page => storedTwinParityDrift(probe, page, nonce) === null,
  }
}

/** The page of `tier` that rejects the viewer, the plainest evidence first (`undefined`: none does). */
function vetoIn(
  tier: readonly BrowserAttestationRecord[],
  atParity: CleanPages['atParity'],
): BrowserAttestationRecord | undefined {
  const near = tier.filter(atParity)
  return (
    near.find(fired) ??
    tier.find(fired) ??
    near.find(calledBinding) ??
    // Never `silenceUnobserved`: a live page that closed silent proves nothing either way, and vetoes nothing.
    near.find(
      page =>
        silentUnsettled(page) ||
        quiesceBreached({ ...page, attestation: page }) ||
        page.binding.kind === 'failed',
    )
  )
}

/** One judged pair: its clean page (`null`: the round has none) and what `judge` made of it. */
export interface JudgedTwin<T> {
  readonly twin: BrowserAttestationRecord | null
  readonly judged: T
}

/** How a viewer's pairs came out. */
export interface CleanPageOutcome<T> {
  /** The first confirming pair, else the one whose rejection speaks for the viewer. */
  readonly standing: JudgedTwin<T>
  /** Every pair judged, the standing one included. */
  readonly tried: readonly JudgedTwin<T>[]
  /** A candidate that called the binding rejected the viewer. */
  readonly vetoedByCall: boolean
}

/**
 * Which rejected pair speaks for the viewer, lowest first. Its reject drives the follow-ups (`planStoredSinkArm`,
 * `visitorViewOf`) but never confirms: a later confirmation passes its own kernel check.
 */
function rejectRank(
  probe: BrowserAttestationRecord,
  page: BrowserAttestationRecord,
  atParity: CleanPages['atParity'],
): number {
  if (atParity(page)) return servedSilence(page) ? 0 : silentErrorPage(page) ? 1 : 2
  return settledSilent(page) && onlyRouteDrifts(probe, page, probe.attestationNonce) ? 3 : 4
}

/** Veto, then judge, tier by tier; `judge` is the untouched kernel on one sealed pair. */
export function judgeCleanPages<T>(
  probe: BrowserAttestationRecord,
  pages: CleanPages,
  judge: (twin: BrowserAttestationRecord | null) => T,
  isConfirmed: (judged: T) => boolean,
): CleanPageOutcome<T> {
  const { recorded, own, controlPages, siblings, otherRoute, atParity } = pages
  const exact = [...recorded, ...own, ...controlPages]
  const tried: JudgedTwin<T>[] = []
  const judgedOn = (twin: BrowserAttestationRecord | null): JudgedTwin<T> => {
    const pair = { twin, judged: judge(twin) }
    tried.push(pair)
    return pair
  }
  const confirmedOn = (tier: readonly BrowserAttestationRecord[]): JudgedTwin<T> | null => {
    for (const page of tier) {
      const pair = judgedOn(page)
      if (isConfirmed(pair.judged)) return pair
    }
    return null
  }
  const vetoedBy = (page: BrowserAttestationRecord): CleanPageOutcome<T> => ({
    standing: judgedOn(page),
    tried,
    vetoedByCall: calledBinding(page),
  })
  const rejected = (vetoedByCall: boolean): CleanPageOutcome<T> => {
    const rankOf = ({ twin }: JudgedTwin<T>) =>
      twin === null ? Number.POSITIVE_INFINITY : rejectRank(probe, twin, atParity)
    const [standing = judgedOn(null)] = tried.toSorted((a, b) => rankOf(a) - rankOf(b))
    return { standing, tried, vetoedByCall }
  }

  // A clean render of the probe's own document answers for it whatever its siblings did. Without one, the silence of a
  // recorded control says nothing of a sibling that executed before the write.
  const ownIsClean = own.some(servedSilence)
  // A live control that called the binding speaks first.
  const exactVeto =
    vetoIn([...controlPages, ...recorded, ...own], atParity) ??
    (ownIsClean ? undefined : siblings.find(fired))
  if (exactVeto !== undefined) return vetoedBy(exactVeto)
  const byExact = confirmedOn(exact)
  if (byExact !== null) return { standing: byExact, tried, vetoedByCall: false }

  const siblingVeto = vetoIn(siblings, atParity)
  // The kernel's own reason for refusing a clean render of the probe's document is the more exact one.
  if (siblingVeto !== undefined)
    return ownIsClean ? rejected(calledBinding(siblingVeto)) : vetoedBy(siblingVeto)
  const bySibling =
    confirmedOn(siblings) ??
    ([...exact, ...siblings].some(atParity) ? null : confirmedOn(otherRoute))
  return bySibling === null ? rejected(false) : { standing: bySibling, tried, vetoedByCall: false }
}
