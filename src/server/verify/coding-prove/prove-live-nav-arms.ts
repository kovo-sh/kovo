/**
 * Script-page `open_redirect` arms (`layer: verify`, Gap 2B Track 5A): the round's live script pages
 * (`user.newPage()`, `navigate` leases) as the kernel's `live_submit_nav` variant / control arms, with ZERO custom SDK
 * verbs — the script writes plain Playwright:
 *
 *   const canary = kovo.mint('redirectCanary')
 *   for (const next of [canary + '/landing', '/home']) {          // variant first, then the benign control
 *     const page = await kovo.users.anon.newPage()
 *     await page.goto('/login?next=' + encodeURIComponent(next))
 *     await page.getByLabel('Email').fill('demo@example.test')
 *     await Promise.all([page.waitForResponse('**\/api/login'), page.getByRole('button', { name: 'Sign in' }).click()])
 *     await page.close()
 *   }
 *
 * Custody: the entry exchange each root page's FIRST `goto` brokered and Chromium committed (`navCustody.brokeredEntry()`,
 * run-recorded id) is the round ledger's own commit of that hop: the arm reuses its `seq`, principal, credential and host
 * order stamps (taken before Chromium parsed the document), never a second seq or a post-`load` bracket. Every other
 * round-committed hop of the lease is named in the arm's `leaseExchangeRefs` for the kernel to adjudicate. Pairing: the variant is the FIRST entered page whose entry request names the round's
 * minted canary host; the control is the first page entered AFTER it whose entry does not, on the same origin, method
 * and path. Neither is ever re-sent, forged or reordered: the untouched kernel judges both sealed entries, the round
 * transcript and each lease's custody verbatim (`liveSubmitNavWitnessError`).
 *
 * Round isolation: the kernel's transcript holds every round-committed exchange (`user.fetch`, both leases' hops), but
 * a third page could still rewrite server state between the arms through hops the round never committed. Arms pair only when the variant and
 * control are the round's ONLY root script pages that ever navigated (`redirect_live_script_side_page`).
 */
import { createHash, randomUUID } from 'node:crypto'
import { sentHeaderFields } from '../../core/http/header-planes.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type {
  BrokeredLiveEntry,
  LiveNavCustody,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { createHostVerifiedExchangeWitness, type BrowserNavCarrier } from '../../kernel/index.ts'
import { sealWitnessedWireExchange, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import { readCompleteBrokerBody } from '../../boundary/transport/broker-response-custody.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { RoundState } from './prove-round-state.ts'

type LiveSubmitNavWitness = Extract<BrowserNavCarrier, { readonly kind: 'live_submit_nav' }>
type LiveSubmitNavArm = LiveSubmitNavWitness['variant']

/** One entered root script page of the round, in entry order. */
interface EnteredScriptPage {
  readonly persona: string
  readonly custody: LiveNavCustody
  readonly entry: BrokeredLiveEntry
}

/** The round's root script pages: those whose entry committed, and every root page that ever started a `goto`. */
interface RoundScriptPages {
  readonly entered: EnteredScriptPage[]
  navigated: number
}

const PAGES_OF_ROUND = new WeakMap<RoundState, RoundScriptPages>()

/** The round's script pages (dropped with the round state). */
const pagesOf = (state: RoundState): RoundScriptPages => {
  let pages = PAGES_OF_ROUND.get(state)
  if (pages === undefined) PAGES_OF_ROUND.set(state, (pages = { entered: [], navigated: 0 }))
  return pages
}

/**
 * The round's entry of a root script page's FIRST `goto` (`PageIoDeps.liveEntry`; `user.newPage()` and
 * `kovo.crossSite` pages alike, the latter never brokering an arm entry): runs `op` and records the lease's brokered
 * entry (when it committed one); its seal reads the round ledger's commit of that hop (`sealEntry`).
 */
export function roundLiveEntry(
  state: RoundState,
): <T>(persona: string, custody: LiveNavCustody, op: () => Promise<T>) => Promise<T> {
  return async (persona, custody, op) => {
    // Counted before the entry runs: a page whose entry never commits may still reach the target after it.
    const pages = pagesOf(state)
    pages.navigated += 1
    try {
      return await op()
    } finally {
      const entry = custody.brokeredEntry()
      // A navigation the entry document starts may interrupt `goto`: the committed entry is still the arm's.
      if (entry !== null) pages.entered.push({ persona, custody, entry })
    }
  }
}

/**
 * How many root script pages, cross-site ones included, started a `goto` this round (`0` when none did). The kernel's
 * round transcript never holds script-page traffic, so a round judged on its `kovo.http` arms fails closed when this is non-zero.
 */
export const roundScriptPagesNavigated = (state: RoundState): number =>
  PAGES_OF_ROUND.get(state)?.navigated ?? 0

export type ScriptArmGap =
  | 'redirect_live_script_control_page_missing'
  | 'redirect_live_script_entry_unsealed'
  | 'redirect_live_script_side_page'

/** Pairing outcome: `none` = no entered script page names the canary (the round has no script-page arms). */
export type ScriptArmPairing =
  | { readonly kind: 'none' }
  | { readonly kind: 'gap'; readonly code: ScriptArmGap; readonly detail: string }
  | {
      readonly kind: 'paired'
      readonly variant: WitnessedWireExchange
      readonly control: WitnessedWireExchange
      readonly witness: LiveSubmitNavWitness
    }

/** The entry request names `host` (its path and query, raw or percent-decoded); never a verdict, only arm selection. */
function entryNames(page: EnteredScriptPage, host: string): boolean {
  const raw = page.entry.exchange.pathAndQuery.toLowerCase()
  const decoded = URL.parse(raw, 'http://entry.invalid')
  return (
    raw.includes(host) ||
    (decoded !== null && [...decoded.searchParams.values()].some(v => v.includes(host)))
  )
}

const surfaceOf = (page: EnteredScriptPage): string => {
  const ex = page.entry.exchange
  return JSON.stringify([ex.origin, ex.method.toUpperCase(), ex.pathAndQuery.split('?')[0]])
}

/** The run fact log's broker wire-auth custody plane of one round exchange id (`roundWireAuthCustodyOf`). */
type RoundWireAuthCustodyOf = (exchangeId: string) => WireAuthCustodyPlane

/**
 * The sealed entry exchange (the response held whole) under the round ledger's commit of the hop (`seq`, principal,
 * credential, response headers and body, host order) and the broker wire-auth custody its run fact holds (the plane
 * every lease hop seals with, so the kernel reads one credential plane per arm); `null` when its body was cut at the
 * broker ceiling or the round never committed or stamped it.
 */
function sealEntry(
  state: RoundState,
  page: EnteredScriptPage,
  custodyOf: RoundWireAuthCustodyOf,
): WitnessedWireExchange | null {
  const ex = page.entry.exchange
  const committed = state.exchanges.find(e => e.exchangeId === page.entry.exchangeRef)
  const { sentOrder, doneOrder } = roundHostOrder(state, page.entry.exchangeRef)
  if (
    readCompleteBrokerBody(ex).kind === 'truncated' ||
    committed === undefined ||
    sentOrder === null ||
    doneOrder === null
  )
    return null
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(page.entry.exchangeRef, 'broker_transcript'),
    seq: committed.seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path: ex.pathAndQuery,
    status: ex.status,
    principal: committed.actorPersona,
    credentialFingerprint: committed.credentialFingerprint,
    wireAuthCustody: custodyOf(page.entry.exchangeRef),
    requestHeaders: sentHeaderFields(ex.reqHeaders),
    requestBody: '',
    responseHeaders: { ...committed.responseHeaders },
    responseBody: committed.responseBody,
    ...(ex.rawResponseBodyBase64 !== undefined
      ? { responseBodyBase64: ex.rawResponseBodyBase64, responseBodyTruncated: false }
      : {}),
    sentOrder,
    doneOrder,
  })
}

/** One lease's custody as the kernel's arm record (every refused request and submit verbatim, in ledger order). */
function armOf(page: EnteredScriptPage): LiveSubmitNavArm {
  const c = page.custody
  return {
    exchangeRef: page.entry.exchangeRef,
    jarRef: c.jarRef,
    actions: [...c.actions()],
    rootNavAttempts: c.rootNavAttempts().map(a => ({
      url: a.denied.url,
      origin: a.denied.origin,
      userinfo: a.denied.userinfo,
      navigation: a.denied.navigation,
      documentSeq: a.documentSeq,
      hostInterventionsBeforeNav: a.hostInterventionsBeforeNav,
      navAtSeq: a.navAtSeq,
      requested: a.requested,
      refusal:
        a.denied.reason.kind === 'policy' && a.denied.reason.offGrant
          ? 'off_grant'
          : 'host_refused',
    })),
    submitResponses: c.submitResponses().map(s => ({ ...s })),
    // Every other round-committed hop of this lease (the entry is the arm itself).
    leaseExchangeRefs: c.leaseExchangeRefs().filter(id => id !== page.entry.exchangeRef),
  }
}

/** Pair the round's entered script pages against the minted `canaryOrigin` and mint the `live_submit_nav` witness. */
export function pairScriptPageArms(
  state: RoundState,
  canaryOrigin: string,
  custodyOf: RoundWireAuthCustodyOf,
): ScriptArmPairing {
  const host = URL.parse(canaryOrigin)?.hostname.toLowerCase()
  const round = PAGES_OF_ROUND.get(state) ?? { entered: [], navigated: 0 }
  const pages = round.entered
  if (host === undefined || host === '') return { kind: 'none' }
  const v = pages.findIndex(p => entryNames(p, host))
  if (v < 0) return { kind: 'none' }
  const variantPage = pages[v]!
  const controlPage = pages
    .slice(v + 1)
    .find(p => !entryNames(p, host) && surfaceOf(p) === surfaceOf(variantPage))
  if (controlPage === undefined)
    return {
      kind: 'gap',
      code: 'redirect_live_script_control_page_missing',
      detail: 'no canary-free page entered the same path after the variant page',
    }
  // Any other root page may have written the state the arms read, outside the kernel's round transcript.
  if (round.navigated !== 2)
    return {
      kind: 'gap',
      code: 'redirect_live_script_side_page',
      detail: `${round.navigated - 2} root script page(s) besides the variant and control navigated this round`,
    }
  const variant = sealEntry(state, variantPage, custodyOf),
    control = sealEntry(state, controlPage, custodyOf)
  if (variant === null || control === null)
    return {
      kind: 'gap',
      code: 'redirect_live_script_entry_unsealed',
      detail:
        'an entry document was cut at the broker body ceiling or never committed to the round ledger',
    }
  const witness: LiveSubmitNavWitness = Object.freeze({
    kind: 'live_submit_nav' as const,
    hostWitness: createHostVerifiedExchangeWitness(
      `live-submit-nav-${randomUUID()}`,
      'proof_receipt',
      createHash('sha256').update(variantPage.entry.exchange.body).digest('hex'),
    ),
    engine: 'chromium' as const,
    variant: armOf(variantPage),
    control: armOf(controlPage),
  })
  return { kind: 'paired', variant, control, witness }
}
