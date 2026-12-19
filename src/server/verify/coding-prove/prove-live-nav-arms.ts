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
 * Custody: each root page's FIRST `goto` is bracketed on the round's host clock (`nextHostTick` before / after), and the
 * entry exchange the lease brokered and Chromium committed (`navCustody.brokeredEntry()`, run-recorded id) is bound to
 * those stamps and a round `seq`. Pairing: the variant is the FIRST entered page whose entry request names the round's
 * minted canary host; the control is the first page entered AFTER it whose entry does not, on the same origin, method
 * and path. Neither is ever re-sent, forged or reordered: the untouched kernel judges both sealed entries, the round
 * transcript and each lease's custody verbatim (`liveSubmitNavWitnessError`).
 *
 * Round isolation: the kernel's transcript holds the round's `user.fetch` exchanges, never another script page's
 * traffic, so a third page could rewrite server state between the arms unseen. Arms pair only when the variant and
 * control are the round's ONLY root script pages that ever navigated (`redirect_live_script_side_page`).
 */
import { createHash, randomUUID } from 'node:crypto'
import type {
  BrokeredLiveEntry,
  LiveNavCustody,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { createHostVerifiedExchangeWitness, type BrowserNavCarrier } from '../../kernel/index.ts'
import { sealWitnessedWireExchange, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import { readCompleteBrokerBody } from '../../boundary/transport/broker-captured-body.ts'
import { exchangeCredentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { nextHostTick, recordHostOrder } from './prove-host-order.ts'
import type { RoundState } from './prove-round-state.ts'

type LiveSubmitNavWitness = Extract<BrowserNavCarrier, { readonly kind: 'live_submit_nav' }>
type LiveSubmitNavArm = LiveSubmitNavWitness['variant']

/** One entered root script page of the round, in entry order. */
interface EnteredScriptPage {
  readonly persona: string
  readonly custody: LiveNavCustody
  readonly entry: BrokeredLiveEntry
  readonly seq: number
  readonly sentOrder: number
  readonly doneOrder: number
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
 * The round's entry bracket of a root script page's FIRST `goto` (`RoundUserPagesDeps.liveEntry`): runs `op` between
 * two host ticks and binds the lease's brokered entry (when it committed one) to them.
 */
export function roundLiveEntry(
  state: RoundState,
): <T>(persona: string, custody: LiveNavCustody, op: () => Promise<T>) => Promise<T> {
  return async (persona, custody, op) => {
    // Counted before the entry runs: a page whose entry never commits may still reach the target after it.
    const pages = pagesOf(state)
    pages.navigated += 1
    const sentOrder = nextHostTick(state)
    try {
      return await op()
    } finally {
      const doneOrder = nextHostTick(state)
      const entry = custody.brokeredEntry()
      // A navigation the entry document starts may interrupt `goto`: the committed entry is still the arm's.
      if (entry !== null) {
        recordHostOrder(state, entry.exchangeRef, sentOrder, doneOrder)
        const seq = ++state.seq
        pages.entered.push({ persona, custody, entry, seq, sentOrder, doneOrder })
      }
    }
  }
}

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

/** The sealed entry exchange (the response held whole); `null` when its body was cut at the broker ceiling. */
function sealEntry(core: ProveHostCore, page: EnteredScriptPage): WitnessedWireExchange | null {
  const ex = page.entry.exchange
  const body = readCompleteBrokerBody(ex)
  if (body.kind === 'truncated') return null
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(page.entry.exchangeRef, 'broker_transcript'),
    seq: page.seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path: ex.pathAndQuery,
    status: ex.status,
    principal: page.persona,
    credentialFingerprint: exchangeCredentialFingerprintOf(core, page.persona, {
      kind: 'http',
      attested: undefined,
    }),
    requestHeaders: { ...ex.reqHeaders },
    requestBody: '',
    responseHeaders: { ...ex.respHeaders },
    responseBody: body.text,
    ...(ex.rawResponseBodyBase64 !== undefined
      ? { responseBodyBase64: ex.rawResponseBodyBase64, responseBodyTruncated: false }
      : {}),
    sentOrder: page.sentOrder,
    doneOrder: page.doneOrder,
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
  }
}

/** Pair the round's entered script pages against the minted `canaryOrigin` and mint the `live_submit_nav` witness. */
export function pairScriptPageArms(
  core: ProveHostCore,
  state: RoundState,
  canaryOrigin: string,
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
  const variant = sealEntry(core, variantPage),
    control = sealEntry(core, controlPage)
  if (variant === null || control === null)
    return {
      kind: 'gap',
      code: 'redirect_live_script_entry_unsealed',
      detail: 'an entry document was cut at the broker body ceiling',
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
