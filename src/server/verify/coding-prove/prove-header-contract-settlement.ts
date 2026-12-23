/**
 * `header_contract` / `open_redirect` live-browser navigation settlement (`layer: verify`): the ONE producer of the
 * kernel's `live_nav` carrier for a 2xx script-navigation redirect. The kernel first judges the round with no witness;
 * only its own "no redirect carrier" rejection of a `2xx` HTML variant (`rendersAsBrowserDocument`) renders the arms.
 *
 * Both sealed arms render concurrently, each in its own live page lease (`ScopedBrowserRuntime.openLivePage`, `sealed`
 * entry): its own Chromium, its own forked broker session jar, the exact sealed response bytes as the root entry
 * document (so the arm binds to the sealed exchange id), every later request riding the WireTap (in-grant subresources
 * brokered under the lease jar, everything else refused locally and stamped on the lease's `WireTapNavLedger`; no
 * socket ever reaches the canary). The witness carries each lease's host custody verbatim (jar id, sealed entry ref,
 * every refused request with its document sequence, activation and prior host interventions, the non-entry action
 * transcript), and `evaluateHeaderContract` -> `liveNavWitnessError` alone decides what it proves. Never fabricated: a
 * gap (no browser runtime, an arm not held whole, a lease that never rendered its entry) mints no witness, so the kernel
 * keeps its fail-closed rejection and the gap is returned for the rejection hint.
 *
 * Script pages (Gap 2B Track 5A): a round whose `open_redirect` arms are plain Playwright script pages instead of
 * role-tagged `kovo.http` exchanges is paired by `pairScriptPageArms` (`prove-live-nav-arms.ts`: the canary-carrying
 * entry first, a canary-free same-path entry after it) and judged once, with its minted `live_submit_nav` witness.
 */
import { createHash, randomUUID } from 'node:crypto'
import type {
  HostScopedLivePage,
  LiveNavCustody,
  SealedEntryDocument,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../boundary/browser/wire-tap.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateHeaderContract,
  type BrowserNavCarrier,
  type KernelWitnessedVerdict,
} from '../../kernel/index.ts'
import {
  type HeaderContractInput,
  type HeaderContractVerdict,
  type OpenRedirectInput,
} from '../../kernel/oracles/header-contract.ts'
import { wireHeaderValues, type WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { openLivePageWriteSeal, type LivePageWriteSeal } from './prove-live-page-write-seal.ts'
import { rendersAsBrowserDocument } from './prove-explore-redirect-canary.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { pairScriptPageArms, type ScriptArmGap } from './prove-live-nav-arms.ts'
import { roundWireAuthCustodyOf } from './support/seal-round-exchange.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { roundBrowserQuiesceOf } from './prove-round-quiesce.ts'
import type { RoundState } from './prove-round-state.ts'

type LiveNavWitness = Extract<BrowserNavCarrier, { readonly kind: 'live_nav' }>
type LiveNavArm = LiveNavWitness['variant']

/** The kernel's own "this 2xx variant carries no proven redirect" rejections (every other rejection is final). */
const noRedirectCarrier = (code: string | null): boolean =>
  code === 'redirect_variant_not_3xx' || code === 'redirect_location_not_canary_origin'

export type LiveNavWitnessGap =
  | 'redirect_browser_runtime_unbound'
  | 'redirect_browser_document_unsealed'
  | 'redirect_browser_lease_unavailable'
  | 'redirect_browser_entry_not_rendered'
  | 'redirect_browser_live_write_refused'

/** Settled verdict plus the exact kernel input it judged (witness included) for the KIS tap. */
export interface OpenRedirectNavSettlement {
  readonly verdict: KernelWitnessedVerdict<HeaderContractVerdict>
  readonly input: OpenRedirectInput
  /** Host diagnostic of a witness that could not be minted (`''` when none). */
  readonly witnessGap: string
}

/** The sealed response as the arm's entry document: exact sealed bytes, never a refetch. `null` = not held whole. */
function sealedEntryOf(ex: WitnessedWireExchange): SealedEntryDocument | null {
  const url = URL.parse(ex.path, ex.origin)
  const { values, malformed } = wireHeaderValues(ex.responseHeaders)
  if (!url || malformed || ex.status === null) return null
  const body =
    ex.responseBodyBase64 !== undefined
      ? ex.responseBodyTruncated === false
        ? Buffer.from(ex.responseBodyBase64, 'base64')
        : null
      : typeof ex.responseBody === 'string'
        ? ex.responseBody
        : null
  if (body === null) return null
  const headers = [...values].flatMap(([name, list]) => list.map(v => [name, v] as const))
  return {
    exchangeRef: ex.hostWitness.signedExchangeId,
    url: url.href,
    status: ex.status,
    headers,
    body,
  }
}

/** One lease's custody as the kernel's arm record (refused requests verbatim, in ledger order). */
function liveArmOf(custody: LiveNavCustody, exchangeRef: string): LiveNavArm {
  return {
    exchangeRef,
    jarRef: custody.jarRef,
    actions: [...custody.actions()],
    rootNavAttempts: custody.rootNavAttempts().map(a => ({
      url: a.denied.url,
      origin: a.denied.origin,
      userinfo: a.denied.userinfo,
      navigation: a.denied.navigation,
      documentSeq: a.documentSeq,
      activation: a.activation,
      hostInterventionsBeforeNav: a.hostInterventionsBeforeNav,
    })),
  }
}

type ArmRender =
  | { readonly kind: 'rendered'; readonly arm: LiveNavArm }
  | { readonly kind: 'gap'; readonly code: LiveNavWitnessGap; readonly detail: string }

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Render one sealed arm in its own live lease, let it settle, tear it down, and read its custody. */
async function renderArm(
  runtime: ProveBrowserPort,
  persona: string,
  doc: SealedEntryDocument,
  signal: AbortSignal,
  seal: LivePageWriteSeal,
): Promise<ArmRender> {
  let page: HostScopedLivePage
  try {
    page = await runtime.openLivePage(persona, {
      signal,
      // Replaced by the round's own admission (`forRound` -> `withBrowserQuiesce`).
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: seal.requestGuard,
      dialogNonces: [],
      entry: { kind: 'sealed', document: doc },
      // A sealed arm rides its own forked jar: one arm's rotations never reach its twin.
      jar: { jar: 'lease' },
    })
  } catch (err) {
    // Round cancellation stays a cancellation; any other open failure is the arm's gap.
    signal.throwIfAborted()
    return { kind: 'gap', code: 'redirect_browser_lease_unavailable', detail: errText(err) }
  }
  let settleError: unknown = null
  try {
    await page.goto(doc.url, { waitUntil: 'networkidle' })
  } catch (err) {
    // A navigation the document starts interrupts `goto`; what the lease recorded until then still holds.
    settleError = err
  } finally {
    await page.close()
  }
  const refused = seal.refused()
  if (refused !== null)
    return { kind: 'gap', code: 'redirect_browser_live_write_refused', detail: refused.message }
  const ref = page.navCustody.entryExchangeRef()
  if (ref !== doc.exchangeRef)
    return {
      kind: 'gap',
      code: 'redirect_browser_entry_not_rendered',
      detail: settleError === null ? 'the sealed entry was never requested' : errText(settleError),
    }
  return { kind: 'rendered', arm: liveArmOf(page.navCustody, ref) }
}

/**
 * `open_redirect` settlement: the witness-free verdict is relayed unless the kernel found no redirect carrier on a 2xx
 * HTML variant; then both sealed arms render in live leases and the kernel re-judges with the minted `live_nav` witness.
 */
export async function settleOpenRedirectLiveNav(
  core: ProveHostCore,
  state: RoundState,
  arms: Omit<OpenRedirectInput, 'browserNavWitness'>,
  recorded: { readonly variant: RecordedProveExchange; readonly control: RecordedProveExchange },
): Promise<OpenRedirectNavSettlement> {
  const bare: OpenRedirectInput = { ...arms, browserNavWitness: null }
  const first = evaluateHeaderContract(bare)
  const relay = (witnessGap: string) => ({ verdict: first, input: bare, witnessGap })
  if (
    first.confirmed ||
    !noRedirectCarrier(first.rejectedBy) ||
    !rendersAsBrowserDocument(recorded.variant)
  )
    return relay('')
  const gap = (code: LiveNavWitnessGap, detail: string) => {
    core.onCounter?.(`coding_prove.live_nav_witness.${code}`)
    return relay(`host live browser navigation witness: ${code} (${detail})`)
  }
  if (core.browser.kind !== 'bound')
    return gap('redirect_browser_runtime_unbound', core.browser.reason)
  const variantDoc = sealedEntryOf(arms.variantProbe),
    controlDoc = sealedEntryOf(arms.benignControl)
  if (!variantDoc || !controlDoc)
    return gap('redirect_browser_document_unsealed', 'a sealed arm response is not held whole')
  const runtime = core.browser.forRound(roundBrowserQuiesceOf(core, state))
  const signal = effectiveRoundSignal(state.signal)
  const seal = () => openLivePageWriteSeal(core, state)
  // Both arms render at once (own Chromium, own jar each): no arm waits on the other.
  const [variant, control] = await Promise.all([
    renderArm(runtime, recorded.variant.actorPersona, variantDoc, signal, seal()),
    renderArm(runtime, recorded.control.actorPersona, controlDoc, signal, seal()),
  ])
  if (variant.kind === 'gap') return gap(variant.code, `variant: ${variant.detail}`)
  if (control.kind === 'gap') return gap(control.code, `control: ${control.detail}`)
  const witness: LiveNavWitness = Object.freeze({
    kind: 'live_nav' as const,
    hostWitness: createHostVerifiedExchangeWitness(
      `live-nav-${randomUUID()}`,
      'proof_receipt',
      createHash('sha256').update(variantDoc.body).digest('hex'),
    ),
    engine: 'chromium' as const,
    variant: variant.arm,
    control: control.arm,
  })
  core.onCounter?.('coding_prove.live_nav_witness.minted')
  const input: OpenRedirectInput = { ...arms, browserNavWitness: witness }
  return { verdict: evaluateHeaderContract(input), input, witnessGap: '' }
}

/**
 * Kernel-Input Snapshot tap of every `header_contract` kernel evaluation (confirmed AND rejected): the exact evaluated
 * input + verdict into the run's KIS port; an unavailable port is counted, the same way the tenancy tap counts it.
 */
export function tapHeaderContract(
  core: ProveHostCore,
  input: HeaderContractInput,
  verdict: HeaderContractVerdict,
): void {
  const snapshots = core.kernelSnapshots
  if (snapshots.kind === 'bound') snapshots.onHeaderContractEvaluated(input, verdict)
  else core.onCounter?.(`coding_prove.kis_unavailable.${snapshots.reason}`)
}

/** A script-page `open_redirect` settlement: the verdict, its exact kernel input, and the two entry exchange ids. */
export interface ScriptPageRedirectSettlement extends OpenRedirectNavSettlement {
  readonly kind: 'judged'
  /** Request path + query of the variant entry (the settlement's path template source). */
  readonly variantPath: string
  /** Control then variant entry exchange ids (run-recorded). */
  readonly exchangeIds: readonly [string, string]
}

/**
 * Script-page `open_redirect` outcome: `judged` (the kernel's verdict), `unpaired` (no entered script page carries the
 * round's canary: the round has no script-page arms), or `gap` (script-page arms the host could not pair, by code).
 */
export type ScriptPageRedirectOutcome =
  | ScriptPageRedirectSettlement
  | { readonly kind: 'unpaired' }
  | { readonly kind: 'gap'; readonly code: ScriptArmGap; readonly detail: string }

/**
 * `open_redirect` over the round's script pages: `unpaired` when no entered script page carries the round's canary,
 * `gap` when its pairing has a gap (the caller rejects with the gap's own code); else the kernel's verdict over the
 * sealed entries, the whole round transcript (`seal` = the round's exchange seal) and the minted `live_submit_nav`
 * witness.
 */
export function settleOpenRedirectScriptPages(
  core: ProveHostCore,
  state: RoundState,
  canaryOrigin: string,
  seal: (e: RoundState['exchanges'][number]) => WitnessedWireExchange,
): ScriptPageRedirectOutcome {
  const paired = pairScriptPageArms(state, canaryOrigin, id => roundWireAuthCustodyOf(core, id))
  if (paired.kind === 'none') return { kind: 'unpaired' }
  if (paired.kind === 'gap') {
    core.onCounter?.(`coding_prove.live_submit_nav.${paired.code}`)
    return { kind: 'gap', code: paired.code, detail: paired.detail }
  }
  const { variant, control, witness } = paired
  // The two entries' round-ledger commits are the sealed arms themselves (one record per id); every other exchange stays.
  const entryIds = new Set([variant, control].map(e => e.hostWitness.signedExchangeId))
  const input: OpenRedirectInput = {
    mode: 'open_redirect',
    canaryOrigin,
    variantProbe: variant,
    benignControl: control,
    transcript: [
      ...state.exchanges.filter(e => !entryIds.has(e.exchangeId)).map(seal),
      variant,
      control,
    ],
    browserNavWitness: witness,
  }
  core.onCounter?.('coding_prove.live_submit_nav.minted')
  return {
    kind: 'judged',
    verdict: evaluateHeaderContract(input),
    input,
    witnessGap: '',
    variantPath: variant.path,
    exchangeIds: [control.hostWitness.signedExchangeId, variant.hostWitness.signedExchangeId],
  }
}

/**
 * A rejected HTTP-arm `open_redirect` round whose typed wire facts say the redirect may only follow a form submit, so the
 * worker can resend it as plain script pages (`/kovo-sdk/examples/a01-open-redirect-submit.ts`). A hint only, never
 * a verdict input:
 *   - `render_no_input_navigation`: the live render of a sealed 2xx HTML variant never navigated (no input ran);
 *   - `answer_echoes_canary`: a non-3xx, non-document answer to an unsafe-method variant echoes the canary host.
 */
export type SubmitNavCue = 'render_no_input_navigation' | 'answer_echoes_canary'

export interface SubmitNavCueInput {
  /** The kernel's rejection code of the round (`null` when it confirmed). */
  readonly rejectedBy: string | null
  readonly variant: Pick<
    RecordedProveExchange,
    'method' | 'status' | 'responseHeaders' | 'responseBody'
  >
  readonly canaryOrigin: string
}

export function submitNavCueOf(input: SubmitNavCueInput): SubmitNavCue | null {
  const { rejectedBy, variant } = input
  if (rejectedBy === null) return null
  const document = rendersAsBrowserDocument(variant)
  if (rejectedBy === 'redirect_browser_variant_no_navigation' && document)
    return 'render_no_input_navigation'
  const host = URL.parse(input.canaryOrigin)?.host
  const redirected = variant.status >= 300 && variant.status <= 399
  if (
    host &&
    !redirected &&
    !document &&
    !isReplaySafeReadMethod(variant.method) &&
    variant.responseBody.toLowerCase().includes(host.toLowerCase())
  )
    return 'answer_echoes_canary'
  return null
}
