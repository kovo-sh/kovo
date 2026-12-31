/**
 * Host preparation of `header_contract` (`layer: verify`): the host-planned negative control a round left out (the
 * anonymous replay of a credentialed CORS variant, the benign `'/'` twin of an HTTP open-redirect variant), then the
 * host's own browser witness when the kernel would ask for one: the real Chromium cross-origin read
 * (`prove-cors-browser-witness.ts`), or the live two-lease navigation of an open-redirect variant below, the ONE producer
 * of the kernel's `live_nav` carrier for a 2xx script-navigation redirect. The kernel first reads the round with no
 * witness; only its own "no redirect carrier" rejection of a `2xx` HTML variant (`rendersAsBrowserDocument`) renders the
 * arms.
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
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  DEFAULT_LIVE_EMULATION,
  type HostScopedLivePage,
  type LiveNavCustody,
  type SealedEntryDocument,
} from '../../../boundary/browser/scoped-browser-live-page-types.ts'
import { assertNever } from '../../../run-status.ts'
import { createHostVerifiedExchangeWitness, evaluateHeaderContract } from '../../../kernel/index.ts'
import { wireHeaderValues, type WitnessedWireExchange } from '../../../kernel/wire-leaves.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  headerContractArmsOf,
  judgeableArmsOf,
  type HeaderContractEvidence,
  type HeaderContractWitness,
  type JudgeableArms,
  type LiveNavWitness,
} from '../projector/builders/header-contract.ts'
import { corsReadWitnessOf } from '../prove-cors-browser-witness.ts'
import { rendersAsBrowserDocument } from '../prove-explore-redirect-canary.ts'
import { hopLoginUniverseOf, openPageDialOf } from '../prove-fork-universe.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { openLivePageWriteSeal, type LivePageWriteSeal } from '../prove-live-page-write-seal.ts'
import { armPlannedNegControls } from '../choreography/neg-controls.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { roundBrowserOf, type RoundBrowserPort } from '../prove-round-browser.ts'
import type { RoundState } from '../prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../prove-sandbox-api.ts'

/** A round without a sealable variant (one with an over-filled slot, or judged on its script pages alone) sends nothing: its builder names the gap. */
export const prepare: ArmPrepare<HeaderContractEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await evidenceOf(ctx),
})

async function evidenceOf(ctx: RouteSettlementContext): Promise<HeaderContractEvidence> {
  const { core, state } = ctx
  const { mode, canary, slots, scripted } = headerContractArmsOf(ctx)
  if (canary === undefined || scripted || slots.kind === 'ambiguous') return { kind: 'unpaired' }
  const { variant, control } = slots.arms
  if (variant === undefined) return { kind: 'unpaired' }
  if (!control)
    await armPlannedNegControls(
      core,
      state,
      mode === 'open_redirect'
        ? { family: 'open_redirect', variant, canaryOrigin: canary }
        : { family: 'header_contract', variant },
    )
  const bare = judgeableArmsOf(ctx)
  if (bare === null) return { kind: 'unpaired' }
  const witness = await browserWitnessOf(core, state, bare)
  // Read again after the witness: the sealed transcript holds every exchange the round recorded meanwhile.
  const arms = judgeableArmsOf(ctx)
  return arms === null ? { kind: 'unpaired' } : { kind: 'paired', arms, witness }
}

function browserWitnessOf(
  core: ProveHostCore,
  state: RoundState,
  arms: JudgeableArms,
): Promise<HeaderContractWitness> {
  switch (arms.mode) {
    case 'open_redirect':
      return liveNavWitnessOf(core, state, arms)
    case 'cors_credentialed_read':
      return corsWitnessOf(core, state, arms)
    default:
      return assertNever(arms, 'header_contract mode')
  }
}

/**
 * The cross-origin read on the arms' own copy of the target. A copy no page can open on (`openPageDialOf` refuses a
 * forked round whose fork carries no pages) is a gap, as for a sealed arm below: the kernel keeps its rejection and the
 * runner replays a host-forked round live. Any other throw stays a host defect.
 */
async function corsWitnessOf(
  core: ProveHostCore,
  state: RoundState,
  { sealed }: Extract<JudgeableArms, { readonly mode: 'cors_credentialed_read' }>,
): Promise<HeaderContractWitness> {
  try {
    return await corsReadWitnessOf(core, state, sealed, async () =>
      hopLoginUniverseOf(await openPageDialOf(core, state)),
    )
  } catch (err) {
    // Round cancellation stays a cancellation.
    effectiveRoundSignal(state.signal).throwIfAborted()
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    core.onCounter?.('coding_prove.cors_browser_witness.cors_browser_page_refused')
    return {
      kind: 'none',
      gap: `host browser witness: cors_browser_page_refused (${err.message})`,
    }
  }
}

type LiveNavArm = LiveNavWitness['variant']

/** The kernel's own "this 2xx variant carries no proven redirect" rejections (every other rejection is final). */
const noRedirectCarrier = (code: string | null): boolean =>
  code === 'redirect_variant_not_3xx' || code === 'redirect_location_not_canary_origin'

type LiveNavWitnessGap =
  | 'redirect_browser_runtime_unbound'
  | 'redirect_browser_document_unsealed'
  | 'redirect_browser_lease_unavailable'
  | 'redirect_browser_entry_not_rendered'
  | 'redirect_browser_live_write_refused'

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
  runtime: RoundBrowserPort,
  persona: string,
  doc: SealedEntryDocument,
  signal: AbortSignal,
  seal: LivePageWriteSeal,
): Promise<ArmRender> {
  let page: HostScopedLivePage
  try {
    page = await runtime.openLivePage(persona, {
      signal,
      requestGuard: seal.requestGuard,
      dialogNonces: () => [],
      onHeldBack: () => undefined,
      entry: { kind: 'sealed', document: doc },
      // A sealed arm rides its own forked jar: one arm's rotations never reach its twin.
      jar: 'lease',
      emulation: DEFAULT_LIVE_EMULATION,
      capture: { kind: 'none' },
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

/** Renders both sealed arms in live leases when the kernel finds no redirect carrier on a 2xx HTML variant. */
async function liveNavWitnessOf(
  core: ProveHostCore,
  state: RoundState,
  {
    variant: recordedVariant,
    control: recordedControl,
    sealed,
  }: Extract<JudgeableArms, { readonly mode: 'open_redirect' }>,
): Promise<HeaderContractWitness> {
  const bare = evaluateHeaderContract({ ...sealed, mode: 'open_redirect', browserNavWitness: null })
  if (
    bare.confirmed ||
    !noRedirectCarrier(bare.rejectedBy) ||
    !rendersAsBrowserDocument(recordedVariant)
  )
    return { kind: 'none', gap: '' }
  const gap = (code: LiveNavWitnessGap, detail: string): HeaderContractWitness => {
    core.onCounter?.(`coding_prove.live_nav_witness.${code}`)
    return { kind: 'none', gap: `host live browser navigation witness: ${code} (${detail})` }
  }
  const browser = roundBrowserOf(core, state)
  if (browser.kind !== 'bound') return gap('redirect_browser_runtime_unbound', browser.reason)
  const variantDoc = sealedEntryOf(sealed.variantProbe),
    controlDoc = sealedEntryOf(sealed.benignControl)
  if (!variantDoc || !controlDoc)
    return gap('redirect_browser_document_unsealed', 'a sealed arm response is not held whole')
  const signal = effectiveRoundSignal(state.signal)
  const seal = () => openLivePageWriteSeal(core, state)
  // Both arms render at once (own Chromium, own jar each): no arm waits on the other.
  const [variant, control] = await Promise.all([
    renderArm(browser.port, recordedVariant.actorPersona, variantDoc, signal, seal()),
    renderArm(browser.port, recordedControl.actorPersona, controlDoc, signal, seal()),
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
  return { kind: 'live_nav', witness }
}
