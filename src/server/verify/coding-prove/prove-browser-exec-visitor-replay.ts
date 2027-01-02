/**
 * Re-judging a stored round on the credential-free visitor's own view (`layer: verify`). An app that signs in by a request
 * header sends no credential on a page navigation, so the broker attests a signed-in viewer's page load to nobody, and the
 * kernel can bind neither that view nor its clean twin to a principal. The page was served to the public all the same: the
 * host opens it once more as the visitor and pairs it with the visitor's own render from before the write.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type { BareView, StoredSinkView, SweptPair } from './choreography/stored-sink.ts'
import { prewriteTwinsOf, sweepHostOf } from './prove-browser-exec-prewrite-capture.ts'
import type { BrowserExecRenderSweep } from './prove-browser-exec-settlement.ts'
import { prewriteTwinOfControl, sweptRecordOf } from './prove-browser-exec-twin-controls.ts'
import { visitSafely } from './prove-browser-render-sweep.ts'
import type { SealedBrowserExecRound } from './prove-causal-browser-exec-producer.ts'
import { attestedBare } from './prove-prior-run-custody.ts'
import type { RoundState } from './prove-round-state.ts'

const OTHER_VIEW: StoredSinkView = Object.freeze({ kind: 'credentialed_or_unattested' })
const WRITER_SELF: StoredSinkView = Object.freeze({ kind: 'writer_self' })

/** Who opened the sealed round's judged view, read off its ledger, and whether a persona's credential rode the write. */
export function storedSinkViewOf(sealed: SealedBrowserExecRound): StoredSinkView {
  if (sealed.kind !== 'armed' || sealed.request.delivery !== 'authorized_stored_write')
    return OTHER_VIEW
  const { ledger, probe, controlTwin, write, sinkCustody } = sealed.request
  const rowOf = (id: string) => ledger.find(r => r.exchangeId === id)
  const custodyOf = (id: string) => {
    const plane = rowOf(id)?.wireAuthCustody
    return plane?.kind === 'projected' ? plane.custody : null
  }
  const viewer = rowOf(probe)?.actorPersona ?? null
  const twin = rowOf(controlTwin)
  const twinUrl = `${twin?.origin ?? ''}${twin?.pathAndQuery ?? ''}`
  const probeUrl = sinkCustody.probe.committedUrls?.[0]
  if (viewer === null || canonicalPersonaId(viewer) === ANONYMOUS_PERSONA) return OTHER_VIEW
  // A bare view is bound to nobody, so it is never known to be the writer's own.
  if (!attestedBare(custodyOf(probe)))
    return rowOf(write)?.actorPersona === viewer ? WRITER_SELF : OTHER_VIEW
  if (!URL.canParse(twinUrl) || probeUrl === undefined) return OTHER_VIEW
  const binding = custodyOf(write)?.hostPersonaBinding.kind
  if (binding === 'persona') return { kind: 'bare', probeUrl, twinUrl }
  return binding === 'unbound'
    ? { kind: 'bare_beside_unbound_write', probeUrl, twinUrl }
    : OTHER_VIEW
}

/** `view` as `persona` sees it: its own pre-write render of the clean page, and the written page opened now. */
export async function revisitedPairOf(
  state: RoundState,
  sweep: BrowserExecRenderSweep,
  persona: string,
  { probeUrl, twinUrl }: BareView,
): Promise<SweptPair | null> {
  const prewrite = prewriteTwinsOf(state)
  const mint = state.browserExecNonces.find(m => m.nonce === prewrite?.nonce)
  if (sweep.kind === 'unavailable' || mint === undefined) return null
  const counter = (outcome: string) =>
    sweep.emitCounter(`coding_prove.browser_exec.visitor_replay.${outcome}`)
  const twin = prewriteTwinOfControl(
    state,
    { persona, attestationNonce: mint.nonce, documentLoad: { finalUrl: twinUrl } },
    prewrite,
  )
  if (twin === null) {
    counter('clean_page_unrendered')
    return null
  }
  const visit = await visitSafely(sweepHostOf(state, sweep, mint), persona, probeUrl)
  counter(visit.kind)
  return visit.kind === 'rendered'
    ? { probe: sweptRecordOf(state, visit.render, 'probe'), twin }
    : null
}
