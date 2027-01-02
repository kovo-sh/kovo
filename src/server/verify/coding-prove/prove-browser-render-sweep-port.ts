/** The render sweep's production browser port (`layer: verify`): one fresh, guarded lease of the round's browser per visit. */
import type { BrowserRequestGuard } from '../../boundary/browser/wire-tap-request-guard.ts'
import { armedVisitFactsOf } from './prove-browser.ts'
import type {
  RenderSweepBrowserPort,
  RenderSweepGuard,
  RenderSweepVisit,
  RenderSweepWireEvent,
} from './prove-browser-render-sweep.ts'
import { thrownVisitCauseOf } from './prove-browser-sweep-telemetry.ts'
import type { RoundBrowserPort } from './prove-round-browser.ts'

/**
 * The production sweep port over the round's `RoundBrowserPort`: each visit is a fresh isolated lease armed with
 * the sweep nonce, under the pre-send WireTap request guard `guard` names. A `consult` guard is asked before every
 * request. The first refusal aborts the request in the WireTap (it never reaches the target) and cancels the visit; the refused event comes back as `aborted`.
 */
export function scopedRenderSweepPort(
  runtime: Pick<RoundBrowserPort, 'visitPage'>,
  roundSignal: AbortSignal,
  emitCounter: (name: string, delta?: number) => void,
): RenderSweepBrowserPort {
  return Object.freeze({
    async visit(req: Parameters<RenderSweepBrowserPort['visit']>[0]): Promise<RenderSweepVisit> {
      const wire: RenderSweepWireEvent[] = []
      const refused: { event: RenderSweepWireEvent | null } = { event: null }
      const stop = new AbortController()
      const consulted = (
        consult: Extract<RenderSweepGuard, { kind: 'consult' }>['consult'],
      ): BrowserRequestGuard => ({
        kind: 'guarded',
        consult: event => {
          wire.push(event)
          if (refused.event === null && consult(event) === 'proceed') return 'proceed'
          if (refused.event === null) {
            refused.event = event
            emitCounter('coding_prove.browser_render_sweep.wire_refused')
            stop.abort(new Error('render sweep wire guard refused a request'))
          }
          return 'abort'
        },
      })
      const requestGuard =
        req.guard.kind === 'consult' ? consulted(req.guard.consult) : req.guard.requestGuard
      const startedAtMs = Date.now()
      const aborted = (event: RenderSweepWireEvent): RenderSweepVisit => ({
        kind: 'aborted',
        event,
        startedAtMs,
        endedAtMs: Date.now(),
      })
      const opts = {
        attestationNonce: req.attestationNonce,
        timeoutMs: req.timeoutMs,
        signal: AbortSignal.any([roundSignal, stop.signal]),
        requestGuard,
        onCounter: emitCounter,
      }
      const outcome = await runtime.visitPage(req.persona, req.url, opts).then(
        result => ({ ok: true as const, result }),
        (err: unknown) => ({ ok: false as const, err }),
      )
      if (refused.event !== null) return aborted(refused.event)
      if (!outcome.ok) {
        const reason = outcome.err instanceof Error ? outcome.err.message : String(outcome.err)
        const tookMs = Date.now() - startedAtMs
        const visit = { roundEnded: roundSignal.aborted, tookMs, timeoutMs: req.timeoutMs }
        return { kind: 'failed', cause: thrownVisitCauseOf(outcome.err, visit), reason }
      }
      const { result } = outcome
      // No WireTap-brokered document load: the render cannot be placed, never guessed from the requested URL.
      if (result.documentLoad === undefined) {
        const cause = 'document_load_unrecorded'
        return { kind: 'failed', cause, reason: cause }
      }
      return {
        kind: 'loaded',
        documentLoad: {
          finalUrl: result.documentLoad.finalUrl,
          status: result.documentLoad.status,
        },
        startedAtMs,
        endedAtMs: Date.now(),
        wire,
        finalUrl: result.finalUrl,
        attestation: armedVisitFactsOf(result, req.attestationNonce, emitCounter),
        hydration: result.hydration,
        subresources: result.subresources ?? null,
      }
    },
  })
}
