/**
 * Browser-observed Next.js Server Action invocations for the Phase-0 Server Action ledger.
 *
 * The broker-side JS pass only sees chunks Phase-0 fetched itself; a Server Action invoked in the browser as
 * `POST <page>` + `Next-Action: <id>` names the action id even when no fetched chunk carried it. This hook feeds that
 * wire signal into the same action ledger (`addObserved`) the broker path uses.
 */
import type { NextServerActionHint } from '../../../nextjs-server-actions.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'

/** `actionId|pageRoute` pairs already recorded per origin (frames repeat on every invocation). */
const recordedFrameActions = new WeakMap<object, Set<string>>()

/**
 * A captured same-origin browser `POST` carrying a valid `Next-Action` header (names are matched case-insensitively):
 * record the action id bound to the page route it was POSTed to. Returns the hint only the first time an
 * `(actionId, pageRoute)` pair is seen on this origin (the caller records its endpoints once).
 */
export function noteBrowserNextActionFrame(
  run: Pick<Phase0RunCtx, 'nextActionLedger'>,
  oc: Pick<Phase0OriginCtx, 'origin'>,
  frame: {
    readonly method: string
    readonly url: string
    readonly origin: string
    readonly requestHeaders: Readonly<Record<string, string>>
  },
): NextServerActionHint | null {
  if (frame.origin !== oc.origin || frame.method.toUpperCase() !== 'POST') return null
  const header = Object.entries(frame.requestHeaders ?? {}).find(
    ([name]) => name.toLowerCase() === 'next-action',
  )
  if (!header) return null
  let pageRoute: string
  try {
    const u = new URL(frame.url, frame.origin)
    if (u.origin !== oc.origin) return null
    pageRoute = u.pathname || '/'
  } catch {
    return null
  }
  const hint = run.nextActionLedger.addObserved({
    origin: oc.origin,
    actionId: header[1],
    pageRoute,
  })
  if (!hint) return null
  const seen = recordedFrameActions.get(oc) ?? new Set<string>()
  recordedFrameActions.set(oc, seen)
  const key = `${hint.actionId}|${hint.pageRoute ?? ''}`
  if (seen.has(key)) return null
  seen.add(key)
  return hint
}
