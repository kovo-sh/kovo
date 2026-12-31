/**
 * Typed failure arm of best-effort browser / auth custody steps (`layer: boundary`). A step whose failure must not
 * fail the visit still names it: `op` is a closed union, and the only silent outcome is a target that is already gone
 * (its paused hops, bodies and handles died with it, so no custody was lost). `no-swallowed-host-failure` bans the
 * empty `catch` / `.catch(() => undefined)` this replaces.
 */

/** Every best-effort custody step that may fail without failing its visit or sign-in. */
export type BrowserCustodyOp =
  | 'audit_sink'
  | 'capture_sink'
  | 'cookie_mirror'
  | 'event_sink'
  | 'frame_listen'
  | 'handle_close'
  | 'host_resolve'
  | 'late_write'
  | 'lease_close'
  | 'page_settle'
  | 'page_title'
  | 'popup_instrument'
  | 'popup_watch_close'
  | 'refresh_listener'
  | 'request_body'
  | 'response_body'
  | 'route_abort'
  | 'route_fulfill'
  | 'screencast'
  | 'session_dispose'

export type BrowserCustodyFailure =
  | { readonly kind: 'target_gone'; readonly op: BrowserCustodyOp }
  | { readonly kind: 'failed'; readonly op: BrowserCustodyOp; readonly detail: string }

/** Playwright tags closed-page/context/browser rejections with the `TargetClosedError` class name. */
export function isPlaywrightTargetClosed(err: unknown): boolean {
  return err instanceof Error && err.name === 'TargetClosedError'
}

/** The error's own first line: Playwright appends a call log below it that can name full URLs. */
export function custodyErrorDetail(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err)
  return text.split('\n', 1)[0] ?? ''
}

export function custodyFailureOf(
  op: BrowserCustodyOp,
  err: unknown,
  scrub: (text: string) => string = text => text,
): BrowserCustodyFailure {
  return isPlaywrightTargetClosed(err)
    ? { kind: 'target_gone', op }
    : { kind: 'failed', op, detail: scrub(custodyErrorDetail(err)) }
}

/**
 * Rejection handler of one best-effort step: warns with the typed failure and settles `undefined`. `scrub` redacts the
 * detail of a step that handles credential material.
 */
export const reportCustodyFailure =
  (op: BrowserCustodyOp, scrub?: (text: string) => string) =>
  (err: unknown): undefined => {
    const failure = custodyFailureOf(op, err, scrub)
    if (failure.kind === 'failed')
      console.warn(JSON.stringify({ type: 'browser.custody.failed', op, detail: failure.detail }))
    return undefined
  }
