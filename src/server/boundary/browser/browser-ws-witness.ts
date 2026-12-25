/**
 * The shared close / frame ledger of one browser WebSocket (`layer: boundary`), fed by both recorders: the Mode 1
 * Playwright relay (`scoped-browser-ws-tap.ts`) and the Mode 2 CDP recorder (`cross-site-ws-recorder.ts`).
 *
 * RFC 6455 §5.5.1 / §7.1: a side that sent its Close may still receive data until its peer answers, so one side's close
 * only half-closes the socket. It settles on the answering close, on a host refusal, on the browser's own report that
 * the connection is gone, or on visit teardown. A settled ledger never changes again. Pure: no I/O, no clock.
 */

/** The side whose close was seen. */
export type WsPeer = 'page' | 'server'

/** A socket nothing more can happen on. */
export type WsSettledEnd =
  | {
      readonly kind: 'closed'
      /** `host`: the relay refused the socket. `unattributed`: CDP reports a finished close without naming its side. */
      readonly initiatedBy: WsPeer | 'host' | 'unattributed'
      readonly code: number | null
      readonly reason: string | null
      /** The answering close's code (`null`: it named none, or no answering close was seen). */
      readonly peerCode: number | null
    }
  | { readonly kind: 'visit_teardown'; readonly halfClosedBy: WsPeer | null }

/** The four close states of one socket. */
export type WsCloseEnd =
  | { readonly kind: 'open' }
  | {
      readonly kind: 'half_closed'
      readonly initiatedBy: WsPeer
      readonly code: number | null
      readonly reason: string | null
    }
  | WsSettledEnd

/** Whether `end` is final (the frame log can no longer grow). */
export function isWsSettled(end: WsCloseEnd): end is WsSettledEnd {
  return end.kind === 'closed' || end.kind === 'visit_teardown'
}

/** One socket's close state and data frames, in arrival order. */
export class BrowserWsCloseLedger<Frame> {
  #end: WsCloseEnd = { kind: 'open' }
  readonly #frames: Frame[] = []
  #omitted = 0

  get end(): WsCloseEnd {
    return this.#end
  }

  get frames(): readonly Frame[] {
    return this.#frames
  }

  /** Frames seen but not kept (the adapter's retention ceiling, or a frame reported after the socket settled). */
  get omitted(): number {
    return this.#omitted
  }

  /** Keep a data frame, half-closed socket included. */
  retain(frame: Frame): void {
    if (isWsSettled(this.#end)) return this.omit()
    this.#frames.push(frame)
  }

  /** Count a data frame that is not kept. */
  omit(): void {
    this.#omitted += 1
  }

  /** One side's close: the first half-closes the socket, the other side's answer settles it. */
  closeSide(by: WsPeer, code: number | null, reason: string | null): void {
    const end = this.#end
    if (end.kind === 'open') this.#end = { kind: 'half_closed', initiatedBy: by, code, reason }
    else if (end.kind === 'half_closed' && end.initiatedBy !== by)
      this.#end = { ...end, kind: 'closed', peerCode: code }
  }

  /** The whole connection is gone at once. A half-closed socket keeps the close that started it. */
  closeBoth(by: 'host' | 'unattributed', code: number | null, reason: string | null): void {
    const end = this.#end
    if (isWsSettled(end)) return
    const first = end.kind === 'half_closed' ? end : { initiatedBy: by, code, reason }
    this.#end = { ...first, kind: 'closed', peerCode: null }
  }

  /** The visit ended first: settle a socket still open or half-closed. */
  teardown(): void {
    const end = this.#end
    if (isWsSettled(end)) return
    this.#end = {
      kind: 'visit_teardown',
      halfClosedBy: end.kind === 'half_closed' ? end.initiatedBy : null,
    }
  }
}
