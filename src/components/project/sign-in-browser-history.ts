/**
 * The history of the sign-in browser: the pages behind and ahead, the address bar, the step under way and what went wrong.
 * Only `nextHistory` makes a new state. (Interlock has these states too, but web code may not import `src/server`.)
 */
import { assertNever } from '../../shared/run-status.ts'

interface Pages {
  readonly back: readonly string[]
  readonly address: string
  readonly ahead: readonly string[]
}

/** One request to the browser. An answer belongs to the step object it was sent with. */
export type Step =
  | { readonly kind: 'open'; readonly url: string }
  /** Back, Forward and Reload go to a page the history has; `lands` is the history once it is there. */
  | { readonly kind: 'return'; readonly url: string; readonly lands: Pages }

type Bar =
  | { readonly kind: 'follows' }
  | { readonly kind: 'editing'; readonly text: string }
  /** Nobody is typing now. The text stays until the browser shows another page. */
  | { readonly kind: 'left'; readonly text: string }

interface Shown {
  readonly pages: Pages
  readonly bar: Bar
  /** The text of the error bar; empty text shows no bar. */
  readonly problem: string
}

export type BrowserHistory =
  | { readonly kind: 'closed' }
  | (Shown & { readonly kind: 'resting' })
  /** `seen` is the page the live stream showed last. It is recorded when the step ends. */
  | (Shown & { readonly kind: 'moving'; readonly step: Step; readonly seen: string })

export type HistoryEvent =
  | { readonly kind: 'opened'; readonly url: string; readonly problem: string }
  | { readonly kind: 'closed' }
  | { readonly kind: 'began'; readonly step: Step }
  | { readonly kind: 'arrived'; readonly step: Step; readonly url: string }
  | { readonly kind: 'failed'; readonly step: Step; readonly message: string }
  /** The live stream: the page it shows, and its last error (empty when that is over). */
  | { readonly kind: 'seen'; readonly url: string }
  | { readonly kind: 'reported'; readonly message: string }
  | { readonly kind: 'edited'; readonly text: string }
  | { readonly kind: 'left_bar' }
  | { readonly kind: 'gave_up_edit' }

export const CLOSED: BrowserHistory = { kind: 'closed' }
const FOLLOWS: Bar = { kind: 'follows' }

const visit = (pages: Pages, url: string): Pages =>
  url === pages.address ? pages : { back: [...pages.back, pages.address], address: url, ahead: [] }

/** The pages as they are if the step under way goes no further. */
function pagesOf(now: Exclude<BrowserHistory, { kind: 'closed' }>): Pages {
  if (now.kind === 'resting' || now.seen === now.pages.address) return now.pages
  const { step, seen } = now
  return step.kind === 'return' && seen === step.url ? step.lands : visit(now.pages, seen)
}

export function nextHistory(now: BrowserHistory, event: HistoryEvent): BrowserHistory {
  if (event.kind === 'opened') {
    const pages = { back: [], address: event.url, ahead: [] }
    return { kind: 'resting', pages, bar: FOLLOWS, problem: event.problem }
  }
  if (event.kind === 'closed') return CLOSED
  if (now.kind === 'closed') return now
  switch (event.kind) {
    case 'began': {
      const { step } = event
      const pages = pagesOf(now)
      const bar: Bar = { kind: 'left', text: step.url }
      return { kind: 'moving', step, pages, seen: pages.address, bar, problem: '' }
    }
    case 'arrived': {
      if (now.kind !== 'moving' || now.step !== event.step) return now
      const { step, url } = event
      const pages = step.kind === 'return' ? { ...step.lands, address: url } : visit(now.pages, url)
      return { kind: 'resting', pages, bar: FOLLOWS, problem: '' }
    }
    case 'failed':
      if (now.kind !== 'moving' || now.step !== event.step) return now
      return { kind: 'resting', pages: pagesOf(now), bar: now.bar, problem: event.message }
    case 'seen': {
      if (event.url === pagesOf(now).address) return now
      const bar = now.bar.kind === 'editing' ? now.bar : FOLLOWS
      return now.kind === 'moving'
        ? { ...now, seen: event.url, bar }
        : { ...now, pages: visit(now.pages, event.url), bar }
    }
    case 'reported':
      return { ...now, problem: event.message }
    case 'edited':
      return { ...now, bar: { kind: 'editing', text: event.text } }
    case 'left_bar':
      return now.bar.kind === 'editing' ? { ...now, bar: { ...now.bar, kind: 'left' } } : now
    case 'gave_up_edit':
      return { ...now, bar: FOLLOWS }
    default:
      return assertNever(event, 'Unhandled history event')
  }
}

/** The step to a page the history has, or `nowhere` when it has none there. */
export function stepTo(
  now: BrowserHistory,
  where: 'back' | 'forward' | 'reload',
): Step | 'nowhere' {
  if (now.kind === 'closed') return 'nowhere'
  const pages = pagesOf(now)
  const { back, address, ahead } = pages
  if (where === 'reload') return { kind: 'return', url: address, lands: pages }
  const url = where === 'back' ? back.at(-1) : ahead[0]
  if (url === undefined) return 'nowhere'
  const lands =
    where === 'back'
      ? { back: back.slice(0, -1), address: url, ahead: [address, ...ahead] }
      : { back: [...back, address], address: url, ahead: ahead.slice(1) }
  return { kind: 'return', url, lands }
}

/** What the panel draws. */
export function viewOf(now: BrowserHistory) {
  if (now.kind === 'closed')
    return { address: '', barText: '', canBack: false, canForward: false, problem: '' }
  const { back, address, ahead } = pagesOf(now)
  return {
    address,
    barText: now.bar.kind === 'follows' ? address : now.bar.text,
    canBack: back.length > 0,
    canForward: ahead.length > 0,
    problem: now.problem,
  }
}
