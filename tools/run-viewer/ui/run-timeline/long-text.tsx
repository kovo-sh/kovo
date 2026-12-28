/** A text whose end may still be on the server: its first lines, and a button that brings the rest. */
import { useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { runBtn } from '../../../../src/components/run/tw.ts'
import { sizeText, type FoldedText, type LongText, type WholeText } from '../../shared.ts'

/** Marks a scroller that turns the browser's scroll anchoring off, so what grows above the reader must be made up for. */
export const KEEPS_PLACE = { 'data-keeps-place': '' }

interface Look {
  readonly as?: 'p' | 'pre'
  readonly className: string
  /** The form a whole text is shown in. A preview has that form already. */
  readonly show?: (text: string) => string
}

export const isBlank = (text: LongText): boolean => typeof text === 'string' && !text.trim()

export function LongTextView({ text, ...look }: { text: LongText } & Look) {
  if (typeof text !== 'string') return <Folded key={text.href} text={text} {...look} />
  const { as: Tag = 'p', className, show = String } = look
  return (
    <Tag data-raw-text="" className={className}>
      {show(text)}
    </Tag>
  )
}

type Rest =
  | { readonly kind: 'folded' }
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'whole'; readonly text: string }

export async function loadWholeText(href: string, signal: AbortSignal): Promise<string> {
  const response = await fetch(href, { signal, cache: 'no-store' })
  const body = (await response.json()) as WholeText & { error?: string }
  if (!response.ok) throw new Error(body.error ?? `The server answered ${response.status}.`)
  return body.text
}

function Folded({
  text: { preview, bytes, href },
  as: Tag = 'p',
  className,
  show = String,
}: { text: FoldedText } & Look) {
  const [rest, setRest] = useState<Rest>({ kind: 'folded' })
  const box = useRef<HTMLDivElement>(null)
  const shown = useRef<HTMLParagraphElement & HTMLPreElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const leaving = useRef<AbortController>(null)
  useEffect(() => () => leaving.current?.abort(), [])

  const open = async () => {
    if (rest.kind === 'loading') return
    const abort = new AbortController()
    leaving.current = abort
    setRest({ kind: 'loading' })
    let next: Rest
    try {
      next = { kind: 'whole', text: await loadWholeText(href, abort.signal) }
    } catch (error) {
      next = { kind: 'failed', message: error instanceof Error ? error.message : String(error) }
    }
    const el = box.current
    if (abort.signal.aborted || !el) return
    const hadKeyboard = document.activeElement === button.current
    const scroller = el.closest('[data-keeps-place]')
    const before = el.getBoundingClientRect()
    flushSync(() => setRest(next))
    // The reader may have scrolled past it while it loaded.
    if (scroller && before.bottom <= scroller.getBoundingClientRect().top)
      scroller.scrollTop += el.getBoundingClientRect().height - before.height
    if (hadKeyboard && next.kind === 'whole') shown.current?.focus({ preventScroll: true })
  }
  return (
    <div ref={box} className="flex min-w-0 flex-col gap-1.5">
      <Tag ref={shown} data-raw-text="" tabIndex={-1} className={`${className} outline-none`}>
        {rest.kind === 'whole' ? show(rest.text) : preview}
      </Tag>
      {rest.kind === 'failed' && (
        <span role="status" className="text-[12px] text-danger">
          Could not load the rest: {rest.message}
        </span>
      )}
      {rest.kind !== 'whole' && (
        <button
          ref={button}
          type="button"
          data-testid="show-all"
          aria-busy={rest.kind === 'loading'}
          className={`${runBtn({ size: 'xs' })} w-fit`}
          onClick={() => void open()}
        >
          {rest.kind === 'loading' ? 'Loading…' : `Show all, ${sizeText(bytes)}`}
        </button>
      )}
    </div>
  )
}
