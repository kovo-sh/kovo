/** "Copy prompt": copies what a coding agent needs to look into one failure. What the text says is in `copy-prompt.ts`. */
import {
  createContext,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { Icon } from '../../../src/components/run/icons.tsx'
import { cn, runBtn, runIconBtn } from '../../../src/components/run/tw.ts'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../../../src/components/ui/dialog.tsx'
import type { RunHeader } from '../shared.ts'
import { buildCopyPrompt, canCopyPrompt, type CopyPromptSubject } from './copy-prompt.ts'

/** The page the button is on. */
export interface PromptPage {
  readonly run: RunHeader
  /** Whose chat is open, if any. */
  readonly agentId: string | null
}

/** Null outside a run's page: no button. */
const PageContext = createContext<PromptPage | null>(null)

export function CopyPromptPage({
  run,
  agentId,
  children,
}: PromptPage & { readonly children: ReactNode }) {
  const page = useMemo(() => ({ run, agentId }), [run, agentId])
  return <PageContext value={page}>{children}</PageContext>
}

type State =
  | { readonly kind: 'idle' | 'building' | 'copied' }
  | { readonly kind: 'failed'; readonly message: string }
  /** The browser refused to copy, so the reader does it. */
  | { readonly kind: 'by_hand'; readonly text: string }

/** How long the button says "Copied". */
const COPIED_MS = 1_500

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false // refused, or a browser without a clipboard: the caller shows the text
  }
}

/** The button's own clicks and keys, which must not open the row or the chat it stands in. */
const stopClick = (event: MouseEvent) => event.stopPropagation()
const stopPress = (event: KeyboardEvent) => {
  if (event.key === 'Enter' || event.key === ' ') event.stopPropagation()
}

export function CopyPromptButton({
  about,
  look = 'label',
  subject,
}: {
  /** What the prompt is about, for screen readers, which hear many of these buttons on one page. */
  about: string
  /** `icon`: only an icon, seen while its `group/prompt` ancestor is hovered or the button has the keyboard. */
  look?: 'label' | 'icon'
  /** Asked on a click. It may load what the page has not. */
  subject: (page: PromptPage, signal: AbortSignal) => CopyPromptSubject | Promise<CopyPromptSubject>
}) {
  const page = useContext(PageContext)
  const [state, setState] = useState<State>({ kind: 'idle' })
  const leaving = useRef<AbortController>(null)
  useEffect(() => () => leaving.current?.abort(), [])
  useEffect(() => {
    if (state.kind !== 'copied') return
    const timer = setTimeout(() => setState({ kind: 'idle' }), COPIED_MS)
    return () => clearTimeout(timer)
  }, [state])
  if (page === null || !canCopyPrompt(page.run)) return null

  const copy = async () => {
    if (state.kind === 'building') return
    const abort = new AbortController()
    leaving.current = abort
    setState({ kind: 'building' })
    let next: State
    try {
      const { run } = page
      const { origin } = location
      const text = buildCopyPrompt({ run, origin, subject: await subject(page, abort.signal) })
      if (abort.signal.aborted) return
      next = (await copyText(text)) ? { kind: 'copied' } : { kind: 'by_hand', text }
    } catch (error) {
      next = { kind: 'failed', message: error instanceof Error ? error.message : String(error) }
    }
    if (!abort.signal.aborted) setState(next)
  }
  const isCopied = state.kind === 'copied'
  const label = isCopied ? 'Copied' : 'Copy prompt'
  return (
    <span
      className="relative inline-flex flex-none flex-wrap items-center gap-2"
      onClick={stopClick}
      onKeyDown={stopPress}
    >
      <button
        type="button"
        aria-label={isCopied ? label : `${label}: ${about}`}
        aria-busy={state.kind === 'building'}
        title={look === 'icon' ? label : undefined}
        className={
          look === 'label'
            ? cn(runBtn({ size: 'xs' }), 'min-w-[104px]')
            : cn(
                runIconBtn({ size: 'xs' }),
                'focus-visible:opacity-100 group-hover/prompt:opacity-100 [@media(hover:none)]:opacity-100',
                state.kind === 'idle' && 'opacity-0',
              )
        }
        onClick={() => void copy()}
      >
        <Icon name={isCopied ? 'check' : 'copy'} size={12} />
        {look === 'label' && label}
      </button>
      <span role="status" className="sr-only">
        {isCopied && 'Prompt copied'}
      </span>
      {state.kind === 'failed' && (
        <span role="alert" className="text-[12px] text-danger [overflow-wrap:anywhere]">
          Could not build the prompt: {state.message}
        </span>
      )}
      {state.kind === 'by_hand' && (
        <CopyByHand text={state.text} onClose={() => setState({ kind: 'idle' })} />
      )}
    </span>
  )
}

function CopyByHand({ text, onClose }: { text: string; onClose: () => void }) {
  const box = useRef<HTMLTextAreaElement>(null)
  const onKeyDown = (event: KeyboardEvent) => {
    event.stopPropagation()
    if (event.key !== 'Escape') return
    event.preventDefault() // or the panel under the dialog would close as well
    onClose()
  }
  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        instant
        initialFocus={box}
        className="max-w-[720px] whitespace-normal text-left font-sans"
        onKeyDown={onKeyDown}
      >
        <DialogHeader>
          <DialogTitle>Copy the prompt by hand</DialogTitle>
          <DialogDescription>
            The browser did not let the viewer copy. The text below is selected: copy it with Ctrl+C
            or ⌘C.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <textarea
            ref={box}
            readOnly
            aria-label="Prompt"
            value={text}
            className="h-[50vh] w-full resize-none rounded-control border border-line-2 bg-sunk p-2 font-mono text-[12px] leading-[18px] text-fg"
            onFocus={event => event.currentTarget.select()}
          />
        </DialogBody>
        <DialogFooter>
          <button type="button" className={runBtn()} onClick={onClose}>
            Close
          </button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
