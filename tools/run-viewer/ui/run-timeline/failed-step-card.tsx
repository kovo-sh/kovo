/** A failed step of a chat: a command, or a Kovo tool one called. Both look the same, with "Copy prompt" in the card. */
import type { MouseEvent, ReactNode } from 'react'
import { cn } from '../../../../src/components/run/tw.ts'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import { TEXT } from './chat-message.tsx'
import { atomStatus, stepTimeTexts, type ToolCallCard } from './model.ts'
import { failedCommandSubject, type StepPlace } from './prompt-subjects.ts'
import { StatusLabel } from './timeline-table.tsx'

export const errorText = ({
  code,
  name,
  message,
}: {
  code: string | null
  name: string
  message: string
}) => `${code ?? name}: ${message}`

/** Follows a link inside the page; with a modifier key the browser opens it in a new tab. */
export const followInPage = (onOpen: () => void) => (event: MouseEvent) => {
  if (event.ctrlKey || event.metaKey || event.shiftKey) return
  event.preventDefault()
  onOpen()
}

/**
 * The name is the link, and its `after` box lies over the whole card, so a click anywhere opens the step. The button is
 * beside the link and above that box: a link must not hold a button.
 */
export function FailedStepCard({
  row,
  now,
  agentId,
  turn,
  href,
  onOpen,
  isRelayed = false,
  chip,
  children,
}: {
  row: ToolCallCard['call']['row']
  now: number
  href: string
  onOpen: () => void
  isRelayed?: boolean
  /** What came of it, beside the status. */
  chip: ReactNode
  /** Lines between the title and the error. */
  children?: ReactNode
} & Pick<StepPlace, 'agentId' | 'turn'>) {
  const { state, stepId, name } = row
  return (
    <div
      data-step={stepId}
      data-relayed={isRelayed ? '' : undefined}
      data-failed
      className={cn(
        'relative isolate flex min-w-0 flex-col gap-[6px] rounded-[7px] border border-danger bg-danger-soft',
        'px-[10px] py-[8px] text-[12px] leading-[17px] text-danger hover:bg-hover',
        // The frame of a marked turn, and the room it takes.
        'group-aria-[current=true]/turn:m-[2px] group-aria-[current=true]/turn:shadow-[0_0_0_2px_var(--danger)]',
      )}
    >
      <span className="flex min-w-0 flex-wrap items-center gap-x-2">
        <a
          href={href}
          onClick={followInPage(onOpen)}
          className={cn(
            'min-w-0 font-medium text-danger no-underline outline-none [overflow-wrap:anywhere]',
            'after:absolute after:inset-0 after:rounded-[6px] focus:after:shadow-[0_0_0_1px_var(--sel-line)]',
          )}
        >
          {name}
        </a>
        <StatusLabel status={atomStatus(row)} />
        {chip}
      </span>
      {children}
      {state.kind === 'failed' && (
        <span data-raw-text="" data-error="" className={TEXT}>
          {errorText(state.error)}
        </span>
      )}
      <span className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <span className="tabular-nums text-fg-subtle">{stepTimeTexts(row, now).join(' · ')}</span>
        {state.kind === 'failed' && (
          <span className="relative z-[1] ml-auto flex min-w-0 empty:hidden">
            <CopyPromptButton
              about={`${name}, turn ${turn}`}
              subject={(page, signal) =>
                failedCommandSubject(page, { agentId, turn, stepId }, signal)
              }
            />
          </span>
        )}
      </span>
    </div>
  )
}
