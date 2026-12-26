/** One message of a side chat, and a text folded inside one. */
import type { ReactNode } from 'react'
import { cn } from '../../../../src/components/run/tw.ts'
import {
  Disclosure,
  DisclosureContent,
  DisclosureTrigger,
} from '../../../../src/components/ui/disclosure.tsx'

export const TEXT = 'whitespace-pre-wrap [overflow-wrap:anywhere]'
export const SUBTLE = 'm-0 text-[11.5px] leading-[17px] text-fg-subtle'

export function Message({
  from,
  speaker,
  children,
}: {
  from: 'kovo' | 'agent'
  speaker: string
  children: ReactNode
}) {
  return (
    <div
      data-from={from}
      className={cn(
        'flex w-fit min-w-0 max-w-[88%] flex-col gap-1.5 rounded-[8px] px-2.5 py-2 text-[12.5px] leading-[19px] text-fg',
        from === 'kovo' ? 'self-start bg-sunk' : 'self-end border border-line-2 bg-panel',
      )}
    >
      <span className="text-[11px] font-medium leading-none text-fg-subtle">{speaker}</span>
      {children}
    </div>
  )
}

export function Folded({ title, text }: { title: string; text: string }) {
  return (
    <Disclosure>
      <DisclosureTrigger className="w-fit px-1.5 py-1 text-[12px] text-fg-muted">
        {title}
      </DisclosureTrigger>
      <DisclosureContent>
        <p data-raw-text="" className={cn('m-0 px-1.5', TEXT)}>
          {text}
        </p>
      </DisclosureContent>
    </Disclosure>
  )
}
