// The notice that Kovo's browser could not start during the run, on the overview and the report.
import type { RunBrowserStarts } from '../../../shared/browser-starts.ts'

export function BrowserStartsNotice({ starts }: { starts: RunBrowserStarts }) {
  if (starts.kind !== 'failed') return null
  return (
    <p
      data-run-browser-notice=""
      role="note"
      className="mx-0 my-3 max-w-[820px] text-pretty border-l-2 border-line-strong py-0.5 pl-3 text-[13px] leading-5 text-fg [overflow-wrap:anywhere]"
    >
      {/* Every second part of the note stands between backticks. */}
      {starts.note.split('`').map((part, i) =>
        i % 2 === 0 ? (
          part
        ) : (
          <code key={i} className="font-mono text-[12px]">
            {part}
          </code>
        ),
      )}
    </p>
  )
}
