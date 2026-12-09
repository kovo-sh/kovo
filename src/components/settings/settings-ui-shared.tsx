import { cn } from '../../lib/cn.ts'

export const CLOSE_ICON_CLASS =
  'block size-3.5 shrink-0 fill-none stroke-current [stroke-width:1.5] [stroke-linecap:round] [stroke-linejoin:round]'

export const DANGER_OUTLINE_BTN =
  'border border-danger/35 bg-raise text-danger shadow-none hover:bg-danger-soft'

/** Compact "Updated elsewhere · Reload" affordance for draft-protected fields. */
export function UpdatedElsewhereHint({
  onReload,
  className,
}: {
  onReload: () => void
  className?: string
}) {
  return (
    <span
      role="status"
      data-testid="updated-elsewhere"
      className={cn(
        'inline-flex items-center gap-1 text-[11.5px] font-medium text-warn-text',
        className,
      )}
    >
      <i className="inline-block size-1.5 flex-none rounded-full bg-warn" aria-hidden="true" />
      Updated elsewhere
      <span aria-hidden="true" className="text-fg-faint">
        ·
      </span>
      <button
        type="button"
        className="h-auto cursor-pointer whitespace-normal rounded-[4px] border-0 bg-transparent p-0 text-[11.5px] font-medium text-accent-text underline-offset-2 shadow-none hover:underline"
        onClick={onReload}
      >
        Reload
      </button>
    </span>
  )
}
