// Shared Tailwind class strings for the report document (`report.tsx`) and its sections (`report-sections.tsx`).
import { cn, runBtn, runDdItem, runIconBtn } from '../tw.ts'

export const H2 =
  'm-0 mb-2.5 mt-[30px] text-[12px] font-semibold uppercase tracking-[0.02em] text-fg-subtle'
export const DL =
  'm-0 mb-2.5 grid grid-cols-[112px_minmax(0,1fr)] gap-x-3 gap-y-1 text-[12.5px] leading-[19px] [&_dt]:text-fg-subtle [&_dd]:m-0 [&_dd]:break-words [&_dd]:text-fg-muted'
export const DOC_P = 'm-0 mb-2.5 text-[12.5px] leading-5 text-fg-muted'
export const TILE_L = 'text-[11.5px] text-fg-subtle'
export const TILE_V = 'text-[18px] font-[550] leading-[26px] tracking-[-0.02em] text-fg'
export const BL = 'border-b border-line'
export const TH_B = `whitespace-nowrap ${BL} px-1 py-1.5 text-[11.5px] font-medium text-fg-subtle`
export const TD_B = `whitespace-nowrap ${BL} px-1 py-1`
export const TD_C = `whitespace-nowrap ${BL} px-0.5 py-[3px]`
export const TD_Y = `${BL} py-[7px] align-top`
export const TBL = 'w-full border-collapse'
export const LEG = 'inline-flex items-center gap-1.5'
export const LEGS = 'mt-2.5 flex flex-wrap gap-3.5 text-[12px] text-fg-subtle'
export const ROW_TOP = 'w-[26px] pb-[7px] pt-2.5 align-top'
export const ROW_HOVER = 'cursor-pointer hover:bg-hover'
export const GHOST_MAX = cn(runBtn({ variant: 'ghost' }), 'max-w-full')
export const LINK_NONE = runBtn({ variant: 'link', size: 'none' })
export const CALLOUT =
  'flex gap-2 rounded-[7px] bg-sunk px-2.5 py-2 text-[12px] leading-[19px] text-fg-muted shadow-[inset_0_0_0_1px_var(--line)]'
export const CMP_L = 'min-w-0 border-r border-line bg-sunk px-2.5 py-[7px] text-fg-subtle'
export const CMP_R = 'min-w-0 px-2.5 py-[7px]'
export const XS_BTN = runIconBtn({ size: 'xs' })
/** Title-cell button for table rows: a real keyboard target (Tab + Enter/Space) that reads as plain text. */
export const ROW_BTN = [
  'block h-auto w-full min-w-0 cursor-pointer whitespace-normal rounded-[3px] border-0 bg-transparent p-0 text-left',
  'text-[length:inherit] font-normal leading-[inherit] shadow-none hover:bg-transparent active:scale-100',
].join(' ')
export const OBSERVED_PRE =
  'm-0 max-h-40 overflow-auto whitespace-pre-wrap break-normal [overflow-wrap:anywhere] font-mono text-[12px] leading-[18px] text-fg'
export const DD_ITEM = runDdItem()
export const DD_MENU = 'top-[30px] w-[200px] p-1.5'
export const TD_EXP = `${BL} pb-3.5 pt-0.5 align-top`
export const MONO_12 = 'font-mono text-[12px]'
