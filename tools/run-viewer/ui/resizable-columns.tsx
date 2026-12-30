/**
 * Column widths the reader sets by dragging the lines between two headers, kept in the browser. The table that uses them
 * draws its own default widths until its element carries `data-resized`; from then on it lays its columns out by
 * `--column-<id>`, and gives what is left to its last column, which has no line. A drag changes only these properties on
 * that one element, so no row is drawn again by React.
 */
import { ContextMenu } from '@base-ui/react/context-menu'
import { useLayoutEffect, useReducer, useRef, useState } from 'react'
import type { KeyboardEvent, ReactElement, ReactNode, RefObject } from 'react'
import { DropdownMenuContent, DropdownMenuItem } from '../../../src/components/ui/dropdown-menu.tsx'

/** In whole pixels. */
type Widths<Id extends string> = Readonly<Record<Id, number>>

const KEY_STEP = 24

/** The widths this page uses, by storage key: also for a browser that refuses to store them. Null is the default. */
const chosen = new Map<string, Widths<string> | null>()

/** Null unless there is a usable width for every column. */
function parseWidths<Id extends string>(text: string | null, ids: readonly Id[]) {
  const saved: unknown = JSON.parse(text ?? 'null')
  if (typeof saved !== 'object' || saved === null) return null
  const byId = new Map<string, unknown>(Object.entries(saved))
  const widths = ids.map(id => [id, byId.get(id)] as const)
  const isUsable = widths.every(([, width]) => Number.isSafeInteger(width) && Number(width) > 0)
  return isUsable ? (Object.fromEntries(widths) as Widths<Id>) : null
}

function widthsOf<Id extends string>(storageKey: string, ids: readonly Id[]): Widths<Id> | null {
  if (!chosen.has(storageKey)) {
    let saved: Widths<Id> | null = null
    try {
      saved = parseWidths(localStorage.getItem(storageKey), ids)
    } catch {
      // Storage is blocked or its value is damaged: the table opens at its default widths.
    }
    chosen.set(storageKey, saved)
  }
  return chosen.get(storageKey) as Widths<Id> | null
}

function saveWidths(storageKey: string, widths: Widths<string> | null): void {
  chosen.set(storageKey, widths)
  try {
    if (widths === null) localStorage.removeItem(storageKey)
    else localStorage.setItem(storageKey, JSON.stringify(widths))
  } catch {
    // Storage is blocked or full: `chosen` keeps the widths until the page is reloaded.
  }
}

const headerOf = (table: HTMLElement, id: string): HTMLElement =>
  table.querySelector<HTMLElement>(`[data-column-line="${id}"]`)!.parentElement!

/** The least a column can be: its header's words and the space around them. */
function minWidthOf(header: HTMLElement): number {
  const style = getComputedStyle(header)
  const around = [
    ...[style.paddingLeft, style.paddingRight],
    ...[style.borderLeftWidth, style.borderRightWidth],
  ]
  const words = header.querySelector('[data-column-name]')!.getBoundingClientRect().width
  return Math.ceil(around.reduce((sum, width) => sum + Number.parseFloat(width), words))
}

/** What a column needs to show the longest text in it on one line, measured on copies so that the table does not move. */
function longestWidthOf(table: HTMLElement, id: string): number {
  const copies = document.createElement('div')
  copies.dataset.resized = '' // a cell may hold its text shorter at the default widths
  copies.style.cssText =
    'position:absolute;top:0;left:0;width:0;height:0;overflow:hidden;visibility:hidden'
  for (const cell of table.querySelectorAll(`[data-column="${id}"]`)) {
    const copy = cell.cloneNode(true) as HTMLElement
    copy.style.width = 'max-content'
    if (copy instanceof HTMLTableCellElement) copy.style.display = 'block'
    copies.append(copy)
  }
  table.append(copies)
  const widths = Array.from(copies.children, copy => copy.getBoundingClientRect().width)
  copies.remove()
  return Math.ceil(widths.reduce((longest, width) => Math.max(longest, width), 0))
}

function show<Id extends string>(
  table: HTMLElement,
  ids: readonly Id[],
  widths: Widths<Id> | null,
): void {
  if (widths === null) {
    delete table.dataset.resized
    for (const id of [...ids.map(id => `--column-${id}`), '--columns-width'])
      table.style.removeProperty(id)
    return
  }
  for (const id of ids) table.style.setProperty(`--column-${id}`, `${widths[id]}px`)
  const sum = ids.reduce((total, id) => total + widths[id], 0)
  table.style.setProperty('--columns-width', `${sum}px`)
  table.dataset.resized = ''
}

export interface ResizableColumns<Id extends string> {
  /** For the element of the whole table. */
  readonly table: RefObject<HTMLElement | null>
  readonly startDrag: (id: Id, x: number) => void
  readonly drag: (x: number) => void
  readonly endDrag: () => void
  /** Makes a column wider, or narrower when negative. */
  readonly widen: (id: Id, by: number) => void
  /** Fits a column to its longest text. */
  readonly fit: (id: Id) => void
  readonly reset: () => void
}

/** `ids`: every column but the last, in order. Each `storageKey` has widths of its own. */
export function useResizableColumns<Id extends string>(
  storageKey: string,
  ids: readonly Id[],
): ResizableColumns<Id> {
  const table = useRef<HTMLElement>(null)
  const [, redraw] = useReducer((count: number) => count + 1, 0)
  const dragged = useRef<{
    readonly id: Id
    readonly x: number
    readonly min: number
    readonly from: Widths<Id>
    to: Widths<Id> | null
  } | null>(null)
  const widths = widthsOf(storageKey, ids)
  useLayoutEffect(() => {
    dragged.current = null // a drag does not go on in the other set of widths
    const element = table.current!
    if (widths === null) return show(element, ids, null)
    // Widths saved with another font or by hand may be too small for a header.
    const mins = ids.map(id => [id, minWidthOf(headerOf(element, id))] as const)
    const fitting = mins.map(([id, min]) => [id, Math.max(min, widths[id])] as const)
    show(element, ids, Object.fromEntries(fitting) as Widths<Id>)
  }, [storageKey, ids, widths])

  /** As drawn: the first change of one column keeps the others where they are. */
  const drawn = () => {
    const width = (id: Id) =>
      Math.ceil(headerOf(table.current!, id).getBoundingClientRect().width - 0.01)
    return Object.fromEntries(ids.map(id => [id, width(id)])) as Widths<Id>
  }
  const change = (next: Widths<Id> | null) => {
    saveWidths(storageKey, next)
    redraw()
  }
  const setWidth = (id: Id, width: number) =>
    change({ ...drawn(), [id]: Math.max(minWidthOf(headerOf(table.current!, id)), width) })
  return {
    table,
    startDrag: (id, x) => {
      const min = minWidthOf(headerOf(table.current!, id))
      dragged.current = { id, x, min, from: drawn(), to: null }
    },
    drag: x => {
      const drag = dragged.current
      if (!drag || (drag.to === null && x === drag.x)) return
      const width = Math.max(drag.min, Math.round(drag.from[drag.id] + x - drag.x))
      drag.to = { ...drag.from, [drag.id]: width }
      show(table.current!, ids, drag.to)
    },
    endDrag: () => {
      const to = dragged.current?.to
      dragged.current = null
      if (to) change(to)
    },
    widen: (id, by) => setWidth(id, drawn()[id] + by),
    fit: id => setWidth(id, longestWidthOf(table.current!, id)),
    reset: () => change(null),
  }
}

/** The row of headers; a right-click on it offers the way back to the default widths. `row`: its element, without children. */
export function ColumnHeaderRow<Id extends string>({
  columns,
  row,
  children,
}: {
  columns: ResizableColumns<Id>
  row: ReactElement
  children: ReactNode
}) {
  return (
    <ContextMenu.Root>
      <ContextMenu.Trigger render={row}>{children}</ContextMenu.Trigger>
      <DropdownMenuContent
        // The menu's keys are not the table's. Escape goes on to the page, which closes the menu.
        onKeyDown={event => {
          if (event.key !== 'Escape') event.stopPropagation()
        }}
      >
        <DropdownMenuItem onClick={columns.reset}>Reset column widths</DropdownMenuItem>
      </DropdownMenuContent>
    </ContextMenu.Root>
  )
}

/** What a column's header holds: its name, and the line on its right. The header itself is `relative`. */
export function ColumnName<Id extends string>({
  columns,
  id,
  name,
}: {
  columns: ResizableColumns<Id>
  id: Id
  name: string
}) {
  const line = useRef<HTMLSpanElement>(null)
  const [range, setRange] = useState({ now: 0, min: 0, max: 0 })
  useLayoutEffect(() => {
    const header = line.current!.parentElement!
    const observer = new ResizeObserver(() => {
      const now = Math.round(header.offsetWidth)
      const max = Math.max(now, columns.table.current?.clientWidth ?? 0)
      setRange({ now, min: minWidthOf(header), max })
    })
    observer.observe(header)
    return () => observer.disconnect()
  }, [columns.table])
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== 'Escape') event.stopPropagation() // the table's own keys act on its rows
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return
    const by = { ArrowLeft: -KEY_STEP, ArrowRight: KEY_STEP }[event.key]
    if (by === undefined) return
    event.preventDefault()
    columns.widen(id, by)
  }
  return (
    <>
      <span data-column-name="" className="whitespace-nowrap">
        {name}
      </span>
      <span
        ref={line}
        role="separator"
        data-column-line={id}
        aria-label={`Resize ${name} column`}
        aria-orientation="vertical"
        aria-valuenow={range.now}
        aria-valuemin={range.min}
        aria-valuemax={range.max}
        tabIndex={0}
        className={
          'absolute inset-y-0 -right-1 z-[1] w-[7px] cursor-col-resize touch-none select-none outline-none ' +
          'before:absolute before:inset-y-0 before:left-0.5 before:w-[3px] ' +
          'hover:before:bg-line-strong focus-visible:before:bg-accent active:before:bg-accent'
        }
        onPointerDown={event => {
          if (event.button !== 0) return
          event.currentTarget.setPointerCapture(event.pointerId)
          columns.startDrag(id, event.clientX)
        }}
        onPointerMove={event => columns.drag(event.clientX)}
        onLostPointerCapture={columns.endDrag}
        onClick={event => event.stopPropagation()}
        onDoubleClick={event => {
          event.stopPropagation()
          columns.fit(id)
        }}
        onKeyDown={onKeyDown}
      />
    </>
  )
}
