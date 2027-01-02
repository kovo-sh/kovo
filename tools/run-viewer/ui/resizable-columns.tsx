/**
 * Column widths the reader sets by dragging the lines between two headers, kept in the browser. The table that uses them
 * draws its own default widths until its element carries `data-resized`; from then on it lays its columns out by
 * `--column-<id>`, and gives what is left to its last column, which has no line. These properties are on that one element,
 * so React draws no row again. Still, the browser lays every row out again for a new width: a drag therefore moves only a
 * guide over the table, and the column takes its width when the drag ends.
 */
import { ContextMenu } from '@base-ui/react/context-menu'
import { useLayoutEffect, useRef, useState } from 'react'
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

/** Writes only what differs: after a drag, React's next render asks for the widths that are already there. */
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
  const set = (property: string, width: number) => {
    const value = `${width}px`
    if (table.style.getPropertyValue(property) !== value) table.style.setProperty(property, value)
  }
  for (const id of ids) set(`--column-${id}`, widths[id])
  const sum = ids.reduce((total, id) => total + widths[id], 0)
  set('--columns-width', sum)
  table.dataset.resized ??= ''
}

/** The line a drag moves over the table, from the headers down to the last row in sight. */
function guideOver(table: HTMLElement, id: string) {
  const line = headerOf(table, id).querySelector('[data-column-line]')!.getBoundingClientRect()
  // The runs list is longer than the box it scrolls in.
  const bottom = Math.min(
    ...[table, table.parentElement!].map(element => element.getBoundingClientRect().bottom),
  )
  const left = line.left + line.width / 2 - 1.5
  const guide = document.createElement('div')
  guide.dataset.columnGuide = id
  guide.ariaHidden = 'true'
  guide.className = 'pointer-events-none fixed left-0 z-20 w-[3px] bg-accent will-change-transform'
  guide.style.top = `${line.top}px`
  guide.style.height = `${Math.max(0, bottom - line.top)}px`
  let by = 0
  let frame = 0
  const draw = () => {
    frame = 0
    guide.style.transform = `translateX(${left + by}px)`
  }
  draw()
  document.body.append(guide)
  return {
    /** To this far from where the column's line is; drawn once a frame. */
    moveBy: (next: number) => {
      by = next
      frame ||= requestAnimationFrame(draw)
    },
    remove: () => {
      cancelAnimationFrame(frame)
      guide.remove()
    },
  }
}

/** Measures the headers whenever their size changes, but not during a drag. */
function headerSizes() {
  const measures = new Map<Element, () => void>()
  let observer: ResizeObserver | null = null // made with the first header: a render on a server has none
  return {
    watch: (header: Element, measure: () => void) => {
      observer ??= new ResizeObserver(entries => {
        for (const { target } of entries) measures.get(target)?.()
      })
      measures.set(header, measure)
      observer.observe(header)
      return () => {
        measures.delete(header)
        observer?.unobserve(header)
      }
    },
    pause: () => observer?.disconnect(),
    /** Also measures every header once, for what changed in the meantime. */
    resume: () => {
      for (const header of measures.keys()) observer?.observe(header)
    },
  }
}

export interface ResizableColumns<Id extends string> {
  /** For the element of the whole table. */
  readonly table: RefObject<HTMLElement | null>
  /** Calls `measure` now and at each new size of a header, until the returned function is called. */
  readonly watchHeader: (header: Element, measure: () => void) => () => void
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
  const [sizes] = useState(headerSizes)
  const dragged = useRef<{
    readonly id: Id
    readonly x: number
    readonly min: number
    readonly from: Widths<Id>
    readonly guide: ReturnType<typeof guideOver>
    to: Widths<Id> | null
  } | null>(null)
  /** Takes the guide away, and returns the widths the drag asked for: null if it did not move. */
  const stopDrag = () => {
    const drag = dragged.current
    if (!drag) return null
    dragged.current = null
    drag.guide.remove()
    sizes.resume()
    return drag.to
  }
  // A drag goes on neither in the other set of widths nor after the table is gone.
  useLayoutEffect(() => () => void stopDrag(), [storageKey, ids])
  const widths = widthsOf(storageKey, ids)
  useLayoutEffect(() => {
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
  /** At once and without React: a drag that starts right after this one measures the new widths. */
  const change = (next: Widths<Id> | null) => {
    saveWidths(storageKey, next)
    show(table.current!, ids, next)
  }
  const setWidth = (id: Id, width: number) =>
    change({ ...drawn(), [id]: Math.max(minWidthOf(headerOf(table.current!, id)), width) })
  return {
    table,
    watchHeader: sizes.watch,
    startDrag: (id, x) => {
      stopDrag()
      const element = table.current!
      const min = minWidthOf(headerOf(element, id))
      sizes.pause()
      dragged.current = { id, x, min, from: drawn(), guide: guideOver(element, id), to: null }
    },
    drag: x => {
      const drag = dragged.current
      if (!drag || (drag.to === null && x === drag.x)) return
      const width = Math.max(drag.min, Math.round(drag.from[drag.id] + x - drag.x))
      drag.to = { ...drag.from, [drag.id]: width }
      drag.guide.moveBy(width - drag.from[drag.id])
    },
    endDrag: () => {
      const to = stopDrag()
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
    return columns.watchHeader(header, () => {
      const now = Math.round(header.offsetWidth)
      const max = Math.max(now, columns.table.current?.clientWidth ?? 0)
      setRange({ now, min: minWidthOf(header), max })
    })
  }, [columns.table, columns.watchHeader])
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
