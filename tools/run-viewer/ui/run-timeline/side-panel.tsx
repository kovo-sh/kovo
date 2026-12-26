/** The panel beside the timeline table: an agent's chat or a step's details, at a width the reader can drag. */
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { KeyboardEvent, PointerEvent, ReactNode } from 'react'

const WIDTH_KEY = 'kovo-run-viewer.panel-width'
/** The least the panel, and the table beside it, can be dragged to, in pixels. */
const PANEL_MIN = 320
const TABLE_MIN = 360
const KEY_STEP = 24

/** The width last chosen on this page, for a browser that refuses to store it. */
let chosen: number | null = null

function savedWidth(): number | null {
  if (chosen !== null) return chosen
  try {
    const width = Number(localStorage.getItem(WIDTH_KEY))
    return Number.isFinite(width) && width > 0 ? width : null
  } catch {
    return null // storage is blocked: the panel opens at its default width
  }
}

function saveWidth(width: number): void {
  chosen = width
  try {
    localStorage.setItem(WIDTH_KEY, String(width))
  } catch {
    // Storage is blocked or full: `chosen` keeps the width until the page is reloaded.
  }
}

/** Whether the keyboard is in the timeline table, where a panel that opens must leave it. */
export const isKeyboardInTable = (): boolean =>
  document.activeElement?.closest('[role=treegrid]') != null

export function SidePanel({ onClose, children }: { onClose: () => void; children: ReactNode }) {
  const panel = useRef<HTMLElement>(null)
  /** What the reader chose, null for the default. The styles below also fit it to the window. */
  const [width, setWidth] = useState(savedWidth)
  const [range, setRange] = useState({ now: PANEL_MIN, max: PANEL_MIN })

  const maxWidth = () =>
    Math.max(PANEL_MIN, (panel.current?.parentElement?.clientWidth ?? 0) - TABLE_MIN)
  const resize = (to: number) => {
    const next = Math.round(Math.min(Math.max(to, PANEL_MIN), maxWidth()))
    setWidth(next)
    return next
  }
  useLayoutEffect(() => {
    const el = panel.current
    if (!el?.parentElement) return
    const measure = () => setRange({ now: Math.round(el.offsetWidth), max: maxWidth() })
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    observer.observe(el.parentElement)
    return () => observer.disconnect()
  }, [])
  useEffect(() => {
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return
      event.preventDefault()
      onClose()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  const onPointerMove = (event: PointerEvent<HTMLElement>) => {
    if (!event.currentTarget.hasPointerCapture(event.pointerId) || !panel.current) return
    saveWidth(resize(panel.current.getBoundingClientRect().right - event.clientX))
  }
  const onHandleKey = (event: KeyboardEvent) => {
    const by = { ArrowLeft: KEY_STEP, ArrowRight: -KEY_STEP }[event.key]
    if (by === undefined || !panel.current) return
    event.preventDefault()
    saveWidth(resize(panel.current.offsetWidth + by))
  }
  return (
    <aside
      ref={panel}
      aria-label="Details"
      data-testid="side-panel"
      className="relative flex flex-none flex-col border-l border-line-2 bg-panel"
      style={{
        width: width ?? 'clamp(420px, 40%, 780px)',
        minWidth: PANEL_MIN,
        maxWidth: `calc(100% - ${TABLE_MIN}px)`,
      }}
    >
      {children}
      <div
        role="separator"
        aria-label="Resize panel"
        aria-orientation="vertical"
        aria-valuenow={range.now}
        aria-valuemin={PANEL_MIN}
        aria-valuemax={range.max}
        tabIndex={0}
        className="absolute inset-y-0 left-0 z-20 w-1.5 cursor-col-resize touch-none select-none outline-none hover:bg-line-2 focus-visible:bg-accent active:bg-accent"
        onPointerDown={event => {
          if (event.button === 0) event.currentTarget.setPointerCapture(event.pointerId)
        }}
        onPointerMove={onPointerMove}
        onKeyDown={onHandleKey}
      />
    </aside>
  )
}
