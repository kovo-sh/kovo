// Deterministic Playwright settle: wait on observable page state instead of a fixed sleep.
import type { Page } from '@playwright/test'

/** Upper bound on one settle; past it the page is still moving and the caller's measurement would be mid-flight. */
const UI_SETTLE_LIMIT_MS = 5_000

/**
 * Settle latch: web fonts ready, a double rAF (one painted frame), no finite CSS/Web animation running (infinite
 * ones such as `animate-ping` never finish and are ignored), and every scroll position (document plus each
 * scrolled/scrollable element, smooth scrolls included) unchanged across two consecutive frames. Throws if the
 * page is still moving after `UI_SETTLE_LIMIT_MS`.
 */
export async function settle(page: Page): Promise<void> {
  const stuck = await page.evaluate(async (limitMs: number) => {
    const deadline = performance.now() + limitMs
    const frame = () => new Promise<void>(r => requestAnimationFrame(() => r()))
    const left = () => deadline - performance.now()
    const timeout = () => new Promise<'timeout'>(r => setTimeout(() => r('timeout'), left()))
    const fonts = document.fonts?.ready.then(() => 'ready' as const)
    if (fonts && (await Promise.race([fonts, timeout()])) === 'timeout')
      return 'web fonts still loading'
    await frame()
    await frame()
    const finiteRunning = () =>
      document
        .getAnimations()
        .filter(
          a =>
            a.playState === 'running' &&
            Number.isFinite(a.effect?.getComputedTiming().endTime ?? 0),
        )
    for (let running = finiteRunning(); running.length > 0; running = finiteRunning()) {
      if (left() <= 0)
        return `finite animations still running: ${running
          .map(
            a =>
              `${a.constructor.name}:${(a as CSSAnimation).animationName ?? (a as CSSTransition).transitionProperty ?? a.id}`,
          )
          .join(', ')}`
      await Promise.race([Promise.allSettled(running.map(a => a.finished)), timeout()])
      await frame()
      await frame()
    }
    const scrollSnapshot = () => {
      const parts: string[] = [`doc:${window.scrollX},${window.scrollY}`]
      for (const el of document.querySelectorAll('*')) {
        if (
          el.scrollTop !== 0 ||
          el.scrollLeft !== 0 ||
          el.scrollHeight > el.clientHeight ||
          el.scrollWidth > el.clientWidth
        )
          parts.push(`${el.scrollTop},${el.scrollLeft}`)
      }
      return parts.join('|')
    }
    let previous = scrollSnapshot()
    let stableFrames = 0
    while (stableFrames < 2) {
      if (left() <= 0) return 'scroll position still changing'
      await frame()
      const next = scrollSnapshot()
      stableFrames = next === previous ? stableFrames + 1 : 0
      previous = next
    }
    return ''
  }, UI_SETTLE_LIMIT_MS)
  if (stuck)
    throw new Error(`settle: ${stuck} ${UI_SETTLE_LIMIT_MS}ms after start at ${page.url()}`)
}
