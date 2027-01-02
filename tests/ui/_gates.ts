import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import type { Locator, Page } from '@playwright/test'

export interface LayoutGateOptions {
  /** Primary CTA (CSS/Playwright selector or Locator) that must render visible and above the fold. */
  cta?: string | Locator
  /** Prefix for assertion messages; defaults to the page path. */
  label?: string
}

interface LayoutGateReport {
  innerHeight: number
  doc: { scrollWidth: number; clientWidth: number }
  main: { scrollWidth: number; clientWidth: number } | null
  clipped: string[]
  rawTokens: string[]
}

/**
 * Shared page-level layout gates for Playwright UI journeys:
 *  1. no horizontal overflow on the scrolling element or `<main>`;
 *  2. no clipped text: visible buttons, plus visible text-bearing elements whose computed overflow clips
 *     (`text-overflow: ellipsis` / line-clamp truncate on purpose and are skipped);
 *  3. the primary CTA (when given) is visible and its bottom edge sits above the fold;
 *  4. no raw `undefined` / `null` / `NaN` interpolation in rendered text, `[title]`, `[aria-label]`, or
 *     `[role=status]` text. `<pre>`, `<code>`, `<textarea>`, `<input>` and `[data-raw-text]` hold raw values legitimately.
 * (Page callbacks stay anonymous: tsx's keep-names `__name` helper does not exist in the page.)
 */
export async function assertLayoutGates(page: Page, opts: LayoutGateOptions = {}): Promise<void> {
  const label = opts.label ?? new URL(page.url()).pathname
  const report: LayoutGateReport = await page.evaluate(() => {
    const RAW_TOKEN = /\b(?:undefined|null|NaN)\b/
    const RAW_CONTAINERS =
      'pre, code, textarea, input, script, style, noscript, template, [data-raw-text]'
    const doc = document.scrollingElement ?? document.documentElement
    const main = document.querySelector('main') as HTMLElement | null
    const clipped: string[] = []
    const rawTokens: string[] = []
    const elements = [
      document.body,
      ...Array.from(document.body.querySelectorAll<HTMLElement>('*')),
    ]
    for (const el of elements) {
      const text = Array.from(el.childNodes)
        .filter(n => n.nodeType === Node.TEXT_NODE)
        .map(n => n.textContent ?? '')
        .join('')
      const isButton = el.tagName === 'BUTTON'
      const where = `<${el.tagName.toLowerCase()}${el.dataset.slot ? ` data-slot="${el.dataset.slot}"` : ''}>`
      const visible = el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
      if (visible && (isButton || text.trim())) {
        const cs = getComputedStyle(el)
        const r = el.getBoundingClientRect()
        const clipsX = isButton || /hidden|clip/.test(cs.overflowX)
        const clipsY = isButton || /hidden|clip/.test(cs.overflowY)
        const truncates =
          cs.textOverflow === 'ellipsis' ||
          (cs.webkitLineClamp !== 'none' && cs.webkitLineClamp !== '')
        const sized = r.width > 1 && r.height > 1 && cs.display !== 'inline' && el.clientHeight > 0
        if (sized && !truncates && !el.closest('[data-raw-text]')) {
          const overY = clipsY && el.scrollHeight > el.clientHeight + 2
          const overX = clipsX && el.scrollWidth > el.clientWidth + 2
          if (overY || overX) {
            const dims = `${el.scrollWidth}x${el.scrollHeight} in ${el.clientWidth}x${el.clientHeight}`
            clipped.push(
              `${where} "${(el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 60)}" (${dims})`,
            )
          }
        }
      }
      if (el.closest('[data-raw-text]')) continue
      const sources: Array<[string, string]> = []
      if (visible && !el.closest(RAW_CONTAINERS)) sources.push(['text', text])
      for (const attr of ['title', 'aria-label']) {
        const value = el.getAttribute(attr)
        if (value) sources.push([`[${attr}]`, value])
      }
      if (el.matches('[role=status]')) sources.push(['[role=status]', el.textContent ?? ''])
      for (const [kind, value] of sources) {
        const m = RAW_TOKEN.exec(value)
        if (!m) continue
        const context = value
          .slice(Math.max(0, m.index - 30), m.index + m[0].length + 30)
          .replace(/\s+/g, ' ')
        rawTokens.push(`${kind} on ${where}: "${context.slice(0, 80)}"`)
      }
    }
    return {
      innerHeight: window.innerHeight,
      doc: { scrollWidth: doc.scrollWidth, clientWidth: doc.clientWidth },
      main: main ? { scrollWidth: main.scrollWidth, clientWidth: main.clientWidth } : null,
      clipped,
      rawTokens,
    }
  })

  assert.ok(
    report.doc.scrollWidth <= report.doc.clientWidth + 1,
    `${label}: page has horizontal overflow (${report.doc.scrollWidth} > ${report.doc.clientWidth})`,
  )
  if (report.main) {
    assert.ok(
      report.main.scrollWidth <= report.main.clientWidth + 1,
      `${label}: <main> has horizontal overflow (${report.main.scrollWidth} > ${report.main.clientWidth})`,
    )
  }
  assert.deepEqual(report.clipped, [], `${label}: clipped text in ${report.clipped.join('; ')}`)
  assert.deepEqual(
    report.rawTokens,
    [],
    `${label}: raw undefined/null/NaN interpolation in ${report.rawTokens.join('; ')}`,
  )

  if (opts.cta) {
    const cta = typeof opts.cta === 'string' ? page.locator(opts.cta).first() : opts.cta
    assert.equal(await cta.isVisible(), true, `${label}: primary CTA must be visible`)
    const box = await cta.boundingBox()
    assert.ok(box, `${label}: primary CTA has no bounding box`)
    assert.ok(
      box.y >= 0 && box.y + box.height <= report.innerHeight + 1,
      `${label}: primary CTA must sit above the fold (bottom ${Math.round(box.y + box.height)} > ${report.innerHeight})`,
    )
  }
}

/**
 * Deterministic UI settle latch (replaces fixed sleeps): two animation frames so pending React commits
 * and style recalcs land (CSS transitions start on recalc), then every running finite CSS
 * transition/animation finishes, then one more frame. Infinite (spinner) and paused animations are
 * excluded so the latch can never hang. Callbacks stay anonymous: tsx's keep-names `__name` helper
 * does not exist in the page.
 */
export async function settleUi(page: Page): Promise<void> {
  await page.evaluate(async () => {
    await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
    const running = document
      .getAnimations()
      .filter(
        a =>
          a.playState === 'running' &&
          Number.isFinite(Number(a.effect?.getComputedTiming().endTime)),
      )
    await Promise.allSettled(running.map(a => a.finished))
    await new Promise<void>(r => requestAnimationFrame(() => r()))
  })
}

/** The clipboard once it starts with `prefix`. (`page.waitForFunction` takes the promise of an async predicate for a yes.) */
export async function waitClip(page: Page, prefix: string): Promise<string> {
  let last = ''
  for (let i = 0; i < 100; i += 1) {
    last = await page.evaluate(() => navigator.clipboard.readText())
    if (last.startsWith(prefix)) return last
    await delay(50)
  }
  throw new Error(
    `clipboard never started with ${JSON.stringify(prefix)}; last value: ${JSON.stringify(last.slice(0, 200))}`,
  )
}
