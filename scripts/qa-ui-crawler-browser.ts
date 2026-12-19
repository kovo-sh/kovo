import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { mkdir, readFile } from 'node:fs/promises'
import { createServer as createNetServer } from 'node:net'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import type { Page } from '@playwright/test'
import { HARDENED_NODE_FLAGS } from '../tests/app.ts'
import {
  classifyGeometrySnapshot,
  classifyInputStability,
  classifyRuntimeEvents,
} from './qa-ui-crawler-checks.ts'
import type {
  CheckContext,
  DomGeometrySnapshot,
  FailedRequestRecord,
  InputStabilityResult,
  QaViolation,
  RuntimeEventSample,
  StateAuditResult,
  ThemeMode,
  ViewportSpec,
} from './qa-ui-crawler-types.ts'

// ============================================================================
// Server Boot
// ============================================================================

export function ensureBuilt(): void {
  const serverEntry = resolve('build/server/server.js')
  const clientDir = resolve('build/client')
  if (existsSync(serverEntry) && existsSync(clientDir)) return
  console.log('[qa:ui] build/ missing — running npm run build...')
  execFileSync('npm', ['run', 'build'], { cwd: process.cwd(), stdio: 'inherit' })
}

async function findFreePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not allocate ephemeral port.')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

interface SpawnedServer {
  origin: string
  dataDir: string
  bootstrapSecret: string
  getOutput(): string
  stop(): Promise<void>
}

export async function startSeededKovoServer(dataDir: string): Promise<SpawnedServer> {
  const port = await findFreePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''

  const child: ChildProcess = spawn(
    process.execPath,
    [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PORT: String(port),
        KOVO_DATA_DIR: dataDir,
        KOVO_OFFLINE: '1',
        KOVO_PUBLIC_ORIGIN: '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  child.stdout?.on('data', chunk => {
    output += String(chunk)
  })
  child.stderr?.on('data', chunk => {
    output += String(chunk)
  })

  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      const timedOut = await Promise.race([exited.then(() => false), delay(3_000).then(() => true)])
      if (timedOut && child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL')
        await once(child, 'exit')
      }
    }
  }

  let healthy = false
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (child.exitCode !== null) break
    try {
      const res = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })
      if (res.ok) {
        healthy = true
        break
      }
    } catch {
      // Server not bound yet
    }
    await delay(70)
  }
  if (!healthy) {
    await stop()
    throw new Error(`scripts/serve.ts failed to start on ${origin}.\n${output}`)
  }

  let bootstrapSecret = ''
  for (let read = 0; read < 30 && !bootstrapSecret; read += 1) {
    try {
      bootstrapSecret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim()
    } catch {
      await delay(50)
    }
  }
  if (!bootstrapSecret) {
    await stop()
    throw new Error(`Bootstrap secret file was not written in ${dataDir}.\n${output}`)
  }

  return {
    origin,
    dataDir,
    bootstrapSecret,
    getOutput: () => output,
    stop,
  }
}

// ============================================================================
// In-Page DOM Inspection & Scroll Helpers
// ============================================================================

async function scrollViewTo(page: Page, targetScrollTop: number): Promise<number> {
  return page.evaluate((targetY: number) => {
    const isScrollable = (el: Element): boolean => {
      const style = window.getComputedStyle(el)
      const oy = style.overflowY
      return (
        (oy === 'auto' || oy === 'scroll' || oy === 'overlay') &&
        el.scrollHeight > el.clientHeight + 4
      )
    }

    // If a modal dialog is open, scroll its body container
    const openDialog = Array.from(document.querySelectorAll('dialog[open], [role="dialog"]')).find(
      el => {
        const r = el.getBoundingClientRect()
        const st = window.getComputedStyle(el)
        return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'
      },
    )
    if (openDialog) {
      const dialogBody = openDialog.querySelector('[data-slot="dialog-body"]')
      const scrollTarget =
        dialogBody && isScrollable(dialogBody)
          ? dialogBody
          : Array.from(openDialog.querySelectorAll('*')).find(isScrollable)
      if (scrollTarget) {
        scrollTarget.scrollTop = targetY
        return Math.round(scrollTarget.scrollTop)
      }
      return 0
    }

    // Otherwise find the primary scrollable container inside <main> (falling back to document)
    const main = document.querySelector('main')
    const candidates: Element[] = []
    if (main) {
      if (isScrollable(main)) candidates.push(main)
      for (const el of main.querySelectorAll('*')) {
        if (isScrollable(el)) candidates.push(el)
      }
    }
    candidates.sort((a, b) => b.scrollHeight - b.clientHeight - (a.scrollHeight - a.clientHeight))
    const primary = candidates[0]
    if (primary) {
      primary.scrollTop = targetY
      return Math.round(primary.scrollTop)
    }
    window.scrollTo(0, targetY)
    return Math.round(window.scrollY)
  }, targetScrollTop)
}

async function collectDomGeometrySnapshot(
  page: Page,
  scrollTop: number,
): Promise<DomGeometrySnapshot> {
  return page.evaluate((currentScrollTop: number) => {
    const vp = { width: window.innerWidth, height: window.innerHeight }

    const toRect = (r: DOMRect) => ({
      left: Math.round(r.left * 10) / 10,
      top: Math.round(r.top * 10) / 10,
      right: Math.round(r.right * 10) / 10,
      bottom: Math.round(r.bottom * 10) / 10,
      width: Math.round(r.width * 10) / 10,
      height: Math.round(r.height * 10) / 10,
    })

    const isElementVisible = (el: Element): boolean => {
      if (!(el instanceof HTMLElement)) return false
      if (el.hidden || el.getAttribute('aria-hidden') === 'true') return false
      const st = window.getComputedStyle(el)
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0)
        return false
      // Check ancestor hidden/collapsed states
      let cur: HTMLElement | null = el.parentElement
      while (cur) {
        if (cur.hidden || cur.getAttribute('aria-hidden') === 'true') return false
        const pst = window.getComputedStyle(cur)
        if (pst.display === 'none' || pst.visibility === 'hidden') return false
        cur = cur.parentElement
      }
      return true
    }

    const labelFor = (el: Element): string => {
      const aria = el.getAttribute('aria-label')?.trim()
      if (aria) return aria.slice(0, 64)
      const title = el.getAttribute('title')?.trim()
      if (title) return title.slice(0, 64)
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim()
      if (text) return text.slice(0, 64)
      const slot = el.getAttribute('data-slot') || el.getAttribute('data-testid') || el.id
      return slot ? `${el.tagName.toLowerCase()}#${slot}` : el.tagName.toLowerCase()
    }

    const selectorHint = (el: Element): string => {
      const tag = el.tagName.toLowerCase()
      const testid = el.getAttribute('data-testid')
      if (testid) return `${tag}[data-testid="${testid}"]`
      const role = el.getAttribute('role')
      const aria = el.getAttribute('aria-label')
      if (role && aria) return `${tag}[role="${role}"][aria-label="${aria.slice(0, 32)}"]`
      if (aria) return `${tag}[aria-label="${aria.slice(0, 32)}"]`
      const slot = el.getAttribute('data-slot')
      if (slot) return `${tag}[data-slot="${slot}"]`
      return tag
    }

    const openDialogs = Array.from(
      document.querySelectorAll('dialog[open], [role="dialog"]'),
    ).filter(el => {
      if (!isElementVisible(el)) return false
      const r = el.getBoundingClientRect()
      return r.width > 0 && r.height > 0
    })
    const activeDialog = openDialogs[openDialogs.length - 1] ?? null

    // Overflow containers
    const overflowContainers: Array<{
      label: string
      selector: string
      scrollWidth: number
      clientWidth: number
      overflowX: string
    }> = []
    const containerCandidates = Array.from(
      document.querySelectorAll(
        'main, [role="dialog"], dialog[open], [data-slot="dialog-body"], [role="region"]',
      ),
    )
    for (const el of containerCandidates) {
      if (!isElementVisible(el)) continue
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0) continue
      const st = window.getComputedStyle(el)
      overflowContainers.push({
        label: labelFor(el),
        selector: selectorHint(el),
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        overflowX: st.overflowX,
      })
    }

    // Landmarks & buttons
    const landmarks: Array<{
      kind: 'tablist' | 'header' | 'dialog' | 'button'
      label: string
      selector: string
      rect: ReturnType<typeof toRect>
      visible: boolean
      disabled?: boolean
      isPrimaryCta?: boolean
      scrollWidth: number
      clientWidth: number
      scrollHeight: number
      clientHeight: number
      overflowX: string
      overflowY: string
      textOverflow?: string
      insideDialog?: boolean
    }> = []

    const pushLandmark = (kind: 'tablist' | 'header' | 'dialog' | 'button', el: Element) => {
      if (!isElementVisible(el)) return
      const r = el.getBoundingClientRect()
      // Ignore genuinely detached zero-width elements unless it's a tablist/header/dialog (which should NEVER collapse to 0px!)
      if (kind === 'button' && r.width === 0 && r.height === 0) {
        // Still check if it has layout presence via offsetParent (catches 0px collapsed visible buttons)
        if (!(el as HTMLElement).offsetParent) return
      }
      const st = window.getComputedStyle(el)
      const insideDialog = Boolean(activeDialog && activeDialog.contains(el))
      const cls = typeof el.className === 'string' ? el.className : ''
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim()
      const isSubmit = kind === 'button' && (el as HTMLButtonElement).type === 'submit'
      const inHeaderOrStickyBar = Boolean(el.closest('header, [data-slot="dialog-footer"]'))
      const isNamedPrimary =
        kind === 'button' &&
        ((isSubmit && (insideDialog || inHeaderOrStickyBar)) ||
          /^(New run|Start run|Save test account|Approve scope|Save model|Create project|Add model profile)$/i.test(
            text,
          ) ||
          (insideDialog && cls.includes('bg-accent') && !cls.includes('bg-accent-soft')))
      landmarks.push({
        kind,
        label: labelFor(el),
        selector: selectorHint(el),
        rect: toRect(r),
        visible: true,
        disabled: kind === 'button' ? Boolean((el as HTMLButtonElement).disabled) : undefined,
        isPrimaryCta: isNamedPrimary,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        scrollHeight: el.scrollHeight,
        clientHeight: el.clientHeight,
        overflowX: st.overflowX,
        overflowY: st.overflowY,
        textOverflow: st.textOverflow,
        insideDialog,
      })
    }

    for (const el of document.querySelectorAll('nav[role="tablist"], [role="tablist"]')) {
      pushLandmark('tablist', el)
    }
    for (const el of document.querySelectorAll('header')) {
      pushLandmark('header', el)
    }
    for (const el of document.querySelectorAll('dialog[open], [role="dialog"]')) {
      pushLandmark('dialog', el)
    }
    // Check buttons (if a dialog is open, inspect dialog buttons + top-level buttons)
    const buttonRoot = activeDialog ?? document
    for (const el of buttonRoot.querySelectorAll('button')) {
      pushLandmark('button', el)
    }

    // Cards (radio cards, data-slot="card", rounded-card containers)
    const cards: Array<{
      label: string
      selector: string
      rect: ReturnType<typeof toRect>
      scrollWidth: number
      clientWidth: number
      scrollHeight: number
      clientHeight: number
      overflowX: string
      overflowY: string
      textOverflow?: string
    }> = []
    const cardRoot = activeDialog ?? document
    const cardEls = cardRoot.querySelectorAll('[role="radio"], [data-slot="card"]')
    for (const el of cardEls) {
      if (!isElementVisible(el)) continue
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0) continue
      const st = window.getComputedStyle(el)
      cards.push({
        label: labelFor(el),
        selector: selectorHint(el),
        rect: toRect(r),
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        scrollHeight: el.scrollHeight,
        clientHeight: el.clientHeight,
        overflowX: st.overflowX,
        overflowY: st.overflowY,
        textOverflow: st.textOverflow,
      })
    }

    // Sibling interactive control groups (direct interactive children sharing a parent)
    const interactiveSelector =
      'button, a[href], input:not([type="hidden"]), select, textarea, [role="tab"], [role="radio"], [role="checkbox"], [role="menuitem"]'
    const siblingGroups: Array<{
      containerLabel: string
      items: Array<{ label: string; tag: string; rect: ReturnType<typeof toRect> }>
    }> = []
    const seenParents = new Set<Element>()
    const groupRoot = activeDialog ?? document
    for (const el of groupRoot.querySelectorAll(interactiveSelector)) {
      const parent = el.parentElement
      if (!parent || seenParents.has(parent)) continue
      seenParents.add(parent)
      const directChildren = Array.from(parent.children).filter(child => {
        if (!child.matches(interactiveSelector)) return false
        if (!isElementVisible(child)) return false
        const st = window.getComputedStyle(child)
        // Skip intentionally positioned overlays/floating badges
        if (st.position === 'absolute' || st.position === 'fixed') return false
        const r = child.getBoundingClientRect()
        return r.width > 1 && r.height > 1
      })
      if (directChildren.length < 2) continue
      siblingGroups.push({
        containerLabel: selectorHint(parent),
        items: directChildren.map(child => ({
          label: labelFor(child),
          tag: child.tagName.toLowerCase(),
          rect: toRect(child.getBoundingClientRect()),
        })),
      })
    }

    // Visible text nodes for broken copy detection
    const textNodes: Array<{ text: string; tag: string; isCodeElement: boolean }> = []
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    let curNode = walker.nextNode()
    while (curNode) {
      const raw = curNode.nodeValue ?? ''
      if (raw.trim().length > 0) {
        const parent = curNode.parentElement
        if (parent && isElementVisible(parent)) {
          const tag = parent.tagName.toLowerCase()
          if (tag !== 'script' && tag !== 'style' && tag !== 'noscript') {
            const isCodeElement = Boolean(parent.closest('pre, code'))
            textNodes.push({ text: raw, tag, isCodeElement })
          }
        }
      }
      curNode = walker.nextNode()
    }

    return {
      viewport: vp,
      scrollTop: currentScrollTop,
      docScrollWidth: document.documentElement.scrollWidth,
      docClientWidth: document.documentElement.clientWidth,
      overflowContainers,
      landmarks,
      cards,
      siblingGroups,
      textNodes,
    }
  }, scrollTop)
}

// ============================================================================
// Crawler Runner
// ============================================================================

function sanitizeFileSegment(raw: string): string {
  return (
    raw
      .replace(/[^a-zA-Z0-9._-]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 80) || 'state'
  )
}

export async function applyTheme(page: Page, theme: ThemeMode): Promise<void> {
  await page.evaluate((t: ThemeMode) => {
    try {
      window.localStorage.setItem('kovo-appearance', t)
    } catch {
      // Ignore storage errors
    }
    document.documentElement.dataset.appearance = t
    document.documentElement.dataset.theme = t
  }, theme)
  await delay(120)
}

interface ActiveEventRecorder {
  drain(): RuntimeEventSample
}

export function attachRuntimeRecorder(page: Page): ActiveEventRecorder {
  let consoleErrors: string[] = []
  let pageErrors: string[] = []
  let failedRequests: FailedRequestRecord[] = []

  page.on('console', msg => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text())
    }
  })
  page.on('pageerror', err => {
    pageErrors.push(err instanceof Error ? err.message : String(err))
  })
  page.on('response', res => {
    if (res.status() >= 500) {
      failedRequests.push({
        url: res.url(),
        method: res.request().method(),
        status: res.status(),
        resourceType: res.request().resourceType(),
      })
    }
  })
  page.on('requestfailed', req => {
    failedRequests.push({
      url: req.url(),
      method: req.method(),
      errorText: req.failure()?.errorText ?? 'request_failed',
      resourceType: req.resourceType(),
    })
  })

  return {
    drain(): RuntimeEventSample {
      const sample: RuntimeEventSample = {
        consoleErrors,
        pageErrors,
        failedRequests,
      }
      consoleErrors = []
      pageErrors = []
      failedRequests = []
      return sample
    },
  }
}

export async function auditCurrentState(
  page: Page,
  recorder: ActiveEventRecorder,
  options: {
    stateId: string
    viewport: ViewportSpec
    theme: ThemeMode
    outDir: string
    captureAllScreenshots: boolean
  },
): Promise<StateAuditResult> {
  const startedAt = Date.now()
  await delay(220) // Allow layout transitions / initial hydration to settle
  const route = (() => {
    try {
      const u = new URL(page.url())
      return `${u.pathname}${u.search}`
    } catch {
      return page.url()
    }
  })()

  const violations: QaViolation[] = []
  const screenshotPaths: string[] = []
  const scrollPositionsChecked: number[] = []

  for (const desiredScroll of [0, 600]) {
    const actualScroll = await scrollViewTo(page, desiredScroll)
    await delay(100)
    scrollPositionsChecked.push(actualScroll)

    const ctx: CheckContext = {
      stateId: options.stateId,
      route,
      viewport: options.viewport.label,
      theme: options.theme,
      scrollTop: actualScroll,
    }
    const snapshot = await collectDomGeometrySnapshot(page, actualScroll)
    const geoViolations = classifyGeometrySnapshot(snapshot, ctx)
    const runtimeViolations = classifyRuntimeEvents(recorder.drain(), ctx)
    const stepViolations = [...geoViolations, ...runtimeViolations]
    violations.push(...stepViolations)

    const shouldCapture = options.captureAllScreenshots || stepViolations.length > 0
    if (shouldCapture) {
      const shotDir = join(options.outDir, 'screenshots')
      await mkdir(shotDir, { recursive: true })
      const shotName = `${sanitizeFileSegment(options.stateId)}_${options.viewport.label}_${options.theme}_y${desiredScroll}.png`
      const shotPath = join(shotDir, shotName)
      await page.screenshot({ path: shotPath, fullPage: false })
      screenshotPaths.push(shotPath)
    }
  }

  // Restore scroll to 0 before next interaction
  await scrollViewTo(page, 0)

  return {
    stateId: options.stateId,
    route,
    viewport: options.viewport.label,
    theme: options.theme,
    scrollPositionsChecked,
    violations,
    screenshotPaths,
    durationMs: Date.now() - startedAt,
  }
}

export async function verifyInputStability(
  page: Page,
  selector: string,
  inputLabel: string,
  typedValue: string,
  ctx: CheckContext,
  waitMs = 500,
): Promise<{ result: InputStabilityResult; violations: QaViolation[] }> {
  const locator = page.locator(selector).first()
  await locator.waitFor({ state: 'visible', timeout: 10_000 })
  await locator.click()
  await locator.fill('')
  await locator.type(typedValue, { delay: 12 })
  await delay(waitMs)
  const observedValue = await locator.inputValue()
  const violations = classifyInputStability(typedValue, observedValue, inputLabel, ctx)
  return {
    result: {
      stateId: ctx.stateId,
      inputLabel,
      viewport: ctx.viewport,
      theme: ctx.theme,
      typedValue,
      observedAfterMs: waitMs,
      observedValue,
      stable: violations.length === 0,
    },
    violations,
  }
}
