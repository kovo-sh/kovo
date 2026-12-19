import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type {
  BrokenCopyHit,
  CheckContext,
  CrawlerCliOptions,
  CrawlScope,
  DomGeometrySnapshot,
  FailedRequestRecord,
  InputStabilityResult,
  QaViolation,
  RectBox,
  RuntimeEventSample,
  TextNodeSample,
  ThemeMode,
  ViewportSpec,
  ViolationSeverity,
} from './qa-ui-crawler-types.ts'

const VALID_SCOPES = new Set<CrawlScope>(['all', 'project', 'run', 'modals', 'settings'])
const VALID_THEMES = new Set<ThemeMode>(['light', 'dark'])

export const MIN_CONTROL_HEIGHT_PX = 20
export const MIN_CONTROL_HEIGHT_TOLERANCE_PX = 0.5
export const HORIZONTAL_OVERFLOW_TOLERANCE_PX = 2
export const VERTICAL_CLIP_TOLERANCE_PX = 3
export const SIBLING_OVERLAP_TOLERANCE_PX = 2
export const VIEWPORT_BOUNDS_TOLERANCE_PX = 2

// ============================================================================
// Pure CLI Parser
// ============================================================================

export function parseViewportToken(token: string): ViewportSpec {
  const m = /^(\d{3,4})x(\d{3,4})$/i.exec(token.trim())
  if (!m) {
    throw new Error(
      `Invalid viewport "${token}". Expected WxH (e.g. 1280x720, 1440x900, 1024x640).`,
    )
  }
  const width = Number(m[1])
  const height = Number(m[2])
  if (!Number.isFinite(width) || !Number.isFinite(height) || width < 320 || height < 320) {
    throw new Error(`Viewport "${token}" is too small (minimum 320x320).`)
  }
  return { width, height, label: `${width}x${height}` }
}

export function parseCliArgs(
  argv: readonly string[],
  env: Record<string, string | undefined> = process.env,
): CrawlerCliOptions {
  let onlyRaw = 'all'
  let viewportsRaw = '1280x720,1440x900'
  let themesRaw = 'light,dark'
  let outDir = join(env.TMPDIR || tmpdir(), 'kovo-qa-ui')
  let failOnWarn = false
  let screenshots = false
  let help = false

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      help = true
      continue
    }
    if (arg === '--fail-on-warn') {
      failOnWarn = true
      continue
    }
    if (arg === '--screenshots') {
      screenshots = true
      continue
    }
    if (arg.startsWith('--only=')) {
      onlyRaw = arg.slice('--only='.length)
      continue
    }
    if (arg === '--only') {
      const next = argv[i + 1]
      if (!next) throw new Error('--only requires a value (all|project|run|modals|settings).')
      onlyRaw = next
      i += 1
      continue
    }
    if (arg.startsWith('--viewports=')) {
      viewportsRaw = arg.slice('--viewports='.length)
      continue
    }
    if (arg === '--viewports') {
      const next = argv[i + 1]
      if (!next)
        throw new Error('--viewports requires a comma-separated list (e.g. 1280x720,1440x900).')
      viewportsRaw = next
      i += 1
      continue
    }
    if (arg.startsWith('--themes=')) {
      themesRaw = arg.slice('--themes='.length)
      continue
    }
    if (arg === '--themes') {
      const next = argv[i + 1]
      if (!next) throw new Error('--themes requires a comma-separated list (light,dark).')
      themesRaw = next
      i += 1
      continue
    }
    if (arg.startsWith('--out-dir=')) {
      outDir = arg.slice('--out-dir='.length)
      continue
    }
    if (arg === '--out-dir') {
      const next = argv[i + 1]
      if (!next) throw new Error('--out-dir requires a directory path.')
      outDir = next
      i += 1
      continue
    }
    throw new Error(`Unknown CLI argument: ${arg}`)
  }

  const onlyTokens = onlyRaw
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
  if (onlyTokens.length === 0) {
    throw new Error('--only cannot be empty.')
  }
  const only: CrawlScope[] = []
  for (const tok of onlyTokens) {
    if (!VALID_SCOPES.has(tok as CrawlScope)) {
      throw new Error(
        `Invalid --only scope "${tok}". Valid values: all, project, run, modals, settings.`,
      )
    }
    if (!only.includes(tok as CrawlScope)) only.push(tok as CrawlScope)
  }

  const viewportTokens = viewportsRaw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  if (viewportTokens.length === 0) {
    throw new Error('--viewports cannot be empty.')
  }
  const viewports = viewportTokens.map(parseViewportToken)

  const themeTokens = themesRaw
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
  if (themeTokens.length === 0) {
    throw new Error('--themes cannot be empty.')
  }
  const themes: ThemeMode[] = []
  for (const tok of themeTokens) {
    if (!VALID_THEMES.has(tok as ThemeMode)) {
      throw new Error(`Invalid --themes entry "${tok}". Valid values: light, dark.`)
    }
    if (!themes.includes(tok as ThemeMode)) themes.push(tok as ThemeMode)
  }

  if (!outDir.trim()) {
    throw new Error('--out-dir cannot be empty.')
  }

  return {
    only,
    viewports,
    themes,
    outDir: resolve(outDir),
    failOnWarn,
    screenshots,
    help,
  }
}

export function scopeSelected(
  only: readonly CrawlScope[],
  target: Exclude<CrawlScope, 'all'>,
): boolean {
  return only.includes('all') || only.includes(target)
}

// ============================================================================
// Pure Anomaly & Geometry Classifiers (unit-tested in tests/qa-ui-crawler-unit.test.ts)
// ============================================================================

const BROKEN_COPY_ALL_RE = /(\[object Object\]|\b(?:undefined|NaN)\b)/
const BROKEN_COPY_NON_CODE_RE = /(\[object Object\]|\b(?:null|undefined|NaN)\b)/

export function detectBrokenCopyTokens(textNodes: readonly TextNodeSample[]): BrokenCopyHit[] {
  const hits: BrokenCopyHit[] = []
  const seen = new Set<string>()
  for (const node of textNodes) {
    const trimmed = node.text.trim()
    if (!trimmed) continue
    const re = node.isCodeElement ? BROKEN_COPY_ALL_RE : BROKEN_COPY_NON_CODE_RE
    const match = re.exec(trimmed)
    if (!match) continue
    const token = match[1]!
    const context = trimmed.length > 96 ? `${trimmed.slice(0, 93)}...` : trimmed
    const dedupeKey = `${node.tag}:${token}:${context}`
    if (seen.has(dedupeKey)) continue
    seen.add(dedupeKey)
    hits.push({ token, context, tag: node.tag })
  }
  return hits
}

export function rectsOverlap(
  a: RectBox,
  b: RectBox,
  tolerancePx = SIBLING_OVERLAP_TOLERANCE_PX,
): {
  overlaps: boolean
  overlapX: number
  overlapY: number
} {
  const overlapX = Math.min(a.right, b.right) - Math.max(a.left, b.left)
  const overlapY = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top)
  return {
    overlaps: overlapX > tolerancePx && overlapY > tolerancePx,
    overlapX: Math.max(0, Math.round(overlapX * 10) / 10),
    overlapY: Math.max(0, Math.round(overlapY * 10) / 10),
  }
}

export function isScrollableOverflow(overflowVal: string | undefined): boolean {
  return overflowVal === 'auto' || overflowVal === 'scroll' || overflowVal === 'overlay'
}

export function classifyGeometrySnapshot(
  snapshot: DomGeometrySnapshot,
  ctx: CheckContext,
): QaViolation[] {
  const violations: QaViolation[] = []
  const push = (
    severity: ViolationSeverity,
    rule: QaViolation['rule'],
    message: string,
    detail?: Record<string, unknown>,
  ) => {
    violations.push({
      severity,
      rule,
      message,
      stateId: ctx.stateId,
      route: ctx.route,
      viewport: ctx.viewport,
      theme: ctx.theme,
      scrollTop: ctx.scrollTop,
      ...(detail ? { detail } : {}),
    })
  }

  // 1. Document-level horizontal overflow
  if (snapshot.docScrollWidth > snapshot.docClientWidth + HORIZONTAL_OVERFLOW_TOLERANCE_PX) {
    push(
      'error',
      'horizontal-overflow',
      `Document horizontal overflow: scrollWidth=${snapshot.docScrollWidth}px > clientWidth=${snapshot.docClientWidth}px`,
      { scrollWidth: snapshot.docScrollWidth, clientWidth: snapshot.docClientWidth },
    )
  }

  // 2. Non-scrollable container horizontal overflow (dialogs, dialog bodies, main regions)
  for (const container of snapshot.overflowContainers) {
    if (isScrollableOverflow(container.overflowX)) continue
    if (container.scrollWidth > container.clientWidth + HORIZONTAL_OVERFLOW_TOLERANCE_PX) {
      push(
        'error',
        'horizontal-overflow',
        `Container "${container.label}" overflows horizontally (${container.scrollWidth}px > ${container.clientWidth}px)`,
        {
          selector: container.selector,
          scrollWidth: container.scrollWidth,
          clientWidth: container.clientWidth,
        },
      )
    }
  }

  // 3. Landmark & button geometry: height >= 20px, zero text clipping, dialog/CTA viewport bounds
  const minHeightCutoff = MIN_CONTROL_HEIGHT_PX - MIN_CONTROL_HEIGHT_TOLERANCE_PX
  for (const lm of snapshot.landmarks) {
    if (!lm.visible) continue
    if (lm.rect.height < minHeightCutoff) {
      push(
        'error',
        'collapsed-control',
        `Visible ${lm.kind} "${lm.label}" collapsed to height=${Math.round(lm.rect.height * 10) / 10}px (< ${MIN_CONTROL_HEIGHT_PX}px)`,
        { kind: lm.kind, selector: lm.selector, height: lm.rect.height, width: lm.rect.width },
      )
    }

    if (lm.kind === 'dialog') {
      if (
        lm.rect.left < -VIEWPORT_BOUNDS_TOLERANCE_PX ||
        lm.rect.top < -VIEWPORT_BOUNDS_TOLERANCE_PX ||
        lm.rect.right > snapshot.viewport.width + VIEWPORT_BOUNDS_TOLERANCE_PX ||
        lm.rect.bottom > snapshot.viewport.height + VIEWPORT_BOUNDS_TOLERANCE_PX
      ) {
        push(
          'error',
          'dialog-outside-viewport',
          `Dialog "${lm.label}" extends outside ${snapshot.viewport.width}x${snapshot.viewport.height} viewport`,
          { rect: lm.rect, viewport: snapshot.viewport },
        )
      }
      if (lm.scrollWidth > lm.clientWidth + HORIZONTAL_OVERFLOW_TOLERANCE_PX) {
        push(
          'error',
          'horizontal-overflow',
          `Dialog "${lm.label}" overflows horizontally (${lm.scrollWidth}px > ${lm.clientWidth}px)`,
          { scrollWidth: lm.scrollWidth, clientWidth: lm.clientWidth },
        )
      }
    }

    if (lm.kind === 'button') {
      if (
        !isScrollableOverflow(lm.overflowY) &&
        lm.clientHeight > 0 &&
        lm.scrollHeight > lm.clientHeight + VERTICAL_CLIP_TOLERANCE_PX
      ) {
        push(
          'error',
          'clipped-text',
          `Button "${lm.label}" clips text vertically (scrollHeight=${lm.scrollHeight}px > clientHeight=${lm.clientHeight}px)`,
          { selector: lm.selector, scrollHeight: lm.scrollHeight, clientHeight: lm.clientHeight },
        )
      }

      const mustBeInViewport =
        Boolean(lm.isPrimaryCta) && (ctx.scrollTop === 0 || Boolean(lm.insideDialog))
      if (mustBeInViewport) {
        const outOfBounds =
          lm.rect.left < -VIEWPORT_BOUNDS_TOLERANCE_PX ||
          lm.rect.top < -VIEWPORT_BOUNDS_TOLERANCE_PX ||
          lm.rect.right > snapshot.viewport.width + VIEWPORT_BOUNDS_TOLERANCE_PX ||
          lm.rect.bottom > snapshot.viewport.height + VIEWPORT_BOUNDS_TOLERANCE_PX
        if (outOfBounds) {
          push(
            'error',
            'cta-outside-viewport',
            `Primary CTA "${lm.label}" is outside viewport (${snapshot.viewport.width}x${snapshot.viewport.height})`,
            { rect: lm.rect, viewport: snapshot.viewport, insideDialog: Boolean(lm.insideDialog) },
          )
        }
      }
    }
  }

  // 4. Card text clipping & overflow
  for (const card of snapshot.cards) {
    if (
      !isScrollableOverflow(card.overflowY) &&
      card.clientHeight > 0 &&
      card.scrollHeight > card.clientHeight + VERTICAL_CLIP_TOLERANCE_PX
    ) {
      push(
        'error',
        'clipped-text',
        `Card "${card.label}" clips content vertically (scrollHeight=${card.scrollHeight}px > clientHeight=${card.clientHeight}px)`,
        {
          selector: card.selector,
          scrollHeight: card.scrollHeight,
          clientHeight: card.clientHeight,
        },
      )
    }
    if (
      !isScrollableOverflow(card.overflowX) &&
      card.textOverflow !== 'ellipsis' &&
      card.clientWidth > 0 &&
      card.scrollWidth > card.clientWidth + HORIZONTAL_OVERFLOW_TOLERANCE_PX
    ) {
      push(
        'error',
        'horizontal-overflow',
        `Card "${card.label}" overflows horizontally (scrollWidth=${card.scrollWidth}px > clientWidth=${card.clientWidth}px)`,
        { selector: card.selector, scrollWidth: card.scrollWidth, clientWidth: card.clientWidth },
      )
    }
  }

  // 5. Overlapping sibling interactive controls
  for (const group of snapshot.siblingGroups) {
    const items = group.items
    for (let i = 0; i < items.length; i += 1) {
      const a = items[i]!
      if (a.rect.width <= 0 || a.rect.height <= 0) continue
      for (let j = i + 1; j < items.length; j += 1) {
        const b = items[j]!
        if (b.rect.width <= 0 || b.rect.height <= 0) continue
        const ov = rectsOverlap(a.rect, b.rect)
        if (ov.overlaps) {
          push(
            'error',
            'sibling-overlap',
            `Sibling controls "${a.label}" (${a.tag}) and "${b.label}" (${b.tag}) overlap by ${ov.overlapX}x${ov.overlapY}px in ${group.containerLabel}`,
            {
              container: group.containerLabel,
              first: a.label,
              second: b.label,
              overlapX: ov.overlapX,
              overlapY: ov.overlapY,
            },
          )
        }
      }
    }
  }

  // 6. Broken copy / raw null/undefined/NaN/[object Object] text nodes
  for (const hit of detectBrokenCopyTokens(snapshot.textNodes)) {
    push(
      'error',
      'broken-copy',
      `Broken copy token "${hit.token}" rendered in <${hit.tag}>: "${hit.context}"`,
      { token: hit.token, tag: hit.tag, context: hit.context },
    )
  }

  return violations
}

export function isBenignAbortedStream(req: FailedRequestRecord): boolean {
  const err = (req.errorText ?? '').toLowerCase()
  if (!err.includes('err_aborted') && !err.includes('aborted') && !err.includes('cancelled')) {
    return false
  }
  return /\/api\/runs\/[^/]+\/events/.test(req.url) || req.resourceType === 'eventsource'
}

export function classifyRuntimeEvents(
  events: RuntimeEventSample,
  ctx: CheckContext,
): QaViolation[] {
  const violations: QaViolation[] = []
  for (const msg of events.consoleErrors) {
    violations.push({
      severity: 'error',
      rule: 'console-error',
      message: `Browser console.error: ${msg.slice(0, 240)}`,
      stateId: ctx.stateId,
      route: ctx.route,
      viewport: ctx.viewport,
      theme: ctx.theme,
      scrollTop: ctx.scrollTop,
    })
  }
  for (const err of events.pageErrors) {
    violations.push({
      severity: 'error',
      rule: 'page-error',
      message: `Uncaught pageerror: ${err.slice(0, 240)}`,
      stateId: ctx.stateId,
      route: ctx.route,
      viewport: ctx.viewport,
      theme: ctx.theme,
      scrollTop: ctx.scrollTop,
    })
  }
  for (const req of events.failedRequests) {
    if (isBenignAbortedStream(req)) continue
    if (typeof req.status === 'number' && req.status >= 500) {
      violations.push({
        severity: 'error',
        rule: 'http-5xx',
        message: `HTTP ${req.status} on ${req.method} ${req.url}`,
        stateId: ctx.stateId,
        route: ctx.route,
        viewport: ctx.viewport,
        theme: ctx.theme,
        scrollTop: ctx.scrollTop,
        detail: { status: req.status, method: req.method, url: req.url },
      })
    } else if (req.errorText) {
      violations.push({
        severity: 'error',
        rule: 'failed-fetch',
        message: `Failed ${req.resourceType ?? 'request'} (${req.errorText}) on ${req.method} ${req.url}`,
        stateId: ctx.stateId,
        route: ctx.route,
        viewport: ctx.viewport,
        theme: ctx.theme,
        scrollTop: ctx.scrollTop,
        detail: { errorText: req.errorText, method: req.method, url: req.url },
      })
    }
  }
  return violations
}

export function classifyInputStability(
  typedValue: string,
  observedValue: string,
  inputLabel: string,
  ctx: CheckContext,
): QaViolation[] {
  if (observedValue === typedValue) return []
  return [
    {
      severity: 'error',
      rule: 'input-clobbered',
      message: `Input "${inputLabel}" was clobbered during background ticks (expected "${typedValue}", got "${observedValue}")`,
      stateId: ctx.stateId,
      route: ctx.route,
      viewport: ctx.viewport,
      theme: ctx.theme,
      scrollTop: ctx.scrollTop,
      detail: { inputLabel, expected: typedValue, observed: observedValue },
    },
  ]
}

export function shouldFailRun(violations: readonly QaViolation[], failOnWarn: boolean): boolean {
  return violations.some(v => v.severity === 'error' || (failOnWarn && v.severity === 'warn'))
}
