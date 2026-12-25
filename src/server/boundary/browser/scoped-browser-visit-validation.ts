/**
 * Fail-closed pre-flight validation shared by every {@link ScopedBrowser} entry point (pooled and isolated visits):
 * Tier-0 refusal, visit path / scope checks, interactive action and same-site fetch
 * screening. Everything here runs BEFORE Playwright launches; the destructive-payload predicate stays owned by the
 * `scoped-browser.ts` facade and is passed in.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  toCanonicalOrigin,
  type CanonicalOrigin,
  requireCanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { BrokerDenied } from '../transport/broker.ts'
import type { Grant } from '../transport/broker.ts'
import { validateSetInputFilesAction } from './scoped-browser-file-inputs.ts'
import { validateSafeSelector } from './scoped-browser-request-policy.ts'
import type {
  BrowserInteractiveAction,
  BrowserSameSiteFetchRequest,
  BrowserVisitRequest,
} from './scoped-browser-types.ts'

/** Destructive-payload predicate owned by the `scoped-browser.ts` facade. */
export type DestructiveInputCheck = (text: string) => boolean

export const maxBrowserTimeoutMs = 30_000
export const maxInteractiveActions = 20

export interface ValidatedSameSiteFetch {
  url: string
  origin: string
  method: 'GET' | 'HEAD' | 'OPTIONS'
  credentials: 'include' | 'same-origin' | 'omit'
}

/** Tier 0 (offline prepared mode) never drives a browser; returns the effective tier otherwise. */
export function assertBrowserTierEnabled(grant: Grant): number {
  const tier = grant.tier ?? 1
  if (tier === 0)
    throw new BrokerDenied(
      'Scoped browser inspection is disabled in Tier 0 (offline prepared mode).',
    )
  return tier
}

function isMalformedVisitPath(pathAndQuery: string): boolean {
  return (
    !pathAndQuery.startsWith('/') || pathAndQuery.startsWith('//') || /[\r\n\0]/.test(pathAndQuery)
  )
}

/** Clamp a per-visit timeout into `[2s, maxBrowserTimeoutMs]`. */
export function resolveVisitTimeoutMs(req: Pick<BrowserVisitRequest, 'timeoutMs'>): number {
  return Math.max(2_000, Math.min(req.timeoutMs ?? maxBrowserTimeoutMs, maxBrowserTimeoutMs))
}

/** The first `maxInteractiveActions` requested actions (validated separately). */
export function boundedVisitActions(
  actions: readonly BrowserInteractiveAction[] | undefined,
): BrowserInteractiveAction[] {
  return (actions ?? []).slice(0, maxInteractiveActions)
}

/** Validate a visit's origin/path pair and its scope; returns the normalized origin and absolute target URL. */
export function validateVisitTarget(
  req: Pick<BrowserVisitRequest, 'origin' | 'pathAndQuery'>,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): { initialOrigin: CanonicalOrigin; targetUrl: URL } {
  const initialOrigin = requireCanonicalOrigin(new URL(req.origin).origin)
  if (isMalformedVisitPath(req.pathAndQuery)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Invalid browser visit path.')
  }
  if (hasDestructiveInput(req.pathAndQuery)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
  }
  const targetUrl = new URL(req.pathAndQuery, initialOrigin)
  if (targetUrl.origin !== initialOrigin || !grant.canRead(initialOrigin)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser destination is outside the current assignment scope.')
  }
  return { initialOrigin, targetUrl }
}

/** A `navigate` action target: absolute http(s), credential-free, and readable by the grant (fail closed). */
function validateNavigateTarget(raw: string, origin: CanonicalOrigin, grant: Grant): void {
  let target: URL | null = null
  try {
    target = new URL(raw)
  } catch {
    target = null
  }
  const ok =
    target !== null &&
    (target.protocol === 'https:' || target.protocol === 'http:') &&
    !target.username &&
    !target.password &&
    grant.canRead(target.origin)
  if (!ok) {
    grant.audit('denied', target?.origin ?? origin)
    throw new BrokerDenied('Browser navigate target must be an absolute in-scope http(s) URL.')
  }
}

/**
 * A `form_post_navigate` action: an in-scope target, submitted from the visit origin itself, whose every field name
 * and value passes the destructive-payload screen a `fill` value does.
 */
function validateFormPostNavigate(
  action: { url: string; fields: Readonly<Record<string, string>>; declaredOrigin: string },
  origin: CanonicalOrigin,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): void {
  validateNavigateTarget(action.url, origin, grant)
  const blocked =
    toCanonicalOrigin(action.declaredOrigin) !== origin ||
    Object.entries(action.fields).some(
      ([name, value]) => hasDestructiveInput(name) || hasDestructiveInput(value),
    )
  if (blocked) {
    grant.audit('denied', origin)
    throw new BrokerDenied(
      'Browser form POST must submit from the visit origin with fields passing the destructive-payload denylist.',
    )
  }
}

/**
 * Safe-selector + destructive-value screening for every interactive action, audited against the `CanonicalOrigin` of
 * `scopeUrl` (any URL on the visit origin). A scope without a tuple origin is denied before any action is screened.
 */
export function validateVisitActions(
  actions: readonly BrowserInteractiveAction[],
  scopeUrl: string,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): void {
  const origin = toCanonicalOrigin(scopeUrl)
  if (origin === null) {
    grant.audit('denied', scopeUrl)
    throw new BrokerDenied('Browser interactive actions require an http(s) visit origin.')
  }
  for (const action of actions) {
    if (action.type === 'fill' || action.type === 'select_option') {
      validateSafeSelector(action.selector, origin, grant)
      if (action.value.length > 2048 || hasDestructiveInput(action.value)) {
        grant.audit('denied', origin)
        throw new BrokerDenied(
          `Browser ${action.type} value blocked by destructive-payload denylist or length limit.`,
        )
      }
    } else if (
      action.type === 'click' ||
      action.type === 'hover' ||
      action.type === 'wait_for_selector'
    ) {
      validateSafeSelector(action.selector, origin, grant)
    } else if (action.type === 'navigate') {
      validateNavigateTarget(action.url, origin, grant)
    } else if (action.type === 'form_post_navigate') {
      validateFormPostNavigate(action, origin, grant, hasDestructiveInput)
    } else if (action.type === 'set_input_files') {
      validateSetInputFilesAction(action, origin, grant, hasDestructiveInput)
    }
  }
}

/** Read-only (GET/HEAD/OPTIONS), in-scope, same-origin `window.fetch` target validation. */
export function validateSameSiteFetch(
  target: BrowserSameSiteFetchRequest,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): ValidatedSameSiteFetch {
  const fetchOrigin = new URL(target.origin).origin
  const fetchPath = target.pathAndQuery
  const fetchMethod = (target.method ?? 'GET').toUpperCase() as 'GET' | 'HEAD' | 'OPTIONS'
  if (!isReplaySafeReadMethod(fetchMethod)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Browser sameSiteFetch only permits read-only GET/HEAD/OPTIONS methods.')
  }
  if (isMalformedVisitPath(fetchPath) || hasDestructiveInput(fetchPath)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Invalid or blocked browser sameSiteFetch path.')
  }
  const fetchUrl = new URL(fetchPath, fetchOrigin)
  if (fetchUrl.origin !== fetchOrigin || !grant.canRead(fetchOrigin)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Browser sameSiteFetch target is outside approved scope.')
  }
  return {
    url: fetchUrl.href,
    origin: fetchOrigin,
    method: fetchMethod,
    credentials: target.credentials ?? 'include',
  }
}
