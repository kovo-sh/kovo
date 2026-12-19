/**
 * Page identity of the `browser_exec` oracle (pure, sync, fail-closed leaf).
 *
 * Page identity is the route: `normalizePathTemplate`'s `:id` fold, extended to an id segment with a file extension
 * (`<uuid>.svg` -> `:id.svg`; the extension and every directory segment stay literal), so two served objects of one
 * route are one page exactly as two `/:id` objects already are.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { normalizeHttpOrigin } from './host-exchange-witness.ts'

export type BrowserPage = { readonly origin: string; readonly pathTemplate: string }

/**
 * Route of a path (template): `normalizePathTemplate`, then an id stem before a segment's last `.` folds to `:id` with
 * the extension kept literal. Idempotent, so a host-normalized `pathTemplate` and a raw frame path compare alike.
 */
export function pageRoute(path: string): string {
  return normalizePathTemplate(path)
    .split('/')
    .map(seg => {
      const dot = seg.lastIndexOf('.')
      if (dot <= 0 || dot === seg.length - 1) return seg
      return normalizePathTemplate(seg.slice(0, dot)) === '/:id' ? `:id${seg.slice(dot)}` : seg
    })
    .join('/')
}

/** Origin + route of an absolute http(s) URL (caller-bounded text), else `null`. */
export function pageOfHttpUrl(raw: string): BrowserPage | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  const origin = normalizeHttpOrigin(url.origin)
  if (origin === null || url.username || url.password) return null
  return { origin, pathTemplate: pageRoute(url.pathname) }
}
