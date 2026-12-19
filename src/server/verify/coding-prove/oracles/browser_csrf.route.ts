/** The `browser_csrf` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { BROWSER_CSRF_ROW } from '../oracle-spec-cross-site-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = { ...BROWSER_CSRF_ROW, menuRank: 255 }
