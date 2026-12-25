/**
 * The guard of a browser visit no caller fenced. Every production visit passes a render-sweep or write-seal fence, so
 * only tests that drive the browser plane directly name the unfenced variant.
 */
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'

export const UNGUARDED_REQUESTS: BrowserRequestGuard = Object.freeze({ kind: 'unguarded' })
