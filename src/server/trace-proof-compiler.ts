/**
 * Legacy facade for recorded-exchange types (`src/server/trace-proof-compiler.ts`).
 * The deterministic trace compiler that used to live here had no callers and was removed; this module now only
 * re-exports the live recorded-exchange vocabulary so existing importers keep a stable path.
 */
export type { RecordedRequestExchange } from './verify/compiler/trace-proof-compiler-types.ts'
export { hasDuplicateJsonKey } from './core/ports/recorded-exchange.ts'
