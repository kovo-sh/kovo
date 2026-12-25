/** Compatibility re-exports of the session seeding in `browser-session-hydration.ts` (no logic here). */
export {
  filterCookiesForOrigin,
  pageCookieOf,
  EMPTY_SEED,
  projectClientReadableState,
  pageSeedOf,
  scopedContextOptions,
  seededContextOptions,
  spendsPersonaRefresh,
  jarMirrorSecrets,
  mirrorJarDelta,
} from './browser-session-hydration.ts'
export type {
  ClientReadableSeed,
  CookieMirrorContext,
} from './browser-session-hydration.ts'
