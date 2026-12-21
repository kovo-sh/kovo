/**
 * Structural static-asset classifier shared by the coverage ledger and the swarm coverage frontier.
 * Static assets (bundles, styles, fonts, media) are identical across personas, so crawling or replaying them only
 * burns budget. Classified purely structurally — by file extension — never by path substrings or semantic path
 * wordlists (an `/assets/123` application endpoint stays replayable).
 *
 * Pure helpers (no I/O); every caller routes through these so coverage callers can never drift.
 */

/** File extensions that identify a static (persona-invariant) asset. */
const STATIC_ASSET_EXTENSIONS: Readonly<Record<string, true>> = {
  js: true,
  mjs: true,
  cjs: true,
  css: true,
  map: true,
  woff: true,
  woff2: true,
  ttf: true,
  otf: true,
  eot: true,
  png: true,
  jpg: true,
  jpeg: true,
  gif: true,
  svg: true,
  ico: true,
  webp: true,
  avif: true,
  wasm: true,
  mp4: true,
  webm: true,
  mp3: true,
}

function pathOnly(pathAndQuery: string): string {
  return (pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
}

/** True when the path's last segment carries a static-asset extension. */
export function hasStaticAssetExtension(pathAndQuery: string): boolean {
  const last = pathOnly(pathAndQuery).split('/').pop() ?? ''
  const dot = last.lastIndexOf('.')
  return dot > 0 && Object.hasOwn(STATIC_ASSET_EXTENSIONS, last.substring(dot + 1))
}
