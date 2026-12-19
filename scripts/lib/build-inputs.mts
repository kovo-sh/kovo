/**
 * build-inputs: the ONE source of truth for which repo paths feed `npm run build` (vite + TanStack Start), i.e.
 * which changes invalidate a reused `build/` (its `build/.kovo-build-sha` stamp). Every stamp-reuse check reads it:
 * merge-stream.sh (via this file's CLI: `node scripts/lib/build-inputs.mts --ere`), remote-bundle-fetch.mts and
 * sync-remote-main.mjs (shell `grep -Eq` over BUILD_INPUT_RE_SRC), merge-batch-build-cache.mts (isBuildInputPath).
 *
 * The bundle is not UI-only: the SSR entry `src/server.ts` imports `src/server/**` and the routes import
 * `src/actions*.ts`, so all of `src/` is a build input. Keep this a plain path-prefix list (no heuristics); a new
 * bundled root (vite.config.ts entries / publicDir) is added here and nowhere else. Zero imports on purpose: fixture
 * copies of this file need nothing beside it.
 */
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

/** Repo-relative path prefixes whose change invalidates build/ (client + SSR bundle). */
const BUILD_INPUT_PATH_PREFIXES: readonly string[] = Object.freeze([
  'src/', // client routes/components + SSR server entry (src/server.ts -> src/server/**, src/actions*.ts)
  'public/', // vite publicDir, copied into build/client
  'vite.config.', // build config (environments, plugins)
  'tsconfig.json', // TS/JSX transform settings read by the vite build
  'package.json',
  'package-lock.json', // dependency versions bundled into build/
])

/** POSIX-ERE + JS-compatible anchored alternation of the prefixes (for `grep -Eq`). */
export const BUILD_INPUT_RE_SRC = `^(${BUILD_INPUT_PATH_PREFIXES.map(p => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`

/** Does a change to repo-relative `file` invalidate build/? */
export function isBuildInputPath(file: string): boolean {
  return BUILD_INPUT_PATH_PREFIXES.some(p => file.startsWith(p))
}

// CLI (merge-stream.sh): print the ERE. realpath compare so a symlinked entry still runs main; an importer's argv[1]
// may name no file at all (`node -e ... <arg>`), which is simply not this entry.
const entry = process.argv[1]
if (
  entry &&
  existsSync(entry) &&
  realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))
) {
  if (process.argv[2] !== '--ere') {
    process.stderr.write('usage: build-inputs.mts --ere\n')
    process.exit(2)
  }
  process.stdout.write(`${BUILD_INPUT_RE_SRC}\n`)
}
