/**
 * build-inputs: the ONE source of truth for which repo paths feed `npm run build` (vite + TanStack Start), i.e.
 * which changes invalidate a reused `build/` (its `build/.kovo-build-sha` stamp). Every stamp-reuse check reads it:
 * merge-stream.sh (via this file's CLI: `node scripts/lib/build-inputs.mts --ere`), remote-bundle-fetch.mts and
 * sync-remote-main.mjs (shell `grep -Eq` over BUILD_INPUT_RE_SRC), merge-batch-build-cache.mts (isBuildInputPath).
 *
 * The bundle is not UI-only: the SSR entry `src/server.ts` imports `src/server/**` and the routes import
 * `src/actions*.ts`, so all of `src/` is a build input. Keep this a plain path-prefix list (no heuristics); a new
 * bundled root (vite.config.ts entries / publicDir) is added here and nowhere else. Node built-ins only on purpose:
 * fixture copies of this file need nothing beside it.
 *
 * `--digest` (gate-build-reuse.sh, warm gate slots): a content digest of this checkout's build inputs, so a `build/`
 * kept across warm-slot reuse is reused only when exactly these inputs built it.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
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

const DIGEST_VERSION = 'kovo-build-inputs-v1'

/**
 * Content digest of checkout `root`'s build inputs: the index blob id + mode of every tracked build-input path, the
 * installed dependency tree (`node_modules/.package-lock.json`) and the Node version. null (never reuse, never stamp)
 * when git fails or any build-input path is modified, untracked or ignored: its bytes are not the indexed blob.
 */
export function buildInputsDigest(root: string): string | null {
  const git = (args: readonly string[]) =>
    spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', maxBuffer: 256 << 20 })
  const status = git([
    'status',
    '--porcelain',
    '-z',
    '--no-renames',
    '--untracked-files=all',
    '--ignored',
  ])
  const files = git(['ls-files', '--stage', '-z'])
  if (status.status !== 0 || files.status !== 0) return null
  if (status.stdout.split('\0').some(row => row.length > 3 && isBuildInputPath(row.slice(3))))
    return null
  const staged = files.stdout
    .split('\0')
    .filter(row => isBuildInputPath(row.slice(row.indexOf('\t') + 1)))
  const lock = join(root, 'node_modules', '.package-lock.json')
  return createHash('sha256')
    .update(`${DIGEST_VERSION}\n${process.version}\n`)
    .update(existsSync(lock) ? readFileSync(lock) : 'no-installed-lockfile')
    .update(`\n${staged.join('\n')}`)
    .digest('hex')
}

// CLI (merge-stream.sh): print the ERE. realpath compare so a symlinked entry still runs main; an importer's argv[1]
// may name no file at all (`node -e ... <arg>`), which is simply not this entry.
const entry = process.argv[1]
if (
  entry &&
  existsSync(entry) &&
  realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))
) {
  // `--digest`: print this checkout's build-input digest, exit 1 (nothing printed) when it has none.
  if (process.argv[2] === '--digest' && process.argv.length === 3) {
    const digest = buildInputsDigest(process.cwd())
    if (digest) process.stdout.write(`${digest}\n`)
    process.exit(digest ? 0 : 1)
  }
  if (process.argv[2] !== '--ere') {
    process.stderr.write('usage: build-inputs.mts --ere | --digest\n')
    process.exit(2)
  }
  process.stdout.write(`${BUILD_INPUT_RE_SRC}\n`)
}
