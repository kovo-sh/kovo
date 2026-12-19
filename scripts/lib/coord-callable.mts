/**
 * coord-callable (COORD-SCRIPT-DECLARATION: a): ONE zero-contention source of truth for which `scripts/**`
 * CLIs a coordinator session may invoke. Each coordinator-callable script declares itself with a header line
 * `// @coord-callable: <purpose>` (or `# @coord-callable: <purpose>` for shell) within its first 3 lines
 * (line 1 may be a shebang). Claude hooks, the Gemini harness, and skill docs read the annotation through this
 * verifier instead of a hand-edited allowlist (Tenet 8).
 *
 * Fail-closed: the target must resolve (after `realpathSync`) to a regular file strictly inside
 * `<realpath(repoRoot)>/scripts/`; traversal, absolute paths outside `scripts/`, and escaping symlinks reject.
 *
 * CLI:
 *   node scripts/lib/coord-callable.mts --list            # JSON array of annotated scripts
 *   node scripts/lib/coord-callable.mts <path> [--repo R] # JSON verdict; exit 0 ok / 1 rejected
 */
import { closeSync, openSync, readdirSync, readSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

export type CoordCallableRejectCode =
  | 'outside_scripts'
  | 'symlink_escape'
  | 'missing_file'
  | 'unmarked'

export type CoordCallableVerdict =
  | { readonly ok: true; readonly reason: string }
  | { readonly ok: false; readonly code: CoordCallableRejectCode }

export interface CoordCallableScript {
  /** Repo-relative POSIX path, e.g. `scripts/kovo-dispatch.mjs`. */
  readonly path: string
  readonly reason: string
}

/** Physical read ceiling for the header scan; a header line longer than this fails closed as `unmarked`. */
const COORD_HEADER_READ_BYTES = 4096
const COORD_HEADER_LINES = 3
const COORD_ANNOTATION_RE = /^(?:\/\/|#)\s*@coord-callable(?::\s*(.+))?$/
const LIST_SKIPPED_DIRS = new Set(['node_modules'])

function isStrictlyInside(child: string, parent: string): boolean {
  const rel = relative(parent, child)
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel) && !rel.split(sep).includes('..')
}

function readHeaderLines(absPath: string): string[] {
  const buf = Buffer.alloc(COORD_HEADER_READ_BYTES)
  const fd = openSync(absPath, 'r')
  let n: number
  try {
    n = readSync(fd, buf, 0, COORD_HEADER_READ_BYTES, 0)
  } finally {
    closeSync(fd)
  }
  return buf.subarray(0, n).toString('utf8').split('\n').slice(0, COORD_HEADER_LINES)
}

/** Parses the `@coord-callable` annotation from header lines; `null` when absent. */
function annotationReason(lines: readonly string[]): string | null {
  for (const line of lines) {
    const m = COORD_ANNOTATION_RE.exec(line.trim())
    if (m) return (m[1] ?? '').trim()
  }
  return null
}

export function isCoordCallableScript(
  relOrAbsPath: string,
  repoRoot: string,
): CoordCallableVerdict {
  let realRoot: string
  try {
    realRoot = realpathSync(repoRoot)
  } catch {
    return { ok: false, code: 'missing_file' }
  }
  const scriptsDir = join(realRoot, 'scripts')
  // Lexical containment first: traversal / foreign absolute paths never reach the filesystem probe.
  const lexical = resolve(realRoot, relOrAbsPath)
  const lexicalFromGiven = resolve(resolve(repoRoot), relOrAbsPath)
  if (
    !isStrictlyInside(lexical, scriptsDir) &&
    !isStrictlyInside(lexicalFromGiven, join(resolve(repoRoot), 'scripts'))
  ) {
    return { ok: false, code: 'outside_scripts' }
  }
  let real: string
  try {
    real = realpathSync(lexical)
  } catch {
    return { ok: false, code: 'missing_file' }
  }
  if (!isStrictlyInside(real, scriptsDir)) return { ok: false, code: 'symlink_escape' }
  if (!statSync(real).isFile()) return { ok: false, code: 'missing_file' }
  const reason = annotationReason(readHeaderLines(real))
  return reason === null ? { ok: false, code: 'unmarked' } : { ok: true, reason }
}

export function listCoordCallableScripts(repoRoot: string): CoordCallableScript[] {
  const realRoot = realpathSync(repoRoot)
  const out: CoordCallableScript[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (!LIST_SKIPPED_DIRS.has(entry.name) && !entry.name.startsWith('.')) walk(full)
        continue
      }
      if (!entry.isFile() && !entry.isSymbolicLink()) continue
      const rel = relative(realRoot, full).split(sep).join('/')
      const verdict = isCoordCallableScript(rel, realRoot)
      if (verdict.ok) out.push({ path: rel, reason: verdict.reason })
    }
  }
  walk(join(realRoot, 'scripts'))
  return out
}

function main(argv: readonly string[]): number {
  let repo = resolve(fileURLToPath(new URL('../..', import.meta.url)))
  let list = false
  const targets: string[] = []
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--list') list = true
    else if (arg === '--repo') {
      const value = argv[i + 1]
      if (value === undefined) {
        process.stderr.write('coord-callable: --repo requires a value\n')
        return 2
      }
      repo = resolve(value)
      i += 1
    } else targets.push(arg)
  }
  if (list) {
    process.stdout.write(`${JSON.stringify(listCoordCallableScripts(repo), null, 2)}\n`)
    return 0
  }
  if (targets.length !== 1) {
    process.stderr.write('usage: coord-callable.mts --list | <script-path> [--repo <root>]\n')
    return 2
  }
  const verdict = isCoordCallableScript(targets[0], repo)
  process.stdout.write(`${JSON.stringify(verdict)}\n`)
  return verdict.ok ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
