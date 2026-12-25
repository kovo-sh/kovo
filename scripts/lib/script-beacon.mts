/**
 * script-beacon: the side-effect import scripts/stale-script-sweep.mts plants in a script nobody calls. One run
 * appends `{path, repo, ts, host}` to `script-usage.jsonl` in the state dir and says so on stderr.
 *
 * Copied verbatim into sibling repos, so it imports node builtins only. It never throws, never writes to stdout, never
 * changes an exit code, and does nothing under `node --test`. A run it cannot pin on one script (a beaconed module
 * imported by another entry point) is logged as path `*`, which blocks every deletion in the repo.
 */
import { appendFileSync, mkdirSync, readFileSync, realpathSync, statSync, writeSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'

/** Origin basename from `.git/config` (through a worktree's `.git` file), else the main checkout's directory. */
function repoName(root: string): string {
  let gitDir = join(root, '.git')
  try {
    if (statSync(gitDir).isFile()) {
      gitDir = resolve(
        root,
        readFileSync(gitDir, 'utf8')
          .replace(/^gitdir:/, '')
          .trim(),
      )
      gitDir = resolve(gitDir, readFileSync(join(gitDir, 'commondir'), 'utf8').trim())
    }
    const config = readFileSync(join(gitDir, 'config'), 'utf8')
    const url = /\[remote "origin"\][^[]*?\n\s*url\s*=\s*(\S+)/.exec(config)?.[1]
    if (url) return basename(url).replace(/\.git$/, '')
  } catch {
    // Not a git checkout: the sweep treats an unknown repo name as a use in every repo.
  }
  return basename(dirname(gitDir))
}

function scriptPath(root: string): string {
  try {
    const entry = realpathSync(process.argv[1] ?? '')
    const path = relative(root, entry)
    if (!path.startsWith('..') && readFileSync(entry, 'utf8').includes('[stale-watch]')) return path
  } catch {
    // No readable entry file (`node -e`, stdin): unattributed.
  }
  return '*'
}

function record(): void {
  const root = realpathSync(join(import.meta.dirname, '..', '..'))
  const path = scriptPath(root)
  try {
    const dir = process.env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo')
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const row = { path, repo: repoName(root), ts: new Date().toISOString(), host: hostname() }
    appendFileSync(join(dir, 'script-usage.jsonl'), `${JSON.stringify(row)}\n`, { mode: 0o600 })
  } catch (err) {
    writeSync(2, `[stale-watch] usage not recorded: ${String(err)}\n`)
  }
  writeSync(
    2,
    `[stale-watch] ${path} has no caller and is due for deletion; ` +
      'add a caller or "// @keep-rare: <reason>" to keep it\n',
  )
}

if (!process.env.NODE_TEST_CONTEXT) {
  try {
    record()
  } catch {
    // stderr itself is gone; the host script must still run.
  }
}
