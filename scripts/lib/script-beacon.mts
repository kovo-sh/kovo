/**
 * script-beacon: the side-effect import scripts/stale-script-sweep.mts plants in a script nobody calls. One run
 * appends `{path, repo, ts, host}` to `script-usage.jsonl` in the state dir and says so on stderr, once for every
 * beaconed script the process names: its entry point, any other argument, or a preload flag.
 *
 * Copied verbatim into sibling repos, so it imports node builtins only. It never throws, never writes to stdout and never
 * changes an exit code. Under `node --test` only preloads count, so a test that runs a script is not a use of it. A run
 * that names no beaconed script (one imported by another entry point) is logged as path `*`, which blocks every deletion
 * in the repo.
 */
import { appendFileSync, mkdirSync, readFileSync, realpathSync, statSync, writeSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const PRELOAD_FLAGS = ['--import', '--require', '-r', '--loader', '--experimental-loader']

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

/** `NODE_OPTIONS` split the way node does: on spaces, with double quotes and backslash escapes inside them. */
const nodeOptions = (): string[] =>
  (process.env.NODE_OPTIONS?.match(/(?:"(?:\\.|[^"\\])*"|[^ "])+/g) ?? []).map(token =>
    token.replace(/"((?:\\.|[^"\\])*)"/g, (_, quoted: string) => quoted.replace(/\\(.)/g, '$1')),
  )

/** Values of the preload flags in `args`, as `--flag value` or `--flag=value`. */
const preloads = (args: readonly string[]): string[] =>
  args.flatMap((arg, i) => {
    if (PRELOAD_FLAGS.includes(arg)) return args.slice(i + 1, i + 2)
    const flag = PRELOAD_FLAGS.find(name => arg.startsWith(`${name}=`))
    return flag ? [arg.slice(flag.length + 1)] : []
  })

/** Repo path of the beaconed script `name` (a path or `file:` URL) points at, else null. */
function beaconedPath(root: string, name: string): string | null {
  try {
    const file = realpathSync(name.startsWith('file:') ? fileURLToPath(name) : resolve(name))
    const path = relative(root, file)
    // Any argument lands here, so only a regular script file inside the repo is ever opened.
    if (path.startsWith('..') || !/\.[cm]?[jt]sx?$/.test(path) || !statSync(file).isFile())
      return null
    return /^import '.*\[stale-watch\]/m.test(readFileSync(file, 'utf8')) ? path : null
  } catch {
    // Not a readable file (`node -e`, a plain argument value): names nothing.
    return null
  }
}

function usedPaths(root: string): string[] {
  const named = [...preloads(process.execArgv), ...preloads(nodeOptions())]
  const inTest = Boolean(process.env.NODE_TEST_CONTEXT)
  if (!inTest)
    named.push(...process.argv.slice(1).flatMap(arg => [arg, arg.slice(arg.indexOf('=') + 1)]))
  const paths = new Set(named.flatMap(name => beaconedPath(root, name) ?? []))
  return paths.size > 0 || inTest ? [...paths] : ['*']
}

function record(): void {
  const root = realpathSync(join(import.meta.dirname, '..', '..'))
  const paths = usedPaths(root)
  if (paths.length === 0) return
  try {
    const dir = process.env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo')
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const run = { repo: repoName(root), ts: new Date().toISOString(), host: hostname() }
    const rows = paths.map(path => `${JSON.stringify({ path, ...run })}\n`)
    appendFileSync(join(dir, 'script-usage.jsonl'), rows.join(''), { mode: 0o600 })
  } catch (err) {
    writeSync(2, `[stale-watch] usage not recorded: ${String(err)}\n`)
  }
  for (const path of paths)
    writeSync(
      2,
      `[stale-watch] ${path} has no caller and is due for deletion; ` +
        'add a caller or "// @keep-rare: <reason>" to keep it\n',
    )
}

try {
  record()
} catch {
  // stderr itself is gone; the host script must still run.
}
