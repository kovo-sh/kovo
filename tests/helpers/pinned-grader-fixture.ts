/**
 * Fixture seeding for gates that run a BASE-pinned grader (scripts/lib/base-pinned-grader.mts): the grader is read
 * from the fixture repo's base commit, so that commit must hold the real grader and every repo module it loads.
 *
 * `graderClosure` traces one real run of the grader (node `module.registerHooks` load hook: ESM imports, dynamic
 * imports and `require` alike) and returns the repo-relative files it loaded outside node_modules, read from this
 * working tree. `seedGraderTree` copies them (plus package.json) into a fixture repo and links this checkout's
 * node_modules (gitignored by the caller) so scratch worktrees of the fixture resolve packages as production does.
 */
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = fileURLToPath(new URL('../..', import.meta.url))
const HOOKS = `import { registerHooks } from 'node:module'
import { appendFileSync } from 'node:fs'
registerHooks({
  load(url, context, next) {
    if (url.startsWith('file:')) appendFileSync(process.env.KOVO_GRADER_TRACE, url + '\\n')
    return next(url, context)
  },
})
`

/** Repo-relative files (outside node_modules) one real `node <entry> <args>` run loads; throws if the run fails. */
export function graderClosure(entry: string, args: readonly string[]): string[] {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-grader-trace-'))
  try {
    const hooks = join(dir, 'hooks.mjs')
    const trace = join(dir, 'trace.txt')
    writeFileSync(hooks, HOOKS)
    writeFileSync(trace, '')
    const { NODE_TEST_CONTEXT: _parent, ...env } = process.env
    const r = spawnSync(
      process.execPath,
      ['--import', pathToFileURL(hooks).href, join(REPO, entry), ...args],
      { cwd: dir, env: { ...env, KOVO_GRADER_TRACE: trace }, encoding: 'utf8' },
    )
    if (r.status !== 0)
      throw new Error(`grader trace run of ${entry} exited ${r.status}: ${r.stderr}${r.stdout}`)
    const files = new Set<string>()
    for (const url of readFileSync(trace, 'utf8').split('\n')) {
      if (!url) continue
      const rel = relative(REPO, fileURLToPath(url))
      if (!rel.startsWith('..') && !rel.split('/').includes('node_modules')) files.add(rel)
    }
    return [...files].sort()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Copy `files` + package.json from this checkout into `repo` and link its node_modules (caller gitignores it). */
export function seedGraderTree(repo: string, files: readonly string[]): void {
  for (const rel of [...files, 'package.json']) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(repo, rel))
  }
  if (!existsSync(join(repo, 'node_modules')))
    symlinkSync(join(REPO, 'node_modules'), join(repo, 'node_modules'))
}

let checkerFiles: string[] | null = null
/** The deliverable checker's (scripts/check-cutover-manifest.mts) closure, traced once per process. */
export function checkerClosure(): string[] {
  if (checkerFiles) return checkerFiles
  const manifest = {
    must_exist: [{ kind: 'file', path: 'hooks.mjs' }],
    must_not_exist: [],
    exit_commands: [{ id: 'trace', cmd: [process.execPath, '-e', '0'] }],
  }
  const b64 = Buffer.from(JSON.stringify(manifest), 'utf8').toString('base64')
  checkerFiles = graderClosure('scripts/check-cutover-manifest.mts', ['--manifest-b64', b64])
  return checkerFiles
}
