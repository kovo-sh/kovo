/**
 * Builds one release of the viewer: a commit's files, its packages and its built pages in a folder of their own, which
 * appears under its final name only when it is whole and never changes after that.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { delimiter, dirname, join, relative } from 'node:path'
import ts from 'typescript-v6'
import { z } from 'zod'
import { RELEASE_FILE, type ReleaseInfo } from '../server/release.ts'

export const VIEWER = 'tools/run-viewer'
/** Unfinished folders start with a dot, so that nothing takes one for a release. */
const UNFINISHED = '.unfinished-'

/** The settings of a viewer must not reach a build, or a server that is only being checked. */
export function childEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const own = Object.entries(process.env).filter(([name]) => !name.startsWith('KOVO_RUN_VIEWER_'))
  // A timer's PATH may lack npm, which is installed beside Node.
  const PATH = [process.env.PATH, dirname(process.execPath)].filter(Boolean).join(delimiter)
  return { ...Object.fromEntries(own), GIT_TERMINAL_PROMPT: '0', PATH, ...extra }
}

/** The command's output. Throws with all of what it printed when it fails. */
export function run(
  command: string,
  args: readonly string[],
  cwd: string,
  env: NodeJS.ProcessEnv = childEnv(),
): string {
  const done = spawnSync(command, args, { cwd, env, encoding: 'utf8', maxBuffer: Infinity })
  if (done.error) throw new Error(`${command} did not run: ${done.error.message}`)
  if (done.status === 0) return done.stdout
  const how = done.signal ?? `exit code ${done.status}`
  throw new Error(
    `${[command, ...args].join(' ')} failed (${how}):\n${done.stderr}${done.stdout}`.trim(),
  )
}

/** Files named by `file`, relative to it. Packages are covered by the lock file. */
function importsOf(file: string): string[] {
  const text = readFileSync(file, 'utf8')
  const names = file.endsWith('.css')
    ? [...text.matchAll(/@import\s+['"]([^'"]+)['"]/g)].map(match => match[1]!)
    : /\.[cm]?[jt]s$/.test(file)
      ? // Without the types: an import of types only is gone when the server runs.
        ts.preProcessFile(stripTypeScriptTypes(text)).importedFiles.map(found => found.fileName)
      : []
  return names.filter(name => name.startsWith('.')).map(name => join(dirname(file), name))
}

/** The server's imports as they are in the files, and the pages' modules as Vite saw them. */
function findInputs(root: string): string[] {
  const modules = join(root, VIEWER, 'ui-modules.json')
  const uiModules = z.array(z.string()).parse(JSON.parse(readFileSync(modules, 'utf8')))
  const seen = new Set(uiModules.map(path => join(root, path)))
  // Vite names a style sheet, but not the ones it imports.
  const open = [
    ...[...seen].filter(path => path.endsWith('.css')),
    join(root, VIEWER, 'server.mts'),
  ]
  for (let file = open.pop(); file !== undefined; file = open.pop()) {
    seen.add(file)
    // A name that leads nowhere is no input. If it matters, the build or the check fails on it.
    const next = importsOf(file).filter(path => statSync(path, { throwIfNoEntry: false })?.isFile())
    open.push(...next.filter(path => !seen.has(path)))
  }
  return [...seen].map(path => relative(root, path)).sort()
}

/** Installed once for each lock file and shared by the releases that have it; most commits do not change it. */
function installPackages(app: string, root: string): string {
  const lock = readFileSync(join(root, 'package-lock.json'))
  const key = createHash('sha256').update(lock).digest('hex')
  const done = join(app, 'packages', key)
  if (existsSync(done)) return done
  const work = join(app, 'packages', `${UNFINISHED}${key}`)
  rmSync(work, { recursive: true, force: true })
  mkdirSync(work, { recursive: true })
  for (const name of ['package.json', 'package-lock.json'])
    copyFileSync(join(root, name), join(work, name))
  run('npm', ['ci', '--ignore-scripts', '--include=dev', '--no-audit', '--no-fund'], work)
  renameSync(work, done)
  return done
}

/** Builds `releases/<commit>` in `app`, unless it is there. */
export function buildRelease(app: string, repo: string, commit: string): void {
  const done = join(app, 'releases', commit)
  if (existsSync(done)) return
  const root = join(app, 'releases', `${UNFINISHED}${commit}`)
  rmSync(root, { recursive: true, force: true })
  mkdirSync(root, { recursive: true })
  const archive = join(root, '.source.tar')
  // The tests are most of the repository, and no part of the viewer.
  run('git', ['archive', '-o', archive, commit, '--', '.', ':(exclude)tests'], repo)
  run('tar', ['-xf', archive, '-C', root], app)
  rmSync(archive)
  const packages = join(installPackages(app, root), 'node_modules')
  symlinkSync(relative(root, packages), join(root, 'node_modules'))
  const env = childEnv({ KOVO_RUN_VIEWER_COMMIT: commit })
  run(process.execPath, ['node_modules/vite/bin/vite.js', 'build', VIEWER], root, env)
  const info: ReleaseInfo = { commit, inputs: findInputs(root) }
  writeFileSync(join(root, VIEWER, RELEASE_FILE), JSON.stringify(info))
  renameSync(root, done)
}
