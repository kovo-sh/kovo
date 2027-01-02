#!/usr/bin/env node
/**
 * Builds one release of the viewer on a worker: a commit's files, its packages and its built pages in a folder of their
 * own, which appears under its final name only when it is whole and never changes after that. `remote-build.ts` starts this
 * from the devbox, sends the commit's files as a compressed tar on standard input, and fetches what the last line names.
 *
 * In the --app folder: `releases/<commit>/` and `packages/<lock file>/`, of the last build only.
 */
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { listOf, text } from '../json-shape.ts'
import { RELEASE_FILE, type ReleaseInfo } from '../server/release.ts'
import { childEnv, run, UNFINISHED, VIEWER } from './commands.ts'
import type { BuiltRelease } from './remote-build.ts'

/** Files named by `file`, relative to it. Packages are covered by the lock file. */
function importsOf(file: string): string[] {
  const source = readFileSync(file, 'utf8')
  const names = file.endsWith('.css')
    ? [...source.matchAll(/@import\s+['"]([^'"]+)['"]/g)].map(match => match[1]!)
    : /\.[cm]?[jt]s$/.test(file)
      ? // Without the types: an import of types only is gone when the server runs.
        ts.preProcessFile(stripTypeScriptTypes(source)).importedFiles.map(found => found.fileName)
      : []
  return names.filter(name => name.startsWith('.')).map(name => join(dirname(file), name))
}

/** The server's imports as they are in the files, and the pages' modules as Vite saw them. */
function findInputs(root: string): string[] {
  const modules = join(root, VIEWER, 'ui-modules.json')
  const uiModules = listOf(text)(JSON.parse(readFileSync(modules, 'utf8')), modules)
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

const packagesKey = (root: string): string =>
  createHash('sha256').update(readFileSync(join(root, 'package-lock.json'))).digest('hex')

/** Installed once for each lock file, as most commits do not change it. */
function installPackages(app: string, root: string): string {
  const key = packagesKey(root)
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

/** Builds `releases/<commit>` in `app` from the files on standard input, unless it is there. */
function buildRelease(app: string, commit: string): BuiltRelease {
  const done = join(app, 'releases', commit)
  if (!existsSync(done)) {
    const root = join(app, 'releases', `${UNFINISHED}${commit}`)
    rmSync(root, { recursive: true, force: true })
    mkdirSync(root, { recursive: true })
    run('tar', ['-xzf', '-', '-C', root], app, { stdin: 'inherit' })
    const packages = join(installPackages(app, root), 'node_modules')
    symlinkSync(relative(root, packages), join(root, 'node_modules'))
    const env = childEnv({ KOVO_RUN_VIEWER_COMMIT: commit })
    run(process.execPath, ['node_modules/vite/bin/vite.js', 'build', VIEWER], root, { env })
    const info: ReleaseInfo = { commit, inputs: findInputs(root) }
    writeFileSync(join(root, VIEWER, RELEASE_FILE), JSON.stringify(info))
    renameSync(root, done)
  }
  return { commit, packages: packagesKey(done) }
}

/** The devbox keeps the releases; here only the last one is of use, should fetching it fail. */
function removeOthers(app: string, { commit, packages }: BuiltRelease): void {
  for (const kept of [join(app, 'releases', commit), join(app, 'packages', packages)])
    for (const name of readdirSync(dirname(kept)))
      if (name !== basename(kept)) rmSync(join(dirname(kept), name), { recursive: true, force: true })
}

function main(): number {
  const string = { type: 'string' } as const
  const { app, commit } = parseArgs({ options: { app: string, commit: string } }).values
  if (!app || !/^[0-9a-f]{40,64}$/.test(commit ?? '')) {
    console.error('Usage: node build-release.ts --app <dir> --commit <commit> < <files.tar.gz>')
    return 2
  }
  process.umask(0o077)
  // The output ends up in the devbox's status.json. FORCE_COLOR would win over it.
  process.env.NO_COLOR = '1'
  delete process.env.FORCE_COLOR
  const dir = resolve(app)
  mkdirSync(dir, { recursive: true })
  // A build whose connection was lost may still be running. The lock ends with its process.
  using lock = new DatabaseSync(join(dir, 'lock.sqlite'), { timeout: 0 })
  try {
    lock.exec('BEGIN EXCLUSIVE')
    const built = buildRelease(dir, commit!)
    removeOthers(dir, built)
    console.log(JSON.stringify(built))
    return 0
  } catch (error) {
    const isBusy = (error as { errcode?: number }).errcode === 5 // SQLITE_BUSY
    const why = error instanceof Error ? error.message : String(error)
    console.error(isBusy ? 'Another build is still running there.' : why)
    return 1
  }
}

if (import.meta.main) process.exitCode = main()
