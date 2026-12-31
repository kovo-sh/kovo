#!/usr/bin/env node
/**
 * What `npm publish` would put into `@kovo-sh/cli` is exactly what this commit holds for it, and nothing else.
 *
 * No list of files to keep: a file is judged by its place and its kind, and by what git knows.
 *   - Place: `bin/`, `src/`, `assets/`, `guide/`, plus package.json, README.md and LICENSE.
 *   - Kind: the file types in KINDS, in lower-case names without a second dot. `cli.test.mjs`, `.env`, `key.pem`,
 *     `cli.mjs~` and `.idea/` have no such name. A folder for tests or fixtures is refused by its name.
 *   - Git: every file is in the commit, and every file the commit has in the first three folders is in the package.
 *   - Guide: `guide/` holds what `kovo guide` prints, byte for byte the pages of `docs/llms-install/` in the commit. Git does not
 *     know the copy: `--write-guide` makes it, right before the check.
 *
 * `release.yml` runs it before `npm publish`, without installed packages; tests/cli-package-contents.test.mjs runs it on
 * every landing. Exit 0 = right, 1 = a wrong or missing file (each one named), or the package could not be read.
 *
 *   node scripts/cli-package-contents.mts [--root <repo>] [--write-guide]
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

const ROOT_FILES: readonly string[] = ['package.json', 'README.md', 'LICENSE']
const KINDS: Readonly<Record<string, readonly string[]>> = {
  bin: ['mjs'],
  src: ['mjs', 'd.mts'],
  assets: ['mjs', 'd.mts', 'json', 'yml', 'sh', 'ps1'],
}
/** Every page has a lower-case name; `INVENTORY.md` is for the people who write the guide. */
const GUIDE_PAGE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.md$/
const PLAIN_NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
const TEST_FOLDER = /^(?:tests?|fixtures?)$/

type Placed = { kind: 'belongs' } | { kind: 'stray'; why: string }

type Guide = { source: string; copy: string; pages: string[] }

function guideOf(root: string): Guide {
  const source = join(root, 'docs', 'llms-install')
  const pages = committed(source).filter(name => GUIDE_PAGE.test(name))
  if (!pages.includes('guide.md')) throw new Error('the commit has no docs/llms-install/guide.md')
  return { source, copy: join(root, 'packages', 'cli', 'guide'), pages }
}

function writeGuide({ source, copy, pages }: Guide) {
  rmSync(copy, { recursive: true, force: true })
  mkdirSync(copy)
  for (const page of pages) copyFileSync(join(source, page), join(copy, page))
}

function guideProblem({ source, copy, pages }: Guide, name: string): string | null {
  if (!pages.includes(name))
    return `guide/${name} would ship, but docs/llms-install/ has no such page`
  return readFileSync(join(source, name)).equals(readFileSync(join(copy, name)))
    ? null
    : `guide/${name} differs from docs/llms-install/${name}`
}

function place(path: string): Placed {
  if (ROOT_FILES.includes(path)) return { kind: 'belongs' }
  const [top = '', ...rest] = path.split('/')
  const file = rest.pop()
  const kinds = Object.hasOwn(KINDS, top) ? KINDS[top] : undefined
  if (file === undefined || kinds === undefined)
    return {
      kind: 'stray',
      why: `only ${Object.keys(KINDS).join('/, ')}/, guide/ and ${ROOT_FILES.join(', ')} ship`,
    }
  const folder = rest.find(name => !PLAIN_NAME.test(name) || TEST_FOLDER.test(name))
  if (folder !== undefined) return { kind: 'stray', why: `the folder ${folder}/ does not ship` }
  const dot = file.indexOf('.')
  if (dot < 0 || !PLAIN_NAME.test(file.slice(0, dot)) || !kinds.includes(file.slice(dot + 1)))
    return {
      kind: 'stray',
      why: `${top}/ ships only ${kinds.map(kind => `name.${kind}`).join(', ')}`,
    }
  return { kind: 'belongs' }
}

function run(command: string, args: readonly string[], cwd: string): string {
  const done = spawnSync(command, args, { cwd, encoding: 'utf8', maxBuffer: Infinity })
  if (done.error) throw done.error
  if (done.status !== 0)
    throw new Error(`${command} ${args[0]} ended with ${done.status}: ${done.stderr.trim()}`)
  return done.stdout
}

/** The files the commit has in a folder, named from there. */
const committed = (dir: string): string[] =>
  run('git', ['ls-tree', '-r', '-z', '--name-only', 'HEAD'], dir).split('\0').filter(Boolean)

/** The paths npm would publish, as npm itself says. */
function packed(dir: string): string[] {
  const args = ['pack', '--dry-run', '--json', '--ignore-scripts', '--no-update-notifier']
  const packs = JSON.parse(run('npm', args, dir)) as { files?: { path: string }[] }[]
  const files = Array.isArray(packs) && packs.length === 1 ? packs[0]?.files : undefined
  if (!files?.length) throw new Error('npm pack --json did not name the files of one package')
  return files.map(file => file.path)
}

function problems(dir: string, guide: Guide): { count: number; lines: string[] } {
  const ships = new Set(packed(dir))
  // Run inside the package folder, git names the paths from there, as npm does.
  const inCommit = new Set(committed(dir))
  const lines: string[] = []
  for (const path of ships) {
    if (path.startsWith('guide/')) {
      const problem = guideProblem(guide, path.slice('guide/'.length))
      if (problem !== null) lines.push(problem)
      continue
    }
    const placed = place(path)
    if (placed.kind === 'stray') lines.push(`${path} would ship: ${placed.why}`)
    if (!inCommit.has(path)) lines.push(`${path} would ship, but the commit does not have it`)
  }
  const wanted = [...inCommit].filter(
    path => ROOT_FILES.includes(path) || Object.hasOwn(KINDS, path.split('/')[0] ?? ''),
  )
  for (const path of new Set([
    ...ROOT_FILES,
    ...wanted,
    ...guide.pages.map(page => `guide/${page}`),
  ]))
    if (!ships.has(path)) lines.push(`${path} is missing in the package`)
  return { count: ships.size, lines }
}

const { values } = parseArgs({
  options: { root: { type: 'string' }, 'write-guide': { type: 'boolean' } },
})
const root = resolve(values.root ?? join(import.meta.dirname, '..'))
try {
  const guide = guideOf(root)
  if (values['write-guide']) writeGuide(guide)
  const { count, lines } = problems(join(root, 'packages', 'cli'), guide)
  for (const line of lines) console.error(`::error::@kovo-sh/cli: ${line}`)
  if (lines.length) process.exitCode = 1
  else console.log(`@kovo-sh/cli: ${count} files, each one in the commit and in its place`)
} catch (error) {
  console.error(
    `::error::@kovo-sh/cli: the package could not be checked: ${(error as Error).message}`,
  )
  process.exitCode = 1
}
