// What of `.kovo/` a lab's image builds can read. Most Dockerfiles copy the whole app folder (`COPY . .`), so every file in
// `.kovo/` was part of the app's image: a changed line of test data, or Kovo's own write to `lab.json`, built the app again.
//
//   out    a file in `.kovo/` stays out of the build folder unless something names its path. A script that is used can name
//          more, also relative to itself. What names one: the Dockerfile, a service of the lab (its command, environment, build
//          args; not when it mounts the file at that very path), a file of the app (a `package.json` script)
//   never  Kovo's own files stay out whatever names them: `.env` (secrets), `lab.json`, the lab file, `.gitignore`, `runs/`
//   how    Docker reads one ignore file: `<Dockerfile>.dockerignore` beside the Dockerfile, else `.dockerignore` in the build
//          folder. Kovo copies the Dockerfile into its own home and puts there, beside it, the app's rules followed by its own
//          (the last rule that matches wins, and Kovo's only take away), so nothing is written into the app
//
// A build folder inside `.kovo/` (`build: ./emulate`) is the lab's own and stays as it is.
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { basename, join, posix, relative, sep, win32 } from 'node:path'
import { LAB_COMPOSE_FILE } from './lab-engine.mjs'
import { LAB_ENV_FILE, listCommittable, readInPieces } from './lab-repo-copy.mjs'

/**
 * @typedef {{ context: string, name: string, file: string | null, bytes: Buffer, services: string[] }} AppBuild one Dockerfile
 *   built in one folder, by the services that share it. `context`: host path; `name`: the Dockerfile's; `file`: its host path,
 *   null for one written in the lab file
 * @typedef {(path: string) => boolean} Names whether something names a file, by its path below `.kovo/`
 */

const LAB_DIR = '.kovo'
/** Kovo's own entries in `.kovo/`. */
const RUNS = 'runs'
const KOVO_OWN = [posix.basename(LAB_ENV_FILE), basename(LAB_COMPOSE_FILE), 'lab.json', '.gitignore', RUNS]
/** `.kovo` as a folder in a path, then the path below it up to where a shell, a glob or a variable goes on. */
const LAB_PATH = /(?<![\w.-])\.kovo(?![\w.-])(\/[^\s"'`;|&<>(){}[\]$,*?:=\\]*)?/g
const COMMENT_LINE = /^\s*#.*$/gm
/** What an ignore file reads as more than itself, for the wildcard of one character. */
const NOT_LITERAL = /[*?[\]\\\s]/g

/** Files of the app that run nothing: prose, and lists of what to leave out. */
const RUNS_NOTHING = /\.md$|ignore$/

const isFile = path => statSync(path, { throwIfNoEntry: false })?.isFile() === true

/** The paths below `.kovo/` that a text names, cut where they are not literal; '' is the whole folder. @param {string} text */
const namedPaths = text =>
  [...text.replace(COMMENT_LINE, '').matchAll(LAB_PATH)].map(([, below = '']) => below.replace(/^\/+|[./]+$/g, ''))

/** @param {string[]} paths @returns {Names} */
const naming = paths => path => paths.some(p => path.startsWith(p) || p.startsWith(`${path}/`))

/** A path and the folders it is in, the outermost first. @param {string} path */
const withFolders = path => path.split('/').map((_, i, parts) => parts.slice(0, i + 1).join('/'))

/** Whether a used script names a file relative to itself: by its name, or by a folder it is in. @returns {Names} */
const besideNaming = text => path => {
  const [name = '', ...folders] = path.split('/').reverse()
  return text.includes(name) || folders.some(folder => text.includes(`${folder}/`))
}

/**
 * The files below `.kovo/`. `runs/`, and a folder Kovo may not read (a container's data), count as one.
 * @param {string} labDir @param {string} at @returns {string[]}
 */
function labFiles(labDir, at = '') {
  let entries
  try {
    entries = readdirSync(join(labDir, at), { withFileTypes: true })
  } catch (error) {
    if (at !== '' && ['EACCES', 'EPERM'].includes(error?.code)) return [at]
    throw error
  }
  return entries.flatMap(entry => {
    const path = at === '' ? entry.name : `${at}/${entry.name}`
    return entry.isDirectory() && path !== RUNS ? labFiles(labDir, path) : [path]
  })
}

/** Every text in a value. @param {unknown} value @returns {string[]} */
const textsIn = value =>
  typeof value === 'string' ? [value] : value !== null && typeof value === 'object' ? Object.values(value).flatMap(textsIn) : []

/**
 * What a service names, apart from a file it mounts at the path it names.
 * @param {any} service normalized @param {(path: string) => string | null} inRepo engine path to repo-relative POSIX
 * @returns {Names}
 */
function serviceNames({ volumes, configs: _configs, secrets: _secrets, develop: _develop, build, ...rest }, inRepo) {
  const named = naming(textsIn([rest, build?.args]).flatMap(namedPaths))
  const mounts = (volumes ?? []).flatMap(({ type, source, target }) => {
    const from = type === 'bind' ? inRepo(source) : null
    return from === null ? [] : [{ from, target }]
  })
  const mounted = path => {
    const file = `${LAB_DIR}/${path}`
    return mounts.some(({ from, target }) => {
      if (from !== '' && file !== from && !file.startsWith(`${from}/`)) return false
      return posix.join(target, file.slice(from.length)).endsWith(`/${file}`)
    })
  }
  return path => named(path) && !mounted(path)
}

/**
 * What the app's own files name. The folder alone says nothing there (a formatter's setting).
 * @param {string} repo host path @param {import('./lab-repo-copy.mjs').GitRunner} git
 * @returns {Promise<{ kind: 'read', names: Names } | import('./lab-repo-copy.mjs').GitFailed>}
 */
async function appNames(repo, git) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return listed
  const paths = listed.files
    .filter(rel => !rel.startsWith(`${LAB_DIR}/`) && !RUNS_NOTHING.test(rel))
    .flatMap(rel => {
      const path = join(repo, ...rel.split('/'))
      const bytes = readInPieces(path, rel, lstatSync(path).size)
      return bytes.includes(`${LAB_DIR}/`) ? namedPaths(bytes.toString('utf8')) : []
    })
  return { kind: 'read', names: naming(paths.filter(path => path !== '')) }
}

/**
 * The files something names, and those that the named ones name in turn.
 * @param {string} labDir @param {string[]} files that may be used @param {Names[]} sources @returns {Set<string>}
 */
function usedFiles(labDir, files, sources) {
  const used = new Set(files.filter(path => sources.some(names => names(path))))
  // A set visits what is added to it meanwhile.
  for (const user of used) {
    const file = join(labDir, ...user.split('/'))
    if (!isFile(file)) continue
    const text = readFileSync(file, 'utf8').replace(COMMENT_LINE, '')
    const names = [naming(namedPaths(text)), besideNaming(text)]
    for (const path of files) if (names.some(n => n(path))) used.add(path)
  }
  return used
}

/** The fewest paths that leave out every file but the used ones. @param {string[]} files @param {Set<string>} used */
function leftOut(files, used) {
  const kept = new Set([...used].flatMap(withFolders))
  const out = files.filter(path => !used.has(path)).map(path => withFolders(path).find(p => !kept.has(p)) ?? path)
  return [...new Set(out)].sort()
}

/** The ignore file Docker would read for this build. @param {AppBuild} build @returns {Buffer} */
function appRules({ context, file }) {
  const own = file === null ? null : `${file}.dockerignore`
  const read = own !== null && isFile(own) ? own : join(context, '.dockerignore')
  return isFile(read) ? readFileSync(read) : Buffer.alloc(0)
}

/**
 * The Dockerfiles the lab builds on, each once per build folder. One that the repo does not hold (a remote build folder, a
 * missing file) is left to the build, which reports it.
 * @param {Record<string, any>} services normalized @param {string} hostRoot @param {(path: string) => string | null} inRepo
 * @param {typeof posix} api the engine's paths @returns {AppBuild[]}
 */
function appBuilds(services, hostRoot, inRepo, api) {
  /** @type {Map<string, AppBuild>} */
  const builds = new Map()
  for (const [service, { build }] of Object.entries(services)) {
    const folder = typeof build?.context === 'string' ? inRepo(build.context) : null
    if (folder === null) continue
    const context = join(hostRoot, ...folder.split('/'))
    const inline = typeof build.dockerfile_inline === 'string' ? build.dockerfile_inline : null
    const path = inline === null ? inRepo(api.resolve(build.context, build.dockerfile || 'Dockerfile')) : null
    const file = path === null ? null : join(hostRoot, ...path.split('/'))
    if (inline === null && (file === null || !isFile(file))) continue
    const key = JSON.stringify([folder, path, inline])
    const same = builds.get(key)
    if (same !== undefined) same.services.push(service)
    else {
      const bytes = file === null ? Buffer.from(inline ?? '') : readFileSync(file)
      builds.set(key, { context, name: file === null ? 'Dockerfile' : basename(file), file, bytes, services: [service] })
    }
  }
  return [...builds.values()]
}

/**
 * Write the Dockerfiles to build from, each with its ignore file beside it.
 * @param {{ services: Record<string, any> }} model normalized compose model
 * @param {{ root: string, hostRoot: string, shown: string, git: import('./lab-repo-copy.mjs').GitRunner, dir: string,
 *   engineDir: string }} where `root`, `hostRoot`: the repo as the engine and this computer see it; `shown`: the lab file,
 *   repo-relative; `dir`: a folder of Kovo's that is removed after the builds; `engineDir`: the same folder as compose sees it
 * @returns {Promise<{ kind: 'staged', dockerfiles: Record<string, string> } | import('./lab-repo-copy.mjs').GitFailed>}
 *   `dockerfiles`: per built service whose build folder holds `.kovo/`, the path of its Dockerfile for compose
 */
export async function stageBuildFolders(model, { root, hostRoot, shown, git, dir, engineDir }) {
  const isWindows = /** @param {string} path */ path => /^[A-Za-z]:[\\/]/.test(path)
  const api = isWindows(root) ? win32 : posix
  /** @param {string} path */
  const inRepo = path => {
    if (typeof path !== 'string' || !api.isAbsolute(path)) return null
    const rel = api.relative(api.resolve(root), api.resolve(path))
    return rel === '..' || rel.startsWith(`..${api.sep}`) || api.isAbsolute(rel) ? null : rel.split(api.sep).join('/')
  }
  const labDir = join(hostRoot, LAB_DIR)
  const own = new Set([...KOVO_OWN, shown.slice(LAB_DIR.length + 1)])
  const files = labFiles(labDir)
  const mayBeUsed = files.filter(path => !own.has(path))
  /** @type {Record<string, string>} */
  const dockerfiles = {}
  /** @type {Names[] | null} what every build shares, read once a build needs it */
  let shared = null
  for (const [i, build] of appBuilds(model.services, hostRoot, inRepo, api).entries()) {
    const at = relative(build.context, labDir).split(sep).join('/')
    if (at.startsWith('..')) continue
    let used = new Set(mayBeUsed)
    // A lab that builds in `.kovo/` itself uses its files under their bare names.
    if (at !== '') {
      if (shared === null) {
        const app = await appNames(hostRoot, git)
        if (app.kind === 'failed') return app
        shared = [app.names, ...Object.values(model.services).map(service => serviceNames(service, inRepo))]
      }
      used = usedFiles(labDir, mayBeUsed, [naming(namedPaths(build.bytes.toString('utf8'))), ...shared])
    }
    const out = at !== '' && used.size === 0 ? [''] : leftOut(files, used)
    const rules = out.map(path => posix.join(at, path).replace(NOT_LITERAL, '?'))
    const folder = join(dir, String(i))
    mkdirSync(folder, { recursive: true })
    writeFileSync(join(folder, build.name), build.bytes)
    const text = `\n# Kovo: files in ${LAB_DIR}/ that this build does not use.\n${rules.join('\n')}\n`
    writeFileSync(join(folder, `${build.name}.dockerignore`), Buffer.concat([appRules(build), Buffer.from(text)]))
    for (const service of build.services)
      dockerfiles[service] = (isWindows(engineDir) ? win32 : posix).join(engineDir, String(i), build.name)
  }
  return { kind: 'staged', dockerfiles }
}
