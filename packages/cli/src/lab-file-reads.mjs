// The files that Docker Compose reads by itself while it reads the lab file: the env files, and what `include`, `extends`,
// `env_file` and `label_file` name. Compose puts their content into its model and drops the paths, so they are judged here, before
// Compose reads them:
//
//   where    each must be, with every link followed, in the app's folder or in the git repository that folder is part of: a
//            monorepo shares settings from its top. (What a service mounts must be in the app's folder itself:
//            `lab-compose-policy.mjs`.) An address is no file of the app
//   how      Compose is the only YAML parser here, so it parses the lab file as a note (`x-` key), in which it follows nothing.
//            An included file is read the same way, with the variables Compose gives it
//   when     before Compose reads the lab file, and once more after: a file that was replaced in between is refused. An editor that
//            saves does that too, so when every file is still one of the app Kovo reads all of it once more. Nothing of the lab
//            starts meanwhile. Other files may come and go in the same folders
//   copy     Kovo's WSL distro reads a copy of the app, so there a container of Kovo's looks at the same files too
//            (`judgeCopiedReads`)
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, posix, relative, resolve, sep, win32 } from 'node:path'
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { locateLine } from './lab-compose-policy.mjs'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { lastLine } from './lab-network.mjs'
import { getGateImage } from './lab-own-images.mjs'
import { labCompose, LAB_ENV_FILES } from './lab-repo-config.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { canonicalPath, containment, pathWithin, stepsWithin } from './path-containment.mjs'

/**
 * @typedef {{ kind: 'refused', service: string | null, where: string, reason: string }} RefusedRead `where`: the file that names it
 * @typedef {{ reads: string[], texts: Record<string, string> }} LabReads host paths; `texts`: those that can name others, with the
 *   SHA-256 of what they say
 * @typedef {{ kind: 'judged', files: LabReads, stamp: string } | { kind: 'unread', where: string, reason: string }
 *   | RefusedRead} JudgedReads `unread`: Compose could not parse the file `where`, and says why itself when it reads the lab; `stamp`:
 *   a {@link stampLine} for each file, which changes when the file is replaced, or a link or folder on the way to it
 * @typedef {(yaml: string, envFiles: string[]) => Promise<import('./lab-network.mjs').RunResult>} ParseYaml Compose's `config`
 *   of this text, in JSON; `envFiles`: host paths of the env files that only an included file has
 */

/** What a file that names no other one never holds. An escape can spell any key. */
const MAY_NAME_FILES = /\\|include|extends|env_file|label_file/
const NOTE = 'x-kovo-'
/** What ends a line in YAML. */
const LINE_END = /\r\n|[\n\r\u0085\u2028\u2029]/
/** At the start of a line these always end a document, also inside a text. */
const DOCUMENT_END = /^(?:---|\.\.\.)(?=\s|$)/
/** How Compose tells an address (a git repository, an OCI artifact) from a path. */
const ADDRESS = /:\/\/|^(?:oci:|github\.com\/)|^[\w-]+@[\w.-]+:/
/** Compose's own way to say "no env file". */
const NO_FILE = '/dev/null'

const list = v => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v])
/** A path as Compose prints it, which doubles each `$`. */
const paths = v => list(v).flatMap(p => (typeof p === 'string' && p !== '' && p !== NO_FILE ? [p.replaceAll('$$', '$')] : []))
const isFile = (/** @type {string} */ path) => statSync(path, { throwIfNoEntry: false })?.isFile() === true

/** A YAML text as notes of a compose file that names no other file, one note for each document in it. @param {string} yaml */
export function asNotes(yaml) {
  /** @type {string[][]} */
  const documents = [[]]
  for (const line of yaml.replace(/^\uFEFF/, '').split(LINE_END)) {
    if (DOCUMENT_END.test(line)) {
      // `%YAML 1.2` stands before the first document and is none itself.
      if (/** @type {string[]} */ (documents.at(-1)).every(before => /^(?:%.*|\s*(?:#.*)?)$/.test(before))) documents.pop()
      documents.push([line.slice(3)])
    } else documents.at(-1)?.push(line)
  }
  const notes = documents.map((lines, i) => [`${NOTE}${i}:`, ...lines.map(line => `  ${line}`)].join('\n'))
  return `services: { kovo: { image: kovo } }\n${notes.join('\n')}\n`
}

/** The documents of {@link asNotes} as Compose parsed them; null when that is not what it printed. @param {string} stdout */
function documentsOf(stdout) {
  try {
    const parsed = JSON.parse(stdout)
    const notes = Object.keys(parsed).filter(key => key.startsWith(NOTE))
    return notes.length === 0 ? null : notes.map(key => parsed[key])
  } catch {
    return null // the caller says that Compose could not read the file
  }
}

/**
 * The folder whose files Compose may read for the app: the git repository it is part of, else the app's own. A repository that
 * holds the user's whole home folder says nothing about the app.
 * @param {string} repo @returns {Promise<string>}
 */
export async function readBorder(repo) {
  const top = await gitTopLevel({ cwd: repo })
  if (top === null) return repo
  const [real, home] = [canonicalPath(top), canonicalPath(homedir())]
  if (real.kind !== 'resolved' || home.kind !== 'resolved') return repo
  return pathWithin(real.path, home.path, process.platform) ? repo : top
}

/** The files of the lab that Kovo itself reads, and writes anew from what they say. */
const KOVO_READS = ['.kovo/.gitignore', '.kovo/lab.json', '.kovo/emulate.config.json', ...generatedEmulateFiles()]

/**
 * Why Kovo reads nothing of this lab: one of its files leads out of the app. Asked before Kovo reads or writes any of them.
 * @param {string} repo @param {string} composeFile relative to it @returns {Promise<string | null>}
 */
export async function labFilesOutside(repo, composeFile) {
  const border = await readBorder(repo)
  for (const file of [composeFile, ...LAB_ENV_FILES, ...KOVO_READS]) {
    const at = containment(border, resolve(repo, file), process.platform)
    if (at.kind === 'outside') return `Kovo refuses this lab: ${file} leads to ${at.real}, outside the app. Use a file inside ${border}.`
  }
  return null
}

/**
 * The files one document names.
 * @param {any} document @param {string} base the folder its paths start from
 * @returns {{ service: string | null, key: string, given: string, from: string,
 *   then: { base: string, own: { given: string[], from: string } } | 'extends' | null }[]} `then`: it can name files
 *   itself, from the folder `base` and with the env files `own`
 */
function namedFiles(document, base) {
  const included = list(document?.include).flatMap(entry => {
    const { path, project_directory: folder, env_file: env } = typeof entry === 'string' ? { path: entry } : (entry ?? {})
    const [first, ...more] = paths(path)
    if (first === undefined) return []
    const [given] = paths(folder)
    const next = given === undefined ? dirname(resolve(base, first)) : resolve(base, given)
    // Compose looks for `.env` in the folder of the included file when it names none.
    const own = env === undefined || env === null ? { given: ['.env'], from: next } : { given: paths(env), from: base }
    const at = { service: null, key: 'include' }
    return [
      ...own.given.map(name => ({ ...at, given: name, from: own.from, then: null })),
      ...[first, ...more].map(name => ({ ...at, given: name, from: base, then: { base: next, own } })),
    ]
  })
  const ofServices = Object.entries(document?.services ?? {}).flatMap(([service, config]) => [
    ...['env_file', 'label_file'].flatMap(key =>
      list(config?.[key]).flatMap(entry =>
        paths(typeof entry === 'string' ? entry : entry?.path).map(given => ({ service, key, given, from: base, then: null })))),
    ...paths(config?.extends?.file).map(given => ({ service, key: 'extends', given, from: base, then: /** @type {const} */ ('extends') })),
  ])
  return [...included, ...ofServices]
}

/**
 * Every file Compose reads for the lab, judged.
 * @param {ParseYaml} parse
 * @param {{ repo: string, border: string, composePath: string, envFiles: string[] }} lab host paths
 * @returns {Promise<JudgedReads>}
 */
export async function judgeLabReads(parse, { repo, border, composePath, envFiles }) {
  const shown = (/** @type {string} */ path) => relative(repo, path).split(sep).join('/')
  const use = `Use a file inside ${border}.`
  /** Why Compose may not read a file, null when it may. @param {string} path */
  const outside = path => {
    const at = containment(border, path, process.platform)
    if (at.kind === 'inside') return null
    return at.kind === 'outside' ? `which leads to ${at.real}, outside the app` : `which cannot be resolved (${at.reason}: ${at.path})`
  }
  const reads = new Set([composePath, ...envFiles])
  for (const path of reads) {
    const why = outside(path)
    if (why !== null) return { kind: 'refused', service: null, where: shown(path), reason: `Docker Compose would read it, ${why}. ${use}` }
  }
  /** @type {Record<string, string>} */
  const texts = {}
  /** @type {{ path: string, base: string, env: string[], trail: string[] }[]} */
  const files = [{ path: composePath, base: dirname(composePath), env: [], trail: [] }]
  const seen = new Set()
  // The list grows while it is read. A file that leads back to itself ends there: Compose refuses it.
  for (const { path: file, base, env, trail } of files) {
    const key = JSON.stringify([file, base, env])
    if (seen.has(key) || trail.includes(file) || !isFile(file)) continue
    seen.add(key)
    const yaml = readFileSync(file)
    texts[file] = createHash('sha256').update(yaml).digest('hex')
    if (!MAY_NAME_FILES.test(yaml.toString('utf8'))) continue
    const parsed = await parse(asNotes(yaml.toString('utf8')), env)
    const documents = parsed.code === 0 ? documentsOf(parsed.stdout) : null
    if (documents === null) {
      const reason = `Docker Compose could not read ${shown(file)}: ${redactText(lastLine(parsed))}`
      return { kind: 'unread', where: shown(file), reason }
    }
    for (const { service, key: setting, given, from, then } of documents.flatMap(document => namedFiles(document, base))) {
      const path = resolve(from, given)
      const why = ADDRESS.test(given) || given.startsWith('~') ? 'which is not a path in the app' : outside(path)
      if (why !== null) {
        const section = service === null ? [setting] : ['services', service]
        const line = locateLine(yaml.toString('utf8'), section, [given, setting])
        const at = service === null ? setting : `services.${service}.${setting}`
        const where = `${shown(file)}${line === null ? '' : ` line ${line}`} (${at})`
        return { kind: 'refused', service, where, reason: `Docker Compose would read ${given}, ${why}. ${use}` }
      }
      reads.add(path)
      if (then === null) continue
      const next = { path, trail: [...trail, file] }
      if (then === 'extends') files.push({ ...next, base: dirname(path), env })
      else {
        const own = then.own.given.map(name => resolve(then.own.from, name)).filter(isFile)
        // Its paths start from `project_directory`; those of its services start from its own folder in an older Compose (2.26.1).
        for (const start of [then.base, dirname(path)]) files.push({ ...next, base: start, env: [...own, ...env] })
      }
    }
  }
  const all = [...reads].sort()
  const stamp = all.map(path => stampLine(shown(path), stepsWithin(border, path, process.platform).map(stampOf))).join('\n')
  return { kind: 'judged', files: { reads: all, texts }, stamp }
}

/**
 * How one step to a file is there. Whatever is made, renamed or removed in a folder changes the times and the size of that folder, so
 * of a folder only which one it is and its rights count. It is sent to the copy as text ({@link COPY_SCRIPT}), so it uses nothing else.
 * @param {import('node:fs').BigIntStats | undefined} stats
 */
const howItIs = stats => {
  if (stats === undefined) return 'missing'
  const { dev, ino, mode, uid, gid, size, mtimeNs, ctimeNs } = stats
  return (stats.isDirectory() ? ['folder', dev, ino, mode, uid, gid] : [ino, mode, size, mtimeNs, ctimeNs]).join(' ')
}
const stampOf = (/** @type {string} */ step) => `${step} ${howItIs(lstatSync(step, { bigint: true, throwIfNoEntry: false }))}`

/** One line for one file. @param {string} name what a message calls it @param {string[]} steps how each step on the way to it is there */
const stampLine = (name, steps) => JSON.stringify([name, steps])

/** The first file of which two stamps say something else. @param {string} before @param {string} after @returns {string} */
function changedFile(before, after) {
  const [was, now] = [before.split('\n'), after.split('\n')]
  const line = now.find(one => !was.includes(one)) ?? was.find(one => !now.includes(one))
  return JSON.parse(/** @type {string} */ (line))[0]
}

/** The value of `docker run --mount`, one line of CSV. @param {string[]} fields */
export const mountArg = (...fields) => fields.map(field => (/[",]/.test(field) ? `"${field.replaceAll('"', '""')}"` : field)).join(',')

const COPY_ROOT = '/kovo/app'
/** For each path in the copy, with what it has to say (null: anything): how it is there, and what changes when a step is replaced. */
const COPY_SCRIPT = [
  "const fs = process.getBuiltinModule('node:fs')",
  "const { createHash } = process.getBuiltinModule('node:crypto')",
  'const [root, ...files] = JSON.parse(process.argv[1])',
  `const howItIs = ${howItIs}`,
  'const isIn = step => { try { return (fs.realpathSync(step) + "/").startsWith(root + "/") } catch { return false } }',
  'const look = ([path, says]) => {',
  '  const steps = path.split("/").map((_, i, parts) => [root, ...parts.slice(0, i + 1)].join("/"))',
  '  const stats = steps.map(step => fs.lstatSync(step, { bigint: true, throwIfNoEntry: false }))',
  '  const stamp = stats.map(howItIs)',
  '  if (steps.some((step, i) => stats[i] !== undefined && !isIn(step))) return { path, is: "replaced", stamp }',
  '  if (says === null) return { path, is: "same", stamp }',
  '  const bytes = fs.existsSync(steps.at(-1)) ? fs.readFileSync(steps.at(-1)) : ""',
  '  return { path, is: createHash("sha256").update(bytes).digest("hex") === says ? "same" : "replaced", stamp }',
  '}',
  'console.log(JSON.stringify(files.map(look)))',
].join('\n')

/**
 * The same files in the engine's copy of the app: none leads out of the copy, and those that can name others say what they say on
 * this computer.
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} engine
 * @param {{ repo: string, root: string, files: LabReads }} lab `root`: the copy @returns {Promise<JudgedReads>}
 */
export async function judgeCopiedReads(engine, { repo, root, files }) {
  const inCopy = (/** @type {string} */ path) => relative(repo, path).split(sep).join('/')
  // What lies above the app is not in the copy, and Compose says so.
  const asked = files.reads.map(path => [inCopy(path), files.texts[path] ?? null]).filter(([path]) => !path?.startsWith('../'))
  const res = await engine.docker([
    'run', '--rm', '--network', 'none', '--user', '0:0', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'DAC_READ_SEARCH',
    '--security-opt', 'no-new-privileges', '--security-opt', 'label=disable', '--mount', mountArg('type=bind', `source=${root}`, `target=${COPY_ROOT}`, 'readonly'),
    '--entrypoint', 'node', GATE_IMAGE, '-e', COPY_SCRIPT, JSON.stringify([COPY_ROOT, ...asked]),
  ])
  const refused = (/** @type {string} */ where, /** @type {string} */ reason) =>
    ({ kind: /** @type {const} */ ('refused'), service: null, where, reason })
  /** @type {{ path: string, is: 'same' | 'replaced', stamp: string[] }[]} */
  let rows
  try {
    rows = res.code === 0 ? JSON.parse(res.stdout) : []
  } catch {
    rows = [] // not the script's answer, which is refused next
  }
  if (rows.length !== asked.length)
    return refused("the sandbox's copy of the app", `Kovo could not look at it: ${redactText(lastLine(res))}. Run \`kovo lab boot --json\` again.`)
  const copyLine = (/** @type {typeof rows[number]} */ { path, stamp }) => stampLine(`${path} in the sandbox's copy of the app`, stamp)
  const changed = rows.find(({ is }) => is !== 'same')
  if (changed === undefined) return { kind: 'judged', files, stamp: rows.map(copyLine).join('\n') }
  return refused(
    changed.path,
    "The lab replaced this file in the sandbox's copy of the app. Run `kovo lab down --json` (it deletes the lab with its data), then " +
      '`kovo lab boot --json`.',
  )
}

/**
 * The lab file as Compose reads it, once every file it reads for that is judged.
 * @param {import('./lab-network.mjs').LabEngine} engine
 * @param {{ bound: import('./lab-repo-config.mjs').BoundLab, root: string, composeFile: string,
 *   onDownload: import('./lab-own-images.mjs').OnDownload }} lab `root`: the app's folder as the engine sees it; `composeFile`: the lab
 *   file, relative to it with `/`
 * @returns {Promise<{ kind: 'read', normalized: import('./lab-network.mjs').RunResult, envTexts: Buffer[] }
 *   | { kind: 'refused', fixBy: 'compose_file' | 'kovo', services: import('./lab-boot-result.mjs').FailedLabService[], hint: string }
 *   | { kind: 'not_ready', fixBy: 'network' | 'this_computer', hint: string }>} `envTexts`: what the env files of `bound.args`
 *   say, in their order; `not_ready`: the image Kovo's helper needs is missing
 */
export async function readLabFile(engine, { bound, root, composeFile, onDownload }) {
  const { repo, project, args } = bound
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  const onHost = (/** @type {string} */ path) => join(repo, ...api.relative(root, path).split(api.sep))
  const forEngine = (/** @type {string} */ path) => api.join(root, ...relative(repo, path).split(sep))
  const given = args.filter((_, i) => args[i - 1] === '--env-file')
  const envArgs = (/** @type {string[]} */ files) => files.flatMap(file => ['--env-file', file])
  const composePath = join(repo, ...composeFile.split('/'))
  const envFiles = given.map(onHost)
  const lab = { repo, border: await readBorder(repo), composePath, envFiles }
  /** @type {ParseYaml} */
  const parse = (yaml, own) => {
    const call = ['-p', project, '--project-directory', api.dirname(forEngine(composePath)), '-f', '-', ...envArgs([...own.map(forEngine), ...given])]
    return labCompose(engine, bound, { args: call, env: bound.env, held: false })(['config', '--format', 'json'], { input: Buffer.from(yaml) })
  }
  // The Kovo VM has a copy too, but Compose runs on this computer there.
  const isCopy = api.resolve(root) !== resolve(repo)
  /** What the files here said at first, which the copy says too. @type {Record<string, string> | null} */
  let copied = null
  /** @returns {Promise<JudgedReads | { kind: 'edited', file: string }>} `edited`: here, so the copy says something else by now */
  const judge = async () => {
    const here = await judgeLabReads(parse, lab)
    if (here.kind !== 'judged' || !isCopy) return here
    const { texts } = here.files
    const first = (copied ??= texts)
    const edited = Object.keys(texts).find(path => texts[path] !== first[path])
    if (edited !== undefined) return { kind: 'edited', file: relative(repo, edited).split(sep).join('/') }
    const there = await judgeCopiedReads(engine, { repo, root, files: here.files })
    return there.kind === 'judged' ? { ...here, stamp: `${here.stamp}\n${there.stamp}` } : there
  }
  /** @param {'compose_file' | 'kovo'} fixBy @param {string | null} service @param {string} hint */
  const refused = (fixBy, service, hint) => {
    const services = [{ name: service ?? 'top-level', healthy: /** @type {const} */ (false), logTail: [hint] }]
    return { kind: /** @type {const} */ ('refused'), fixBy, services, hint: `Kovo refuses this lab file: ${hint}` }
  }
  if (isCopy) {
    const image = await getGateImage(engine, onDownload)
    if (image.kind === 'failed') return { kind: 'not_ready', fixBy: image.fixBy, hint: image.reason }
  }
  const refusedRead = (/** @type {RefusedRead} */ { service, where, reason }) => refused('compose_file', service, `${where}: ${reason}`)
  /** Judge, let Compose read, judge again. `changed` and `unread`: no file leads out of the app, but Compose may have read another one. */
  const look = async () => {
    const before = await judge()
    if (before.kind === 'refused') return refusedRead(before)
    if (before.kind === 'edited') return { kind: /** @type {const} */ ('changed'), file: before.file }
    const normalized = await labCompose(engine, bound)(['config', '--format', 'json'])
    // Compose says itself what it cannot read.
    if (normalized.code !== 0) return { kind: /** @type {const} */ ('read'), normalized, envTexts: [] }
    if (before.kind === 'unread') return before
    // One that is gone by now is a change, which the next lines see.
    const envTexts = envFiles.map(file => (isFile(file) ? readFileSync(file) : Buffer.alloc(0)))
    const after = await judge()
    if (after.kind === 'refused') return refusedRead(after)
    if (after.kind === 'unread') return { kind: /** @type {const} */ ('changed'), file: after.where }
    if (after.kind === 'edited') return { kind: /** @type {const} */ ('changed'), file: after.file }
    if (after.stamp === before.stamp) return { kind: /** @type {const} */ ('read'), normalized, envTexts }
    return { kind: /** @type {const} */ ('changed'), file: changedFile(before.stamp, after.stamp) }
  }
  const first = await look()
  const last = first.kind === 'changed' || first.kind === 'unread' ? await look() : first
  if (last.kind === 'unread') return refused('compose_file', null, `${last.reason}. Fix the file, then retry.`)
  if (last.kind === 'changed') return refused('kovo', null, `${last.file} changed while Kovo read it. Run \`kovo lab boot --json\` again.`)
  return last
}
