// The files that Docker Compose reads by itself while it reads the lab file: the env files, and what `include`, `extends`,
// `env_file` and `label_file` name. Compose puts their content into its model and drops the paths, so they are judged here, before
// Compose reads them:
//
//   where    each must be, with every link followed, in the app's folder or in the git repository that folder is part of: a
//            monorepo shares settings from its top. (What a service mounts must be in the app's folder itself:
//            `lab-compose-policy.mjs`.) An address is no file of the app
//   how      Compose is the only YAML parser here, so it parses the lab file as a note (`x-` key), in which it follows nothing.
//            An included file is read the same way, with the variables Compose gives it
//   when     before Compose reads the lab file, and once more after. Both have to find the same content and say the same of it, also
//            that Kovo refuses it: a save in place empties a file for a moment, and what a lab file means can hang on an env file.
//            Until they agree Kovo looks again, as long as the lab has to start. That is no refusal: nothing of the lab starts
//            meanwhile, and nothing of it is stopped. A file can be saved with the same content, and other files may come and go in
//            the same folders. Nobody can tell then what was there for a moment, so Compose reads copies of what Kovo opened and
//            judged instead (`lab-read-copies.mjs`)
//   text     every file is UTF-8, so that Kovo and Compose read the same text. A byte-order mark at the start, which Windows programs
//            write, is fine
//   copy     Kovo's WSL distro reads a copy of the app, so there a container of Kovo's looks at the same files too
//            (`judgeCopiedReads`)
import { createHash } from 'node:crypto'
import { lstatSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, posix, relative, resolve, sep, win32 } from 'node:path'
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { locateLine } from './lab-compose-policy.mjs'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { LAB_BOOT_WAIT_MS } from './lab-engine.mjs'
import { lastLine, LAB_PROBE_PAUSE_MS } from './lab-network.mjs'
import { getGateImage } from './lab-own-images.mjs'
import { copyFolder, readOpened } from './lab-read-copies.mjs'
import { labCompose, LAB_ENV_FILES } from './lab-repo-config.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { canonicalPath, containment, pathWithin, stepsWithin } from './path-containment.mjs'
import { isPlainUtf8, NOT_UTF8, withoutMark } from './written-json.mjs'

/**
 * @typedef {{ kind: 'refused', service: string | null, where: string, reason: string }} RefusedRead `where`: the file that names it
 * @typedef {{ reads: string[], texts: Record<string, string> }} LabReads host paths; `texts`: those that can name others, with the
 *   SHA-256 of what they say
 * @typedef {{ stamp: string, times: string }} Stamps `stamp`: a {@link stampLine} for each file, which changes when the file is
 *   replaced, or a link or folder on the way to it; `times`: when something in the folders on the way last changed. While both stay the
 *   same nothing was exchanged, not even for a moment
 * @typedef {{ kind: 'judged', files: LabReads } & Stamps} JudgedFiles
 * @typedef {{ kind: 'judged', files: LabReads, fixed: string | null } | { kind: 'unread', where: string, reason: string }
 *   | RefusedRead} Verdict `fixed`: the first file that names another by its absolute path, for which its copy has to stand in;
 *   `unread`: Compose could not parse the file `where`, and says why itself when it reads the lab
 * @typedef {Stamps & { opened: Map<string, Buffer | null> }} Seen `opened`: what each file said, null for one that is not there
 * @typedef {Verdict & Seen} JudgedReads the verdict, and what it is about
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

/** A YAML text as notes of a compose file that names no other file, one note for each document in it. @param {string} yaml */
export function asNotes(yaml) {
  /** @type {string[][]} */
  const documents = [[]]
  for (const line of withoutMark(yaml).split(LINE_END)) {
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

const MARK = '\uFEFF'

/** The files of the lab that Kovo itself reads, and writes anew from what they say. */
const KOVO_READS = ['.kovo/.gitignore', '.kovo/lab.json', '.kovo/emulate.config.json', ...generatedEmulateFiles()]

/**
 * Why Kovo reads nothing of this lab: one of its files leads out of the app, or one that Compose always reads is not UTF-8. Asked before
 * Kovo reads or writes any of them.
 * @param {string} repo @param {string} composeFile relative to it @returns {Promise<string | null>}
 */
export async function labFilesOutside(repo, composeFile) {
  const border = await readBorder(repo)
  for (const file of [composeFile, ...LAB_ENV_FILES, ...KOVO_READS]) {
    const at = containment(border, resolve(repo, file), process.platform)
    if (at.kind === 'outside') return `Kovo refuses this lab: ${file} leads to ${at.real}, outside the app. Use a file inside ${border}.`
  }
  for (const file of [composeFile, ...LAB_ENV_FILES]) {
    const read = readOpened(border, resolve(repo, file))
    if (read.kind === 'read' && !isPlainUtf8(read.bytes)) return `Kovo refuses this lab: ${file} ${NOT_UTF8}`
  }
  return null
}

/**
 * The files one document names.
 * @param {any} document @param {string} base the folder its paths start from
 * @returns {{ service: string | null, key: string, given: string, from: string, fixed: boolean,
 *   then: { base: string, own: { given: string[], from: string } } | 'extends' | null }[]} `then`: it can name files
 *   itself, from the folder `base` and with the env files `own`; `fixed`: by an absolute path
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
    const isFixed = (/** @type {string} */ name) => isAbsolute(name) || (given !== undefined && isAbsolute(given))
    const at = (/** @type {string} */ name) => ({ service: null, key: 'include', given: name, fixed: isFixed(name) })
    return [
      ...own.given.map(name => ({ ...at(name), from: own.from, then: null })),
      ...[first, ...more].map(name => ({ ...at(name), from: base, then: { base: next, own } })),
    ]
  })
  const ofServices = Object.entries(document?.services ?? {}).flatMap(([service, config]) => [
    ...['env_file', 'label_file'].flatMap(key =>
      list(config?.[key]).flatMap(entry =>
        paths(typeof entry === 'string' ? entry : entry?.path).map(given =>
          ({ service, key, given, from: base, fixed: isAbsolute(given), then: null })))),
    ...paths(config?.extends?.file).map(given =>
      ({ service, key: 'extends', given, from: base, fixed: isAbsolute(given), then: /** @type {const} */ ('extends') })),
  ])
  return [...included, ...ofServices]
}

/** @typedef {{ repo: string, border: string, composePath: string, envFiles: string[] }} ReadPlaces host paths */

/**
 * Every file Compose reads for the lab, judged.
 * @param {ParseYaml} parse @param {ReadPlaces} lab
 * @param {(path: string, bytes: Buffer) => void} [keep] gets each file once, before a file that is read with it is parsed
 * @returns {Promise<JudgedReads>}
 */
export async function judgeLabReads(parse, lab, keep = () => {}) {
  const { repo, border } = lab
  /** @type {Map<string, Buffer | null>} */
  const opened = new Map()
  const verdict = await judgeOpened(parse, lab, opened, keep)
  const all = [...opened.keys()].sort()
  const steps = all.map(path => stepsWithin(border, path, process.platform))
  const stamp = all.map((path, i) => stampLine(shownIn(repo, path), (steps[i] ?? []).map(stampOf))).join('\n')
  const times = [...new Set([realpathSync.native(border), ...steps.flat()])].map(step => folderTimes(statsOf(step))).join('\n')
  return { ...verdict, stamp, times, opened }
}

/** A file as messages call it. @param {string} repo @param {string} path */
const shownIn = (repo, path) => relative(repo, path).split(sep).join('/')

/**
 * @param {ParseYaml} parse @param {ReadPlaces} lab @param {Map<string, Buffer | null>} opened gets what each file says
 * @param {(path: string, bytes: Buffer) => void} keep @returns {Promise<Verdict>}
 */
async function judgeOpened(parse, { repo, border, composePath, envFiles }, opened, keep) {
  const shown = (/** @type {string} */ path) => shownIn(repo, path)
  const use = `Use a file inside ${border}.`
  /** Read a file. @param {string} path @returns {string | null} why Compose may not read it, null when it may */
  const open = path => {
    if (opened.has(path)) return null
    const at = containment(border, path, process.platform)
    if (at.kind === 'inside') {
      const file = readOpened(border, path)
      if (file.kind === 'elsewhere') return 'which led to a file outside the app when Kovo opened it'
      opened.set(path, file.kind === 'read' ? file.bytes : null)
      if (file.kind === 'read') keep(path, file.bytes)
      return null
    }
    return at.kind === 'outside' ? `which leads to ${at.real}, outside the app` : `which cannot be resolved (${at.reason}: ${at.path})`
  }
  /** @param {string} path @param {string} reason @returns {RefusedRead} for what the file itself says */
  const refusedText = (path, reason) => ({ kind: 'refused', service: null, where: shown(path), reason })
  const isOtherText = (/** @type {string} */ path) => !isPlainUtf8(opened.get(path) ?? Buffer.alloc(0))
  for (const path of [composePath, ...envFiles]) {
    const why = open(path)
    if (why !== null) return refusedText(path, `Docker Compose would read it, ${why}. ${use}`)
    if (isOtherText(path)) return refusedText(path, `The file ${NOT_UTF8}`)
  }
  /** @type {Record<string, string>} */
  const texts = {}
  /** @type {{ path: string, base: string, env: string[], trail: string[] }[]} */
  const files = [{ path: composePath, base: dirname(composePath), env: [], trail: [] }]
  const seen = new Set()
  /** @type {string | null} */
  let absolute = null
  // The list grows while it is read. A file that leads back to itself ends there: Compose refuses it.
  for (const { path: file, base, env, trail } of files) {
    const key = JSON.stringify([file, base, env])
    const bytes = opened.get(file) ?? null
    if (seen.has(key) || trail.includes(file) || bytes === null) continue
    seen.add(key)
    texts[file] = createHash('sha256').update(bytes).digest('hex')
    const yaml = bytes.toString('utf8')
    if (!MAY_NAME_FILES.test(yaml)) continue
    // YAML parsers do not agree on what a mark further on means.
    const mark = yaml.lastIndexOf(MARK)
    if (mark > 0) {
      const line = yaml.slice(0, mark).split(LINE_END).length
      const what = `Line ${line} has a byte-order mark (the invisible character U+FEFF), and a file may have only one, at its very start`
      return refusedText(file, `${what}. Delete it there.`)
    }
    const parsed = await parse(asNotes(yaml), env)
    const documents = parsed.code === 0 ? documentsOf(parsed.stdout) : null
    if (documents === null) {
      const reason = `Docker Compose could not read ${shown(file)}: ${redactText(lastLine(parsed))}`
      return { kind: 'unread', where: shown(file), reason }
    }
    for (const { service, key: setting, given, from, fixed, then } of documents.flatMap(document => namedFiles(document, base))) {
      const path = resolve(from, given)
      const why = ADDRESS.test(given) || given.startsWith('~') ? 'which is not a path in the app' : open(path)
      if (why !== null) {
        const section = service === null ? [setting] : ['services', service]
        const line = locateLine(yaml, section, [given, setting])
        const at = service === null ? setting : `services.${service}.${setting}`
        const where = `${shown(file)}${line === null ? '' : ` line ${line}`} (${at})`
        return { kind: 'refused', service, where, reason: `Docker Compose would read ${given}, ${why}. ${use}` }
      }
      if (isOtherText(path)) return refusedText(path, `The file ${NOT_UTF8}`)
      if (fixed) absolute ??= shown(file)
      if (then === null) continue
      const next = { path, trail: [...trail, file] }
      if (then === 'extends') files.push({ ...next, base: dirname(path), env })
      else {
        const own = then.own.given.map(name => resolve(then.own.from, name)).filter(name => (opened.get(name) ?? null) !== null)
        // Its paths start from `project_directory`; those of its services start from its own folder in an older Compose (2.26.1).
        for (const start of [then.base, dirname(path)]) files.push({ ...next, base: start, env: [...own, ...env] })
      }
    }
  }
  return { kind: 'judged', files: { reads: [...opened.keys()].sort(), texts }, fixed: absolute }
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
/**
 * When something in a folder last changed; '' for what is no folder. It is sent to the copy like {@link howItIs}.
 * @param {import('node:fs').BigIntStats | undefined} stats
 */
const folderTimes = stats => (stats?.isDirectory() ? [stats.mtimeNs, stats.ctimeNs].join(' ') : '')
const statsOf = (/** @type {string} */ step) => lstatSync(step, { bigint: true, throwIfNoEntry: false })
const stampOf = (/** @type {string} */ step) => `${step} ${howItIs(statsOf(step))}`

/** One line for one file. @param {string} name what a message calls it @param {string[]} steps how each step on the way to it is there */
const stampLine = (name, steps) => JSON.stringify([name, steps])

/** The first file of which two stamps say something else; null when they are the same. @param {string} before @param {string} after */
function replacedFile(before, after) {
  const [was, now] = [before.split('\n'), after.split('\n')]
  const line = now.find(one => !was.includes(one)) ?? was.find(one => !now.includes(one))
  return line === undefined ? null : /** @type {string} */ (JSON.parse(line)[0])
}

/**
 * The first file whose content is not the same in both; null when both read the same files with the same content.
 * @param {string} repo @param {Seen} before @param {Seen} after @returns {string | null}
 */
function changedFile(repo, before, after) {
  const [was, now] = [before.opened, after.opened]
  const isSame = (/** @type {Buffer | null | undefined} */ a, /** @type {Buffer | null | undefined} */ b) =>
    a instanceof Buffer && b instanceof Buffer ? a.equals(b) : a === b
  const other = [...now.keys()].find(path => was.has(path) && !isSame(was.get(path), now.get(path)))
  if (other !== undefined) return shownIn(repo, other)
  const isMore = [...now.keys()].some(path => !was.has(path)) || now.size !== was.size
  return isMore ? replacedFile(before.stamp, after.stamp) : null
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
  `const folderTimes = ${folderTimes}`,
  'const isIn = step => { try { return (fs.realpathSync(step) + "/").startsWith(root + "/") } catch { return false } }',
  'const look = ([path, says]) => {',
  '  const steps = path.split("/").map((_, i, parts) => [root, ...parts.slice(0, i + 1)].join("/"))',
  '  const stats = steps.map(step => fs.lstatSync(step, { bigint: true, throwIfNoEntry: false }))',
  '  const stamp = stats.map(howItIs)',
  '  const times = [fs.lstatSync(root, { bigint: true }), ...stats].map(folderTimes)',
  '  if (steps.some((step, i) => stats[i] !== undefined && !isIn(step))) return { path, is: "replaced", stamp, times }',
  '  if (says === null) return { path, is: "same", stamp, times }',
  '  const bytes = fs.existsSync(steps.at(-1)) ? fs.readFileSync(steps.at(-1)) : ""',
  '  return { path, is: createHash("sha256").update(bytes).digest("hex") === says ? "same" : "replaced", stamp, times }',
  '}',
  'console.log(JSON.stringify(files.map(look)))',
].join('\n')

/**
 * The same files in the engine's copy of the app: none leads out of the copy, and those that can name others say what they say on
 * this computer.
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'docker'>} engine
 * @param {{ repo: string, root: string, files: LabReads }} lab `root`: the copy @returns {Promise<JudgedFiles | RefusedRead>}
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
  /** @type {{ path: string, is: 'same' | 'replaced', stamp: string[], times: string[] }[]} */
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
  if (changed === undefined) 
    return { kind: 'judged', files, stamp: rows.map(copyLine).join('\n'), times: JSON.stringify(rows.map(({ times }) => times)) }
  return refused(
    changed.path,
    "The lab replaced this file in the sandbox's copy of the app. Run `kovo lab down --json` (it deletes the lab with its data), then " +
      '`kovo lab boot --json`.',
  )
}

/**
 * @typedef {{ kind: 'read', normalized: import('./lab-network.mjs').RunResult, envTexts: Buffer[], opened: Seen['opened'],
 *   names: Record<string, string> }} ReadLab `envTexts`: what the env files of `bound.args` say, in their order; `opened`: every file
 *   Compose read; `names`: what `namesFor` gave for them
 * @typedef {{ kind: 'refused', fixBy: 'compose_file', services: import('./lab-boot-result.mjs').FailedLabService[],
 *   hint: string }} RefusedLab Kovo refuses it for what it says, so a lab that runs from it stops too
 * @typedef {{ kind: 'changed', file: string }} ChangedLab two looks did not agree, which says nothing against the lab
 * @typedef {{ kind: 'edited', file: string, seen: Seen }} EditedLab changed here since the engine's copy of the app was made
 */

/**
 * The lab file as Compose reads it, once every file it reads for that is judged. While one of them changes Kovo looks again.
 * @param {import('./lab-network.mjs').LabEngine} engine
 * @param {{ home: string, bound: import('./lab-repo-config.mjs').BoundLab, root: string, composeFile: string,
 *   onDownload: import('./lab-own-images.mjs').OnDownload, clock: { now: () => number, sleep: (ms: number) => Promise<void> },
 *   onWait: (label: string) => void, copyAgain: () => Promise<import('./setup-windows.mjs').LabSource>,
 *   namesFor: (texts: string[]) => Record<string, string> }} lab `namesFor`: the variables with the lab's own names
 *   (`lab-own-names.mjs`), for the files that say this; `root`: the app's folder as the engine sees it;
 *   `composeFile`: the lab file, relative to it with `/`; `onWait` hears once which file Kovo waits for;
 *   `copyAgain` brings the engine's copy of the app up to date
 * @returns {Promise<(ReadLab & { leftMs: number }) | RefusedLab | { kind: 'still_changing', hint: string }
 *   | { kind: 'not_ready', fixBy: 'network' | 'this_computer', hint: string }
 *   | Extract<import('./setup-windows.mjs').LabSource, { kind: 'blocked' }>>} `leftMs`: what looking again left of the time the lab has
 *   to start; `still_changing`: it left nothing, and what runs of the lab goes on; `not_ready`: the image Kovo's helper needs is
 *   missing; `blocked`: the engine's copy could not be made again
 */
export async function readLabFile(engine, { home, bound, root, composeFile, onDownload, clock, onWait, copyAgain, namesFor }) {
  const { repo, project, args } = bound
  /** What each file said last. @type {Map<string, string>} */
  const said = new Map()
  const keep = (/** @type {string} */ path, /** @type {Buffer} */ bytes) => void said.set(path, bytes.toString('utf8'))
  const names = () => namesFor([...said.values()])
  const named = () => ({ ...bound, env: { ...bound.env, ...names() } })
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
    const compose = labCompose(engine, bound, { args: call, env: named().env, held: false })
    return compose(['config', '--format', 'json'], { input: Buffer.from(yaml) })
  }
  // The Kovo VM has a copy too, but Compose runs on this computer there.
  const isCopy = api.resolve(root) !== resolve(repo)
  /** What the files here said when Kovo first looked at the copy, or before it was made again. @type {Seen | null} */
  let copied = null
  /** @returns {Promise<JudgedReads | EditedLab>} */
  const judge = async () => {
    const here = await judgeLabReads(parse, lab, keep)
    if (!isCopy) return here
    copied ??= here
    const file = changedFile(repo, copied, here)
    if (file !== null) return { kind: 'edited', file, seen: here }
    if (here.kind !== 'judged') return here
    const there = await judgeCopiedReads(engine, { repo, root, files: here.files })
    if (there.kind === 'refused') return { ...there, stamp: here.stamp, times: here.times, opened: here.opened }
    return { ...here, stamp: `${here.stamp}\n${there.stamp}`, times: `${here.times}\n${there.times}` }
  }
  /** @param {string | null} service @param {string} hint @returns {RefusedLab} */
  const refused = (service, hint) => {
    const services = [{ name: service ?? 'top-level', healthy: /** @type {const} */ (false), logTail: [hint] }]
    return { kind: 'refused', fixBy: 'compose_file', services, hint: `Kovo refuses this lab file: ${hint}` }
  }
  if (isCopy) {
    const image = await getGateImage(engine, onDownload)
    if (image.kind === 'failed') return { kind: 'not_ready', fixBy: image.fixBy, hint: image.reason }
  }
  const refusedRead = (/** @type {RefusedRead} */ { service, where, reason }) => refused(service, `${where}: ${reason}`)
  /** @param {string} file @returns {ChangedLab} */
  const changed = file => ({ kind: 'changed', file })
  const textsOf = (/** @type {Seen} */ { opened }) => envFiles.map(file => opened.get(file) ?? Buffer.alloc(0))
  /**
   * What Compose makes of copies of the files. They are judged once more while they are copied, with what the copies say.
   * @param {Seen} seen what the files said before, which the copies have to say too
   * @returns {Promise<ReadLab | RefusedLab | ChangedLab | { kind: 'rejected' }>} `rejected`: Compose does not read the copies
   */
  const readCopies = async seen => {
    const copies = copyFolder({ home, project, repo, border: lab.border, root })
    const compose = (/** @type {string[]} */ call) => labCompose(engine, bound, { args: call, env: named().env, held: true })
    /** @type {string | null} */
    let left = null
    /** @type {ParseYaml} `own`: copies */
    const parseCopy = (yaml, own) => {
      const files = envArgs([...own, ...envFiles.map(copies.at)])
      const call = ['-p', project, '--project-directory', dirname(copies.at(composePath)), '-f', '-', ...files]
      return compose(call)(['config', '--format', 'json'], { input: Buffer.from(yaml), gives: copies.gives })
    }
    const judged = await judgeLabReads(
      (yaml, own) => parseCopy(yaml, own.map(copies.at)),
      lab,
      (path, bytes) => {
        keep(path, bytes)
        if (copies.has(path)) copies.put(path, bytes)
        else left ??= shownIn(repo, path)
      },
    )
    const other = changedFile(repo, seen, judged)
    if (other !== null) return changed(other)
    if (judged.kind === 'refused') return refusedRead(judged)
    if (judged.kind === 'unread') return changed(judged.where)
    if (left !== null) return changed(left)
    if (judged.fixed !== null) {
      // A copy of the app in the sandbox has no path of this computer. Elsewhere the copies are judged like the app: they may name
      // each other, and nothing else. An address that Kovo cannot put a copy in place of (a variable of the shell, an escape) shows here.
      if (isCopy || !copies.standIn()) return changed(judged.fixed)
      const { folder } = copies.gives
      const inCopies = { repo: copies.at(repo), border: folder, composePath: copies.at(composePath), envFiles: envFiles.map(copies.at) }
      const stands = await judgeLabReads(parseCopy, inCopies)
      const reads = JSON.stringify(judged.files.reads.map(copies.at).sort())
      if (stands.kind !== 'judged' || JSON.stringify(stands.files.reads) !== reads) return changed(judged.fixed)
    }
    const call = args.map((arg, i) => (['-f', '--env-file'].includes(args[i - 1] ?? '') ? copies.at(onHost(arg)) : arg))
    const read = await compose(call)(['config', '--format', 'json'], { gives: copies.gives })
    if (read.code !== 0) return { kind: 'rejected' }
    const normalized = { ...read, stdout: JSON.stringify(copies.inApp(JSON.parse(read.stdout))) }
    return { kind: 'read', normalized, envTexts: textsOf(judged), opened: judged.opened, names: names() }
  }
  /** Judge, let Compose read, judge again. @returns {Promise<ReadLab | RefusedLab | ChangedLab | EditedLab>} */
  const look = async () => {
    const before = await judge()
    if (before.kind === 'edited') return before
    // Compose does not get what Kovo refuses, not even when it is about to change.
    const normalized = before.kind === 'refused' ? null : await labCompose(engine, named())(['config', '--format', 'json'])
    const after = await judge()
    if (after.kind === 'edited') return after
    const other = changedFile(repo, before, after)
    if (other !== null) return changed(other)
    if (before.kind === 'refused' && after.kind === 'refused') return refusedRead(after)
    const replaced = replacedFile(before.stamp, after.stamp)
    if (normalized === null || before.kind === 'refused') return changed(replaced ?? composeFile)
    if (after.kind === 'refused') return changed(replaced ?? after.where)
    // Compose says itself what it cannot read.
    const rejected = { kind: /** @type {const} */ ('read'), normalized, envTexts: [], opened: after.opened, names: names() }
    if (before.kind === 'unread' || after.kind === 'unread') {
      if (replaced !== null || before.kind !== after.kind) return changed(replaced ?? composeFile)
      return normalized.code === 0 ? refused(null, `${after.reason}. Fix the file, then retry.`) : rejected
    }
    if (replaced === null && normalized.code !== 0) return rejected
    if (replaced === null && after.times === before.times) return { ...rejected, envTexts: textsOf(after) }
    const read = await readCopies(after)
    if (read.kind !== 'rejected') return read
    return normalized.code === 0 ? changed(composeFile) : rejected
  }
  const first = await look()
  if (first.kind === 'refused') return first
  if (first.kind === 'read') return { ...first, leftMs: LAB_BOOT_WAIT_MS }
  const deadline = clock.now() + LAB_BOOT_WAIT_MS
  onWait(`waiting until ${first.file} stays the same while Kovo reads it`)
  /** @type {ReadLab | ChangedLab | EditedLab} */
  let last = first
  for (;;) {
    const leftMs = deadline - clock.now()
    if (leftMs <= 0) return { kind: 'still_changing', hint: stillChanging(last.kind === 'read' ? first.file : last.file) }
    if (last.kind === 'read') return { ...last, leftMs }
    if (last.kind === 'edited') {
      const source = await copyAgain()
      if (source.kind === 'blocked') return source
      // An edit while the copy was made shows against what the files said before it.
      copied = last.seen
    } else await clock.sleep(LAB_PROBE_PAUSE_MS)
    const next = await look()
    if (next.kind === 'refused') return next
    last = next
  }
}

/** @param {string} file */
const stillChanging = file =>
  `${file} kept changing while Kovo read it, so Kovo did not start the lab. If the lab already runs, it goes on. Find out which program ` +
  'keeps saving the file and stop it, then run `kovo lab boot --json` again.'
