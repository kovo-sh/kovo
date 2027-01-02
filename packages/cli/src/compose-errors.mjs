// What Compose says about a problem, told without a secret. Its words quote the values it read, whole or cut anywhere it likes
// (`invalid IP address: <the part before the last colon>`), so nothing here tries to know every way it cuts. Kovo takes out the
// values it finds whole. Then it asks one question of what is left: is there a piece of any value in it? Only a text without one
// is shown. Any other is held back, and Kovo says in its own words what it understood: what is wrong, where, and which setting it is.
//
// `UNDERSTOOD` only makes that sentence better. A message that is not in it is told as "refused", and never shown for that.
import { ANSI_ESCAPES } from './lab-network.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'

/**
 * @typedef {import('./lab-secret-scrub.mjs').NamedSecret} Secret
 * @typedef {object} ComposeCall what Compose ran on
 * @property {string} project the compose project
 * @property {string} file the lab file as the user knows it, relative to the app folder @property {string} text what is in it
 * @property {string} called what a sentence calls that file: `the lab file`
 * @property {string[]} paths the paths Compose was given and the app folder: no secret, whatever they are called
 * @property {string} command for the user's own terminal: prints the text that is held back
 */

/** What stands in for a value. @param {Secret} secret */
const placeholder = ({ name, from }) => `[${name} from ${from}]`
const HELD_BACK = 'the text of Docker Compose is held back because it quotes a secret'
/** Around text that is Compose's or the lab file's own, while a message is read. Neither is in any output. */
const [OPEN, CLOSE] = ['\ue000', '\ue001']
const OWN = new RegExp(`${OPEN}([^${CLOSE}]*)${CLOSE}`, 'g')
const WARNING = /^time="[^"]*" level=\w+ msg=/

/** Compose's and Docker's fixed words, and what Kovo makes of them. Each goes out as it stands here: nothing is taken from the message. */
const UNDERSTOOD = Object.freeze([
  ['Invalid template', 'a `$` that Compose cannot read as a variable (in an env file put the value in single quotes, in the lab file write `$$`)'],
  ['invalid interpolation format', 'a `$` that Compose cannot read as a variable (in the lab file write `$$` for a plain one)'],
  ['is missing a value', 'a variable that has to be set (`${NAME:?...}`) has no value'],
  ['invalid hostPort', 'the port of this computer in a port mapping is no port number'],
  ['invalid containerPort', 'the port of the container in a port mapping is no port number'],
  ['invalid IP address', 'a port mapping has something else where an IP address belongs'],
  ['invalid proto', 'a port mapping has an unknown protocol'],
  ['invalid boolean', 'not true or false'],
  ['strconv.', 'not a number'],
  ['invalid size', 'not a size such as `512m`'],
  ['invalid duration', 'not a time such as `30s`'],
  ['missing unit in duration', 'a time without its unit, such as `30s`'],
  ['unknown unit', 'a time with an unknown unit (write it such as `30s`)'],
  ['invalid additional host', 'an extra host is not `name:address`'],
  ['depends on undefined service', '`depends_on` names a service that the lab file does not have'],
  ['refers to undefined network', 'names a network that the lab file does not have'],
  ['refers to undefined volume', 'names a volume that the lab file does not have'],
  ['refers to undefined config', 'names a config that the lab file does not have'],
  ['refers to undefined secret', 'names a secret that the lab file does not have'],
  ['confusing device mapping', 'a device mapping that Compose cannot read'],
  ['invalid spec', 'a mount that Compose cannot read'],
  ['env file', 'an `env_file` that is not there'],
  ['dependency cycle', 'services that wait for each other'],
  ['mapping key', 'a key that stands there twice'],
  ['mapping values are not allowed', 'YAML that Compose cannot read'],
  ['did not find expected', 'YAML that Compose cannot read'],
  ['Additional property', 'a setting that Compose does not know'],
  ['must be a', 'a value of the wrong type'],
  ['port is already allocated', 'port is already allocated: another program has it'],
  ['address already in use', 'address already in use: another program has the port'],
  ['No such image', 'No such image'],
  ['pull access denied', 'pull access denied: the image is not there, or needs a sign-in to its registry'],
  ['manifest unknown', 'manifest unknown: the registry does not have that version of the image'],
  ['not found: manifest', 'the registry does not have that version of the image'],
  ['invalid reference format', 'not the name of an image'],
  ['executable file not found', 'the command does not exist in the image'],
  ['no such file or directory', 'no such file or directory'],
  ['permission denied', 'permission denied'],
  ['is unhealthy', 'its healthcheck failed'],
  ['is already in use by container', 'another container has that name'],
  ['No such container', 'the container is gone'],
  // `diagnoseRegistryFault` and `diagnoseOutOfMemory` (`lab-boot-diagnostics.mjs`) read these again in Kovo's sentence.
  ['connection reset by peer', 'connection reset by peer'],
  ['TLS handshake timeout', 'TLS handshake timeout'],
  ['i/o timeout', 'i/o timeout'],
  ['unexpected EOF', 'unexpected EOF'],
  ['broken pipe', 'broken pipe'],
  ['Client.Timeout exceeded', 'Client.Timeout exceeded'],
  ['request canceled while waiting for connection', 'request canceled while waiting for connection'],
  ['toomanyrequests', 'toomanyrequests: the registry limits downloads'],
  ['cannot allocate memory', 'cannot allocate memory'],
])

const literal = (/** @type {string} */ text) => text.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&')
/** @template T @param {T[]} list */
const unique = list => [...new Set(list)]

/** Letters and digits in a row, and each run of only letters or only digits in it: Compose cuts `5plum` into both. @param {string} value */
const wordsOf = value => (value.match(/[\p{L}\p{N}]+/gu) ?? []).flatMap(word => [word, ...(word.match(/\p{L}+|\p{N}+/gu) ?? [])])

/** A shorter piece is also a part of other words by chance, so it only counts where it stands alone. */
const PIECE_INSIDE_WORDS = 4
/**
 * One letter or digit gives nothing away, but `1.2` of `1.2.3.4` does: short words also count together with the one next to them.
 * @param {string} value @returns {string[]}
 */
function piecesOf(value) {
  const pairs = [...value.matchAll(/(?<![\p{L}\p{N}])(?=([\p{L}\p{N}]{1,3}[^\p{L}\p{N}\s]+[\p{L}\p{N}]+))/gu)].map(match => match[1])
  return unique([...wordsOf(value).filter(word => word.length > 1), ...pairs].map(piece => piece.toLowerCase()))
}

/** Which of these secrets a text has a piece of: those with the longest one. @param {Secret[]} secrets @returns {(text: string) => string[]} */
function pieceFinder(secrets) {
  /** @type {Map<string, Set<string>>} */
  const namesOf = new Map()
  for (const { name, value } of secrets)
    for (const piece of piecesOf(value)) namesOf.set(piece, (namesOf.get(piece) ?? new Set()).add(name))
  const pieces = [...namesOf.keys()].sort((a, b) => b.length - a.length)
  if (pieces.length === 0) return () => []
  const alone = piece => `(?:(?<![\\p{L}\\p{N}])|(?<=\\\\[nrt]))${literal(piece)}(?![\\p{L}\\p{N}])`
  const pattern = new RegExp(
    pieces.map(piece => (piece.length < PIECE_INSIDE_WORDS ? alone(piece) : literal(piece))).join('|'), 'gu',
  )
  return text => {
    const found = text.toLowerCase().match(pattern) ?? []
    const longest = Math.max(0, ...found.map(piece => piece.length))
    return unique(found.filter(piece => piece.length === longest).flatMap(piece => [...(namesOf.get(piece) ?? [])]))
  }
}

/**
 * The names in a message that come from no value: those Compose makes up (`<project>-db-1`, `service:db:1`), and where the lab file
 * has the problem, when all of that stands in the lab file as a key. A name can be a value as well (`DB_HOST=db`). When a value has
 * the project's name in it (`kovo-harbor`), only the names of the file's own keys count behind that.
 * @param {ComposeCall} call @param {Secret[]} secrets @returns {(text: string) => { text: string, own: boolean }[]}
 */
function ownNames({ project, text, paths }, secrets) {
  const keys = new Set([...text.matchAll(/([\w.-]+)["']?\s*:(?=\s|$)/gm)].map(match => match[1]))
  const isKey = (/** @type {string} */ path) =>
    keys.has(path) || path.split(/[.[\]]+/).filter(Boolean).every(part => keys.has(part) || /^\d+$/.test(part))
  const isInValue = secrets.some(({ value }) => value.toLowerCase().includes(project.toLowerCase()))
  const behindProject = isInValue
    ? `(?:[-_](?:${[...keys, 'default'].map(literal).join('|')})(?:-\\d+)?)?(?![\\w.-])`
    : '[\\w.-]*'
  const files = unique(paths).filter(path => path.length > 1).sort((a, b) => b.length - a.length).map(literal)
  const pattern = new RegExp([
    ...files.map(file => `(${file}(?=[/\\\\:\\s"'.]|$))`),
    `(${literal(project)}${behindProject}|^\\s*service:\\S+:\\d+|^time="[^"]*" level=\\w+ msg=|\\bKOVO_[A-Z0-9_]+\\b)`,
    '((?<=\\.(?:env|ya?ml)["\']?: (?:yaml: )?|^yaml: )(?:[a-z ]+ )?line \\d+(?:, column \\d+)?)',
    '(?<=^(?:error while interpolating |validating \\S+: |\')?)(?:services|networks|volumes|secrets|configs)[.[](?<path>[\\w.[\\]-]*\\w)\\]?(?=[:\' ])',
    '(?<=^(?:service|network|volume) ")(?<name>[\\w.-]+)(?=")',
  ].join('|'), 'gm')
  return message => {
    const parts = []
    let at = 0
    for (const match of message.matchAll(pattern)) {
      const { path, name } = match.groups ?? {}
      if ((path !== undefined && !isKey(path)) || (name !== undefined && !keys.has(name))) continue
      parts.push({ text: message.slice(at, match.index), own: false }, { text: match[0], own: true })
      at = match.index + match[0].length
    }
    return [...parts, { text: message.slice(at), own: false }]
  }
}

/** @param {string} line marked @returns {string[]} */
const ownIn = line => [...line.matchAll(OWN)].map(match => match[1].trim()).filter(own => !own.startsWith('time='))
/** A path as the user knows it, '' for the app folder itself. @param {string} own @param {string[]} paths */
const shownName = (own, paths) => {
  if (!paths.includes(own)) return own
  const inApp = paths.filter(path => own.startsWith(path) && own !== path).map(path => own.slice(path.length + 1))
  return /[\\/](\.kovo[\\/].*)$/.exec(own)?.[1] ?? inApp[0] ?? ''
}
/** @param {string} text */
const unmarked = text => text.replaceAll(OPEN, '').replaceAll(CLOSE, '')

/**
 * What Kovo understood of a message, in its own words. @param {string[]} lines marked
 * @param {(digits: string) => boolean} isFree no piece of a value @param {string} called the lab file, in a sentence
 */
function understood(lines, isFree, called) {
  const message = lines.join('\n')
  const status = /unexpected (?:http )?status\b[^\n]*?: (5\d\d)\b/i.exec(message)
  const exited = /exited \((\d+)\)/.exec(message)
  const lower = message.toLowerCase()
  return unique([
    ...UNDERSTOOD.filter(([words]) => lower.includes(words.toLowerCase())).map(([, what]) => what.replaceAll('the lab file', called)),
    ...(status === null || !isFree(status[1]) ? [] : [`the registry answered with an unexpected status: ${status[1]}`]),
    ...(exited === null || !isFree(exited[1]) ? [] : [`exited (${exited[1]})`]),
    ...(/\bcode:? 137\b/.test(message) ? ['exit code 137'] : []),
  ])
}

/**
 * Tells what Compose said with no value of these secrets in it, whole or in part.
 * @param {ComposeCall} call @param {Secret[]} secrets @returns {(text: string) => string}
 */
export function composeErrorTeller(call, secrets) {
  const split = ownNames(call, secrets)
  const scrub = labSecretScrub(secrets, placeholder)
  const pieces = pieceFinder(secrets)
  const standIns = unique(secrets.map(placeholder))
  const standIn = new RegExp(standIns.length === 0 ? '(?!)' : standIns.map(literal).join('|'), 'g')
  const labLines = call.text.split('\n')
  /** @param {string} line marked */
  const leftIn = line => pieces(line.replace(OWN, ' ').replace(standIn, ' '))

  /** Where the lab file uses a setting. @param {string[]} names */
  const usedAt = names => {
    const at = labLines.flatMap((line, i) => {
      const variables = [...line.matchAll(/\$\{?(\w+)/g)].map(match => match[1])
      return names.some(name => variables.includes(name)) ? [i + 1] : []
    })
    return at.length === 0 ? [] : [`${call.file} uses it in line ${at.join(', ')}`]
  }
  /** The settings a message quotes. @param {string[]} lines marked @returns {Secret[]} */
  const settingsIn = lines => {
    const shown = lines.flatMap(line => line.match(standIn) ?? [])
    const names = lines.flatMap(leftIn)
    const quoted = secrets.filter(secret => shown.includes(placeholder(secret)) || names.includes(secret.name))
    return quoted.filter((secret, i) => quoted.findIndex(other => placeholder(other) === placeholder(secret)) === i)
  }
  /** @param {string[]} lines marked */
  const heldBack = lines => {
    const settings = settingsIn(lines)
    const where = unique(lines.flatMap(ownIn).map(own => shownName(own, call.paths))).filter(Boolean).join(', ')
    const what = understood(lines, digits => pieces(digits).length === 0, call.called).join('; ') || 'Docker refused this'
    const quotes = [settings.map(placeholder).join(', '), ...usedAt(settings.map(({ name }) => name))].join('; ')
    return `${where === '' ? '' : `${where}: `}${what} (${HELD_BACK}: ${quotes}. ` +
      `To see it, run in your own terminal: \`${call.command}\`)`
  }
  /** Compose names no place for some problems (`invalid IP address: ...`): where the setting is used. @param {string} line marked */
  const placeOf = line => {
    if (WARNING.test(unmarked(line)) || line.match(standIn) === null) return ''
    const at = usedAt(settingsIn([line]).map(({ name }) => name))
    return at.length === 0 ? '' : ` (${at[0]})`
  }
  /** @param {string} line marked */
  const warning = line => {
    const unset = ownIn(line).filter(own => own.startsWith('KOVO_')).map(name => `The "${name}" variable is not set. `).join('')
    return `${unset}Docker Compose has a warning that quotes ${settingsIn([line]).map(placeholder).join(', ')}. If a \`$\` in that value ` +
      'is no variable, put the value in single quotes in the env file'
  }

  return text => {
    const marked = split(String(text ?? '').replace(ANSI_ESCAPES, '').replaceAll(OPEN, '').replaceAll(CLOSE, ''))
      .map(part => (part.own ? `${OPEN}${part.text}${CLOSE}` : scrub(part.text))).join('')
    const lines = marked.split('\n')
    const told = []
    for (const [i, line] of lines.entries()) {
      if (leftIn(line).length === 0) told.push(unmarked(line) + placeOf(line))
      else if (WARNING.test(unmarked(line))) told.push(warning(line))
      // What follows can be the rest of the same message, cut in the middle of a value.
      else return [...told, heldBack(lines.slice(i))].join('\n')
    }
    return told.join('\n')
  }
}

/**
 * {@link composeErrorTeller} for the lines of a call that still runs. After a line that is held back comes null: what follows can be
 * the rest of the same message. @param {(line: string) => ComposeCall} callOf @param {Secret[]} secrets
 * @returns {(line: string) => string | null}
 */
export function composeLineTeller(callOf, secrets) {
  let isHeld = false
  return line => {
    if (isHeld) return null
    const told = composeErrorTeller(callOf(line), secrets)(line)
    isHeld = told.includes(HELD_BACK)
    return told
  }
}

/** A step's line in a build's plain progress: its number, and what BuildKit itself says of it. */
const STEP_LINE = /^(\s*#\d+ )(?:\[([^\]]* )?(\d+\/\d+)\](?= |$)|(\d+\.\d+ |DONE \d+(?:\.\d+)?s\s*$|CACHED\s*$|CANCELED\s*$|ERROR: ))?(.*)$/

/** Whether Compose got as far as building something. @param {string} text */
export const isBuildLog = text => /^\s*#\d+ /m.test(text.replace(ANSI_ESCAPES, ''))

/**
 * Hides values in a line of a build, and leaves what says which step it is of: a value can be the number 7 as well.
 * @param {(text: string) => string} hide @returns {(line: string) => string}
 */
export const hidingInBuildLine = hide => line => {
  const step = STEP_LINE.exec(line.replace(ANSI_ESCAPES, ''))
  if (step === null) return hide(line)
  const [, id, stage, at, status = '', rest] = step
  // A stand-in has brackets of its own, and the name of the step ends at the first one.
  const named = stage === undefined ? '' : `${hide(stage.trimEnd()).replace(/[[\]]/g, '')} `
  return `${id}${at === undefined ? status : `[${named}${at}]`}${hide(rest)}`
}
