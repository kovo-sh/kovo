// What a lab file may set on a volume, on a mount of a service and on a config or secret. Each section is a list of what is
// allowed, so a driver, type, option or key that is not listed is refused by its name. `lab-compose-policy.mjs` asks this
// about the lab file, `lab-kept-volumes.mjs` about the volumes that an earlier start of the lab made.

/**
 * @typedef {{ path: string, problem: string, fix: string, tokens: string[] }} SettingProblem `path`: below the volume, mount or
 *   entry, '' for the whole of it; `tokens`: what to look for in the lab file, best first
 * @typedef {(path: string) => string | null} PathProblem why a path is not one of the app's folder, null when it is
 * @typedef {ReadonlyMap<string, (value: unknown) => boolean>} Allowed the settings that may be given, with the values that are fine
 */

/** The key Kovo gives the volume of the app's folder in a lab's model (`lab-app-mounts.mjs`); a lab file may not use it. */
export const APP_FOLDER_VOLUME = 'kovo-app-folder'

const always = () => true
/** @param {string[]} keys @returns {[string, (value: unknown) => boolean][]} */
const anyValue = keys => keys.map(key => [key, always])
/** @param {string[]} values */
const oneOf = values => (/** @type {unknown} */ value) => values.includes(String(value))
/** Compose ignores `x-` keys: they hold notes. */
const isExtensionKey = key => key.startsWith('x-')
/** No value at all. `false` is a value: for a key that is not listed, off may be the choice that matters. */
const isEmpty = v => v === null || v === undefined || (typeof v === 'object' && Object.keys(v).length === 0)
const isPlainObject = v => typeof v === 'object' && v !== null && !Array.isArray(v)
/** A known key with no text is the same as an absent one. */
const given = v => (v === null || v === undefined ? '' : String(v))
/** An option without its value, which may be a password. */
const optionName = option => option.split('=')[0] || '(empty)'
const names = keys => [...keys].join(', ')

const PLAIN_VOLUME = 'Use a plain named volume (only its name under the top-level `volumes`)'
const APP_FOLDER = 'mount a folder of the app in the service (such as `../data:/data`)'

const VOLUME_SETTINGS = new Set(['name', 'external', 'driver', 'driver_opts', 'labels'])
const DRIVER_OPTS = new Set(['type', 'o', 'device'])
const BIND_FLAGS = ['bind', 'rbind']
/** Mount flags that only take rights away, or say how access times are kept. */
const FLAGS = ['ro', 'rw', 'exec', 'noexec', 'suid', 'nosuid', 'dev', 'nodev', 'atime', 'noatime', 'diratime', 'nodiratime', 'relatime']
/** @type {ReadonlyMap<string, RegExp>} size, owner and mode of a folder in memory */
const TMPFS_VALUES = new Map([
  ['size', /^\d+(?:[kmgt]|%)?$/i],
  ['uid', /^\d+$/],
  ['gid', /^\d+$/],
  ['mode', /^[0-7]{1,5}$/],
])
/** The same for `tmpfs` of a service, where Docker also takes how many files and blocks fit. */
const SERVICE_TMPFS_VALUES = new Map([...TMPFS_VALUES, ['nr_inodes', /^\d+[kmg]?$/i], ['nr_blocks', /^\d+[kmg]?$/i]])
const TMPFS_DEVICES = ['', 'tmpfs', 'none']

/** @param {string} option @param {ReadonlyMap<string, RegExp>} values */
function isTmpfsOption(option, values) {
  const at = option.indexOf('=')
  return at === -1 ? FLAGS.includes(option) : values.get(option.slice(0, at))?.test(option.slice(at + 1)) === true
}

/**
 * What the driver options of a volume ask for.
 * @typedef {{ kind: 'plain' } | { kind: 'bind', device: string, refused: string[] } | { kind: 'tmpfs', device: string, refused: string[] }
 *   | { kind: 'no_bind', type: string } | { kind: 'unknown_type', type: string }} VolumeMount `refused`: options that are not allowed;
 *   `no_bind`: a device or options, but no `bind`
 * @param {Record<string, unknown>} opts @returns {VolumeMount}
 */
function volumeMount(opts) {
  const type = given(opts.type)
  const device = given(opts.device)
  // Not trimmed: Docker reads an option as it is written.
  const options = given(opts.o) === '' ? [] : given(opts.o).split(',')
  if (type === 'tmpfs') return { kind: 'tmpfs', device, refused: options.filter(o => !isTmpfsOption(o, TMPFS_VALUES)) }
  if (!['', 'none', 'bind'].includes(type)) return { kind: 'unknown_type', type }
  if (type === '' && device === '' && options.length === 0) return { kind: 'plain' }
  if (!options.some(o => BIND_FLAGS.includes(o))) return { kind: 'no_bind', type }
  return { kind: 'bind', device, refused: options.filter(o => !BIND_FLAGS.includes(o) && !FLAGS.includes(o)) }
}

/** @param {string[]} refused @param {string[]} allowed @returns {SettingProblem[]} */
const optionProblems = (refused, allowed) =>
  refused.map(option => ({
    path: 'driver_opts.o',
    problem: `sets the mount option \`${optionName(option)}\`, which Kovo does not know to be safe as it is written`,
    fix: `Remove it from \`o\` (allowed: ${names(allowed)}).`,
    tokens: [option, 'driver_opts'],
  }))

/**
 * What is wrong with one volume: a volume is a plain one, a folder of the app, or a folder in memory. Whose volume it is
 * (`external`, `name`) is not judged here.
 * @param {any} volume a normalized top-level volume @param {PathProblem} outside @returns {SettingProblem[]}
 */
export function volumeProblems(volume, outside) {
  const problems = unlisted(volume, VOLUME_SETTINGS).map(key => ({
    path: key,
    problem: `sets \`${key}\`, a volume setting Kovo does not know to be safe`,
    fix: `Remove \`${key}\` (allowed: ${names(VOLUME_SETTINGS)}).`,
    tokens: [key],
  }))
  const driver = given(volume?.driver)
  if (driver !== '' && driver !== 'local') {
    // Another driver reads the options in its own way, so there is nothing more to say about them.
    const problem = `uses the volume driver \`${driver}\`, and a lab has only Docker's own (\`local\`)`
    return [...problems, { path: 'driver', problem, fix: `${PLAIN_VOLUME}, or ${APP_FOLDER}.`, tokens: ['driver'] }]
  }
  const opts = volume?.driver_opts
  if (isEmpty(opts)) return problems
  if (!isPlainObject(opts)) {
    const problem = 'has driver options Kovo cannot read'
    return [...problems, { path: 'driver_opts', problem, fix: `${PLAIN_VOLUME}.`, tokens: ['driver_opts'] }]
  }
  for (const key of unlisted(opts, DRIVER_OPTS, () => false))
    problems.push({
      path: `driver_opts.${key}`,
      problem: `sets the driver option \`${key}\`, which Kovo does not know to be safe`,
      fix: `Remove \`${key}\` (allowed: ${names(DRIVER_OPTS)}).`,
      tokens: [key, 'driver_opts'],
    })
  return [...problems, ...mountedAsProblems(volumeMount(opts), outside)]
}

/** @param {VolumeMount} mount @param {PathProblem} outside @returns {SettingProblem[]} */
function mountedAsProblems(mount, outside) {
  switch (mount.kind) {
    case 'plain':
      return []
    case 'unknown_type': {
      const problem = `mounts the file system type \`${mount.type}\`, and a lab has only plain volumes, folders of the app and \`tmpfs\``
      return [{ path: 'driver_opts.type', problem, fix: `${PLAIN_VOLUME}, or ${APP_FOLDER}.`, tokens: ['type:', 'driver_opts'] }]
    }
    case 'no_bind': {
      const problem = 'has driver options that are neither a folder of the app (`o: bind`) nor `type: tmpfs`'
      return [{ path: 'driver_opts', problem, fix: `${PLAIN_VOLUME}, or ${APP_FOLDER}.`, tokens: ['driver_opts'] }]
    }
    case 'tmpfs': {
      const problems = optionProblems(mount.refused, [...TMPFS_VALUES.keys(), ...FLAGS])
      if (!TMPFS_DEVICES.includes(mount.device))
        problems.push({
          path: 'driver_opts.device',
          problem: 'gives a `tmpfs` volume a device, which it does not have',
          fix: 'Write `device: tmpfs`.',
          tokens: ['device', 'driver_opts'],
        })
      return problems
    }
    case 'bind': {
      const problems = optionProblems(mount.refused, [...BIND_FLAGS, ...FLAGS])
      const why = outside(mount.device)
      if (why !== null)
        problems.push({
          path: '',
          problem: `binds host path ${mount.device || '(none)'}, ${why}`,
          fix: `Use a plain named volume, or ${APP_FOLDER}.`,
          tokens: ['device'],
        })
      return problems
    }
    default:
      throw new Error(`unexpected volume mount ${JSON.stringify(mount)}`)
  }
}

/** Keys of `config` with a value that `allowed` does not have, sorted. @param {any} config @param {ReadonlySet<string>} allowed */
function unlisted(config, allowed, ignored = isExtensionKey) {
  return Object.keys(config ?? {})
    .filter(key => !allowed.has(key) && !ignored(key) && !isEmpty(config[key]))
    .sort()
}

/** @type {ReadonlyMap<string, Allowed>} the kinds of mount a service may have, with the options of each */
const MOUNT_OPTIONS = new Map([
  [
    'bind',
    new Map([
      ['propagation', oneOf(['', 'private', 'rprivate'])],
      ['selinux', oneOf(['', 'z', 'Z'])],
      ...anyValue(['create_host_path', 'recursive']),
    ]),
  ],
  ['volume', new Map(anyValue(['nocopy', 'subpath', 'labels']))],
  ['tmpfs', new Map(anyValue(['size', 'mode']))],
  ['image', new Map(anyValue(['subpath']))],
])
const MOUNT_SETTINGS = new Set(['type', 'source', 'target', 'read_only', 'consistency', ...MOUNT_OPTIONS.keys()])

/**
 * What is wrong with the kind and the options of one mount of a service, in the long form Compose makes of the short one. Its
 * source is not judged here.
 * @param {any} mount @returns {SettingProblem[]}
 */
export function mountProblems(mount) {
  const at = given(mount?.target) || given(mount?.source)
  if (!MOUNT_OPTIONS.has(mount?.type)) {
    const problem = `has a mount of the type \`${given(mount?.type) || '(none)'}\` at ${at || '(nowhere)'}, which Kovo does not know to be safe`
    const fix = `Use a named volume, or a path of the app such as \`../data:/data\` (allowed: ${names(MOUNT_OPTIONS.keys())}).`
    return [{ path: '', problem, fix, tokens: [at, 'volumes'] }]
  }
  const problems = unlisted(mount, MOUNT_SETTINGS).map(key => ({
    path: key,
    problem: `sets \`${key}\` on the mount at ${at}, which Kovo does not know to be safe`,
    fix: `Remove \`${key}\` (allowed: ${names(MOUNT_SETTINGS)}).`,
    tokens: [key, 'volumes'],
  }))
  for (const [kind, allowed] of MOUNT_OPTIONS) {
    const options = mount[kind]
    if (isEmpty(options)) continue
    const refused = isPlainObject(options)
      ? Object.keys(options).filter(key => !isExtensionKey(key) && !isEmpty(options[key]) && allowed.get(key)?.(options[key]) !== true)
      : ['']
    for (const key of refused.sort()) {
      const value = key === '' || typeof options[key] === 'object' ? '' : `: ${options[key]}`
      problems.push({
        path: key === '' ? kind : `${kind}.${key}`,
        problem: `sets \`${key || kind}${value}\` on the mount at ${at}, which Kovo does not know to be safe`,
        fix: `Remove \`${key || kind}\` from the mount (its \`${kind}\` options may be: ${names(allowed.keys())}).`,
        tokens: [key || kind, 'volumes'],
      })
    }
  }
  return problems
}

/** What is wrong with one `tmpfs` entry of a service (`/run:size=64m,mode=1777`). @param {unknown} entry @returns {SettingProblem[]} */
export function tmpfsProblems(entry) {
  const text = given(entry)
  const at = text.indexOf(':')
  if (at === -1 || at === text.length - 1) return []
  return text
    .slice(at + 1)
    .split(',')
    .filter(option => !isTmpfsOption(option, SERVICE_TMPFS_VALUES))
    .map(option => ({
      path: '',
      problem: `sets the option \`${optionName(option)}\` on ${text.slice(0, at)}, which Kovo does not know to be safe as it is written`,
      fix: `Remove it (allowed: ${names([...SERVICE_TMPFS_VALUES.keys(), ...FLAGS])}).`,
      tokens: [text, 'tmpfs'],
    }))
}

const FILE_SETTINGS = new Set(['name', 'file', 'environment', 'content', 'labels'])
/** What is wrong with the keys of one top-level config or secret. @param {any} item @returns {SettingProblem[]} */
export const fileEntryProblems = item =>
  unlisted(item, FILE_SETTINGS)
    .filter(key => !(key === 'external' && item[key] === false))
    .map(key => ({
      path: key,
      problem: `sets \`${key}\`, which Kovo does not know to be safe here`,
      fix: `Remove \`${key}\` (allowed: ${names(FILE_SETTINGS)}).`,
      tokens: [key],
    }))
