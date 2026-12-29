// A container reads a file that the lab file mounts into it when its program starts, so a changed one has no effect while the
// container runs, and Compose does not see it: for `docker compose up` nothing of the service changed. So Kovo keeps what the
// mounted files of each service looked like when the lab last came up (`<kovoHome>/labs/<project>.mounts.json`), and before the
// next start it stops the services whose files are others now. `compose up` then starts them in the lab's order. The containers stay,
// and with them their data.
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, posix, relative, sep, win32 } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { filesHash, NOT_THE_APP } from './lab-app-files.mjs'
import { lastLine } from './lab-network.mjs'
import { unlessGone } from './lab-repo-copy.mjs'
import { pathWithin } from './path-containment.mjs'

/**
 * @typedef {{ services: Record<string, any>, secrets?: Record<string, any>, configs?: Record<string, any> }} LabModel normalized
 * @typedef {{ kind: 'seen', hash: string } | { kind: 'unseen' }} MountedFiles `unseen`: Kovo does not look into one of the folders
 * @typedef {Record<string, MountedFiles>} LabMounts per service that mounts something of the app folder
 * @typedef {{ kind: 'none' } | { kind: 'all' | 'changed', services: string[] }} StartAgain `all`: every service of the lab
 */

/** @param {string} home @param {string} project */
const mountsFile = (home, project) => join(home, 'labs', `${project}.mounts.json`)

/**
 * The paths in the app folder that a service mounts, `/` between folders. @param {any} service @param {LabModel} model
 * @param {string} root the app folder as the engine sees it @returns {string[]}
 */
export function mountedPaths(service, model, root) {
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  const binds = (service?.volumes ?? []).filter(volume => volume?.type === 'bind').map(volume => volume.source)
  const files = ['secrets', 'configs'].flatMap(kind => (service?.[kind] ?? []).map(used => model[kind]?.[used?.source ?? used]?.file))
  return [...binds, ...files].flatMap(path => {
    if (typeof path !== 'string' || !api.isAbsolute(path)) return []
    const rel = api.relative(api.resolve(root), api.resolve(path))
    return rel === '..' || rel.startsWith(`..${api.sep}`) || api.isAbsolute(rel) ? [] : [rel.split(api.sep).join('/')]
  })
}

/**
 * @param {string} path in the app folder @param {string} repo @param {import('./lab-app-files.mjs').AppFiles} files @returns {MountedFiles}
 */
function filesBelow(path, repo, files) {
  const at = join(repo, ...path.split('/'))
  const real = existsSync(at) ? (unlessGone(() => realpathSync(at)) ?? at) : at
  const root = realpathSync(repo)
  // A link can lead to a place whose files count where they lie.
  const inApp = pathWithin(root, real, process.platform)
  const names = [path, ...(inApp ? [relative(root, real).split(sep).join('/')] : [])]
  if (names.some(name => name.split('/').some(part => NOT_THE_APP.has(part)))) return { kind: 'unseen' }
  const rows = files.filter(([name]) => names.some(below => below === '' || name === below || name.startsWith(`${below}/`)) || name === at)
  return !inApp && existsSync(at) && rows.length === 0 ? { kind: 'unseen' } : { kind: 'seen', hash: filesHash(rows) }
}

/**
 * What each service mounts of the app folder. @param {LabModel} model @param {{ root: string, repo: string,
 *   files: import('./lab-app-files.mjs').AppFiles }} app `root`: the folder as the engine sees it; `files`: read before the engine got them
 * @returns {LabMounts}
 */
export function labMounts(model, { root, repo, files }) {
  /** @type {LabMounts} */
  const mounts = {}
  for (const [name, service] of Object.entries(model.services)) {
    const each = [...new Set(mountedPaths(service, model, root))].sort().map(path => filesBelow(path, repo, files))
    if (each.length === 0) continue
    const hashes = each.flatMap(seen => (seen.kind === 'seen' ? [seen.hash] : []))
    mounts[name] = hashes.length < each.length ? { kind: 'unseen' } : { kind: 'seen', hash: hashes.join(' ') }
  }
  return mounts
}

/** The lab is up, with these files. @param {string} home @param {string} project @param {LabMounts} mounts */
export const recordLabMounts = (home, project, mounts) =>
  writeFileDurable(mountsFile(home, project), `${JSON.stringify(mounts)}\n`, 0o600)

/** `names` and every service that uses the network, processes or memory of one of them, which end with it. @param {LabModel} model @param {string[]} names */
function withJoined(model, names) {
  const all = new Set(names)
  // A set visits what is added to it meanwhile.
  for (const name of all)
    for (const [other, service] of Object.entries(model.services))
      if ([service?.network_mode, service?.pid, service?.ipc].includes(`service:${name}`)) all.add(other)
  return [...all].sort()
}

/**
 * Which services have to start again. Without a record of the last start Kovo cannot tell which files changed since: then all that
 * mount something. @param {string} home @param {string} project @param {LabModel} model @param {LabMounts} mounts
 * @param {boolean} everything the user asked for a new start of the whole lab @returns {StartAgain}
 */
export function startAgain(home, project, model, mounts, everything) {
  if (everything) return { kind: 'all', services: Object.keys(model.services).sort() }
  const file = mountsFile(home, project)
  /** @type {LabMounts} */
  const before = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}
  const same = name => mounts[name].kind === 'seen' && JSON.stringify(before[name]) === JSON.stringify(mounts[name])
  const services = withJoined(model, Object.keys(mounts).filter(name => !same(name)))
  return services.length === 0 ? { kind: 'none' } : { kind: 'changed', services }
}

/**
 * Stop what has to start again, each service before those it depends on. A lab without containers has nothing to stop.
 * @param {import('./lab-egress.mjs').LabCompose} lab @param {string} override @param {StartAgain} again
 * @param {import('./lab-boot-diagnostics.mjs').ContainerStops} containers @param {(label: string) => void} say
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function stopForNewStart(lab, override, again, containers, say) {
  if (again.kind === 'none') return { kind: 'stopped' }
  const there = again.services.filter(name => containers.kind === 'unknown' || containers.rows.some(row => row.service === name))
  if (there.length === 0) return { kind: 'stopped' }
  const what = again.kind === 'all' ? 'the lab' : there.join(', ')
  say(`waiting for ${what} to stop, to start again${again.kind === 'all' ? '' : ' with the changed files'}`)
  const stopped = await lab(['-f', '-', 'stop', ...there], { input: Buffer.from(override) })
  return stopped.code === 0 ? { kind: 'stopped' } : { kind: 'failed', reason: `Kovo could not stop ${what}: ${lastLine(stopped)}` }
}

/** What Compose says while it replaces or stops a container. */
const CONTAINER_STOP = /^\s*Container (.+?)\s+(Recreate|Recreated|Stopping|Stopped)\s*$/

/**
 * Compose that says which old containers it waits for: a program that ignores the stop signal holds it up until Docker ends it.
 * @param {import('./lab-egress.mjs').LabCompose} lab @param {string} project
 * @param {(waitsFor: string | null) => void} tell null: for none any more @returns {import('./lab-egress.mjs').LabCompose}
 */
export function tellingStops(lab, project, tell) {
  /** @type {Set<string>} */
  const stopping = new Set()
  const onLine = (/** @type {string} */ line) => {
    const [, container, event] = CONTAINER_STOP.exec(line) ?? []
    if (container === undefined) return
    const service = container.startsWith(`${project}-`) ? container.slice(project.length + 1).replace(/-\d+$/, '') : 'a service'
    if (event === 'Recreate' || event === 'Stopping') stopping.add(service)
    else if (!stopping.delete(service)) return
    tell(stopping.size === 0 ? null : `the old container of ${[...stopping].sort().join(', ')}`)
  }
  return (args, options) => lab(args, { ...options, onLine })
}
