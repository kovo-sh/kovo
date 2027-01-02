// What a start mounts is what Kovo checked. Kovo judges the paths in the lab file, and Docker follows them later, each time a
// container starts. Both have to mean the same place in the app:
//
//   model    after the check Compose gets the checked model, not the lab file again (`holdLabModel`). It describes the same
//            containers, so Compose makes none anew for it. An older one (2.26.1) does so once where a service has an `env_file` or
//            `profiles`, which it counts as settings of the container
//   mounts   a path below a folder that the lab itself writes to is mounted as a path below a volume. The volume is the app's folder
//            (`o: bind`), and Docker keeps the path inside it at every start and restart: it follows links that stay in the volume and
//            does not start the container otherwise (https://github.com/moby/moby/pull/45687, since Docker 26.0, the oldest one Kovo
//            accepts; `kovo-ext` of every lab is mounted that way too). Kovo first tries it in a container of its own, so an engine
//            that does not know the setting starts nothing
//   which    a path strictly below a folder that some service, or a container of the last start, may write to. A lab without such a
//            folder stays as it is. Where the engine has a copy of the app (the `kovo` WSL distro, the Kovo VM) it is every path:
//            the check on this computer sees the app, not the copy
//   once     the containers of a start say what Kovo did with each mount: whatever is below the volume stays there, and a start
//            chooses what the next look at its containers expects. So nothing is mounted anew while the lab file stays the same.
//            A seed that runs once and has finished says nothing here: no start makes its container anew
//
// `kovo lab down` removes the volume like the lab's others. That removes no file of the app.
import { mkdirSync, rmSync } from 'node:fs'
import { join, posix, relative, resolve, sep, win32 } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { currentOverride, readOverride } from './lab-egress.mjs'
import { mountArg } from './lab-file-reads.mjs'
import { heldFolder } from './lab-held-files.mjs'
import { APP_FOLDER_VOLUME } from './lab-mount-policy.mjs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { completedOneShot, onceSeeds } from './lab-oneshot.mjs'
import { getGateImage } from './lab-own-images.mjs'
import { labCompose } from './lab-repo-config.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { canonicalPath, containment, stepsWithin } from './path-containment.mjs'
import { writePrivateFile } from './private-file.mjs'
import { runtimeCommandContext } from './runtime/index.mjs'
import { takeGiven } from './runtime/windows-files.mjs'
import { wslFailure } from './runtime/windows-host.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ lab: import('./lab-egress.mjs').LabCompose, hold: (model: any) => void }} HeldLab `lab`: Compose on the held model;
 *   `hold`: hold this one from now on
 * @typedef {{ root: string, hostRoot: string, platform: string, copied: boolean | null }} AppPlace `root`: the app's folder as the
 *   engine sees it; `hostRoot`: on this computer; `copied`: whether `root` is a copy of `hostRoot`, null for a lab of an older Kovo,
 *   which did not write that down
 * @typedef {{ service: string, target: string, shown: string, path: string, readOnly: boolean, make: boolean, nocopy: boolean,
 *   steps: string[], origin: 'volumes' | 'secrets' | 'configs' }} AppMount one path of the app in one service. `shown`: as the lab file has
 *   it, `path`: with its links followed, `steps`: every folder and link on the way, all relative to the app's folder ('' is all of it);
 *   `make`: Docker would make a missing folder
 * @typedef {{ kind: 'mounted', override: string, remade: boolean, services: string[] } | { kind: 'refused', reason: string }
 *   | { kind: 'not_ready', fixBy: 'network' | 'this_computer', reason: string }} AppMounts `not_ready`: the image Kovo's helper needs
 *   is missing; `remade`: containers of the last start mount these paths in another way, so Compose replaces them;
 *   `services`: those with a mount below the volume, which Docker does not start when it leads out of the app
 */

const list = v => (Array.isArray(v) ? v : [])
/** Compose writes each `$` of a path twice. */
const plain = (/** @type {string} */ path) => path.replaceAll('$$', '$')
const doubled = (/** @type {string} */ path) => path.replaceAll('$', '$$$$')
const apiOf = (/** @type {string} */ root) => (/^[A-Za-z]:[\\/]/.test(root) ? win32 : posix)

/**
 * The held files have the values of the app's env files, so they go when the start is over, also from Kovo's WSL distro where Compose
 * got them. What a killed start left goes with `dropEndedStarts`.
 * @param {object} ctx whose engine started the lab @param {string} home @param {string} project
 */
export async function dropLabModel(ctx, home, project) {
  const folder = heldFolder(home, project)
  rmSync(folder, { recursive: true, force: true })
  const host = runtimeCommandContext(ctx)
  const left = await takeGiven(host, folder)
  if (left !== null) host.log(`windows: the checked lab file is left in the distro: ${wslFailure(left)}`)
}

/**
 * Compose on the model Kovo checked, from here on whatever becomes of the lab file and its env files.
 * @param {LabEngine} engine @param {string} home @param {import('./lab-repo-config.mjs').BoundLab} bound
 * @param {{ folder: string, model: any, envTexts: Buffer[] }} read `folder`: the lab file's, as the engine sees it; `envTexts`: what the
 *   env files said, for the variables in Kovo's own override
 * @returns {HeldLab}
 */
export function holdLabModel(engine, home, bound, { folder, model, envTexts }) {
  const own = heldFolder(home, bound.project)
  mkdirSync(own, { recursive: true, mode: 0o700 })
  const at = (/** @type {string} */ what) => join(own, what)
  const hold = (/** @type {any} */ next) => writePrivateFile(at('model'), JSON.stringify(withoutProfiles(next)))
  hold(model)
  const envArgs = envTexts.flatMap((text, i) => {
    writePrivateFile(at(`env-${i}`), text.toString('utf8'))
    return ['--env-file', at(`env-${i}`)]
  })
  const args = ['-p', bound.project, '--project-directory', folder, '-f', at('model'), ...envArgs]
  // Without an env file Compose looks for one in the lab file's folder.
  return { hold, lab: labCompose(engine, bound, { args, env: { ...bound.env, COMPOSE_DISABLE_ENV_FILE: '1' }, held: true }) }
}

/** The model has only the services whose profile is on, and what turned it on is not read again. @param {any} model */
function withoutProfiles(model) {
  const services = Object.entries(model.services ?? {}).map(([name, { profiles: _profiles, ...service }]) => {
    const { placement, ...deploy } = service.deploy ?? {}
    // Compose prints an empty one and then warns about it.
    const isEmpty = placement !== undefined && Object.keys(placement ?? {}).length === 0
    return [name, isEmpty ? { ...service, deploy } : service]
  })
  return { ...model, services: Object.fromEntries(services) }
}

/**
 * Whether the engine reads a copy of the app, not the folder on this computer. The path does not tell: a VM has its copy at the same one.
 * @param {string} home @param {AppPlace} place
 */
const readsCopy = (home, { root, hostRoot, platform, copied }) =>
  copied ?? (apiOf(root).resolve(root) !== resolve(hostRoot) || (platform === 'linux' && selectedLinuxEngine(home) === 'vm'))

/** @param {string} root @param {string} path @returns {string | null} relative to `root` with `/`; null when it is not below it */
function below(root, path) {
  const api = apiOf(root)
  if (!api.isAbsolute(path)) return null
  const rel = api.relative(api.resolve(root), api.resolve(path))
  return rel === '..' || rel.startsWith(`..${api.sep}`) || api.isAbsolute(rel) ? null : rel.split(api.sep).join('/')
}

/**
 * Where a path of the app leads on this computer, relative to its folder, and the steps on the way; null when out of it.
 * @param {string} hostRoot @param {string} rel @returns {{ path: string, steps: string[] } | null}
 */
function followed(hostRoot, rel) {
  const given = join(hostRoot, ...rel.split('/'))
  const [root, at] = [canonicalPath(hostRoot), containment(hostRoot, given, process.platform)]
  if (root.kind !== 'resolved' || at.kind !== 'inside') return null
  const inRoot = (/** @type {string} */ path) => relative(root.path, path).split(sep).join('/')
  return { path: inRoot(at.real), steps: stepsWithin(hostRoot, given, process.platform).map(inRoot) }
}

/** @param {string} path that is there */
const canonicalOf = path => {
  const at = canonicalPath(path)
  return at.kind === 'resolved' ? at.path : path
}

/** The folder a volume binds, as the engine sees it; null for any other volume. @param {any} volume of the model */
function boundFolder(volume) {
  const { o, device } = volume?.driver_opts ?? {}
  const flags = String(o ?? '').split(',')
  return typeof device === 'string' && flags.some(flag => flag === 'bind' || flag === 'rbind')
    ? { device, readOnly: flags.includes('ro') }
    : null
}

/** Where a service has what one entry of its `volumes`, `secrets` or `configs` mounts. @param {AppMount['origin']} origin @param {any} entry */
function targetOf(origin, entry) {
  if (origin === 'volumes') return entry.target
  const { source = entry, target = source } = typeof entry === 'string' ? {} : entry
  return posix.resolve(origin === 'secrets' ? '/run/secrets' : '/', target)
}

/**
 * Every path of the app that a service mounts, also in the services that Kovo adds. An entry of the override replaces the one the
 * lab file has at the same place.
 * @param {any} model the lab file's @param {any} added the override @param {AppPlace} place
 * @returns {{ kind: 'read', mounts: AppMount[] } | { kind: 'left', source: string }} `left`: a path that is no longer in the app
 */
function appMounts(model, added, { root, hostRoot }) {
  /** @type {AppMount[]} */
  const mounts = []
  for (const service of new Set([...Object.keys(model.services ?? {}), ...Object.keys(added.services ?? {})])) {
    const own = model.services?.[service] ?? {}
    const byTarget = new Map([...list(own.volumes), ...list(added.services?.[service]?.volumes)].map(mount => [mount.target, mount]))
    const files = /** @type {const} */ (['secrets', 'configs']).flatMap(origin =>
      list(own[origin]).map(used => {
        const file = model[origin]?.[used?.source ?? used]?.file
        return { origin, source: file, target: targetOf(origin, used), readOnly: true, make: false, nocopy: true }
      }))
    const paths = [...byTarget.values()].map(({ type, source, target, read_only: readOnly = false, bind, volume }) => {
      const at = { origin: /** @type {const} */ ('volumes'), target, readOnly }
      if (type === 'bind') return { ...at, source, make: bind?.create_host_path !== false, nocopy: true }
      const folder = type === 'volume' ? boundFolder(model.volumes?.[source]) : null
      if (folder === null) return { ...at, source: undefined, make: false, nocopy: true }
      const inside = typeof volume?.subpath === 'string' ? apiOf(root).join(folder.device, volume.subpath) : folder.device
      // As in any volume, Docker fills an empty one with what the image has there.
      return { ...at, source: inside, readOnly: readOnly || folder.readOnly, make: false, nocopy: volume?.nocopy === true }
    })
    for (const { source: given, ...mount } of [...paths, ...files]) {
      if (typeof given !== 'string') continue
      const source = plain(given)
      const shown = below(root, source)
      const at = shown === null ? null : followed(hostRoot, shown)
      if (shown === null || at === null) return { kind: 'left', source }
      mounts.push({ service, shown, ...at, ...mount, target: posix.resolve('/', plain(mount.target)) })
    }
  }
  return { kind: 'read', mounts }
}

const CONTAINER =
  `[{{json (index .Config.Labels "${SERVICE_LABEL}")}},{{json .Mounts}},{{json .Config.Labels}},{{json .State.Status}},{{json .State.ExitCode}}]`

/**
 * What the containers of the last start mount. @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'read', containers: { service: string, mounts: any[], isOver: boolean }[] } | { kind: 'failed', reason: string }>}
 *   `isOver`: a seed that runs once and has finished, so no start mounts anything for this container again
 */
async function lastMounts(engine, project) {
  const failed = (/** @type {string} */ why) => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not read what the lab mounts now: ${redactText(why)}.` })
  const listed = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (listed.code !== 0) return failed(lastLine(listed))
  const ids = listed.stdout.split(/\s+/).filter(Boolean)
  if (ids.length === 0) return { kind: 'read', containers: [] }
  const read = await engine.docker(['inspect', '--type', 'container', '--format', CONTAINER, ...ids])
  if (read.code !== 0) return failed(lastLine(read))
  const rows = read.stdout.split('\n').filter(line => line.trim() !== '').map(line => JSON.parse(line))
  const containers = rows.map(([service, mounts, labels, state, exitCode]) => {
    const isOver = completedOneShot({ service, state, exitCode }, onceSeeds({ services: { [service]: { labels } } }))
    return { service, mounts: list(mounts), isOver }
  })
  return { kind: 'read', containers }
}

/**
 * The folders of the app that a container of the last start may write to. One that Kovo cannot place counts as the whole app.
 * @param {{ mounts: any[] }[]} containers @param {any} model @param {string} volumeName @param {AppPlace} place @returns {string[]}
 */
function writtenBefore(containers, model, volumeName, { root, hostRoot }) {
  const volumes = new Map(Object.values(model.volumes ?? {}).map(volume => [volume?.name, boundFolder(volume)]))
  const writable = containers.flatMap(({ mounts }) => mounts).filter(mount => mount.RW !== false)
  return writable.flatMap(({ Type, Name, Source }) => {
    if (Type === 'bind') {
      const rel = below(root, String(Source))
      return [rel === null ? '' : (followed(hostRoot, rel)?.path ?? rel)]
    }
    if (Type !== 'volume') return []
    if (Name === volumeName) return ['']
    const folder = volumes.get(Name)
    return folder ? [below(root, folder.device) ?? ''] : []
  })
}

/**
 * The mounts whose path a writer can replace: with a step strictly below a folder it writes to. The folder itself it cannot replace.
 * @template {{ steps: string[] }} M @param {M[]} mounts @param {string[]} written @param {string} platform @returns {M[]}
 */
function replaceable(mounts, written, platform) {
  const fold = (/** @type {string} */ path) => (['win32', 'darwin'].includes(platform) ? path.toLowerCase() : path)
  const isBelow = (/** @type {string} */ step) => written.some(folder => folder === '' || fold(step).startsWith(`${fold(folder)}/`))
  return mounts.filter(({ steps }) => steps.some(isBelow))
}

/**
 * The mounts that go below the volume: what a writer can replace, and what is there since the last start. A writable one leads, each
 * time its container starts, to wherever in the app the writer above it says, so then every folder of the app may be written to:
 * {@link writtenBefore} reads the containers of this start the same way.
 * @param {AppMount[]} mounts @param {string[]} written @param {(mount: AppMount) => boolean} isThere @param {string} platform
 * @returns {AppMount[]}
 */
function belowVolume(mounts, written, isThere, platform) {
  const choose = (/** @type {string[]} */ folders) => {
    const some = new Set(replaceable(mounts, folders, platform))
    return mounts.filter(mount => some.has(mount) || isThere(mount))
  }
  const first = choose(written)
  return first.some(mount => !mount.readOnly) ? choose(['']) : first
}

/** @param {any} entry of the service's `mount.origin` @param {AppMount} mount */
const isAt = (entry, mount) => posix.resolve('/', plain(targetOf(mount.origin, entry))) === mount.target

/** The volume entry for one mount. @param {AppMount} mount */
const volumeMount = ({ target, path, readOnly, nocopy }) => ({
  type: 'volume', source: APP_FOLDER_VOLUME, target: doubled(target),
  ...(readOnly ? { read_only: true } : {}),
  volume: { ...(nocopy ? { nocopy } : {}), ...(path === '' ? {} : { subpath: doubled(path) }) },
})

/** Where Docker Desktop's own Linux has the folders of this computer, after the path itself. @param {string} root @param {string} platform */
function engineFolders(root, platform) {
  const drive = /^([A-Za-z]):[\\/](.*)$/.exec(root)
  if (drive) return [`/run/desktop/mnt/host/${drive[1].toLowerCase()}/${drive[2].replaceAll('\\', '/')}`]
  return platform === 'darwin' ? [root, `/host_mnt${root}`] : [root]
}

const [APP, LAB] = ['/kovo/app', '/kovo/lab']
/** The lab file is there, below the volume too; and Docker makes no folder below a volume, as it does for a path. */
const TRY_SCRIPT = [
  "const fs = process.getBuiltinModule('node:fs')",
  'const { file, make } = JSON.parse(process.argv[1])',
  'const end = why => { console.error(why); process.exit(1) }',
  `if (!fs.existsSync('${LAB}/' + file)) end('the lab file is not in the volume')`,
  'for (const path of make) {',
  `  const at = '${APP}/' + path`,
  '  if (fs.existsSync(at)) continue',
  "  if (fs.lstatSync(at, { throwIfNoEntry: false })) end(path + ' is a link that leads out of the app')",
  '  try { fs.mkdirSync(at, { recursive: true }) } catch (error) { end(String(error)) }',
  '}',
].join('\n')

/** @param {import('./lab-network.mjs').RunResult} read @returns {Record<string, string>} none when the engine does not say */
function optionsOf(read) {
  try {
    return (read.code === 0 ? JSON.parse(read.stdout) : null) ?? {}
  } catch {
    return {}
  }
}

/**
 * Make the volume of the app's folder, and see in a container that this engine mounts a path below it.
 * @param {LabEngine} engine @param {{ project: string, name: string, place: AppPlace, composeFile: string, make: string[] }} what
 * @returns {Promise<{ kind: 'ready' } | { kind: 'failed', reason: string }>}
 */
async function makeAppVolume(engine, { project, name, place, composeFile, make }) {
  const labFolder = followed(place.hostRoot, posix.dirname(composeFile))?.path ?? ''
  if (labFolder === '') return { kind: 'failed', reason: `the folder of ${composeFile} is not in the app` }
  let said = ''
  for (const folder of engineFolders(place.root, place.platform)) {
    const labels = [`${PROJECT_LABEL}=${project}`, `com.docker.compose.volume=${APP_FOLDER_VOLUME}`].flatMap(label => ['--label', label])
    const options = ['type=none', 'o=bind', `device=${folder}`]
    const made = await engine.docker(['volume', 'create', ...labels, ...options.flatMap(option => ['--opt', option]), name])
    if (made.code !== 0) return { kind: 'failed', reason: lastLine(made) }
    // `volume create` leaves a volume that is there as it is.
    const read = await engine.docker(['volume', 'inspect', '--format', '{{json .Options}}', name])
    const has = optionsOf(read)
    if (options.every(option => has[option.split('=')[0]] === option.slice(option.indexOf('=') + 1))) {
      const tried = await engine.docker([
        'run', '--rm', '--network', 'none', '--user', '0:0', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'DAC_OVERRIDE',
        '--security-opt', 'no-new-privileges', '--security-opt', 'label=disable',
        '--mount', mountArg('type=volume', `source=${name}`, `target=${APP}`, 'volume-nocopy'),
        '--mount', mountArg('type=volume', `source=${name}`, `target=${LAB}`, `volume-subpath=${labFolder}`, 'volume-nocopy', 'readonly'),
        '--entrypoint', 'node', GATE_IMAGE, '-e', TRY_SCRIPT, JSON.stringify({ file: posix.basename(composeFile), make }),
      ])
      if (tried.code === 0) return { kind: 'ready' }
      said = lastLine(tried)
    } else said = read.code === 0 ? `the volume ${name} is not the app's folder` : lastLine(read)
    // Fails while a container of the last start mounts it.
    await engine.docker(['volume', 'rm', name])
  }
  return { kind: 'failed', reason: said }
}

/**
 * Mount what a service of the lab could replace as a path below the volume of the app's folder: in the held model, and in the override
 * for what Kovo adds.
 * @param {LabEngine} engine @param {HeldLab} held
 * @param {{ home: string, project: string, model: any, override: string, composeFile: string, place: AppPlace,
 *   onDownload: import('./lab-own-images.mjs').OnDownload }} what `composeFile`: relative to the app's folder
 * @returns {Promise<AppMounts>}
 */
export async function mountAppPaths(engine, held, { home, project, model, override, composeFile, place, onDownload }) {
  const refused = (/** @type {string} */ reason) => ({ kind: /** @type {const} */ ('refused'), reason })
  const read = appMounts(model, readOverride(override), place)
  if (read.kind === 'left')
    return refused(`${read.source} changed while Kovo prepared the lab and now leads out of the app. Run \`kovo lab boot --json\` again.`)
  if (read.mounts.length === 0) return { kind: 'mounted', override, remade: false, services: [] }
  const last = await lastMounts(engine, project)
  if (last.kind === 'failed') return refused(`${last.reason} Run \`kovo lab boot --json\` again.`)
  const name = `${project}_${APP_FOLDER_VOLUME}`
  const written = [
    ...read.mounts.filter(mount => !mount.readOnly).map(mount => mount.path),
    ...writtenBefore(last.containers, model, name, place),
  ]
  const isThere = (/** @type {AppMount} */ { service, target }) => last.containers.some(container =>
    container.service === service && container.mounts.some(mount => mount.Name === name && mount.Destination === target))
  const moved = readsCopy(home, place) ? read.mounts : belowVolume(read.mounts, written, isThere, place.platform)
  const isMoved = (/** @type {string} */ service, /** @type {string} */ target) => moved.some(m => m.service === service && m.target === target)
  const isNow = new Set(read.mounts.map(mount => mount.service))
  const remade = last.containers.some(({ service, mounts, isOver }) =>
    !isOver && isNow.has(service) && mounts.some(mount => (mount.Name === name) !== isMoved(service, String(mount.Destination))))
  const services = [...new Set(moved.map(mount => mount.service))]
  if (moved.length === 0) return { kind: 'mounted', override, remade, services }

  const image = await getGateImage(engine, onDownload)
  if (image.kind === 'failed') return { kind: 'not_ready', fixBy: image.fixBy, reason: image.reason }
  const make = [...new Set(moved.filter(mount => mount.make).map(mount => mount.path))].sort()
  const volume = await makeAppVolume(engine, { project, name, place, composeFile, make })
  if (volume.kind === 'failed') {
    const [first] = moved
    return refused(
      `Service ${first?.service} mounts ${first?.shown || 'the app'}, and Kovo cannot make this Docker keep that inside the app: ` +
        `${redactText(volume.reason)}. Run \`kovo lab down --json\` (it deletes the lab's data) and boot again. If it fails the same ` +
        'way, mount the folder around it read-only (`:ro`) in the lab file.',
    )
  }
  held.hold(withVolume(model, moved, name))
  const added = moved.filter(({ service }) => !Object.hasOwn(model.services ?? {}, service))
  if (added.length === 0) return { kind: 'mounted', override, remade, services }
  const next = currentOverride(override, services => {
    for (const mount of added) {
      const own = services[mount.service]
      own.volumes = own.volumes.map((/** @type {any} */ entry) => (isAt(entry, mount) ? volumeMount(mount) : entry))
    }
  })
  return { kind: 'mounted', override: next, remade, services }
}

/**
 * Whether Docker refused a container that mounts a path below the volume, as it does when the path leads out of the app.
 * @param {import('./lab-egress.mjs').LabComposeResult} up @param {string[]} services {@link AppMounts}
 */
export const refusedMount = ({ refused }, services) => refused.kind === 'refused' && refused.services.some(name => services.includes(name))

/**
 * Whether a lab that runs still mounts a path that one of its services can replace, as an older Kovo started it. When the engine does not
 * say, the lab stays as it is.
 * @param {LabEngine} engine @param {{ home: string, project: string, services: string[], place: AppPlace }} lab `services`: the lab's now
 * @returns {Promise<boolean>}
 */
export async function mountsAsBefore(engine, { home, project, services, place }) {
  const last = await lastMounts(engine, project)
  if (last.kind === 'failed') return false
  const written = writtenBefore(last.containers, {}, `${project}_${APP_FOLDER_VOLUME}`, place)
  const again = last.containers.filter(({ service, isOver }) => !isOver && services.includes(service))
  const bound = again.flatMap(({ mounts }) => mounts).flatMap(mount => {
    const rel = mount.Type === 'bind' ? below(place.root, String(mount.Source)) : null
    return rel === null ? [] : [rel]
  })
  if (readsCopy(home, place)) return bound.length > 0
  const steps = (/** @type {string} */ rel) => stepsWithin(place.hostRoot, join(place.hostRoot, ...rel.split('/')), process.platform)
  const mounts = bound.map(rel => ({ steps: steps(rel).map(step => relative(canonicalOf(place.hostRoot), step).split(sep).join('/')) }))
  return replaceable(mounts, written, place.platform).length > 0
}

/** The model with these mounts as paths below the volume. @param {any} model @param {AppMount[]} moved @param {string} name */
function withVolume(model, moved, name) {
  const next = structuredClone(model)
  for (const mount of moved) {
    const own = next.services?.[mount.service]
    if (own === undefined) continue
    own[mount.origin] = list(own[mount.origin]).filter((/** @type {any} */ entry) => !isAt(entry, mount))
    own.volumes = [...list(own.volumes), volumeMount(mount)]
  }
  next.volumes = { ...next.volumes, [APP_FOLDER_VOLUME]: { external: true, name } }
  return next
}
