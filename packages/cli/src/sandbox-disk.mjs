// How much of a Kovo install is already on this computer, for the disk check of `kovo setup` (`preflight.mjs`): a plain
// uninstall keeps the sandbox with its images and data, and a Docker the user already had may still have Kovo's images. It only
// looks: it starts no sandbox.
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { lastDocker } from './runtime/index.mjs'
import { engineEnv } from './runtime/linux-engine.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { vmPaths } from './runtime/linux-vm.mjs'
import { macDockerSockets, macPaths } from './runtime/macos.mjs'
import { distroDisk } from './runtime/windows-host.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { pulledImages } from './stack-files.mjs'
import { assertNever } from './util.mjs'

const GIB = 1024 ** 3
/**
 * What each image takes in Docker: its unpacked layers, and the download that Docker's containerd store keeps next to them. Read
 * from ghcr.io on 2026-12-28 (tag `edge`, amd64 and arm64 alike): the server is 1.47 + 0.49 GiB, the worker 2.84 + 0.50 GiB.
 */
export const SERVER_IMAGE_BYTES = 2 * GIB
export const WORKER_IMAGE_BYTES = 3.4 * GIB
/** The unpacked server image, the smaller of the two: a sandbox that takes less than this has neither. */
const SMALLEST_IMAGE_BYTES = 1.47 * GIB

const DOCKER_TIMEOUT_MS = 10_000
/** `du` reads every file of the images; on a slow disk that takes a while. */
const DU_TIMEOUT_MS = 60_000

/**
 * @typedef {{ kind: 'new', bytes: number, folder: string | null }
 *   | { kind: 'kept', bytes: number, missingImageBytes: number, folder: string }
 *   | { kind: 'unknown', reason: string, folder: string | null }} SandboxOnDisk
 *   `new`: Kovo's images are not here; `bytes` is what an unfinished install left. `kept`: Kovo ran here; `bytes` is what is
 *   there, and `missingImageBytes` what the images take that this version of Kovo still has to download (all of them for an
 *   update). `folder`: where the sandbox grows, null for the home folder
 * @typedef {{ ref: string, bytes: number }} WantedImage
 * @typedef {{ kind: 'absent' } | { kind: 'measured', bytes: number, whole: boolean } | { kind: 'unreadable', reason: string }} Measured
 *   `whole`: false when some folders in it are closed to this user, so it takes at least `bytes`
 */

/** The repository of an image reference, without its tag and digest. @param {string} ref */
const repositoryOf = ref => ref.split('@')[0].replace(/:[^:/]*$/, '')

/**
 * What the sandbox that setup will use has on disk.
 * @param {ReturnType<typeof import('./util.mjs').createContext>} ctx @param {string} home the Kovo home
 * @returns {Promise<SandboxOnDisk>}
 */
export async function sandboxOnDisk(ctx, home) {
  try {
    const { kovoImage, workerImage } = resolveStackConfig(ctx, home, {}, { forUp: true })
    const wanted = [{ ref: kovoImage, bytes: SERVER_IMAGE_BYTES }, { ref: workerImage, bytes: WORKER_IMAGE_BYTES }]
    // Setup prefers a Docker that answers to Kovo's own sandbox, except where Kovo ran in that, and on Linux once the VM is chosen.
    const vm = ctx.platform === 'linux' && selectedLinuxEngine(home) === 'vm'
    const last = lastDocker(ctx, home)
    const users = vm || last.kind === 'own' ? null : await answeringDocker(ctx, last, wanted)
    return users ?? (await ownSandbox(ctx, home, ownData(ctx, vm), wanted))
  } catch (error) {
    return { kind: 'unknown', reason: String(error?.message ?? error), folder: null }
  }
}

/** The disk file or the data folder of Kovo's own sandbox. @param {object} ctx @param {boolean} vm @returns {string} */
function ownData(ctx, vm) {
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux':
      return vm ? vmPaths(ctx.homedir).disk : linuxPaths(ctx.homedir).dataRoot
    case 'darwin': {
      // Docker's data is on a disk of its own; without one it is in the VM's folder.
      const { dataDisk, colimaLogDir } = macPaths(/** @type {any} */ ({ homedir }))
      return isThere(dataDisk) ? dataDisk : colimaLogDir
    }
    case 'win32':
      return distroDisk({ homedir })
    default:
      throw new Error(`Kovo has no sandbox for ${ctx.platform}`)
  }
}

/** Is something at `path`, also a link that leads nowhere? @param {string} path */
function isThere(path) {
  try {
    lstatSync(path)
    return true
  } catch (error) {
    if (error?.code === 'ENOENT') return false
    throw error
  }
}

/** The disk space `path` takes; a VM disk is a sparse file, so not its length. @returns {Promise<Measured>} */
async function measure(ctx, path) {
  if (!isThere(path)) return { kind: 'absent' }
  let real
  try {
    // The folder may be a link to another drive, and `du` measures a link as a link: nothing.
    real = realpathSync(path)
    const st = statSync(real)
    if (!st.isDirectory()) return { kind: 'measured', bytes: st.blocks * 512, whole: true }
    readdirSync(real)
  } catch (error) {
    return { kind: 'unreadable', reason: `could not read ${path} (${error?.code ?? error})` }
  }
  // Containers' own users close some folders in rootless Docker's data: du then exits with 1, and prints the size of the rest.
  const du = await ctx.runner('du', ['-skx', real], { env: ctx.env, timeoutMs: DU_TIMEOUT_MS })
  const kib = /^(\d+)\s/.exec(du.stdout)?.[1]
  if (kib === undefined) return { kind: 'unreadable', reason: `could not measure ${path}` }
  return { kind: 'measured', bytes: Number(kib) * 1024, whole: du.code === 0 }
}

/**
 * The disk of Kovo's own machine on a Mac or on Windows, which stays when Kovo leaves that machine; null when there is none.
 * @param {object} ctx @returns {Promise<{ path: string, bytes: number | null } | null>} `bytes`: null when it could not be measured
 */
export async function machineDisk(ctx) {
  const path = ownData(ctx, false)
  const data = await measure(ctx, path)
  return data.kind === 'absent' ? null : { path, bytes: data.kind === 'measured' ? data.bytes : null }
}

/**
 * Kovo's own sandbox. It is stopped, so the list of images Kovo pulled says which ones it has.
 * @param {object} ctx @param {string} home @param {string} path @param {WantedImage[]} wanted @returns {Promise<SandboxOnDisk>}
 */
async function ownSandbox(ctx, home, path, wanted) {
  const data = await measure(ctx, path)
  switch (data.kind) {
    case 'absent':
      return { kind: 'new', bytes: 0, folder: null }
    case 'unreadable':
      return { kind: 'unknown', reason: data.reason, folder: null }
    case 'measured': {
      const { bytes, whole } = data
      if (bytes < SMALLEST_IMAGE_BYTES) {
        return whole ? { kind: 'new', bytes, folder: path } : { kind: 'unknown', reason: `could not read all of ${path}`, folder: path }
      }
      const pulled = pulledImages(home)
      const repositories = pulled.map(repositoryOf)
      if (!wanted.some(({ ref }) => repositories.includes(repositoryOf(ref)))) {
        return { kind: 'unknown', reason: `could not tell which of its images are in ${path}`, folder: path }
      }
      const missing = wanted.filter(({ ref }) => !pulled.includes(ref))
      return { kind: 'kept', bytes, missingImageBytes: total(missing), folder: path }
    }
    default:
      return assertNever(data, 'sandbox measurement')
  }
}

const total = images => images.reduce((sum, { bytes }) => sum + bytes, 0)

/** Where a Docker that setup reuses may answer besides the default of its client. @param {object} ctx @returns {string[]} */
function dockerSockets(ctx) {
  switch (ctx.platform) {
    case 'linux':
      return ['/var/run/docker.sock', ...(ctx.env.XDG_RUNTIME_DIR ? [join(ctx.env.XDG_RUNTIME_DIR, 'docker.sock')] : [])]
    case 'darwin':
      return macDockerSockets({ homedir: () => ctx.homedir, env: ctx.env }).map(({ socket }) => socket)
    default:
      return []
  }
}

/**
 * The Docker that answers now, which setup reuses; null when none does. Podman's `docker` has no DockerRootDir, so it never counts.
 * Once Kovo ran in one, and its address is on record, only that one is asked.
 * @param {object} ctx @param {Exclude<import('./runtime/last-docker.mjs').LastDocker, { kind: 'own' }>} last
 * @param {WantedImage[]} wanted @returns {Promise<SandboxOnDisk | null>}
 */
async function answeringDocker(ctx, last, wanted) {
  const everywhere = () => [null, ...dockerSockets(ctx).map(socket => `unix://${socket}`)]
  for (const endpoint of last.kind === 'users' && last.host !== null ? [last.host] : everywhere()) {
    const docker = args => ctx.runner('docker', args, { env: engineEnv(ctx, endpoint), timeoutMs: DOCKER_TIMEOUT_MS })
    const info = await docker(['info', '--format', '{{.DockerRootDir}}'])
    const root = info.code === 0 ? info.stdout.trim() : ''
    if (!root.startsWith('/')) continue
    // Elsewhere the engine is in a VM, whose disk is in the home folder.
    const folder = ctx.platform === 'linux' ? root : null
    const here = []
    let older = false
    for (const image of wanted) {
      if ((await docker(['image', 'inspect', '--format', '{{.Id}}', image.ref])).code === 0) here.push(image)
      else {
        const others = await docker(['image', 'ls', '--quiet', repositoryOf(image.ref)])
        if (others.code !== 0) return { kind: 'unknown', reason: 'could not list the images in your Docker', folder }
        older ||= others.stdout.trim() !== ''
      }
    }
    if (here.length === 0 && !older) return { kind: 'new', bytes: 0, folder }
    const missing = wanted.filter(image => !here.includes(image))
    return { kind: 'kept', bytes: total(here), missingImageBytes: total(missing), folder: folder ?? ctx.homedir }
  }
  return null
}
