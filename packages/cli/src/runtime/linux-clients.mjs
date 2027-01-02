// Kovo's pinned Docker artifacts on Linux: versions, SHA-256 pins, verified downloads, and the installs of the docker CLI,
// compose, buildx and the rootless engine binaries under `~/.kovo/runtime/docker`. Effects go through the injected `ctx`.
import { basename, join } from 'node:path'
import { extractTarGz } from '../extract-tgz.mjs'
import { downloadErrorText } from './download-error.mjs'
import { mirrorRegistryLogins } from './docker-registry-logins.mjs'
import { exists, linuxArch, linuxPaths, run } from './linux-host.mjs'
import { isPinnedFile, sha256Of } from './pinned-file.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */
/**
 * @typedef {{ kind: 'ready', engine: 'kovo-vm', dockerHost: string, composeArgv(args: string[]): string[],
 *   dockerArgv(args: string[]): string[] }} ClientReady Kovo's pinned clients driving another engine's socket
 */

export const DOCKER_VERSION = '29.10.2'
export const COMPOSE_VERSION = '5.8.1'
/** BuildKit client compose builds through; without it compose falls back to the classic builder. */
export const BUILDX_VERSION = '0.39.1'

const DOCKER_STATIC = 'https://download.docker.com/linux/static/stable'
const COMPOSE_RELEASES = 'https://github.com/docker/compose/releases/download'
const BUILDX_RELEASES = 'https://github.com/docker/buildx/releases/download'
/** docker/buildx release asset arch per `uname -m` family. */
const BUILDX_ARCH = Object.freeze({ x86_64: 'amd64', aarch64: 'arm64' })

/**
 * Pinned official artifacts per `uname -m`. Docker publishes no checksum files for the static tarballs (hashes taken
 * from the tarballs); buildx hashes come from the release's `checksums.txt`. `dockerProgram` is the file `docker/docker` in the
 * tarball `docker`, computed from the tarball with the pinned hash: it tells whether the program on this computer is damaged.
 */
export const PINS = Object.freeze({
  x86_64: Object.freeze({
    docker: `6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9`,
    dockerProgram: `ba6d228b6ef3e1d9e2c57c489d499c8679a32079578cf411a1da70c100d38968`,
    extras: `6d5c1ca19b94d47a7fe07af0156fb1a228728880d2a45baaa013afa39bf2d200`,
    compose: `cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359`,
    buildx: `903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4`,
  }),
  aarch64: Object.freeze({
    docker: `99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f`,
    dockerProgram: `e7cd77e9ab8d2d0c02251799b48c5e6c2bfd0fd2c8e44c762e96dd265b91e43c`,
    extras: `9cdadfde2a77c27308ed06d0b610e9ddaf8b21449cb38f99f674020de91fc932`,
    compose: `e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce`,
    buildx: `05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8`,
  }),
})
/** @typedef {{ x86_64: ArtifactPins, aarch64: ArtifactPins }} PinTable */
/** @typedef {{ docker: string, dockerProgram: string, extras: string, compose: string, buildx: string }} ArtifactPins */

/**
 * Kovo's pinned docker CLI, run with DOCKER_CONFIG = the runtime root so it finds the pinned compose and buildx plugins
 * in `cli-plugins/` (a user-owned client keeps the user's `~/.docker`). The one argv prefix for every command Kovo's
 * client runs (plain docker, buildx and compose alike). The user's registry logins are mirrored into that dir first, so
 * private base-image pulls see the user's `docker login`.
 * @param {ReturnType<typeof linuxPaths>} p @returns {string[]}
 */
export const managedDocker = p => {
  mirrorRegistryLogins(p.userDockerConfig, p.root)
  return ['env', `DOCKER_CONFIG=${p.root}`, p.docker]
}

/**
 * The programs of Kovo's own docker client, in the order in which each needs the one before: its name with its version, what
 * makes it say that version (no engine is needed for that), its hash in {@link PINS}, and its install.
 */
const CLIENT_PROGRAMS = Object.freeze({
  docker: { name: `docker ${DOCKER_VERSION}`, says: ['--version'], pin: 'dockerProgram', install: installDocker },
  compose: { name: `docker compose v${COMPOSE_VERSION}`, says: ['compose', 'version'], pin: 'compose', install: installCompose },
  buildx: { name: `docker buildx v${BUILDX_VERSION}`, says: ['buildx', 'version'], pin: 'buildx', install: installBuildx },
})
/** @typedef {keyof typeof CLIENT_PROGRAMS} ClientProgram */

/**
 * Who runs Kovo's programs: Kovo's own docker client runs all three, compose and buildx as its plugins. For a docker client of the
 * user that has no compose, Kovo runs its compose by itself, and needs neither of the others.
 * @typedef {'kovo_docker' | 'other_docker'} ClientUser
 */
/** @type {Readonly<Record<ClientUser, readonly ClientProgram[]>>} */
const USED_BY = Object.freeze({ kovo_docker: ['docker', 'compose', 'buildx'], other_docker: ['compose'] })

/**
 * The argv that makes a program say its version. @param {ReturnType<typeof linuxPaths>} p @param {ClientUser} user
 * @param {ClientProgram} program
 */
const versionArgv = (p, user, program) =>
  user === 'kovo_docker' ? [...managedDocker(p), ...CLIENT_PROGRAMS[program].says] : [p[program], 'version']

/**
 * Is Kovo's program there AND does it run? A damaged one counts as missing.
 * @param {RuntimeCtx} ctx @param {ClientUser} user @param {ClientProgram} program
 * @returns {Promise<{ kind: 'runs' } | { kind: 'missing' } | { kind: 'does_not_run', command: string, why: string }>}
 */
async function checkProgram(ctx, user, program) {
  const p = linuxPaths(ctx.homedir)
  if (!(await exists(ctx, p[program]))) return { kind: 'missing' }
  const [cmd, ...args] = versionArgv(p, user, program)
  const res = await run(ctx, cmd, args)
  // An empty program says nothing and still succeeds: the shell that `env` falls back to runs it as a script.
  if (res.code === 0 && res.stdout.trim() !== '') return { kind: 'runs' }
  const said = `${res.stderr}\n${res.stdout}`.split('\n').map(line => line.trim()).find(Boolean)
  const command = user === 'kovo_docker' ? ['docker', ...CLIENT_PROGRAMS[program].says] : ['docker-compose', 'version']
  return { kind: 'does_not_run', command: command.join(' '), why: said ?? (res.code === 0 ? 'it says nothing' : `exit ${res.code}`) }
}

/**
 * {@link checkProgram} as yes or no. @param {RuntimeCtx} ctx @param {ClientUser} user @param {ClientProgram} program
 */
export const programRuns = async (ctx, user, program) => (await checkProgram(ctx, user, program)).kind === 'runs'

async function download(ctx, url, sha256) {
  const unreachable = error => {
    throw new Error(downloadErrorText(url, error), { cause: error })
  }
  const res = await ctx.fetch(url).catch(unreachable)
  if (!res.ok) throw new Error(`download failed: ${url} -> HTTP ${res.status}`)
  const bytes = new Uint8Array(await res.arrayBuffer().catch(unreachable))
  const got = sha256Of(bytes)
  if (got !== sha256) throw new Error(`SHA-256 mismatch for ${url}: expected ${sha256}, got ${got}`)
  return bytes
}

/** Unpack a downloaded tarball (system tar, else the built-in reader on a Linux without tar); throws on failure. */
async function unpack(ctx, file, dest, opts) {
  const host = { env: ctx.env, exec: (cmd, args, o) => ctx.exec(cmd, args, { ...o, env: ctx.env }) }
  const res = await extractTarGz(host, file, dest, { ...opts, timeoutMs: 120_000 })
  if (res.kind === 'failed') throw new Error(`unpacking ${basename(file)} failed: ${res.reason}`)
}

/**
 * Kovo's pinned Docker clients (docker CLI, compose, buildx) driving `dockerHost` (the Kovo VM's forwarded socket).
 * @param {string} home @param {'kovo-vm'} engine @param {string} dockerHost @returns {ClientReady}
 */
export function kovoClientsReady(home, engine, dockerHost) {
  const docker = managedDocker(linuxPaths(home))
  const composeArgv = args => [...docker, 'compose', ...args]
  return { kind: 'ready', engine, dockerHost, dockerArgv: args => [...docker, ...args], composeArgv }
}

/**
 * Kovo's pinned docker, compose and buildx are installed AND run, so a broken one sends setup back to {@link installClients}.
 * @param {RuntimeCtx} ctx
 */
export async function clientsInstalled(ctx) {
  const runs = await Promise.all(USED_BY.kovo_docker.map(program => programRuns(ctx, 'kovo_docker', program)))
  return runs.every(Boolean)
}

/**
 * Install only Kovo's pinned docker CLI (no engine), compose and buildx under `~/.kovo/runtime/docker` (idempotent).
 * Writes no install manifest: native detection keeps treating the rootless engine as absent. Throws when one does not run after it.
 * @param {RuntimeCtx} ctx @param {PinTable} pinTable
 */
export async function installClients(ctx, pinTable = PINS) {
  if (await clientsInstalled(ctx)) return
  const arch = await linuxArch(ctx)
  if (arch === null) throw new Error('Kovo\'s Docker client supports x86_64 and aarch64 Linux only.')
  const repaired = await repairClients(ctx, { arch, ...pinTable[arch] }, 'kovo_docker')
  if (repaired.kind === 'broken') throw new Error(repaired.reason)
}

/**
 * Make the programs that `user` needs run. One that does not is compared with its pinned hash and fetched again when it is another
 * file. The pinned file itself stays, because another download would bring the same one; it only gets back the right to run.
 * @param {RuntimeCtx} ctx @param {ArtifactPins & { arch: string }} pins @param {ClientUser} user
 * @returns {Promise<{ kind: 'run' } | { kind: 'broken', reason: string }>} `reason`: whole sentences; a failed download throws
 */
export async function repairClients(ctx, pins, user) {
  const p = linuxPaths(ctx.homedir)
  const installed = []
  const suspects = []
  for (const program of USED_BY[user]) {
    const found = await checkProgram(ctx, user, program)
    if (found.kind === 'runs') continue
    suspects.push(program)
    const { name, pin, install } = CLIENT_PROGRAMS[program]
    if (found.kind === 'does_not_run' && (await isPinnedFile(ctx.fs, p[program], pins[pin]))) {
      await ctx.fs.chmod(p[program], 0o755)
      continue
    }
    await install(ctx, pins)
    installed.push(name)
    ctx.log(`linux runtime: installed ${name}`)
  }
  await ctx.fs.rm(p.downloads, { recursive: true, force: true })
  for (const program of suspects) {
    const check = await checkProgram(ctx, user, program)
    if (check.kind === 'runs') continue
    const did = installed.length === 0
      ? `Kovo installed nothing, because its Docker programs in ${p.root} are the right ones, and`
      : `Kovo installed ${installed.join(', ')} into ${p.root}, but`
    const still = check.kind === 'missing' ? `${p[program]} is not there` : `\`${check.command}\` still fails: ${check.why}`
    return { kind: 'broken', reason: `${did} ${still}` }
  }
  return { kind: 'run' }
}

/** Download + verify every pinned artifact, then unpack the engine and docker into `bin/` and the plugins into `cli-plugins/`. */
export async function installBinaries(ctx, pins) {
  const p = linuxPaths(ctx.homedir)
  await unpackStatic(ctx, pins.arch, `docker-${DOCKER_VERSION}.tgz`, pins.docker)
  await unpackStatic(ctx, pins.arch, `docker-rootless-extras-${DOCKER_VERSION}.tgz`, pins.extras)
  await installCompose(ctx, pins)
  await installBuildx(ctx, pins)
  await ctx.fs.rm(p.downloads, { recursive: true, force: true })
  ctx.log(`linux runtime: installed rootless docker ${DOCKER_VERSION}, compose v${COMPOSE_VERSION} and buildx v${BUILDX_VERSION}`)
}

/** Unpack a tarball of download.docker.com into `bin/`: all of it, or `only` some members. */
async function unpackStatic(ctx, arch, name, sha256, only = []) {
  const p = linuxPaths(ctx.homedir)
  const bytes = await download(ctx, `${DOCKER_STATIC}/${arch}/${name}`, sha256)
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await ctx.fs.mkdir(p.downloads, { recursive: true })
  const file = join(p.downloads, name)
  await ctx.fs.writeFile(file, bytes)
  await unpack(ctx, file, p.bin, { stripComponents: 1, only })
}

/** The docker CLI alone. */
function installDocker(ctx, pins) {
  return unpackStatic(ctx, pins.arch, `docker-${DOCKER_VERSION}.tgz`, pins.docker, ['docker/docker'])
}

/** Put a CLI plugin in place of what is there: never through a link, and never into a file that a process still runs. */
async function placePlugin(ctx, file, url, sha256) {
  const bytes = await download(ctx, url, sha256)
  await ctx.fs.mkdir(linuxPaths(ctx.homedir).pluginDir, { recursive: true })
  await ctx.fs.rm(file, { recursive: true, force: true })
  await ctx.fs.writeFile(file, bytes, { mode: 0o755 })
  await ctx.fs.chmod(file, 0o755)
}

function installCompose(ctx, pins) {
  const url = `${COMPOSE_RELEASES}/v${COMPOSE_VERSION}/docker-compose-linux-${pins.arch}`
  return placePlugin(ctx, linuxPaths(ctx.homedir).compose, url, pins.compose)
}

/** The buildx plugin beside Kovo's compose (Kovo's own client only; see {@link managedDocker}). */
function installBuildx(ctx, pins) {
  const url = `${BUILDX_RELEASES}/v${BUILDX_VERSION}/buildx-v${BUILDX_VERSION}.linux-${BUILDX_ARCH[pins.arch]}`
  return placePlugin(ctx, linuxPaths(ctx.homedir).buildx, url, pins.buildx)
}
