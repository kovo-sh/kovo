// Kovo's pinned Docker artifacts on Linux: versions, SHA-256 pins, verified downloads, and the installs of the docker CLI,
// compose, buildx and the rootless engine binaries under `~/.kovo/runtime/docker`. Effects go through the injected `ctx`.
import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import { extractTarGz } from '../extract-tgz.mjs'
import { downloadErrorText } from './download-error.mjs'
import { mirrorRegistryLogins } from './docker-registry-logins.mjs'
import { exists, linuxArch, linuxPaths, run } from './linux-host.mjs'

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
 * from the tarballs); buildx hashes come from the release's `checksums.txt`.
 */
export const PINS = Object.freeze({
  x86_64: Object.freeze({
    docker: `6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9`,
    extras: `6d5c1ca19b94d47a7fe07af0156fb1a228728880d2a45baaa013afa39bf2d200`,
    compose: `cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359`,
    buildx: `903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4`,
  }),
  aarch64: Object.freeze({
    docker: `99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f`,
    extras: `9cdadfde2a77c27308ed06d0b610e9ddaf8b21449cb38f99f674020de91fc932`,
    compose: `e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce`,
    buildx: `05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8`,
  }),
})
/** @typedef {{ x86_64: ArtifactPins, aarch64: ArtifactPins }} PinTable */
/** @typedef {{ docker: string, extras: string, compose: string, buildx: string }} ArtifactPins */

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
 * Does Kovo's managed client say a version? No engine is needed for that. An empty program says nothing and still succeeds, because
 * the shell that `env` falls back to runs it as a script.
 * @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p @param {string[]} args
 */
async function saysVersion(ctx, p, args) {
  const [cmd, ...base] = managedDocker(p)
  const res = await run(ctx, cmd, [...base, ...args])
  return res.code === 0 && res.stdout.trim() !== ''
}

/**
 * Kovo's docker program is there AND runs: a damaged one counts as missing.
 * @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p
 */
export const dockerWorks = (ctx, p) => saysVersion(ctx, p, ['--version'])

/**
 * `docker buildx version` through Kovo's managed client. True only when the plugin file is present AND runs, so a truncated or
 * wrong-arch plugin counts as missing.
 * @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p
 */
export const buildxWorks = (ctx, p) => saysVersion(ctx, p, ['buildx', 'version'])

async function download(ctx, url, sha256) {
  const unreachable = error => {
    throw new Error(downloadErrorText(url, error), { cause: error })
  }
  const res = await ctx.fetch(url).catch(unreachable)
  if (!res.ok) throw new Error(`download failed: ${url} -> HTTP ${res.status}`)
  const bytes = new Uint8Array(await res.arrayBuffer().catch(unreachable))
  const got = createHash('sha256').update(bytes).digest('hex')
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
 * Kovo's pinned clients are installed AND its buildx plugin runs (`docker buildx version` through the managed client),
 * so a broken plugin sends setup back to {@link installClients}.
 * @param {RuntimeCtx} ctx
 */
export async function clientsInstalled(ctx) {
  const p = linuxPaths(ctx.homedir)
  for (const path of [p.docker, p.compose, p.buildx]) if (!(await exists(ctx, path))) return false
  return buildxWorks(ctx, p)
}

/**
 * Install only Kovo's pinned docker CLI (no engine), compose and buildx under `~/.kovo/runtime/docker` (idempotent).
 * Writes no install manifest: native detection keeps treating the rootless engine as absent.
 * @param {RuntimeCtx} ctx @param {PinTable} pinTable
 */
export async function installClients(ctx, pinTable = PINS) {
  if (await clientsInstalled(ctx)) return
  const arch = await linuxArch(ctx)
  if (arch === null) throw new Error('Kovo\'s Docker client supports x86_64 and aarch64 Linux only.')
  const pins = { arch, ...pinTable[arch] }
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await ctx.fs.mkdir(p.downloads, { recursive: true })
  const name = `docker-${DOCKER_VERSION}.tgz`
  const file = join(p.downloads, name)
  await ctx.fs.writeFile(file, await download(ctx, `${DOCKER_STATIC}/${arch}/${name}`, pins.docker))
  await unpack(ctx, file, p.bin, { stripComponents: 1, only: ['docker/docker'] })
  await installBinaries(ctx, pins, { engine: false })
  await installBuildx(ctx, pins)
  ctx.log(`linux runtime: installed the docker ${DOCKER_VERSION} client, compose and buildx`)
}

/** Download + verify every pinned artifact, then unpack binaries into `bin/` and compose into `cli-plugins/`. */
export async function installBinaries(ctx, pins, { engine }) {
  const p = linuxPaths(ctx.homedir)
  const arch = pins.arch
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await ctx.fs.mkdir(p.pluginDir, { recursive: true })
  await ctx.fs.mkdir(p.downloads, { recursive: true })
  if (engine) {
    const tarballs = [
      [`docker-${DOCKER_VERSION}.tgz`, pins.docker],
      [`docker-rootless-extras-${DOCKER_VERSION}.tgz`, pins.extras],
    ]
    for (const [name, sha] of tarballs) {
      const bytes = await download(ctx, `${DOCKER_STATIC}/${arch}/${name}`, sha)
      const file = join(p.downloads, name)
      await ctx.fs.writeFile(file, bytes)
      await unpack(ctx, file, p.bin, { stripComponents: 1 })
      ctx.log(`linux runtime: installed ${name}`)
    }
  }
  const bytes = await download(ctx, `${COMPOSE_RELEASES}/v${COMPOSE_VERSION}/docker-compose-linux-${arch}`, pins.compose)
  await ctx.fs.writeFile(p.compose, bytes, { mode: 0o755 })
  await ctx.fs.chmod(p.compose, 0o755)
  ctx.log(`linux runtime: installed docker compose v${COMPOSE_VERSION}`)
  if (engine) await installBuildx(ctx, pins)
  await ctx.fs.rm(p.downloads, { recursive: true, force: true })
}

/** The pinned buildx CLI plugin beside Kovo's compose (Kovo's own client only; see {@link managedDocker}). */
export async function installBuildx(ctx, pins) {
  const p = linuxPaths(ctx.homedir)
  const name = `buildx-v${BUILDX_VERSION}.linux-${BUILDX_ARCH[pins.arch]}`
  const bytes = await download(ctx, `${BUILDX_RELEASES}/v${BUILDX_VERSION}/${name}`, pins.buildx)
  await ctx.fs.mkdir(p.pluginDir, { recursive: true })
  await ctx.fs.writeFile(p.buildx, bytes, { mode: 0o755 })
  await ctx.fs.chmod(p.buildx, 0o755)
  ctx.log(`linux runtime: installed docker buildx v${BUILDX_VERSION}`)
}
