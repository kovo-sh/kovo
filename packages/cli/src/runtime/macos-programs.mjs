// The programs Kovo installs on a Mac (`macos.mjs`): pinned Colima, Lima, docker CLI, compose and buildx, their download and
// SHA-256 check into `~/.kovo/runtime/mac`, the replacement of a damaged one, and the smoke run after an install.
import { join } from 'node:path'
import { extractTarGz } from '../extract-tgz.mjs'
import { downloadErrorText } from './download-error.mjs'
import { errText, exists, firstLine, log, run } from './macos-host.mjs'
import { isPinnedFile, sha256Of } from './pinned-file.mjs'

/**
 * @typedef {import('./macos-host.mjs').MacArch} MacArch
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').PinnedAsset} PinnedAsset
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/** Exit code of a SIGKILLed process: how macOS kills a binary Gatekeeper / code signing refuses to run. */
const SIGKILL_EXIT = 137

export const COLIMA_VERSION = 'v0.10.3'
export const LIMA_VERSION = '2.3.1'
export const DOCKER_VERSION = '29.10.2'
export const COMPOSE_VERSION = 'v5.8.1'
/** Same buildx as Kovo's Linux runtime (`BUILDX_VERSION` in `linux-clients.mjs`). */
export const BUILDX_VERSION = '0.39.1'

/**
 * Pinned official release assets per arch. Hashes come from each project's published checksum file (Colima
 * `*.sha256sum`, Lima `SHA256SUMS`, compose `checksums.txt`); download.docker.com publishes none, so the docker
 * CLI tarball hashes were computed from the official download. The hash of the program in a tarball was computed from the
 * tarball with the pinned hash. buildx `checksums.txt` lists no darwin assets and the
 * darwin binaries are code-signed after the build (provenance subject digests differ), so the buildx hashes are the
 * SHA-256 digests GitHub recorded for the release assets (`gh api repos/docker/buildx/releases/tags/v0.39.1`, field
 * `digest`).
 * @type {Record<MacArch, PinnedAsset[]>}
 */
export const PINNED_ASSETS = Object.freeze({
  arm64: [
    colimaAsset('arm64', '980ad8bf61a4ca370243f4cb41401a61276dcd2c2502bee7b9b86f9250169f34'),
    limaAsset('arm64', '79d2b6c357cfd1c4a93ead440d7f545c5b5e159d1c2090c4a2b418cfa4198bc1',
      'c0ab2565f52ec47429e1137a80eaae2f7e2746b3a331f2433a4b1be71e955bd9'),
    dockerAsset('aarch64', 'd014808f55a299eb8f61c8c13c47fc673bf8092a92ff87c48b33dc975fe895f6',
      '9fcb22e996a63a6c26d5218f6833ba61959e8975447845803984387ebd16dca8'),
    composeAsset('aarch64', '775ddf9cfad37b21a29dd83707481d3806c2a83ed2139bc5f19543857d341d81'),
    buildxAsset('arm64', '7a7f10602f0826d36b046e8db012b4cbfaa4ba56f9d2a5d374fe5bb7ae864fc4'),
  ],
  x86_64: [
    colimaAsset('x86_64', '3082737fe8a98afda11cba7d9a20b6e56fe80c6153464beda04bec630758770b'),
    limaAsset('x86_64', '56a2c9f6a78267d333ebd48da3e254898dc5dce81eb16757e8908404de909baf',
      '5cec83c92565cd7d7518dd0ffc76451b56f9cb2d74d3f06053ea497cb1947406'),
    dockerAsset('x86_64', '9c6e016313cca6e838e902a8506e3da2aed0ebcbe0f1d40ca483e65e5523a14d',
      '4aac3385288def7ef8350b082cfaa4065533282d4917dde68ca220f5039dbd4d'),
    composeAsset('x86_64', '59ddcb7f6a077b2b11b361fca4c62a1de20fd44054ec6c98188c9bb993db4fbb'),
    buildxAsset('amd64', '52f6c18ba57d1d103aaaecd9c38087af124909c83aa8aa66fd6f130fc6c0619d'),
  ],
})

function colimaAsset(arch, sha256) {
  const url = `https://github.com/abiosoft/colima/releases/download/${COLIMA_VERSION}/colima-Darwin-${arch}`
  return { id: 'colima', version: COLIMA_VERSION, url, sha256, layout: { kind: 'raw', name: 'colima' }, dest: p => p.bin }
}
// The Lima tarball is a `bin/` + `share/lima/` prefix tree; limactl finds its guest agents at `../share/lima`.
function limaAsset(arch, sha256, limactl) {
  const url = `https://github.com/lima-vm/lima/releases/download/v${LIMA_VERSION}/lima-${LIMA_VERSION}-Darwin-${arch}.tar.gz`
  const program = { path: 'bin/limactl', sha256: limactl }
  return { id: 'lima', version: LIMA_VERSION, url, sha256, layout: { kind: 'tar', stripComponents: 0, program }, dest: p => p.root }
}
function dockerAsset(arch, sha256, docker) {
  const url = `https://download.docker.com/mac/static/stable/${arch}/docker-${DOCKER_VERSION}.tgz`
  const program = { path: 'docker', sha256: docker }
  return { id: 'docker', version: DOCKER_VERSION, url, sha256, layout: { kind: 'tar', stripComponents: 1, program }, dest: p => p.bin }
}
function composeAsset(arch, sha256) {
  const url = `https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-darwin-${arch}`
  return { id: 'compose', version: COMPOSE_VERSION, url, sha256, layout: { kind: 'raw', name: 'docker-compose' }, dest: p => p.plugins }
}
/** @param {'arm64' | 'amd64'} arch the docker/buildx release asset arch */
function buildxAsset(arch, sha256) {
  const url = `https://github.com/docker/buildx/releases/download/v${BUILDX_VERSION}/buildx-v${BUILDX_VERSION}.darwin-${arch}`
  return { id: 'buildx', version: BUILDX_VERSION, url, sha256, layout: { kind: 'raw', name: 'docker-buildx' }, dest: p => p.plugins }
}
/**
 * The CLI plugins a reused engine's client gets when it lacks buildx: Kovo runs that client with Kovo's config dir,
 * where the user's own plugins (e.g. compose linked into `~/.docker/cli-plugins`) are not found, so compose comes too.
 */
export const CLIENT_PLUGIN_IDS = Object.freeze(['compose', 'buildx'])

/** The programs on this Mac that Kovo drives an engine with, as the user reads them. */
export const CLIENT_PROGRAMS = Object.freeze({
  docker: `docker ${DOCKER_VERSION}`,
  compose: `docker compose ${COMPOSE_VERSION}`,
  buildx: `docker buildx v${BUILDX_VERSION}`,
})

/** Download, SHA-256 verify, then place one asset. Returns null on success, else a human-readable failure. */
async function installAsset(ctx, paths, asset) {
  log(ctx, `download ${asset.id} ${asset.version}: ${asset.url}`)
  let bytes
  try {
    const res = await ctx.fetch(asset.url)
    if (!res.ok) return `downloading ${asset.id} failed: HTTP ${res.status} from ${asset.url}`
    bytes = Buffer.from(await res.arrayBuffer())
  } catch (err) {
    return downloadErrorText(asset.url, err)
  }
  const actual = sha256Of(bytes)
  if (actual !== asset.sha256) {
    return (
      `${asset.id} download from ${asset.url} failed its SHA-256 check (expected ${asset.sha256}, got ${actual}); ` +
      'nothing was installed from it'
    )
  }
  log(ctx, `${asset.id}: sha256 ok (${actual}), ${bytes.length} bytes`)
  const dest = asset.dest(paths)
  await ctx.fs.mkdir(dest, { recursive: true })
  if (asset.layout.kind === 'raw') {
    const staged = join(paths.downloads, `${asset.layout.name}.partial`)
    await ctx.fs.writeFile(staged, bytes)
    await ctx.fs.chmod(staged, 0o755)
    await ctx.fs.rename(staged, join(dest, asset.layout.name))
    return null
  }
  const archive = join(paths.downloads, `${asset.id}.tgz`)
  await ctx.fs.writeFile(archive, bytes)
  const host = { env: ctx.env, exec: (cmd, args, opts) => run(ctx, cmd, args, opts) }
  const res = await extractTarGz(host, archive, dest, { stripComponents: asset.layout.stripComponents, timeoutMs: 5 * 60_000 })
  await ctx.fs.rm(archive, { force: true })
  return res.kind === 'extracted' ? null : `extracting ${asset.id} into ${dest} failed: ${firstLine(res.reason)}`
}

/** Says that an asset was placed; without it the asset is fetched again. @param {MacPaths} paths @param {PinnedAsset} asset */
const markerOf = (paths, { id, version, sha256 }) => join(paths.downloads, `${id}-${version}-${sha256.slice(0, 12)}.ok`)

/** The program of an asset that Kovo runs, and its pinned hash. @param {MacPaths} paths @param {PinnedAsset} asset */
function programOf(paths, { layout, sha256, dest }) {
  switch (layout.kind) {
    case 'raw':
      return { file: join(dest(paths), layout.name), sha256 }
    case 'tar':
      return { file: join(dest(paths), layout.program.path), sha256: layout.program.sha256 }
    default:
      throw new Error(`unknown asset layout ${JSON.stringify(layout)}`)
  }
}

/**
 * Download and place `assets` in order, skipping one whose marker and program already exist. Nothing is placed from a download that
 * fails its SHA-256 check.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {PinnedAsset[]} assets
 * @returns {Promise<{ kind: 'in_place', installed: PinnedAsset[] } | { kind: 'failed', reason: string }>} `installed`: those placed
 *   by this call; `reason`: the first failure in plain words
 */
export async function installAssets(ctx, paths, assets) {
  await ctx.fs.mkdir(paths.downloads, { recursive: true })
  const installed = []
  for (const asset of assets) {
    const marker = markerOf(paths, asset)
    if ((await exists(ctx, marker)) && (await exists(ctx, programOf(paths, asset).file))) {
      log(ctx, `${asset.id} ${asset.version} already installed`)
      continue
    }
    const reason = await installAsset(ctx, paths, asset)
    if (reason) return { kind: 'failed', reason }
    await ctx.fs.writeFile(marker, `${asset.url}\n`)
    installed.push(asset)
  }
  return { kind: 'in_place', installed }
}

/**
 * {@link installAssets} that also puts back each of `suspects` (one of them does not run) that is not the pinned program. A pinned
 * file that macOS does not run stays: another download would bring the same one.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {PinnedAsset[]} assets @param {PinnedAsset[]} suspects
 * @returns {ReturnType<typeof installAssets>}
 */
export async function replaceBroken(ctx, paths, assets, suspects) {
  for (const asset of suspects) {
    const { file, sha256 } = programOf(paths, asset)
    if (!(await exists(ctx, file)) || (await isPinnedFile(ctx.fs, file, sha256))) continue
    log(ctx, `${file} is not the pinned ${asset.id} ${asset.version}`)
    await ctx.fs.rm(markerOf(paths, asset), { force: true })
  }
  return installAssets(ctx, paths, assets)
}

/** Smoke-run each installed binary; a SIGKILL means Gatekeeper / code signing refused it. */
export async function verifyBinaries(ctx, paths, env) {
  const checks = [
    [paths.colima, ['version']],
    [paths.limactl, ['--version']],
    [paths.docker, ['--version']],
    [paths.docker, ['--config', paths.dockerConfig, 'compose', 'version', '--short']],
    [paths.docker, ['--config', paths.dockerConfig, 'buildx', 'version']],
  ]
  for (const [bin, args] of checks) {
    const res = await run(ctx, bin, args, { env })
    if (res.code === 0 && res.stdout.trim() !== '') {
      log(ctx, `ok: ${bin} ${args.join(' ')} -> ${firstLine(res.stdout)}`)
      continue
    }
    if (res.code === SIGKILL_EXIT) {
      return (
        `macOS refused to run ${bin} (it was killed on launch, which is what Gatekeeper / code-signing enforcement does). ` +
        `Open System Settings > Privacy & Security and choose "Allow Anyway" for it, or run ` +
        `\`xattr -dr com.apple.quarantine ${paths.root}\`, then retry.`
      )
    }
    return `${bin} ${args.join(' ')} failed (exit ${res.code}): ${firstLine(res.stderr) || firstLine(res.stdout) || 'no output'}`
  }
  return null
}
