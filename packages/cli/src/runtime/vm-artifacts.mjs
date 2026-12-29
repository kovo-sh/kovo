// Linux Kovo-VM artifacts: download Alpine's own signed, musl-built QEMU (plus its full shared-library closure, the
// musl loader and QEMU's firmware/ROM data dir) and Alpine's official cloud-init guest image, all pinned by exact
// version and SHA-256, into `~/.kovo`. Kovo publishes nothing: every byte comes from the official Alpine CDN.
// QEMU runs through Alpine's musl loader (`ld-musl-<arch>.so.1 --library-path <dirs> <binary>`), so there is no
// host glibc floor. Zero dependencies and zero child processes: `.apk` files are concatenated gzip tar segments,
// unpacked with node:zlib and the small tar reader in `vm-archive.mjs`. The pins live in `vm-manifests.mjs`, the verified
// downloads in `vm-download.mjs`. Every download and file write goes through the injected `ctx`.
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { arch as osArch, platform as osPlatform } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { tarEntries, writeEntries } from './vm-archive.mjs'
import { alteredAfterCheck, download, errText, failed, isMissing, log, pinState } from './vm-download.mjs'
import { SNAPSHOT_HOST_MANIFESTS, VM_MANIFESTS } from './vm-manifests.mjs'

export { SNAPSHOT_HOST_MANIFESTS, VM_MANIFESTS }

const ALPINE_CDN = 'https://dl-cdn.alpinelinux.org/alpine'
const ALPINE_BRANCH = 'v3.25'
const STAMP_FILE = '.kovo-vm-artifacts.json'

/**
 * @typedef {import('./vm-manifests.mjs').VmArch} VmArch
 * @typedef {import('./vm-manifests.mjs').PinnedApk} PinnedApk
 * @typedef {import('./vm-manifests.mjs').VmManifest} VmManifest
 * @typedef {import('./vm-manifests.mjs').MuslLauncher} MuslLauncher
 * @typedef {import('./vm-manifests.mjs').SnapshotHostManifest} SnapshotHostManifest
 * @typedef {import('./vm-download.mjs').VmArtifactsFailed} VmArtifactsFailed
 * @typedef {import('./vm-download.mjs').VmArtifactsCtx} VmArtifactsCtx
 * @typedef {import('./vm-download.mjs').VmArtifactsOpts} VmArtifactsOpts
 * @typedef {{ argv: string[], env: Record<string, string> }} Launcher
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string,
 *   firmware: string }} VmArtifactsReady
 * @typedef {VmArtifactsReady | VmArtifactsFailed} VmArtifactsResult
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string, firmware: string,
 *   launchers: Record<string, string> }} SnapshotHostReady `launchers`: absolute wrapper path by name
 * @typedef {'unsupported_arch' | 'unsupported_platform' | 'hvf_not_enabled' | 'kvm_absent' | 'kvm_denied' | 'bundle_missing' | 'executable_missing'
 *   | 'executable_sha256_mismatch' | 'launcher_invalid' | 'guest_image_missing' | 'guest_image_sha256_mismatch'} SnapshotGapReason
 * @typedef {{ reason: SnapshotGapReason, detail: string }} SnapshotGap
 * @typedef {{ kind: 'kvm_snapshot', host: SnapshotHostReady }
 *   | { kind: 'cold_docker_only', reason: SnapshotGapReason, gaps: SnapshotGap[] }} SnapshotHostReadiness
 * @typedef {{ kind: 'pinned', arch: VmArch } | { kind: 'unsupported', gap: SnapshotGap }} SnapshotHostTarget
 */

/** @param {string} nodeArch @returns {VmArch | null} */
export function vmArch(nodeArch) {
  if (nodeArch === 'x64') return 'x86_64'
  if (nodeArch === 'arm64') return 'aarch64'
  return null
}

/**
 * Which snapshot-host bundle a host of this kind runs. Every one is a musl build that runs on Linux KVM alone, so macOS
 * gets none: on Apple Silicon, cloning under HVF stays off until it is proven on that hardware.
 * @param {string} platform `process.platform` @param {string} nodeArch `process.arch` @returns {SnapshotHostTarget}
 */
export function snapshotHostTarget(platform, nodeArch) {
  const unsupported = (reason, detail) => ({ kind: 'unsupported', gap: { reason, detail } })
  const arch = vmArch(nodeArch)
  if (platform === 'darwin' && arch === 'aarch64') {
    return unsupported('hvf_not_enabled', 'VM snapshots under HVF are not enabled on Apple Silicon; it uses cold Docker.')
  }
  if (platform !== 'linux') return unsupported('unsupported_platform', `VM snapshots need a Linux host; this one is ${platform}.`)
  return arch === null ? unsupported('unsupported_arch', unsupportedArch(nodeArch)) : { kind: 'pinned', arch }
}

/**
 * Download, verify and unpack the pinned QEMU + guest image for this host's CPU into `kovoHome`. Idempotent and
 * resumable: completed pieces are reused after a full SHA-256 re-check, a `.part` download resumes with an HTTP Range
 * request, and nothing is extracted or returned until its SHA-256 (and, for the image, Alpine's published SHA-512) matches.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @returns {Promise<VmArtifactsResult>}
 */
export function ensureVmArtifacts(ctx, opts) {
  const arch = vmArch(osArch())
  if (arch === null) {
    return Promise.resolve(failed(unsupportedArch(osArch())))
  }
  return ensureVmArtifactsFor(ctx, opts, VM_MANIFESTS[arch])
}

/**
 * Same as {@link ensureVmArtifacts} over an explicit manifest (tests pass small fake pins whose bytes they control).
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {VmManifest} manifest
 * @returns {Promise<VmArtifactsResult>}
 */
export async function ensureVmArtifactsFor(ctx, opts, manifest) {
  const root = join(opts.kovoHome, 'vm', 'qemu', manifest.qemuVersion)
  const installed = await ensureBundle(ctx, opts, manifest, { root, launchers: [] })
  return installed.kind === 'failed' ? installed : ready(manifest, root, installed.imagePath)
}

/**
 * {@link ensureVmArtifacts} for a snapshot host: the same QEMU and guest image plus the musl socat launcher.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @returns {Promise<SnapshotHostReady | VmArtifactsFailed>}
 */
export function ensureSnapshotHost(ctx, opts) {
  const target = snapshotHostTarget(osPlatform(), osArch())
  if (target.kind === 'unsupported') return Promise.resolve(failed(target.gap.detail))
  return ensureSnapshotHostFor(ctx, opts, SNAPSHOT_HOST_MANIFESTS[target.arch])
}

/**
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {SnapshotHostManifest} manifest
 * @returns {Promise<SnapshotHostReady | VmArtifactsFailed>}
 */
export async function ensureSnapshotHostFor(ctx, opts, manifest) {
  const root = snapshotHostRoot(opts.kovoHome, manifest)
  const installed = await ensureBundle(ctx, opts, manifest, { root, launchers: manifest.launchers })
  return installed.kind === 'failed' ? installed : snapshotHostReady(manifest, root, installed.imagePath)
}

/**
 * Read-only: can this host fork KVM snapshots from the pinned artifacts? Hashes them all and writes nothing.
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string }} opts @returns {Promise<SnapshotHostReadiness>}
 */
export function checkSnapshotHost(ctx, { kovoHome }) {
  const target = snapshotHostTarget(osPlatform(), osArch())
  if (target.kind === 'unsupported') return Promise.resolve(coldDockerOnly([target.gap]))
  return checkSnapshotHostFor(ctx, { kovoHome, kvmPath: '/dev/kvm' }, SNAPSHOT_HOST_MANIFESTS[target.arch])
}

/**
 * Read-only: why the QEMU and socat bundle Kovo would launch here differs from its pins (empty: it does not).
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string }} opts @returns {Promise<SnapshotGap[]>}
 */
export async function snapshotBundleGaps(ctx, { kovoHome }) {
  const target = snapshotHostTarget(osPlatform(), osArch())
  if (target.kind === 'unsupported') return [target.gap]
  const manifest = SNAPSHOT_HOST_MANIFESTS[target.arch]
  return bundleGaps(ctx, snapshotHostRoot(kovoHome, manifest), manifest, manifest.launchers)
}

/**
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string, kvmPath: string }} opts
 * @param {SnapshotHostManifest} manifest @returns {Promise<SnapshotHostReadiness>}
 */
export async function checkSnapshotHostFor(ctx, { kovoHome, kvmPath }, manifest) {
  const root = snapshotHostRoot(kovoHome, manifest)
  const imagePath = guestImagePath(kovoHome, manifest)
  /** @type {SnapshotGap[]} */
  const gaps = []
  try {
    await ctx.fs.access(kvmPath, constants.R_OK | constants.W_OK)
  } catch (err) {
    gaps.push({ reason: isMissing(err) ? 'kvm_absent' : 'kvm_denied', detail: errText(err) })
  }
  gaps.push(...(await bundleGaps(ctx, root, manifest, manifest.launchers)))
  const image = await pinState(ctx, imagePath, manifest.image.sha256)
  if (image !== 'match') {
    gaps.push({ reason: image === 'missing' ? 'guest_image_missing' : 'guest_image_sha256_mismatch', detail: imagePath })
  }
  return gaps.length > 0 ? coldDockerOnly(gaps) : { kind: 'kvm_snapshot', host: snapshotHostReady(manifest, root, imagePath) }
}

/** @param {SnapshotGap[]} gaps at least one @returns {SnapshotHostReadiness} */
function coldDockerOnly(gaps) {
  return { kind: 'cold_docker_only', reason: gaps[0].reason, gaps }
}

/** @param {string} nodeArch */
function unsupportedArch(nodeArch) {
  return `The Kovo VM supports x86_64 and aarch64 Linux hosts; this CPU is ${nodeArch}.`
}

/** @param {string} kovoHome @param {VmManifest} manifest */
function snapshotHostRoot(kovoHome, manifest) {
  return join(kovoHome, 'vm', 'snapshot-host', manifest.qemuVersion)
}

/** @param {string} kovoHome @param {VmManifest} manifest */
function guestImagePath(kovoHome, manifest) {
  return join(kovoHome, 'vm', 'images', manifest.image.file)
}

/**
 * Install (or fully re-verify) one manifest's packages at `root` and its guest image.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {VmManifest} manifest
 * @param {{ root: string, launchers: readonly MuslLauncher[] }} bundle
 * @returns {Promise<{ kind: 'installed', imagePath: string } | VmArtifactsFailed>}
 */
async function ensureBundle(ctx, { kovoHome, onProgress }, manifest, { root, launchers }) {
  const cacheDir = join(kovoHome, 'cache', 'vm')
  const imagePath = guestImagePath(kovoHome, manifest)
  const apkBytes = manifest.apks.reduce((sum, p) => sum + p.size, 0)
  const overallTotalBytes = apkBytes + manifest.image.size
  const progress = { done: 0, total: overallTotalBytes, onProgress }
  await ctx.fs.mkdir(cacheDir, { recursive: true })

  const stale = await bundleGaps(ctx, root, manifest, launchers)
  if (stale.length === 0) {
    log(ctx, `qemu ${manifest.qemuVersion} already unpacked and verified at ${root}`)
    progress.done += apkBytes
  } else {
    log(ctx, `unpacking qemu ${manifest.qemuVersion}: ${gapText(stale)}`)
    const unpacked = await installQemu(ctx, manifest, { cacheDir, qemuRoot: root, launchers, progress })
    if (unpacked) return unpacked
    const bad = await bundleGaps(ctx, root, manifest, launchers)
    if (bad.length > 0) return failed(`The unpacked QEMU ${manifest.qemuVersion} does not match its pins: ${gapText(bad)}.`)
  }

  const cached = await pinState(ctx, imagePath, manifest.image.sha256)
  if (cached === 'match') {
    log(ctx, `guest image ${manifest.image.file} verified at ${imagePath}`)
  } else {
    if (cached === 'mismatch') {
      log(ctx, `guest image ${imagePath} no longer matches its pinned SHA-256; downloading it again`)
      await ctx.fs.rm(imagePath, { force: true })
    }
    const url = `${ALPINE_CDN}/${ALPINE_BRANCH}/releases/cloud/${manifest.image.file}`
    const got = await download(ctx, { url, file: manifest.image.file, cacheDir, pin: manifest.image, progress })
    if (got.kind === 'failed') return got
    await ctx.fs.mkdir(dirname(imagePath), { recursive: true })
    await ctx.fs.rename(got.path, imagePath)
    // Hash it where the VM will read it, so a file altered after its download check is never booted.
    if ((await pinState(ctx, imagePath, manifest.image.sha256)) !== 'match') {
      await ctx.fs.rm(imagePath, { force: true })
      return alteredAfterCheck(manifest.image.file)
    }
  }
  onProgress({ step: 'ready', overallTotalBytes })
  return { kind: 'installed', imagePath }
}

/**
 * What stops the bundle at `root` from being used as is: its stamp, then the bytes of every file Kovo executes.
 * @returns {Promise<SnapshotGap[]>}
 */
async function bundleGaps(ctx, root, manifest, launchers) {
  if (!(await stampMatches(ctx, root, manifestDigest(manifest)))) return [{ reason: 'bundle_missing', detail: root }]
  /** @type {SnapshotGap[]} */
  const gaps = []
  for (const { path, sha256 } of manifest.executables) {
    const file = join(root, path)
    const state = await pinState(ctx, file, sha256)
    if (state === 'match') continue
    gaps.push({ reason: state === 'missing' ? 'executable_missing' : 'executable_sha256_mismatch', detail: file })
  }
  for (const launcher of launchers) {
    const file = launcherPath(root, launcher)
    if (!(await launcherMatches(ctx, file, launcherScript(manifest, root, launcher)))) {
      gaps.push({ reason: 'launcher_invalid', detail: file })
    }
  }
  return gaps
}

/** @param {SnapshotGap[]} gaps */
function gapText(gaps) {
  return gaps.map(g => `${g.reason} ${g.detail}`).join(', ')
}

/** @param {string} root @param {MuslLauncher} launcher */
function launcherPath(root, { name }) {
  return join(root, 'bin', name)
}

/** A `/bin/sh` wrapper that runs a musl binary through the bundled loader. @returns {string} */
function launcherScript(manifest, root, { binary }) {
  const quote = text => `'${text.replaceAll("'", "'\\''")}'`
  const { loader, libraryPath } = muslLoader(manifest, root)
  return `#!/bin/sh\nexec ${quote(loader)} --library-path ${quote(libraryPath)} ${quote(join(root, binary))} "$@"\n`
}

async function launcherMatches(ctx, file, script) {
  try {
    const st = await ctx.fs.lstat(file)
    return st.isFile() && (st.mode & 0o777) === 0o700 && (await ctx.fs.readFile(file, 'utf8')) === script
  } catch (err) {
    if (isMissing(err)) return false
    throw err
  }
}

function muslLoader(manifest, root) {
  return {
    loader: join(root, 'lib', `ld-musl-${manifest.arch}.so.1`),
    libraryPath: `${join(root, 'lib')}:${join(root, 'usr', 'lib')}`,
  }
}

/** @param {SnapshotHostManifest} manifest @param {string} root @param {string} imagePath @returns {SnapshotHostReady} */
function snapshotHostReady(manifest, root, imagePath) {
  const launchers = Object.fromEntries(manifest.launchers.map(l => [l.name, launcherPath(root, l)]))
  return { ...ready(manifest, root, imagePath), launchers }
}

/** @param {VmManifest} manifest @param {string} root @param {string} imagePath @returns {VmArtifactsReady} */
function ready(manifest, root, imagePath) {
  const { loader, libraryPath } = muslLoader(manifest, root)
  // Run via the loader, /proc/self/exe is ld-musl, so QEMU cannot find its data or module dirs on its own.
  const env = { QEMU_MODULE_DIR: join(root, 'usr', 'lib', 'qemu') }
  const launcher = binary => ({ argv: [loader, '--library-path', libraryPath, join(root, 'usr', 'bin', binary)], env: { ...env } })
  return {
    kind: 'ready',
    arch: manifest.arch,
    qemu: launcher(`qemu-system-${manifest.arch}`),
    qemuImg: launcher('qemu-img'),
    baseImage: imagePath,
    firmware: join(root, 'usr', 'share', 'qemu'),
  }
}

/**
 * Download + verify every apk, unpack into a staging dir, then atomically rename it to `qemuRoot`.
 * @returns {Promise<VmArtifactsFailed | null>}
 */
async function installQemu(ctx, manifest, { cacheDir, qemuRoot, launchers, progress }) {
  /** @type {{ path: string, pin: PinnedApk }[]} */
  const verified = []
  for (const pin of manifest.apks) {
    const file = `${pin.name}-${pin.version}.apk`
    const url = `${ALPINE_CDN}/${ALPINE_BRANCH}/${pin.repo}/${manifest.arch}/${file}`
    const got = await download(ctx, { url, file, cacheDir, pin, progress })
    if (got.kind === 'failed') return got
    verified.push({ path: got.path, pin })
  }
  const staging = `${qemuRoot}.staging`
  await ctx.fs.rm(staging, { recursive: true, force: true })
  await ctx.fs.mkdir(staging, { recursive: true })
  for (const { path, pin } of verified) {
    const file = posix.basename(path)
    progress.onProgress({ step: 'extract', file })
    // Hash the very bytes that are unpacked, so a file altered after its download check is never used.
    const bytes = await ctx.fs.readFile(path)
    if (createHash('sha256').update(bytes).digest('hex') !== pin.sha256) {
      await ctx.fs.rm(path, { force: true })
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return alteredAfterCheck(file)
    }
    let entries
    try {
      entries = tarEntries(gunzipSync(bytes))
    } catch (err) {
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return failed(`Unpacking ${file} failed (${errText(err)}); nothing from it was used.`)
    }
    const bad = await writeEntries(ctx, staging, entries)
    if (bad) {
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return failed(`Unpacking ${file} failed: ${bad}; nothing from it was used.`)
    }
  }
  for (const launcher of launchers) {
    const file = launcherPath(staging, launcher)
    await ctx.fs.mkdir(dirname(file), { recursive: true })
    await ctx.fs.writeFile(file, launcherScript(manifest, qemuRoot, launcher), { mode: 0o700 })
    await ctx.fs.chmod(file, 0o700)
  }
  await ctx.fs.writeFile(join(staging, STAMP_FILE), `${JSON.stringify({ manifestDigest: manifestDigest(manifest) })}\n`)
  await ctx.fs.rm(qemuRoot, { recursive: true, force: true })
  await ctx.fs.rename(staging, qemuRoot)
  for (const { path } of verified) await ctx.fs.rm(path, { force: true })
  log(ctx, `qemu ${manifest.qemuVersion}: unpacked ${verified.length} packages into ${qemuRoot}`)
  return null
}

/** @param {VmManifest} manifest @returns {string} */
function manifestDigest(manifest) {
  return createHash('sha256').update(JSON.stringify({ arch: manifest.arch, apks: manifest.apks })).digest('hex')
}

async function stampMatches(ctx, root, digest) {
  try {
    const stamp = JSON.parse(await ctx.fs.readFile(join(root, STAMP_FILE), 'utf8'))
    return stamp.manifestDigest === digest
  } catch (err) {
    if (isMissing(err) || err instanceof SyntaxError) return false
    throw err
  }
}
