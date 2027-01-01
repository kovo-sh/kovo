// Image prefetch for a pending Windows restart: the kovo WSL engine cannot exist before the restart, so the pinned
// stack images are downloaded straight from their registry (OCI distribution API, anonymous pull, every blob verified
// against its content digest) into a `docker load` archive under ~/.kovo/images. After the restart, setup loads the
// archive into the new engine instead of pulling gigabytes on the critical path. Runs as a detached background
// process (like the OpenRouter sign-in listener) so the restart prompt never waits for it.
import { createHash } from 'node:crypto'
import {
  createReadStream, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs'
import { arch } from 'node:os'
import { join } from 'node:path'
import { Readable, Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'
import { startDetachedNode } from './detached-process.mjs'
import { outsideFetch } from './outside-request.mjs'
import { isSameProcess } from './process-identity.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { knownAmount } from './terminal-progress.mjs'

const MANIFEST_TYPES = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
]
const INDEX_TYPES = new Set(MANIFEST_TYPES.slice(0, 2))
const GZIP_LAYER_TYPES = new Set([
  'application/vnd.oci.image.layer.v1.tar+gzip',
  'application/vnd.docker.image.rootfs.diff.tar.gzip',
])
const DIGEST_RE = /^sha256:([0-9a-f]{64})$/
const REF_RE = /^([a-z0-9.-]+(?::\d+)?)\/([a-z0-9._/-]+):([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$/

const imagesDir = home => join(home, 'images')
const pidFile = home => join(home, 'run', 'image-prefetch.pid')

/** `ghcr.io/kovo-sh/kovo:v1` -> `<home>/images/ghcr.io_kovo-sh_kovo_v1.tar`. */
export function imageArchivePath(home, image) {
  return join(imagesDir(home), `${image.replace(/[^A-Za-z0-9._-]/g, '_')}.tar`)
}

/** @param {string} image @returns {{ registry: string, repository: string, tag: string } | null} */
function parseImageRef(image) {
  const m = REF_RE.exec(image)
  return m ? { registry: m[1], repository: m[2], tag: m[3] } : null
}

/** Node's arch -> the OCI platform architecture of the Linux engine that will run the image. */
export const ociArch = (nodeArch = arch()) => (nodeArch === 'x64' ? 'amd64' : nodeArch)

/** Anonymous bearer token from the registry's own `WWW-Authenticate` challenge (any OCI registry, no host list). */
async function bearerToken(fetchImpl, challenge, repository) {
  const params = Object.fromEntries([...String(challenge).matchAll(/(\w+)="([^"]*)"/g)].map(m => [m[1], m[2]]))
  if (!/^bearer\s/i.test(String(challenge)) || !params.realm || !URL.canParse(params.realm)) {
    throw new Error(`unsupported registry auth challenge: ${String(challenge).slice(0, 120)}`)
  }
  const url = new URL(params.realm)
  if (url.protocol !== 'https:') throw new Error('registry token realm is not https')
  if (params.service) url.searchParams.set('service', params.service)
  url.searchParams.set('scope', params.scope ?? `repository:${repository}:pull`)
  const res = await fetchImpl(url)
  if (!res.ok) throw new Error(`registry token request failed (HTTP ${res.status})`)
  const body = await res.json()
  const token = body.token ?? body.access_token
  if (typeof token !== 'string' || token === '') throw new Error('registry token response has no token')
  return token
}

function registryClient(fetchImpl, ref) {
  const base = `https://${ref.registry}/v2/${ref.repository}`
  let token = null
  const get = async (path, accept) => {
    const headers = { accept }
    if (token) headers.authorization = `Bearer ${token}`
    let res = await fetchImpl(`${base}${path}`, { headers, redirect: 'follow' })
    if (res.status === 401 && token === null) {
      token = await bearerToken(fetchImpl, res.headers.get('www-authenticate'), ref.repository)
      res = await fetchImpl(`${base}${path}`, { headers: { ...headers, authorization: `Bearer ${token}` }, redirect: 'follow' })
    }
    if (!res.ok) throw new Error(`GET ${base}${path} failed (HTTP ${res.status})`)
    return res
  }
  /** A manifest whose bytes must hash to `digest` when one is given. */
  const manifest = async (reference, digest) => {
    const bytes = Buffer.from(await (await get(`/manifests/${reference}`, MANIFEST_TYPES.join(', '))).arrayBuffer())
    if (digest) verifyDigest(digest, createHash('sha256').update(bytes).digest('hex'))
    return JSON.parse(bytes.toString('utf8'))
  }
  return { get, manifest }
}

function verifyDigest(digest, actualHex) {
  const m = DIGEST_RE.exec(String(digest))
  if (!m) throw new Error(`unsupported digest ${String(digest).slice(0, 80)}`)
  if (m[1] !== actualHex) throw new Error(`digest mismatch for ${digest}: got sha256:${actualHex}`)
  return m[1]
}

/** Download one blob to `<images>/blobs/<hex>` unless it is already there (content-addressed, verified on write). */
async function fetchBlob(client, home, descriptor) {
  const hex = DIGEST_RE.exec(String(descriptor.digest))?.[1]
  if (!hex) throw new Error(`unsupported blob digest ${String(descriptor.digest).slice(0, 80)}`)
  const dir = join(imagesDir(home), 'blobs')
  const file = join(dir, hex)
  if (existsSync(file) && statSync(file).size === descriptor.size) return { hex, file, size: descriptor.size }
  mkdirSync(dir, { recursive: true })
  const partial = `${file}.partial`
  const hash = createHash('sha256')
  const tap = new Transform({
    transform(chunk, _enc, done) {
      hash.update(chunk)
      done(null, chunk)
    },
  })
  const res = await client.get(`/blobs/${descriptor.digest}`, '*/*')
  try {
    await pipeline(Readable.fromWeb(res.body), tap, createWriteStream(partial, { mode: 0o600 }))
    verifyDigest(descriptor.digest, hash.digest('hex'))
    renameSync(partial, file)
  } finally {
    rmSync(partial, { force: true })
  }
  return { hex, file, size: statSync(file).size }
}

/** One 512-byte ustar header for a regular file. */
function tarHeader(name, size) {
  const h = Buffer.alloc(512)
  const put = (value, offset, length) => h.write(value, offset, length, 'utf8')
  const octal = (value, length) => value.toString(8).padStart(length - 1, '0') + '\0'
  put(name, 0, 100)
  put(octal(0o644, 8), 100, 8)
  put(octal(0, 8), 108, 8)
  put(octal(0, 8), 116, 8)
  put(octal(size, 12), 124, 12)
  put(octal(0, 12), 136, 12)
  put('        ', 148, 8)
  put('0', 156, 1)
  put('ustar\0', 257, 6)
  put('00', 263, 2)
  let sum = 0
  for (const byte of h) sum += byte
  put(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8)
  return h
}

/**
 * Write a `docker load` archive (manifest.json + config + gzip layers; the engine decompresses layers and checks
 * them against the config's diff_ids) to `dest`, atomically.
 */
async function writeDockerArchive(dest, image, config, layers) {
  const partial = `${dest}.partial`
  const out = createWriteStream(partial, { mode: 0o600 })
  const write = chunk => new Promise((resolve, reject) => out.write(chunk, error => (error ? reject(error) : resolve())))
  const pad = async size => {
    if (size % 512) await write(Buffer.alloc(512 - (size % 512)))
  }
  const file = async (name, blob) => {
    await write(tarHeader(name, blob.size))
    await pipeline(createReadStream(blob.file), out, { end: false })
    await pad(blob.size)
  }
  try {
    const manifest = Buffer.from(JSON.stringify([
      { Config: `${config.hex}.json`, RepoTags: [image], Layers: layers.map(layer => `${layer.hex}.tar.gz`) },
    ]))
    await write(tarHeader('manifest.json', manifest.length))
    await write(manifest)
    await pad(manifest.length)
    await file(`${config.hex}.json`, config)
    for (const layer of layers) await file(`${layer.hex}.tar.gz`, layer)
    await write(Buffer.alloc(1024))
    await new Promise((resolve, reject) => out.end(error => (error ? reject(error) : resolve())))
    renameSync(partial, dest)
  } finally {
    out.destroy()
    rmSync(partial, { force: true })
  }
}

/** The manifest of `image` for `linux/<platformArch>`: its config and layers. */
async function platformManifest(client, ref, image, platformArch) {
  const manifest = await client.manifest(ref.tag, null)
  if (!INDEX_TYPES.has(manifest.mediaType) && !Array.isArray(manifest.manifests)) return manifest
  const entry = manifest.manifests.find(m => m.platform?.os === 'linux' && m.platform?.architecture === platformArch)
  if (!entry) throw new Error(`${image} has no linux/${platformArch} image`)
  return client.manifest(entry.digest, entry.digest)
}

const MB = 1024 * 1024
/** How long setup looks for the size of a download before it starts that download without one. */
const SIZE_WAIT_MS = 5_000

/**
 * How much the engine downloads for `image` when it has no part of it yet, as the registry tells; null when it does not (no
 * network, a proxy only the engine knows, another kind of registry). Only for display: the pull itself says what is wrong.
 * @param {typeof fetch} fetchImpl @param {string} image @param {string} [platformArch]
 * @returns {Promise<{ mb: number, layers: ImageLayer[] } | null>}
 */
export async function imageDownloadSize(fetchImpl, image, platformArch = ociArch()) {
  const ref = parseImageRef(image)
  if (!ref) return null
  const signal = AbortSignal.timeout(SIZE_WAIT_MS)
  try {
    const client = registryClient((url, init) => fetchImpl(url, { ...init, signal }), ref)
    const { config, layers } = await platformManifest(client, ref, image, platformArch)
    const bytes = [config, ...layers].reduce((sum, blob) => sum + blob.size, 0)
    if (!Number.isFinite(bytes)) return null
    const named = layers.flatMap(({ digest, size }) => {
      const hex = DIGEST_RE.exec(String(digest))?.[1]
      return hex === undefined ? [] : [{ id: hex.slice(0, 12), bytes: size }]
    })
    return { mb: Math.round(bytes / MB), layers: named }
  } catch {
    return null
  }
}

/**
 * @typedef {{ id: string, bytes: number }} ImageLayer `id`: as `docker pull` names it
 * @typedef {{ image: string, mb: number | null, older: boolean, layers?: ImageLayer[] }} ImageDownload `mb`: null when nobody told
 *   the size; `older`: the engine has another version of the image, whose layers it does not download again; `layers`: only where a
 *   registry told them
 */

/** The repository of an image reference, without its tag and digest. @param {string} image */
const repositoryOf = image => image.split('@')[0].replace(/:[^:/]*$/, '')

/**
 * The images of `images` the engine does not have yet, in their order.
 * @param {(args: string[]) => Promise<{ code: number, stdout?: string }>} docker @param {string[]} images
 * @param {(image: string) => number | null | Promise<number | null>} sizeMb the whole download of an image
 * @returns {Promise<ImageDownload[]>}
 */
export async function missingImages(docker, images, sizeMb) {
  const missing = []
  for (const image of images) {
    if ((await docker(['image', 'inspect', '--format', '{{.Id}}', image])).code === 0) continue
    const others = await docker(['image', 'ls', '--quiet', repositoryOf(image)])
    missing.push({ image, older: others.code === 0 && String(others.stdout ?? '').trim() !== '' })
  }
  return Promise.all(missing.map(async ({ image, older }) => ({ image, mb: await sizeMb(image), older })))
}

/**
 * Whether all of an image is here, so that Docker only unpacks it now; nobody says how far that is. Docker names every part before
 * the first one arrives, but not always each one that the registry lists.
 * @param {ImageDownload} download @param {PulledParts} parts
 */
const isUnpacking = ({ layers = [] }, parts) =>
  (layers.length > 0 && layers.every(({ id }) => parts.here.has(id))) || (parts.arrived && parts.here.size === parts.total)

/**
 * "downloading Kovo's images (1 of 2, 505 MB, 3 of 12 parts here)", then "unpacking Kovo's images (1 of 2, 505 MB)"
 * @param {string} what @param {ImageDownload[]} downloads @param {number} index @param {PulledParts} [parts]
 */
export function downloadLabel(what, downloads, index, parts = NO_PARTS) {
  const { mb, older } = downloads[index]
  const size = mb === null ? '' : `, ${older ? 'up to ' : ''}${mb} MB`
  if (isUnpacking(downloads[index], parts)) return `unpacking ${what} (${index + 1} of ${downloads.length}${size})`
  const arrived = parts.total === 0 ? '' : `, ${parts.here.size} of ${parts.total} parts here`
  return `downloading ${what} (${index + 1} of ${downloads.length}${size}${arrived})`
}

/**
 * How much of all `downloads` is on this computer: the images before `index`, and what is here of that one. Null when a size is not
 * known, and while Docker only unpacks that one: the percentage would stand still.
 * @param {ImageDownload[]} downloads @param {number} index @param {PulledParts} [parts]
 */
export function downloadAmount(downloads, index, parts = NO_PARTS) {
  if (downloads.some(({ mb }) => mb === null) || isUnpacking(downloads[index], parts)) return null
  const sizes = downloads.map(({ mb }) => Number(mb) * MB)
  const { layers = [] } = downloads[index]
  const missing = layers.filter(({ id }) => !parts.here.has(id))
  const arrived = layers.reduce((sum, { bytes }) => sum + bytes, 0) - missing.reduce((sum, { bytes }) => sum + bytes, 0)
  const here = Math.min(arrived, sizes[index])
  const sum = (/** @type {number[]} */ all) => all.reduce((a, b) => a + b, 0)
  return knownAmount(sum(sizes.slice(0, index)) + here, sum(sizes), 'bytes')
}

/**
 * @typedef {{ here: ReadonlySet<string>, total: number, arrived: boolean }} PulledParts the layers of an image: which are here, how
 *   many in all, and whether this pull brought one of them
 */
/** @type {PulledParts} */
const NO_PARTS = Object.freeze({ here: new Set(), total: 0, arrived: false })

/**
 * Follows the output of `docker pull`. Without a terminal it names each layer as it starts and ends (`a1b2c3d4e5f6: Download
 * complete`) and leaves out the bytes, so an image's layers are the finest measure there is.
 * @returns {(line: string) => PulledParts}
 */
export function pullFollower() {
  const all = new Set()
  const here = new Set()
  let arrived = false
  return line => {
    const [, layer, state] = /^([0-9a-f]{12}): (.+)$/.exec(line.trim()) ?? []
    if (layer !== undefined) all.add(layer)
    if (['Download complete', 'Pull complete'].includes(state)) arrived = true
    if (['Already exists', 'Download complete', 'Pull complete'].includes(state)) here.add(layer)
    return { here, total: all.size, arrived }
  }
}

/**
 * Download one image for `linux/<platformArch>` into its `docker load` archive. Already-archived images are skipped.
 * @param {{ fetch: typeof fetch, now: () => number }} io
 * @returns {Promise<{ kind: 'archived', path: string, ms: number } | { kind: 'present', path: string }>}
 */
export async function prefetchImage(io, home, image, platformArch) {
  const dest = imageArchivePath(home, image)
  if (existsSync(dest)) return { kind: 'present', path: dest }
  const started = io.now()
  const ref = parseImageRef(image)
  if (!ref) throw new Error(`cannot prefetch image reference ${image}`)
  const client = registryClient(io.fetch, ref)
  const manifest = await platformManifest(client, ref, image, platformArch)
  const unsupported = manifest.layers?.find(layer => !GZIP_LAYER_TYPES.has(layer.mediaType))
  if (!manifest.config || !Array.isArray(manifest.layers) || unsupported) {
    throw new Error(`${image} uses an unsupported layer format (${unsupported?.mediaType ?? 'no layers'})`)
  }
  const config = await fetchBlob(client, home, manifest.config)
  const layers = []
  for (const layer of manifest.layers) layers.push(await fetchBlob(client, home, layer))
  mkdirSync(imagesDir(home), { recursive: true })
  await writeDockerArchive(dest, image, config, layers)
  return { kind: 'archived', path: dest, ms: Math.max(0, io.now() - started) }
}

/** Prefetch every image (background process body); blobs are removed once all archives are written. */
async function runImagePrefetch(io, { home, images, platformArch }) {
  for (const image of images) {
    try {
      const result = await prefetchImage(io, home, image, platformArch)
      appendSetupLog(home, `image_prefetch image=${image} result=${result.kind}${'ms' in result ? ` ms=${result.ms}` : ''}`)
    } catch (error) {
      appendSetupLog(home, `image_prefetch image=${image} result=failed reason=${JSON.stringify(String(error?.message ?? error))}`)
    }
  }
  rmSync(join(imagesDir(home), 'blobs'), { recursive: true, force: true })
}

/**
 * Start the detached prefetch unless one is already running for this home.
 * @param {{ env: Record<string, string | undefined> }} ctx
 * @param {{ home: string, images: string[], spawnPrefetch?: (config: object) => number,
 *   isAlive?: (pid: number, startedAt: number) => boolean }} options
 * @returns {{ kind: 'started', pid: number } | { kind: 'running', pid: number } | { kind: 'archived' }}
 */
export function startImagePrefetch(ctx, { home, images, spawnPrefetch = config => spawnDetached(ctx, config), isAlive = isPrefetch }) {
  if (images.every(image => existsSync(imageArchivePath(home, image)))) return { kind: 'archived' }
  const running = runningPrefetch(home, isAlive)
  if (running !== null) return { kind: 'running', pid: running }
  const pid = spawnPrefetch({ home, images, platformArch: ociArch() })
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writeFileSync(pidFile(home), `${pid}\n`, { mode: 0o600 })
  appendSetupLog(home, `image_prefetch started pid=${pid} images=${images.join(',')}`)
  return { kind: 'started', pid }
}

function readPid(home) {
  try {
    const pid = Number.parseInt(readFileSync(pidFile(home), 'utf8').trim(), 10)
    return Number.isSafeInteger(pid) && pid > 0 ? pid : null
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** After a restart of the computer another process can have the pid. @param {number} pid @param {number} startedAt */
const isPrefetch = (pid, startedAt) => isSameProcess({ pid, startedAt }, () => startedAt)

/** The prefetch at work for this home, if any. @param {string} home @param {(pid: number, startedAt: number) => boolean} isAlive */
function runningPrefetch(home, isAlive) {
  const pid = readPid(home)
  return pid !== null && isAlive(pid, statSync(pidFile(home)).mtimeMs) ? pid : null
}

/** Delete the gigabytes that a prefetch left which the restart cut off: nothing reads them any more. @param {string} home */
function removeCutOffDownloads(home) {
  const dir = imagesDir(home)
  if (!existsSync(dir) || runningPrefetch(home, isPrefetch) !== null) return
  for (const name of readdirSync(dir))
    if (name === 'blobs' || name.endsWith('.partial')) rmSync(join(dir, name), { recursive: true, force: true })
}

/** This module as a detached, hidden Node process (the shared spawner drops OPENROUTER_API_KEY). */
function spawnDetached(ctx, config) {
  return startDetachedNode({ entry: fileURLToPath(import.meta.url), payload: config, env: ctx.env })
}

/**
 * After the restart: `docker load` each archived image the engine does not have yet, then delete the archive. A
 * failed load is a warning, and what a cut-off prefetch left is deleted; the normal pull in `startStack` still fetches the image. `onProgress` hears about each
 * archive before it loads and as Docker reads it (a multi-GB load takes minutes, so the window and `kovo status` show image N of
 * M, MB and how much of all archives was read). `unpacking`: Docker has read this one, up to less than the bar can show, and works
 * on; nobody says how far, so there is no amount.
 * @param {{ home: string, images: string[], docker: (args: string[]) => Promise<{code:number, stderr:string}>,
 *   load: (archive: string, image: string, onRead: (bytes: number) => void) => Promise<{code:number, stderr:string}>, now: () => number,
 *   onProgress: (p: { index: number, total: number, mb: number, unpacking: boolean,
 *     amount: import('./terminal-progress.mjs').Amount | null }) => void }} input
 *   `load` tells how many bytes of the archive Docker has read so far, where that can be known
 * @returns {Promise<{ image: string, kind: 'loaded' | 'failed', ms: number, reason?: string }[]>}
 */
export async function loadPrefetchedImages({ home, images, docker, load, now, onProgress }) {
  const results = []
  const archived = images.filter(image => existsSync(imageArchivePath(home, image)))
    .map(image => ({ image, archive: imageArchivePath(home, image), size: statSync(imageArchivePath(home, image)).size }))
  const allBytes = archived.reduce((sum, { size }) => sum + size, 0)
  let before = 0
  for (const [i, { image, archive, size }] of archived.entries()) {
    const at = { index: i + 1, total: archived.length, mb: Math.round(size / MB) }
    const earlier = before
    onProgress({ ...at, unpacking: false, amount: null })
    const onRead = bytes => {
      const unpacking = (size - bytes) * 100 < allBytes
      onProgress({ ...at, unpacking, amount: unpacking ? null : knownAmount(earlier + bytes, allBytes, 'bytes') })
    }
    const started = now()
    const present = (await docker(['image', 'inspect', '--format', '{{.Id}}', image])).code === 0
    const res = present ? { code: 0, stderr: '' } : await load(archive, image, onRead)
    before += size
    const ms = Math.max(0, now() - started)
    if (res.code === 0) {
      rmSync(archive, { force: true })
      results.push({ image, kind: 'loaded', ms })
    } else {
      results.push({ image, kind: 'failed', ms, reason: String(res.stderr).trim().split('\n').at(-1) ?? '' })
    }
    appendSetupLog(home, `image_load image=${image} result=${results.at(-1).kind} ms=${ms}`)
  }
  removeCutOffDownloads(home)
  return results
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await runImagePrefetch({ fetch: outsideFetch, now: Date.now }, JSON.parse(process.argv[2] ?? '{}'))
  process.exit(0)
}
