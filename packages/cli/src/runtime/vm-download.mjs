// Pinned downloads for the Linux Kovo VM: fetch a file into the cache, resume a partial one, and accept bytes only once
// they match their pinned size and hash. Every download and file access goes through the injected `ctx`.
import { createHash } from 'node:crypto'
import { join } from 'node:path'

/**
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ kind: 'failed', reason: string, remediation: Remediation[], outdatedPins: boolean }} VmArtifactsFailed
 *   `outdatedPins`: this Kovo's pinned packages are gone from the server, so only a newer Kovo helps. The CLI adds how to get
 *   one (`linux-vm-runtime.mjs`); this module also runs in the server image, which has no CLI install to update
 * @typedef {{ step: 'download', file: string, bytes: number, totalBytes: number, overallBytes: number,
 *     overallTotalBytes: number }
 *   | { step: 'verify', file: string }
 *   | { step: 'extract', file: string }
 *   | { step: 'ready', overallTotalBytes: number }} VmArtifactsProgress
 * @typedef {{ get: (name: string) => string | null }} HeaderBag
 * @typedef {{ ok: boolean, status: number, headers: HeaderBag, body: AsyncIterable<Uint8Array> | null }} FetchResponse
 * @typedef {{ write: (data: Uint8Array) => Promise<unknown>, close: () => Promise<void>,
 *   read: (buf: Uint8Array, offset: number, length: number, position: number | null) => Promise<{ bytesRead: number }> }} FileHandleLike
 * @typedef {{
 *   fetch: (url: string, init: { headers: Record<string, string> }) => Promise<FetchResponse>,
 *   fs: typeof import('node:fs/promises'),
 *   log: (line: string) => void,
 * }} VmArtifactsCtx
 * @typedef {{ kovoHome: string, onProgress: (event: VmArtifactsProgress) => void }} VmArtifactsOpts
 */

/** Agent-facing resume command (the setup step machine re-enters at the `runtime` step). */
const RESUME_COMMAND = 'kovo setup --json'
const READ_CHUNK_BYTES = 1 << 20

const RETRY = Object.freeze({ title: 'Retry the VM download (Kovo resumes or restarts it cleanly)', command: RESUME_COMMAND })

/** @param {string} reason @param {boolean} [outdatedPins] @returns {VmArtifactsFailed} */
export function failed(reason, outdatedPins = false) {
  return { kind: 'failed', reason, remediation: [{ ...RETRY }], outdatedPins }
}

/**
 * Fetch `url` into `<cacheDir>/<file>`, resuming a `.part` with a Range request, then verify size + SHA-256 (and
 * SHA-512 when pinned). A verified file only ever appears under its final name; a mismatch deletes the partial. A
 * cached file is reused only when its full SHA-256 still matches; callers hash the bytes again where they use them.
 * @param {VmArtifactsCtx} ctx
 * @param {{ url: string, file: string, cacheDir: string, pin: { size: number, sha256: string, sha512?: string },
 *   progress: { done: number, total: number, onProgress: VmArtifactsOpts['onProgress'] } }} req
 * @returns {Promise<{ kind: 'ok', path: string } | VmArtifactsFailed>}
 */
export async function download(ctx, { url, file, cacheDir, pin, progress }) {
  const final = join(cacheDir, file)
  const part = `${final}.part`
  const cached = await pinState(ctx, final, pin.sha256)
  if (cached === 'match') {
    progress.done += pin.size
  } else {
    if (cached === 'mismatch') {
      log(ctx, `${file}: the cached copy no longer matches its pinned SHA-256; downloading it again`)
      await ctx.fs.rm(final, { force: true })
    }
    const fetched = await fetchInto(ctx, { url, file, part, size: pin.size, progress })
    if (fetched) return fetched
    progress.onProgress({ step: 'verify', file })
    const actual = await hashFile(ctx, part, ['sha256', 'sha512'])
    const mismatch = actual.sha256 !== pin.sha256 ? ['SHA-256', pin.sha256, actual.sha256]
      : pin.sha512 !== undefined && actual.sha512 !== pin.sha512 ? ['SHA-512', pin.sha512, actual.sha512]
      : null
    if (mismatch || actual.size !== pin.size) {
      await ctx.fs.rm(part, { force: true })
      const [algo, want, got] = mismatch ?? ['size', String(pin.size), String(actual.size)]
      return failed(
        `The download of ${file} from ${url} did not match its pinned ${algo} (expected ${want}, got ${got}). ` +
          'Kovo deleted it and used nothing from it; a retry downloads it again from scratch.',
      )
    }
    await ctx.fs.rename(part, final)
    log(ctx, `${file}: verified sha256 ${actual.sha256} (${actual.size} bytes)`)
  }
  return { kind: 'ok', path: final }
}

/** @param {string} file @returns {VmArtifactsFailed} */
export function alteredAfterCheck(file) {
  return failed(`The cached ${file} no longer matches its pinned SHA-256; Kovo deleted it. Retry to download it again.`)
}

/** Stream the remaining bytes of `url` into `part`. @returns {Promise<VmArtifactsFailed | null>} */
async function fetchInto(ctx, { url, file, part, size, progress }) {
  let have = await fileSize(ctx, part)
  if (have > size) {
    await ctx.fs.rm(part, { force: true })
    have = 0
  }
  const base = progress.done
  const report = bytes => {
    progress.done = base + bytes
    progress.onProgress({
      step: 'download', file, bytes, totalBytes: size, overallBytes: progress.done, overallTotalBytes: progress.total,
    })
  }
  if (have === size) {
    report(have)
    return null
  }
  log(ctx, `download ${file}: ${url}${have > 0 ? ` (resuming at byte ${have})` : ''}`)
  let res
  try {
    res = await ctx.fetch(url, { headers: have > 0 ? { Range: `bytes=${have}-` } : {} })
  } catch (err) {
    return failed(`Downloading ${file} from ${url} failed (${errText(err)}). Check the network connection, then retry.`)
  }
  const resumed = have > 0 && res.status === 206 && rangeStart(res.headers.get('content-range')) === have
  if (!resumed && res.status !== 200) {
    if (res.status === 206) await ctx.fs.rm(part, { force: true })
    return failed(
      res.status === 404
        ? `Alpine no longer serves ${file} at ${url} (HTTP 404). Alpine replaces package builds in place, so this ` +
            "Kovo build's pinned VM packages are out of date; a newer Kovo carries fresh pins."
        : `Downloading ${file} from ${url} failed with HTTP ${res.status}. Retry in a moment.`,
      res.status === 404,
    )
  }
  if (!res.body) return failed(`Downloading ${file} from ${url} returned no body (HTTP ${res.status}). Retry in a moment.`)
  let received = resumed ? have : 0
  const out = await ctx.fs.open(part, resumed ? 'a' : 'w')
  /** @type {unknown} */
  let streamError = null
  try {
    for await (const chunk of res.body) {
      if (received + chunk.length > size) {
        received += chunk.length
        break
      }
      await out.write(chunk)
      received += chunk.length
      report(received)
    }
  } catch (err) {
    streamError = err
  } finally {
    await out.close()
  }
  if (received > size) {
    await ctx.fs.rm(part, { force: true })
    return failed(`Downloading ${file} from ${url} returned more than its pinned ${size} bytes; Kovo deleted it.`)
  }
  if (streamError !== null) {
    return failed(
      `Downloading ${file} was interrupted at ${received} of ${size} bytes (${errText(streamError)}). ` +
        'The partial file is kept; a retry resumes it.',
    )
  }
  if (received !== size) {
    return failed(
      `Downloading ${file} stopped at ${received} of ${size} bytes. The partial file is kept; a retry resumes it.`,
    )
  }
  return null
}

/** @param {string | null} header e.g. `bytes 100-199/200` @returns {number} start offset, or -1 */
function rangeStart(header) {
  if (!header?.startsWith('bytes ')) return -1
  const start = Number.parseInt(header.slice('bytes '.length), 10)
  return Number.isFinite(start) ? start : -1
}

/** @param {readonly ('sha256' | 'sha512')[]} algorithms @returns {Promise<{ size: number, sha256?: string, sha512?: string }>} */
async function hashFile(ctx, path, algorithms) {
  const hashes = algorithms.map(name => ({ name, hash: createHash(name) }))
  const fh = await ctx.fs.open(path, 'r')
  const buf = Buffer.alloc(READ_CHUNK_BYTES)
  let size = 0
  try {
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null)
      if (bytesRead === 0) break
      for (const { hash } of hashes) hash.update(buf.subarray(0, bytesRead))
      size += bytesRead
    }
  } finally {
    await fh.close()
  }
  return { size, ...Object.fromEntries(hashes.map(({ name, hash }) => [name, hash.digest('hex')])) }
}

async function fileSize(ctx, path) {
  try {
    return (await ctx.fs.stat(path)).size
  } catch (err) {
    if (isMissing(err)) return 0
    throw err
  }
}

/** Hash every byte of `path` against its pin. @returns {Promise<'match' | 'missing' | 'mismatch'>} */
export async function pinState(ctx, path, sha256) {
  try {
    return (await hashFile(ctx, path, ['sha256'])).sha256 === sha256 ? 'match' : 'mismatch'
  } catch (err) {
    if (isMissing(err)) return 'missing'
    throw err
  }
}

export function isMissing(err) {
  return err instanceof Error && 'code' in err && err.code === 'ENOENT'
}

export function errText(err) {
  return err instanceof Error ? err.message : String(err)
}

export function log(ctx, msg) {
  ctx.log(`[runtime/vm-artifacts] ${msg}`)
}
