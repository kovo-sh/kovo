// Gets one file from its publisher into a folder and proves that it is the one Kovo knows. It runs in a container of its own at every
// boot (`packages/cli/src/lab-firestore-emulator.mjs`), which hands it this text on stdin. The file appears under its name only when
// its size and its hash fit, so whoever mounts the folder never sees a part of it, nor another file.
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { chmod, open, rename, rm, stat } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * @typedef {{ url: string, name: string, size: number, sha256: string }} KnownFile
 * @typedef {{ kind: 'here' } | { kind: 'downloaded' } | { kind: 'failed', why: 'connection' | 'refused' | 'other_file' | 'folder',
 *   said: string }} Fetched `here`: it was there already; `connection`: nothing came, or not all of it; `refused`: the publisher
 *   answered with something else than the file; `folder`: it could not be written
 */

/** @param {unknown} error */
const reasonOf = error => {
  const { message, cause } = /** @type {Error} */ (error)
  return cause instanceof Error ? `${message}: ${cause.message}` : message
}

/** @param {string} path @param {KnownFile} file */
async function isKnownFile(path, { size, sha256 }) {
  try {
    if ((await stat(path)).size !== size) return false
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === 'ENOENT') return false
    throw error
  }
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path)) hash.update(chunk)
  return hash.digest('hex') === sha256
}

/**
 * @param {KnownFile} file @param {string} dir @param {(done: number) => void} onBytes hears how much has come
 * @returns {Promise<Fetched>}
 */
export async function fetchKnownFile(file, dir, onBytes) {
  const failed = (why, said) => ({ kind: /** @type {const} */ ('failed'), why, said })
  const path = join(dir, file.name)
  // Only one container of this name runs at a time, so what stands there is what a broken download left.
  const part = `${path}.part`
  let out = null
  try {
    if (await isKnownFile(path, file)) return { kind: 'here' }
    await rm(path, { force: true })
    let answer
    try {
      answer = await fetch(file.url)
    } catch (error) {
      return failed('connection', reasonOf(error))
    }
    if (answer.status !== 200 || answer.body === null) return failed('refused', `it answered ${answer.status}`)
    out = await open(part, 'w')
    const hash = createHash('sha256')
    let done = 0
    const chunks = answer.body[Symbol.asyncIterator]()
    for (;;) {
      let next
      try {
        next = await chunks.next()
      } catch (error) {
        return failed('connection', `it broke off after ${done} of ${file.size} bytes (${reasonOf(error)})`)
      }
      if (next.done) break
      done += next.value.length
      if (done > file.size) break
      hash.update(next.value)
      await out.writeFile(next.value)
      onBytes(done)
    }
    if (done < file.size) return failed('connection', `it ended after ${done} of ${file.size} bytes`)
    if (done > file.size) return failed('other_file', `it is longer than ${file.size} bytes`)
    const digest = hash.digest('hex')
    if (digest !== file.sha256) return failed('other_file', `its SHA-256 is ${digest}, not ${file.sha256}`)
    await out.close()
    out = null
    await chmod(part, 0o444)
    await rename(part, path)
    return { kind: 'downloaded' }
  } catch (error) {
    return failed('folder', reasonOf(error))
  } finally {
    await out?.close()
    await rm(part, { force: true }).catch(() => {})
  }
}

/**
 * Reads a {@link KnownFile} from an environment variable and prints a line of JSON for each percent, then the result.
 * @param {string} variable @param {string} dir
 */
export async function fetchAsContainer(variable, dir) {
  const file = JSON.parse(String(process.env[variable]))
  let percent = -1
  const result = await fetchKnownFile(file, dir, done => {
    const now = Math.floor((done / file.size) * 100)
    if (now === percent) return
    percent = now
    console.log(JSON.stringify({ done }))
  })
  console.log(JSON.stringify(result))
}
