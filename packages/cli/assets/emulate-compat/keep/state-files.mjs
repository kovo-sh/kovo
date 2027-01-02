// The folder where the stand-ins' data stays while the lab is stopped: one file per service, replaced whole, and large
// objects (S3 files) beside it under their SHA-256, so storing one more file does not write the others again. The data
// holds tokens and webhook secrets, so only the layer's own user may read any of it. Every write reaches the disk before
// it takes the old file's place: a computer that loses power finds the old state or the new one. Beside each state is a mark,
// a file of one byte: whether changes made after that state could not be saved.
import { createHash, randomBytes } from 'node:crypto'
import { chmod, mkdir, open, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

const DIR_MODE = 0o700
const FILE_MODE = 0o600
const TEMPORARY = '.tmp-'
const HASH = /^[0-9a-f]{64}$/
/** The two values of a mark. */
const [ALL_SAVED, UNSAVED] = ['0', '1']

/**
 * @typedef {{ put: (bytes: Buffer) => string }} BlobSink where a state leaves its large objects: `put` returns the name to
 *   keep in the state
 * @typedef {{ get: (name: string) => Buffer }} BlobSource the large objects a saved state named
 * @typedef {{ kind: 'none' } | { kind: 'found', bytes: Buffer, blobs: BlobSource } | { kind: 'unreadable', why: string }}
 *   SavedState
 */

/** Make a rename or a removal in `dir` survive a power loss. @param {string} dir */
async function syncDir(dir) {
  const handle = await open(dir, 'r')
  try {
    await handle.sync()
  } finally {
    await handle.close()
  }
}

/** @param {string} dir @param {string} name @param {Buffer} bytes */
async function replaceFile(dir, name, bytes) {
  const temporary = join(dir, `${TEMPORARY}${randomBytes(8).toString('hex')}`)
  try {
    const handle = await open(temporary, 'wx', FILE_MODE)
    try {
      await handle.writeFile(bytes)
      await handle.sync()
    } finally {
      await handle.close()
    }
    await rename(temporary, join(dir, name))
  } catch (error) {
    await rm(temporary, { force: true })
    throw error
  }
  await syncDir(dir)
}

/** @param {string} dir */
async function ownFolder(dir) {
  await mkdir(dir, { recursive: true, mode: DIR_MODE })
  await chmod(dir, DIR_MODE)
  // What a stop in the middle of a write left behind.
  for (const name of await readdir(dir)) if (name.startsWith(TEMPORARY)) await rm(join(dir, name), { force: true })
}

/**
 * Open the folder, or throw when this user may not write there.
 * @param {string} dir
 */
export async function openStateFiles(dir) {
  await ownFolder(dir)
  const stateFile = service => `${service}.state`
  const markFile = service => `${service}.unsaved`
  const blobDir = service => join(dir, `${service}.blobs`)
  /** The blobs on disk, by service. @type {Map<string, Set<string>>} */
  const stored = new Map()
  /** A buffer's name, so an unchanged object is hashed once. @type {WeakMap<Buffer, string>} */
  const names = new WeakMap()
  const nameOf = bytes => {
    let name = names.get(bytes)
    if (name === undefined) names.set(bytes, (name = createHash('sha256').update(bytes).digest('hex')))
    return name
  }

  return {
    /** @param {string} service @returns {Promise<SavedState>} */
    async read(service) {
      const folder = blobDir(service)
      await ownFolder(folder)
      const found = (await readdir(folder)).filter(name => HASH.test(name))
      stored.set(service, new Set(found))
      try {
        const bytes = await readFile(join(dir, stateFile(service)))
        const blobs = new Map()
        for (const name of found) {
          const blob = await readFile(join(folder, name))
          if (nameOf(blob) === name) blobs.set(name, blob)
        }
        const get = name => {
          const blob = blobs.get(name)
          if (blob === undefined) throw new Error('a stored file is missing or damaged')
          return blob
        }
        return { kind: 'found', bytes, blobs: { get } }
      } catch (error) {
        if (error?.code === 'ENOENT') return { kind: 'none' }
        return { kind: 'unreadable', why: String(error?.code ?? error) }
      }
    },
    /** Collect a state's large objects while it is put together. @returns {BlobSink & { all: Map<string, Buffer> }} */
    collect() {
      /** @type {Map<string, Buffer>} */
      const all = new Map()
      return {
        all,
        put(bytes) {
          const name = nameOf(bytes)
          all.set(name, bytes)
          return name
        },
      }
    },
    /** @param {string} service @param {Buffer} bytes @param {Map<string, Buffer>} blobs every one the state names */
    async write(service, bytes, blobs) {
      const folder = blobDir(service)
      const have = stored.get(service) ?? new Set()
      for (const [name, blob] of blobs) {
        if (have.has(name)) continue
        await replaceFile(folder, name, blob)
        have.add(name)
      }
      await replaceFile(dir, stateFile(service), bytes)
      for (const name of [...have]) {
        if (blobs.has(name)) continue
        await rm(join(folder, name), { force: true })
        have.delete(name)
      }
      stored.set(service, have)
    },
    /** Whether the mark of `service` says that changes were not saved. It makes the file for {@link setMark}. @param {string} service */
    async readMark(service) {
      try {
        return (await readFile(join(dir, markFile(service)), 'utf8')) === UNSAVED
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
        await replaceFile(dir, markFile(service), Buffer.from(ALL_SAVED))
        return false
      }
    },
    /**
     * Change the mark in place: that takes neither room for a new file nor the right to make one, and a save may just have
     * failed for want of either.
     * @param {string} service @param {boolean} unsaved
     */
    setMark: (service, unsaved) =>
      writeFile(join(dir, markFile(service)), unsaved ? UNSAVED : ALL_SAVED, { flag: 'r+', flush: true }),
    /** What this start found, for `kovo` to read. @param {string} name @param {unknown} report */
    report: (name, report) => replaceFile(dir, name, Buffer.from(JSON.stringify(report))),
  }
}

/** @typedef {Awaited<ReturnType<typeof openStateFiles>>} StateFiles */
