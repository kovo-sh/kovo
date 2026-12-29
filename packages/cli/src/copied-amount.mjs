// How much of a folder a copy has brought so far, for a copy that is one stream of `tar`. Nobody says beforehand how long that stream
// gets, so what counts is what is in the files: their sizes are added up beside the copy, and the stream says where they are in it.
import { lstat, readdir } from 'node:fs/promises'
import { join } from 'node:path'
import { knownAmount } from './terminal-progress.mjs'

const BLOCK = 512
/** What the type of a tar entry says when the entry is a file: `0`, or nothing in an old archive. */
const FILE_TYPES = new Set([0x30, 0])

/**
 * The bytes in the files below a folder; null once `stopped` says that nobody wants to know any more.
 * @param {string} folder @param {string} without the name of the folders to leave out @param {() => boolean} stopped
 * @returns {Promise<number | null>}
 */
async function bytesIn(folder, without, stopped) {
  if (stopped()) return null
  const entries = (await readdir(folder, { withFileTypes: true })).filter(({ name }) => name !== without)
  const files = await Promise.all(entries.filter(entry => entry.isFile()).map(({ name }) => lstat(join(folder, name))))
  let sum = files.reduce((all, { size }) => all + size, 0)
  for (const { name } of entries.filter(entry => entry.isDirectory())) {
    const below = await bytesIn(join(folder, name), without, stopped)
    if (below === null) return null
    sum += below
  }
  return sum
}

/** The size in the header of a tar entry: octal digits, or for 8 GB and more a number in base 256. @param {Buffer} header */
function sizeIn(header) {
  if (header[124] & 0x80) return Number(header.readBigUInt64BE(128))
  return Number.parseInt(header.toString('latin1', 124, 136), 8) || 0
}

/** Reads a stream of `tar` piece by piece. @returns {(piece: Buffer) => number} how much of what is in its files has come so far */
export function tarContent() {
  let header = Buffer.alloc(0)
  /** Left of this entry: what is in the file, and what is not (the rest of its last block, or an entry that is no file). */
  let content = 0
  let other = 0
  let sum = 0
  return piece => {
    let at = 0
    while (at < piece.length) {
      if (content > 0) {
        const got = Math.min(content, piece.length - at)
        content -= got
        sum += got
        at += got
      } else if (other > 0) {
        const got = Math.min(other, piece.length - at)
        other -= got
        at += got
      } else {
        const got = piece.subarray(at, at + BLOCK - header.length)
        header = Buffer.concat([header, got])
        at += got.length
        if (header.length < BLOCK) continue
        const size = sizeIn(header)
        content = FILE_TYPES.has(header[156]) ? size : 0
        other = Math.ceil(size / BLOCK) * BLOCK - content
        header = Buffer.alloc(0)
      }
    }
    return sum
  }
}

/**
 * Tells how far the copy of a folder is. A folder that cannot be read has no amount: what is wrong with it, the copy itself says.
 * @param {string} folder @param {string} without the name of the folders the copy leaves out
 * @param {(amount: import('./terminal-progress.mjs').Amount | null) => void} onAmount
 * @returns {{ onPiece: (piece: Buffer) => void, end: () => void }} `onPiece` gets every piece of the stream
 */
export function copiedAmount(folder, without, onAmount) {
  let ended = false
  let total = NaN
  const come = tarContent()
  bytesIn(folder, without, () => ended).then(bytes => (total = bytes ?? NaN), () => {})
  return {
    onPiece: piece => {
      const amount = knownAmount(come(piece), total, 'bytes')
      if (amount !== null) onAmount(amount)
    },
    end: () => {
      ended = true
      onAmount(null)
    },
  }
}
