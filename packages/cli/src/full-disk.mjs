// @ts-check
// A full disk in the words of Kovo: which disk it is, and what to do. Docker, Node.js and a job that could not even write down why it
// stopped each tell it in their own way, and the last one not at all.
import { readdirSync, statfsSync, statSync } from 'node:fs'
import { isAbsolute, join, relative } from 'node:path'
import { runDir } from './openrouter-signin.mjs'

/** The one sentence. @param {string} disk "Kovo's folder (/home/ines/.kovo)" */
export const diskIsFull = disk => `The disk with ${disk} is too full for Kovo to go on. Make room on it, then go on.`

/** @param {string} home */
const kovosFolder = home => `Kovo's folder (${home})`

/** What the system says of a full disk, wherever Docker met it. */
const NO_SPACE = /no space left on device/i

/**
 * Why Docker could not store an image, when its disk is full; null when that is not why. Only for a download: elsewhere Linux has the
 * same words for other limits.
 * @param {string} said Docker's own output @param {{ home: string, engine: string }} at the engine whose disk that is
 * @returns {string | null} the sentence, with the line of Docker's that says it
 */
export function imageDiskFull(said, { home, engine }) {
  const line = said.split(/\r?\n/).findLast(text => NO_SPACE.test(text))
  if (line === undefined) return null
  // Kovo's own Docker on Linux keeps its images there. Every other one has a disk of its own, or may have.
  const disk = engine === 'kovo-rootless-docker' ? kovosFolder(home) : "Docker's images"
  return `${diskIsFull(disk)} Docker said: "${line.trim()}"`
}

/**
 * What to say of `error`: the full disk instead of Node's bare "ENOSPC: no space left on device, write", else its own message.
 * @param {any} error @param {() => string} homeOf asked only for a full disk: an error must be told also where no home is known
 * @returns {string}
 */
export function saidOf(error, homeOf) {
  if (error?.code !== 'ENOSPC') return String(error?.message ?? error)
  const home = homeOf()
  // Node names the file only where it could not even make it.
  const inside = typeof error.path === 'string' ? relative(home, error.path) : ''
  return diskIsFull(inside.startsWith('..') || isAbsolute(inside) ? error.path : kovosFolder(home))
}

/**
 * The sentence, when the disk with `home` has almost no room left: less than Kovo's own small files take, which it writes anew as it
 * goes on (its settings, setup's progress, the records of its jobs). A job that met such a disk could not write down why it stopped.
 * @param {string} home @returns {string | null}
 */
export function fullDiskNow(home) {
  const { bavail, bsize } = statfsSync(home)
  const blocks = [home, runDir(home)].flatMap(folder =>
    readdirSync(folder, { withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(({ name }) => Math.ceil((statSync(join(folder, name), { throwIfNoEntry: false })?.size ?? 0) / bsize)),
  )
  return bavail < blocks.reduce((sum, one) => sum + one, 0) ? diskIsFull(kovosFolder(home)) : null
}
