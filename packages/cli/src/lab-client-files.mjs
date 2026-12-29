// The files the Docker client reads while a lab is built: the exported base images, the Dockerfiles, the builder's settings. The client
// runs on this computer, except in Kovo's WSL distro, which sees none of its files: there they are given to it, or made in it.
import { mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { extractPlainTar } from './extract-tgz.mjs'
import { runtimeCommandContext } from './runtime/index.mjs'
import { toWslPath } from './runtime/windows-engine.mjs'
import { giveFolder, runInDistro, takeFolder } from './runtime/windows-files.mjs'
import { wslFailure } from './runtime/windows-host.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {object} ClientFiles every folder is named by its path on this computer
 * @property {(folder: string) => string} seen the folder's path for the client
 * @property {(folder: string) => Promise<{ kind: 'given' } | { kind: 'failed', reason: string }>} give let the client read what is in
 *   the folder now
 * @property {(folder: string) => Promise<void>} clear remove the folder, wherever it is
 * @property {(engine: LabEngine, folder: string, image: string[]) => Promise<RunResult>} save export an image; `image`: the last
 *   arguments of `docker save`
 * @property {(folder: string) => Promise<string>} index unpack what `save` exported into the folder, and read its `index.json`
 */

/** @type {ClientFiles} */
export const FILES_HERE = Object.freeze({
  seen: folder => folder,
  give: async () => ({ kind: 'given' }),
  clear: async folder => rmSync(folder, { recursive: true, force: true }),
  save: (engine, folder, image) => engine.docker(['save', ...image.slice(0, -1), '-o', `${folder}.tar`, ...image.slice(-1)]),
  index: async folder => {
    mkdirSync(folder)
    try {
      await extractPlainTar(`${folder}.tar`, folder)
    } finally {
      rmSync(`${folder}.tar`, { force: true })
    }
    return readFileSync(join(folder, 'index.json'), 'utf8')
  },
})

/** Unpacked as it comes, so an image is on the disk once. It fails when either of the two does. */
const SAVE = 'set -o pipefail; rm -rf "$1"; mkdir -p "$1"; to=$1; shift; docker save "$@" | tar -xf - -C "$to"'

/** Without what tar says about an archive that Docker did not write. @param {string} stderr */
function dockersWords(stderr) {
  const own = stderr.split('\n').filter(line => line.trim() !== '' && !line.startsWith('tar: '))
  return own.length > 0 ? `${own.join('\n')}\n` : stderr
}

/** @param {import('./lab-boot-result.mjs').LabCtx} ctx @returns {ClientFiles} */
export function filesInDistro(ctx) {
  const host = runtimeCommandContext(ctx)
  /** The folders that this boot has put something in there. What a boot that broke off left goes with `dropEndedStarts`. */
  const put = new Set()
  return {
    seen: toWslPath,
    give: async folder => {
      put.add(folder)
      const gave = await giveFolder(host, folder)
      return gave.code === 0 ? { kind: 'given' } : { kind: 'failed', reason: wslFailure(gave) }
    },
    clear: async folder => {
      rmSync(folder, { recursive: true, force: true })
      if (![...put].some(path => path.startsWith(folder))) return
      const taken = await takeFolder(host, folder)
      if (taken.code !== 0) host.log(`windows: ${toWslPath(folder)} is left over: ${wslFailure(taken)}`)
    },
    save: async (_engine, folder, image) => {
      put.add(folder)
      const saved = await runInDistro(host, ['sh', '-c', SAVE, 'sh', toWslPath(folder), ...image])
      return { ...saved, stderr: dockersWords(saved.stderr) }
    },
    index: async folder => {
      const read = await runInDistro(host, ['cat', `${toWslPath(folder)}/index.json`])
      if (read.code !== 0) throw new Error(wslFailure(read))
      return read.stdout
    },
  }
}
