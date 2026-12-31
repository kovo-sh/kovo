// Installs the packages of the lab's Neon Auth from npm, by the lockfile beside this file, into a folder that all labs share. It runs
// in a container of its own at every boot (`packages/cli/src/lab-shared-downloads.mjs`), which hands it this text on stdin. The
// folder appears under its name only when npm has checked every package against its SHA-512 in the lockfile, so whoever mounts it
// never sees a part of it. No script of a package runs.
import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * @typedef {import('../lab-firestore/fetch-emulator.mjs').Fetched} Fetched
 * @typedef {{ name: string, files: Record<string, string> }} Packages `name`: of the folder; `files`: `package.json` and its lockfile
 * @typedef {(folder: string, cache: string) => Promise<{ code: number, said: string }>} Npm
 */

/** Kovo tries again itself, and what has come stays in the cache until all of it is there. @type {Npm} */
const npmCi = (folder, cache) =>
  new Promise(resolve => {
    const quiet = ['--no-audit', '--no-fund', '--no-update-notifier']
    const args = ['ci', '--omit=dev', '--ignore-scripts', ...quiet, '--fetch-retries=0', '--cache', cache]
    execFile('npm', args, { cwd: folder, maxBuffer: Infinity }, (error, _, said) => resolve({ code: error === null ? 0 : 1, said }))
  })

const OF_THE_FOLDER = ['ENOSPC', 'EDQUOT', 'EACCES', 'EPERM', 'EROFS', 'EIO']

/** Only npm's code: its other words can hold the address of a proxy. @param {string} said @returns {Fetched} */
function failure(said) {
  const code = /^npm error code (\S+)$/m.exec(said)?.[1] ?? 'no code'
  const failed = why => ({ kind: /** @type {const} */ ('failed'), why, said: `npm stopped with ${code}` })
  if (code === 'EINTEGRITY') return failed('other_file')
  if (OF_THE_FOLDER.includes(code)) return failed('folder')
  return failed(/^E\d{3}$/.test(code) ? 'refused' : 'connection')
}

/** @param {Packages} packages @param {string} dir @param {() => void} onBegin @param {Npm} [npm] @returns {Promise<Fetched>} */
export async function fetchPackages({ name, files }, dir, onBegin, npm = npmCi) {
  const folder = join(dir, name)
  const [part, cache] = [`${folder}.part`, `${folder}.cache`]
  try {
    if (existsSync(folder)) return { kind: 'here' }
    onBegin()
    // Only one container of this name runs at a time, so what stands there is what a broken download left.
    await rm(part, { recursive: true, force: true })
    await mkdir(part)
    for (const [file, text] of Object.entries(files)) await writeFile(join(part, file), text)
    const { code, said } = await npm(part, cache)
    if (code !== 0) return failure(said)
    await rm(cache, { recursive: true, force: true })
    await rename(part, folder)
    return { kind: 'downloaded' }
  } catch (error) {
    const { code, message } = /** @type {NodeJS.ErrnoException} */ (error)
    return { kind: 'failed', why: 'folder', said: code ?? message }
  }
}

/** Prints that it begins, if it has to, then the result. @param {Packages} packages @param {string} dir */
export async function fetchAsContainer(packages, dir) {
  console.log(JSON.stringify(await fetchPackages(packages, dir, () => console.log(JSON.stringify({ done: 0 })))))
}
