// The programs of Kovo's own services in a lab that are no image of their own: files of the CLI's `assets/`, handed to the service
// read-only over `kovo-trust` (`lab-egress.mjs`), since the engine may not see the files of this computer.
import { readdirSync, readFileSync } from 'node:fs'

/**
 * @param {string} folder where the service finds them @param {string[]} paths files of `assets/`, or folders of modules; they stay at
 *   the same places from each other @returns {{ path: string, content: string }[]}
 */
export function programFiles(folder, paths) {
  const assets = new URL('../assets/', import.meta.url)
  const inFolder = path => readdirSync(new URL(path, assets)).filter(name => name.endsWith('.mjs')).sort().map(name => `${path}/${name}`)
  const files = paths.flatMap(path => (path.endsWith('.mjs') ? [path] : inFolder(path)))
  return files.map(path => ({ path: `${folder}/${path}`, content: readFileSync(new URL(path, assets), 'utf8') }))
}
