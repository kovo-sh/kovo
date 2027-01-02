// The engine's copy of the app folder, where the engine cannot read the folder itself (Kovo's WSL distro, the Linux Kovo VM).
// Lab containers mount folders of it and write there, so a refresh never replaces it: `assets/lab-copy/merge.mjs` applies the
// app's own changes to it in place. It runs in a throwaway container that sees only the copy, because the lab may have left
// links in there that would lead a program of the engine's own machine anywhere. Only `kovo lab down` ends what the lab wrote.
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'

/** `merge`: keep what the lab wrote; `fresh`: the first copy after `kovo lab down`. @typedef {'merge' | 'fresh'} CopyMode */

/** Where the container finds the app as it is now. */
export const MERGE_NEXT = '/kovo-next'
/** The program, for the container's stdin. */
export const mergeProgram = () => readFileSync(new URL('../assets/lab-copy/merge.mjs', import.meta.url), 'utf8')

/**
 * The `docker run` / `docker create` arguments, after the verb, of the container that updates `copy`.
 * @param {{ copy: string, state: string, mounts: string[], image: string, mode: CopyMode }} input `copy`, `state`: folders on
 *   the engine's machine (`state` beside the copy, never in it); `mounts`: more `-v` flags; `image`: the Kovo server image
 */
export const mergeContainer = ({ copy, state, mounts, image, mode }) => [
  '--network', 'none', '--user', '0:0', '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
  '--security-opt', 'no-new-privileges', '-i', '-v', `${copy}:/kovo-copy`, '-v', `${state}:/kovo-state`, ...mounts,
  '--entrypoint', 'node', image, '--input-type=module', '-', mode, MERGE_NEXT, '/kovo-copy', '/kovo-state',
]

/** @param {string} home @param {string} project */
const downFile = (home, project) => join(home, 'labs', `${project}.copy-ended`)

/** `kovo lab down` removed the lab's containers: what they wrote into the copy ends too. @param {string} home @param {string} project */
export const endLabCopy = (home, project) => writeFileDurable(downFile(home, project), '', 0o600)

/**
 * Refresh the copy in the mode it is due for.
 * @template {{ kind: string }} R @param {string} home @param {string} project @param {(mode: CopyMode) => Promise<R>} refresh
 * @returns {Promise<R>}
 */
export async function refreshLabCopy(home, project, refresh) {
  const ended = existsSync(downFile(home, project))
  const result = await refresh(ended ? 'fresh' : 'merge')
  if (ended && (result.kind === 'mirrored' || result.kind === 'imported')) rmSync(downFile(home, project), { force: true })
  return result
}
