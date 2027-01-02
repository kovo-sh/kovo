// The one way Kovo tries the download of an image again: after a connection that broke, with the pauses of its other downloads.
// A registry that wants no more requests gets none.
import { downloadFault } from './lab-boot-diagnostics.mjs'
import { output } from './lab-network.mjs'
import { RETRY_PAUSES_MS } from './stack-release.mjs'

/**
 * @typedef {'lab_file' | 'kovo'} NamedBy who chose the image. A mistyped registry looks like a computer without network, so only for
 *   an image Kovo itself names is "no such host" worth another try
 */

/** @type {Record<NamedBy, string[]>} */
const WORTH_ANOTHER_TRY = { lab_file: ['broken'], kovo: ['broken', 'offline'] }

/**
 * Run `pull` until it works, fails for a reason that another try does not help, or no pause is left.
 * @template {{ code: number, stdout: string, stderr: string }} R
 * @param {() => Promise<R>} pull its errors must be in the result, not only on the terminal
 * @param {{ namedBy: NamedBy, sleep: (ms: number) => Promise<unknown>, onRetry: () => void }} how `onRetry`: before each pause
 * @returns {Promise<R>} of the last try
 */
export async function pullWithRetry(pull, { namedBy, sleep, onRetry }) {
  for (let attempt = 0; ; attempt += 1) {
    const res = await pull()
    if (res.code === 0 || attempt === RETRY_PAUSES_MS.length) return res
    if (!WORTH_ANOTHER_TRY[namedBy].includes(downloadFault(output(res)).kind)) return res
    onRetry()
    await sleep(RETRY_PAUSES_MS[attempt])
  }
}
