// Where the engine finds a path of the repo, and what to say when Kovo cannot reach the lab: for a boot and a restore.
import { posix, win32 } from 'node:path'

/** @typedef {import('./lab-boot-diagnostics.mjs').LabBootFixBy} LabBootFixBy */

/** Join repo-relative segments onto the engine's view of the repo (POSIX unless a Windows drive path). */
export function engineJoin(root, segments) {
  return (/^[A-Za-z]:[\\/]/.test(root) ? win32 : posix).join(root, ...segments)
}

/**
 * Hint for an origin Kovo cannot reach, from resolved vs expected addresses: only a name that resolves to the entry
 * container makes the listener the agent's problem.
 * @param {import('./lab-network.mjs').ReachDiagnosis} reach @param {{ origin: string, service: string,
 *   port: number | string, reason: string, retry: string }} what
 * @returns {{ fixBy: LabBootFixBy, hint: string }}
 */
export function unreachableHint(reach, what) {
  const head = `Kovo cannot reach ${what.origin} from its network (${what.reason}).`
  switch (reach.kind) {
    case 'resolves_to_app':
      return {
        fixBy: 'compose_file',
        hint:
          `${head} ${reach.alias} resolves to ${reach.expected}, the ${what.service} container, so nothing answers on port ` +
          `${what.port}: make ${what.service} listen on 0.0.0.0:${what.port}, or pass --service/--port for the right entry, then retry.`,
      }
    case 'resolves_elsewhere':
      return {
        fixBy: 'kovo',
        hint:
          `${head} ${reach.alias} resolves to ${reach.resolved.join(', ') || 'no address'} inside Kovo, but ${what.service} is at ` +
          `${reach.expected ?? 'no address'} on the lab network. This is a Kovo networking problem, not your lab file: ${what.retry}.`,
      }
    case 'unknown':
      return {
        fixBy: 'compose_file',
        hint:
          `${head} Kovo could not compare addresses (${reach.detail}). Check that ${what.service} is running and listens on ` +
          `0.0.0.0:${what.port}, then retry.`,
      }
    default:
      throw new Error(`unexpected reach diagnosis ${JSON.stringify(reach)}`)
  }
}
