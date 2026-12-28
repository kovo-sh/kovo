// What the checks behind the Linux root fixes answer: one step of the root script, everything that script can fix, or a
// problem that only the user can solve, with the words for it.
import { RESUME_COMMAND } from './linux-host.mjs'

/**
 * @typedef {{ change: string, undo: string, lines: string[], ledger?: string }} RootStep one change of the root script:
 *   its shell `lines` with the plain words the user reads before running them, and how to undo it (each a short phrase);
 *   a step that installs a package also has its `<manager>:<package>` ledger entry
 * @typedef {{ kind: 'fixes', reasons: string[], steps: RootStep[] }} HostFixes what the root script can fix (no steps: nothing)
 * @typedef {{ kind: 'blocked', reason: string, remediation: import('./linux.mjs').Remediation[], reasons: string[],
 *   steps: RootStep[], because?: 'no_systemd' }} HostBlocked something Kovo's root script cannot fix; `reasons` and `steps` are
 *   the rest, which it can. `because`: {@link import('./linux.mjs').InstallResult}
 */

/**
 * What only the user can do comes first and has no command; continuing setup is the step after it.
 * @param {string} title @returns {import('./linux.mjs').Remediation[]}
 */
export const userThenSetup = title => [
  { title, command: null },
  { title: 'When that is done, continue setup', command: RESUME_COMMAND },
]

/** @param {string} reason @param {string} title what only the user can do @returns {HostBlocked} */
export const onlyUserCan = (reason, title) => ({ kind: 'blocked', reason, remediation: userThenSetup(title), reasons: [], steps: [] })
