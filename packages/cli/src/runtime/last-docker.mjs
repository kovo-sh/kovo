// The Docker that Kovo of this home last ran in, as the runtimes take it. Only a first setup looks for a Docker to reuse; from then
// on every command stays in that one (`stayIn` of each runtime), whatever else runs. `index.mjs` reads it from the record.
import { notStarted } from './docker-answer.mjs'
import { RESUME_COMMAND } from './macos-host.mjs'

/**
 * @typedef {{ kind: 'none' } | { kind: 'own' } | { kind: 'users', engine: string, host: string | null }} LastDocker
 *   `none`: Kovo never ran here. `own`: Kovo's own sandbox. `users`: one the user already had; `host`: where it answers, null when
 *   the record does not say (an older CLI wrote it, or it is the one the docker command uses by itself)
 * @typedef {{ own: boolean, engine: string, seenHome: (home: string) => string,
 *   docker: ((args: string[]) => Promise<{ code: number, stdout: string, stderr: string }>) | null }} OtherDocker a Docker that Kovo
 *   does not run in. `own`: Kovo's own sandbox; `seenHome`: a Kovo home as its compose sees it; `docker`: null while it is off
 */

/** @type {Extract<LastDocker, { kind: 'none' }>} */
export const NEVER_RAN = Object.freeze({ kind: 'none' })
/** @type {Extract<LastDocker, { kind: 'own' }>} */
export const OWN_DOCKER = Object.freeze({ kind: 'own' })

/** The user's own Docker is theirs to start: no other one is started in its place. */
export const usersDockerMissing = () =>
  ({ kind: /** @type {const} */ ('missing'), plan: 'The Docker that Kovo runs in does not answer. Start it.' })

/** {@link usersDockerMissing} for a command that only looks. */
export const usersDockerSilent = () => notStarted('The Docker that Kovo runs in does not answer')

/** {@link usersDockerMissing} for an install, which would otherwise set up a second, empty Kovo. */
export const usersDockerBlocked = () => ({
  kind: /** @type {const} */ ('blocked'),
  reason: 'Kovo runs in a Docker that was already on this computer, and it does not answer. Start it, then run setup again. ' +
    'If you removed that Docker for good, `kovo setup --reset --json` sets Kovo up from the start.',
  remediation: [{ title: 'Start that Docker, then run setup again', command: RESUME_COMMAND }],
})
