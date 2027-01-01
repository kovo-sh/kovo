// Does a Docker answer? Every look for an engine asks for its version alone, and the answer is read here, because the exit code does
// not say it: with no engine, the docker clients 24 and 26 (Debian 13) end with 0 and an empty line, and 28 and 29 with 1. So does
// a docker program that is empty: the shell that `env` falls back to runs it as a script that succeeds.

/** The `docker` arguments that ask an engine for its version. */
export const ENGINE_VERSION_ARGS = Object.freeze(['info', '--format', '{{.ServerVersion}}'])

/**
 * What a docker client said to {@link ENGINE_VERSION_ARGS}.
 * @param {{ code: number, stdout: string }} res
 * @returns {{ kind: 'answers', version: string } | { kind: 'silent' }} `silent`: no engine is behind this client
 */
export function engineAnswer({ code, stdout }) {
  const version = String(stdout ?? '').trim()
  return code === 0 && version !== '' ? { kind: 'answers', version } : { kind: 'silent' }
}

/**
 * @typedef {{ kind: 'not_started', reason: string }} NotStarted a command that only looks, which starts and installs nothing, cannot
 *   ask the Docker that Kovo runs in. `reason`: a clause without its period. Each `look` of a system makes one of everything it can find but
 *   a Docker that answers. What only a build or a start needs is no reason: where a plugin of the docker client is missing or too old, the
 *   look asks Docker all the same
 */

/** @param {string} reason @returns {NotStarted} */
export const notStarted = reason => ({ kind: 'not_started', reason })

/** Ends a {@link NotStarted} reason where not Docker is the trouble but the program that asks it. */
export const NO_CLIENT = 'the docker program that Kovo runs is missing or damaged'
