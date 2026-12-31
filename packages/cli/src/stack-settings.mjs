// Which values the settings of the Kovo stack can have, wherever they come from: a flag, the environment, `.env`, or `kovo-cli.json`.
import { isIP } from 'node:net'
import { DEFAULT_BIND } from './stack-files.mjs'
import { CliError, parseIntOption } from './util.mjs'

/**
 * The bind lands verbatim in the compose short-syntax port mapping `"${KOVO_BIND_HOST}:${KOVO_PORT}:8000"`, whose
 * host_ip Compose only accepts as an IP literal. Normalize `localhost` (also healing a saved `kovo-cli.json` bind)
 * and refuse anything else here, before any state write, pin file or image pull. @param {unknown} raw
 */
export function stackBind(raw) {
  const bind = String(raw).trim()
  if (bind.toLowerCase() === 'localhost') return DEFAULT_BIND
  if (isIP(bind) === 0) throw new CliError(`--bind must be an IP address such as 127.0.0.1 (got "${bind}").`)
  return bind
}

/** @param {unknown} raw */
export const stackPort = raw => parseIntOption('port', String(raw), { min: 1, max: 65535 })

/** @param {unknown} raw */
export function stackProject(raw) {
  const project = String(raw)
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(project)) throw new CliError('KOVO_COMPOSE_PROJECT must be a lowercase compose project name.')
  return project
}
