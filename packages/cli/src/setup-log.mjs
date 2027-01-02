// `~/.kovo/logs/setup.log`: one timestamped line per setup step, image prefetch and image load, so a slow
// restart-to-healthy can be traced to the step that spent the time, and the whole output of a
// lab's failed `docker compose up` (`lab-up-failure.mjs`, scrubbed of the lab's secrets). Never secrets.
import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'

export const setupLogFile = home => join(home, 'logs', 'setup.log')

/** Append one line; logging must never fail setup, so a write error goes to the returned result only. */
export function appendSetupLog(home, line) {
  try {
    mkdirSync(join(home, 'logs'), { recursive: true, mode: 0o700 })
    appendFileSync(setupLogFile(home), `${new Date().toISOString()} ${line}\n`, { mode: 0o600 })
    return { kind: 'logged' }
  } catch (error) {
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
}
