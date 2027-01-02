/** Running other programs for a release: to build it on a worker, and to fetch, check and start it. Needs Node alone. */
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'

export const VIEWER = 'tools/run-viewer'
/** Unfinished folders start with a dot, so that nothing takes one for a release. */
export const UNFINISHED = '.unfinished-'

/** Where version managers put a user's programs. Only a login shell has these on its PATH; ssh's command and a timer do not. */
const USER_TOOLS = ['.local/share/mise/shims', '.local/bin', '.volta/bin']

/** What PATH has comes first, so that this only adds programs and never replaces one. */
function searchPath(): string {
  const user = USER_TOOLS.map(dir => join(homedir(), dir)).filter(dir => existsSync(dir))
  const own = (process.env.PATH ?? '').split(delimiter).filter(Boolean)
  return [...new Set([...own, dirname(process.execPath), ...user])].join(delimiter)
}

/** The settings of a viewer must not reach a build, or a server that is only being checked. */
export function childEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const own = Object.entries(process.env).filter(([name]) => !name.startsWith('KOVO_RUN_VIEWER_'))
  return { ...Object.fromEntries(own), GIT_TERMINAL_PROMPT: '0', PATH: searchPath(), ...extra }
}

/** The command's output. Throws with all of what it printed when it fails. */
export function run(
  command: string,
  args: readonly string[],
  cwd: string,
  { env = childEnv(), stdin = 'pipe' }: { env?: NodeJS.ProcessEnv; stdin?: 'pipe' | 'inherit' } = {},
): string {
  const done = spawnSync(command, args, {
    ...{ cwd, env, encoding: 'utf8', maxBuffer: Infinity, stdio: [stdin, 'pipe', 'pipe'] },
  })
  if (done.error) throw new Error(`${command} did not run: ${done.error.message}`)
  if (done.status === 0) return done.stdout
  const how = done.signal ?? `exit code ${done.status}`
  throw new Error(
    `${[command, ...args].join(' ')} failed (${how}):\n${done.stderr}${done.stdout}`.trim(),
  )
}
