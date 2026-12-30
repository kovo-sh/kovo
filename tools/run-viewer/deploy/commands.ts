/** Running other programs for a release: to build it on a worker, and to fetch, check and start it. Needs Node alone. */
import { spawnSync } from 'node:child_process'
import { delimiter, dirname } from 'node:path'

export const VIEWER = 'tools/run-viewer'
/** Unfinished folders start with a dot, so that nothing takes one for a release. */
export const UNFINISHED = '.unfinished-'

/** The settings of a viewer must not reach a build, or a server that is only being checked. */
export function childEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const own = Object.entries(process.env).filter(([name]) => !name.startsWith('KOVO_RUN_VIEWER_'))
  // A timer's PATH may lack npm, which is installed beside Node.
  const PATH = [process.env.PATH, dirname(process.execPath)].filter(Boolean).join(delimiter)
  return { ...Object.fromEntries(own), GIT_TERMINAL_PROMPT: '0', PATH, ...extra }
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
