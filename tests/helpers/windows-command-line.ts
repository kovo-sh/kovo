/**
 * The guard for the commands of the CLI: Windows starts no program whose command line is longer than 32,767 characters, so
 * every command a test's process runner or engine gets is measured as it would be there, on any system. Written from the
 * rules of Windows and of Node (libuv `quote_cmd_arg`), not from the CLI's own code.
 */
import assert from 'node:assert/strict'

/** `CreateProcessW`: 32,767 characters, the zero at the end included. */
export const WINDOWS_LIMIT = 32_767

type Run = (...args: any[]) => unknown

/** An argument as Node writes it: bare unless it is empty or has a blank or a quote. */
function quoted(arg: string): string {
  if (arg !== '' && !/[ \t"]/.test(arg)) return arg
  // Backslashes count double before a quote, an escaped one or the closing one, and stand for themselves elsewhere.
  return `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`
}

/** Docker and Compose run in Kovo's own distro there, through `wsl`. */
const IN_DISTRO = ['C:\\Windows\\System32\\wsl.exe', '-d', 'kovo', '--exec']

export function windowsLine(command: string, args: readonly string[]): string {
  const argv = [command, ...args].map(String)
  return [...(command === 'docker' ? IN_DISTRO : []), ...argv].map(quoted).join(' ')
}

/** Why Windows would not start this command; null when it would. */
export function tooLongForWindows(command: string, args: readonly string[] = []): string | null {
  const { length } = windowsLine(command, args)
  if (length < WINDOWS_LIMIT) return null
  const longest = args.map(String).reduce((a, b) => (b.length > a.length ? b : a), '')
  const name = [command, ...args].slice(0, 8).map(arg => String(arg).slice(0, 60))
  return (
    `\`${name.join(' ')} …\` has ${length} characters as a command line, and Windows starts none of ${WINDOWS_LIMIT} or more. ` +
    `Its longest argument (${longest.length}) begins ${JSON.stringify(longest.slice(0, 60))}. Send what grows on standard input.`
  )
}

/** What did not fit. The CLI may catch the error below and go on, so the test file fails at its end as well. */
const refused = new Set<string>()
process.on('exit', () => {
  if (refused.size === 0) return
  process.exitCode = 1
  console.error([...refused].join('\n'))
})

function assertFits(command: string, args: readonly string[] | undefined): void {
  const problem = tooLongForWindows(command, args)
  if (problem === null) return
  refused.add(problem)
  assert.fail(problem)
}

/** A process runner, or a runtime's `exec`, whose every command must fit. */
export const fittingRunner = <R extends Run>(runner: R): R =>
  (async (command: string, args: string[], ...rest: unknown[]) => {
    assertFits(command, args)
    return runner(command, args, ...rest)
  }) as Run as R

/** A lab engine whose every docker and compose command must fit. */
export function fittingEngine<E extends { docker: Run; compose?: Run }>(engine: E): E {
  const checked =
    (run: Run, first: string[]) =>
    async (args: string[], ...rest: unknown[]) => {
      assertFits('docker', [...first, ...args])
      return run(args, ...rest)
    }
  const { docker, compose } = engine
  return {
    ...engine,
    docker: checked(docker, []),
    ...(compose === undefined ? {} : { compose: checked(compose, ['compose']) }),
  }
}
