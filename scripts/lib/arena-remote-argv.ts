/**
 * `ssh <node> -- <argv>` for a remote arena cell. `ssh` joins its trailing args with spaces and the remote login shell
 * re-splits (and globs / expands) that string, so every argv element is POSIX single-quoted first: a
 * `--profile-filter` value, cassette dir or repo dir with spaces or shell metacharacters reaches the remote process as
 * exactly one, verbatim argument.
 */
import { shellQuote } from './pool-remote-run.mts'

export function sshArgv(node: string, argv: readonly string[]): string[] {
  return ['ssh', node, '--', argv.map(shellQuote).join(' ')]
}
