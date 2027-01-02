/**
 * `node --test <files>` typed in a coding session's shell runs as `scripts/session-tests.mts <files>` does, so a free
 * tests-only machine can take files of it (session-tests-run.mts).
 *
 * The place: an alias `node` in the shells that Claude Code starts for the session, from the file it sources before each
 * command (`CLAUDE_ENV_FILE`). No other program meets an alias: what a script, a hook, `timeout`, `xargs` or a test starts
 * finds the real node on PATH. The alias names a small sh script, which becomes the real node (`exec`, same pid) for
 * every command but the plain one below. With `.test.mjs` files it gets the merge gate's preload, so that no run forces
 * each small file onto the disk (`noForcedWrites`).
 *
 * Plain: `--test`, perhaps `--test-concurrency=<n>`, then test files of the session's worktree, from its top folder, none
 * of which needs Docker or KVM, in the environment the shell started with. A machine does not get a variable set for one
 * run (`SEED=7 node --test ...`), so its answer would be about another run.
 *
 * `KOVO_SESSION_TESTS=off` in front of the command: the real node.
 */
import { readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import { join, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { noForcedWrites, runSessionTests } from './session-tests-run.mts'
import { shellQuote } from './shell-quote.mts'
import { POOL_ONLY_RE } from './tests-only-failures.mts'

/**
 * A checksum of the exported variables. Left out: what each shell sets by itself, and the folder that Claude Code puts in
 * front of PATH for its own `rm`, which it may do after it has read the file.
 */
const ENV_SUM =
  "env | grep -Ev '^(_|PWD|OLDPWD|SHLVL|KOVO_SESSION_ENV)=' | " +
  "sed -E 's#^PATH=([^:]*/rm-guard/[0-9a-f]+:)+#PATH=#' | LC_ALL=C sort | cksum"

/** Write the two files into `dir`, which lives as long as the session; returns the variable that points Claude Code to them. */
export function sessionNodeEnv(dir: string, worktree: string): { CLAUDE_ENV_FILE: string } {
  const node = join(dir, 'session-node')
  const ours = [fileURLToPath(import.meta.url), realpathSync(worktree)].map(shellQuote).join(' ')
  const script = `#!/bin/sh
was=$KOVO_SESSION_ENV
unset KOVO_SESSION_ENV
for arg in "$@"; do
  [ "$arg" = --test ] || continue
  [ "$KOVO_SESSION_TESTS" != off ] && [ "$was" = "$(${ENV_SUM})" ] && exec node ${ours} "$@"
  break
done
exec node "$@"
`
  writeFileSync(node, script, { mode: 0o700 })
  const file = join(dir, 'session-shell.sh')
  const shell = `unset CLAUDE_ENV_FILE
alias node="KOVO_SESSION_ENV='$(${ENV_SUM})' ${shellQuote(node)}"
`
  writeFileSync(file, shell, { mode: 0o600 })
  return { CLAUDE_ENV_FILE: file }
}

const TEST_FILE_RE = /\.test\.[cm]?[jt]s$/
const CONCURRENCY_RE = /^--test-concurrency=([1-9]\d*)$/

function isPlainFile(file: string, worktree: string): boolean {
  if (!TEST_FILE_RE.test(file) || !statSync(file, { throwIfNoEntry: false })?.isFile()) return false
  if (!realpathSync(file).startsWith(worktree + sep)) return false
  return !new RegExp(POOL_ONLY_RE).test(readFileSync(file, 'utf8'))
}

/** The files of a plain run and its `--test-concurrency`; null: any other command. */
function plainRun(
  args: readonly string[],
  worktree: string,
): { readonly files: readonly string[]; readonly jobs: string | null } | null {
  const first = args.findIndex(a => !a.startsWith('-'))
  if (first < 0 || process.cwd() !== worktree) return null
  let jobs: string | null = null
  for (const flag of args.slice(0, first)) {
    const n = CONCURRENCY_RE.exec(flag)?.[1]
    if (n) jobs = n
    else if (flag !== '--test') return null
  }
  const files = args.slice(first)
  // `--test` behind the first file is an argument of that file, and no file itself.
  return files.every(f => isPlainFile(f, worktree)) ? { files, jobs } : null
}

if (import.meta.main) {
  const [worktree = '', ...args] = process.argv.slice(2)
  const run = plainRun(args, worktree)
  const node = ['node', ...noForcedWrites(worktree, args), ...args]
  if (run === null) process.execve?.(process.execPath, node, process.env)
  else
    process.exitCode = await runSessionTests(run.files, {
      cwd: worktree,
      env: run.jobs ? { ...process.env, KOVO_FAST_TEST_JOBS: run.jobs } : process.env,
      out: line => void process.stdout.write(`${line}\n`),
    })
}
