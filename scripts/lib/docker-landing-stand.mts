/**
 * Who of a landing's Docker suites runs or waits now, on a board of its own beside the admission board (`fileBoard`): each
 * landing suite (merge-docker-suite.mts) stands there from before its first pick until it ends. The admission board cannot
 * say it: it names a pick only while the pick waits, and a kernel check of a `critical` job looks the same there.
 *
 * A pre-queue check reads it (merge-stream.sh `run_docker_fidelity`): while a landing suite stands, the check starts none
 * and stops those it runs, without a verdict. Landing suites never read it, so none stops another. An entry belongs to
 * the suite's own process, and a reader removes it once that process is gone, however it ended.
 *
 *   node scripts/lib/docker-landing-stand.mts
 *
 * Prints the board's directory, which need not exist (empty: picks share no board, and no landing can be seen). Exit:
 * 0 no landing suite stands, LANDING_STANDS_EXIT one does, 1 the board cannot be read, 2 usage.
 */
import { dirname, join } from 'node:path'
import { admissionBoardDir, fileBoard } from './pool-scheduler-priority.mts'

const BOARD_DIR = 'pool-docker-landings'
/** Its own code: a crash (1) or a usage error (2) never looks like a landing. merge-stream.sh knows it by number. */
const LANDING_STANDS_EXIT = 3

function boardDir(env: NodeJS.ProcessEnv): string | null {
  const dir = admissionBoardDir(env)
  return dir === null ? null : join(dirname(dir), BOARD_DIR)
}

/** This process runs a landing's suite `test`, from now until the returned function is called or the process is gone. */
export function standDockerLanding(test: string, env: NodeJS.ProcessEnv): () => void {
  const dir = boardDir(env)
  if (dir === null) return () => {}
  const board = fileBoard(dir)
  const owner = `suite-${process.pid}`
  const said = (what: string, act: () => void) => {
    try {
      act()
    } catch (err) {
      // It orders work only: the suite runs all the same.
      process.stderr.write(`DOCKER_LANDING_BOARD_${what}_FAILED (${(err as Error).message})\n`)
    }
  }
  const since = Date.now()
  const entry = { owner, pid: process.pid, job: test, priority: 'critical', since, nodes: [] }
  said('WRITE', () => board.put(owner, entry))
  return () => said('DROP', () => board.drop(owner))
}

function main(argv: readonly string[]): number {
  if (argv.length > 0) {
    process.stderr.write('usage: docker-landing-stand.mts\n')
    return 2
  }
  const dir = boardDir(process.env)
  const stands = dir !== null && fileBoard(dir).list().length > 0
  process.stdout.write(`${dir ?? ''}\n`)
  return stands ? LANDING_STANDS_EXIT : 0
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
