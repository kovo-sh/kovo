/**
 * Command line of the one guarded push (public-push.mts) for shell callers (`merge-stream.sh --push`).
 *
 *   node scripts/lib/public-push-cli.mts --repo <dir> --branch <branch>                 pushes the local branch to origin
 *   node scripts/lib/public-push-cli.mts --repo <dir> --branch <branch> --check <sha>   only asks whether <sha> may be
 *                                        pushed as <branch>: before the local branch moves to it
 *
 * Exit 0 pushed / may be pushed, 1 git push failed, 2 usage, 3 private content, 75 no verdict (the check could not run).
 * A refusal is ledgered like a refused landing (merge-batch-push-incident.mts).
 */
import { parseArgs } from 'node:util'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { LANDING_GIT_TIMEOUT_MS, defaultRunHook } from './merge-batch-publish.mts'
import { formatLandingPushBlockedLine, recordPushRefusal } from './merge-batch-push-incident.mts'
import { type RefusedPush, checkPublic, pushPublic } from './public-push.mts'
import { gitOutput } from './public-push-commits.mts'

const say = (line: string) => void process.stderr.write(`public-push: ${line}\n`)

function main(argv: string[]): number {
  let values: { repo?: string; branch?: string; check?: string }
  try {
    const text = { type: 'string' } as const
    values = parseArgs({ args: argv, options: { repo: text, branch: text, check: text } }).values
  } catch (err) {
    say(err instanceof Error ? err.message : String(err))
    return 2
  }
  const { repo, branch, check } = values
  if (!repo || !branch || check === '') {
    say('usage: public-push-cli.mts --repo <dir> --branch <branch> [--check <sha>]')
    return 2
  }
  const ref = `${check ?? `refs/heads/${branch}`}^{commit}`
  const sha = gitOutput(repo, ['rev-parse', '--verify', '--quiet', '--end-of-options', ref])
  if (sha === null) {
    say(check === undefined ? `no local branch ${branch}` : 'no such commit')
    return 1
  }
  const env = process.env
  const stateDir = resolveKovoStatePath('gate', env)
  const refuse = ({ block, reason }: RefusedPush): number => {
    const incident = { reason: block, base: branch, sha }
    recordPushRefusal(stateDir, incident, reason)
    say(formatLandingPushBlockedLine({ ...incident, branches: [], detail: '', at: '' }))
    say(reason)
    return block === 'private_content' ? 3 : 75
  }
  const target = { repo, branch, sha, env }
  if (check !== undefined) {
    const refused = checkPublic(target)
    return refused ? refuse(refused) : 0
  }
  const timeoutMs = LANDING_GIT_TIMEOUT_MS
  const push = pushPublic({ ...target, stateDir, run: defaultRunHook, timeoutMs })
  if (push.kind === 'refused') return refuse(push)
  const { status, stderr, error } = push.result
  process.stderr.write(stderr ?? '')
  if (error) say(error.message)
  return status === 0 ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
