/**
 * Command line of the one guarded push (public-push.mts) for shell callers (`merge-stream.sh --push`): pushes the local
 * branch to origin once its new commits are checked for private content.
 *
 *   node scripts/lib/public-push-cli.mts --repo <dir> --branch <branch>
 *
 * Exit 0 pushed, 1 git push failed, 2 usage, 3 refused by the check (ledgered like a refused landing,
 * merge-batch-push-incident.mts).
 */
import { parseArgs } from 'node:util'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { LANDING_GIT_TIMEOUT_MS, defaultRunHook } from './merge-batch-publish.mts'
import { formatLandingPushBlockedLine, recordPushRefusal } from './merge-batch-push-incident.mts'
import { pushPublic } from './public-push.mts'
import { gitOutput } from './public-push-commits.mts'

const say = (line: string) => void process.stderr.write(`public-push: ${line}\n`)

function main(argv: string[]): number {
  let values: { repo?: string; branch?: string }
  try {
    const options = { repo: { type: 'string' }, branch: { type: 'string' } } as const
    values = parseArgs({ args: argv, options }).values
  } catch (err) {
    say(err instanceof Error ? err.message : String(err))
    return 2
  }
  const { repo, branch } = values
  if (!repo || !branch) {
    say('usage: public-push-cli.mts --repo <dir> --branch <branch>')
    return 2
  }
  const sha = gitOutput(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
  if (sha === null) {
    say(`no local branch ${branch}`)
    return 1
  }
  const env = process.env
  const timeoutMs = LANDING_GIT_TIMEOUT_MS
  const push = pushPublic({ repo, branch, sha, run: defaultRunHook, timeoutMs, env })
  if (push.kind === 'refused') {
    const incident = { reason: push.block, base: branch, sha }
    recordPushRefusal(resolveKovoStatePath('gate', env), incident, push.reason)
    say(formatLandingPushBlockedLine({ ...incident, branches: [], detail: '', at: '' }))
    say(push.reason)
    return 3
  }
  const { status, stderr, error } = push.result
  process.stderr.write(stderr ?? '')
  if (error) say(error.message)
  return status === 0 ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
