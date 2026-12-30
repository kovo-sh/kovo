/**
 * The pool node's half of formatting a finished branch (pool-oxfmt.mts): one pass over the checkout in the current
 * directory, committed there, answered as one JSON line (`NodeAnswer`). The passes are the ones every host with packages
 * runs: `runPreGateOxfmtAll` and the enqueue autofix's `planAutofix`.
 *
 *   node scripts/lib/pool-oxfmt-node.mts <pre-gate|enqueue-autofix> --stream <name> --base <commit>
 */
import { parseArgs } from 'node:util'
import { planAutofix } from './enqueue-autofix.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { runPreGateOxfmtAll } from './kovo-dispatch-results.mjs'
import type { NodeAnswer } from './pool-oxfmt.mts'

function format(pass: string | undefined, stream: string, base: string): NodeAnswer {
  const wt = process.cwd()
  const env = process.env
  const head = () => defaultGit(wt, ['rev-parse', 'HEAD']).stdout
  const tip = head()
  switch (pass) {
    case 'pre-gate': {
      const branch = defaultGit(wt, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
      const say = (line: string) => void process.stderr.write(`${line}\n`)
      const job = { stream, mode: 'implement', branch, localWorktree: wt }
      const result = runPreGateOxfmtAll(job, { env, say, git: defaultGit, base })
      const now = head()
      return { pass, commit: now === tip ? null : now, result }
    }
    case 'enqueue-autofix': {
      const plan = planAutofix(wt, base, tip, { git: defaultGit, env })
      return { pass, commit: plan.kind === 'planned' ? plan.commit : null, plan }
    }
    default:
      throw new Error(`unknown pass ${String(pass)}`)
  }
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { stream: { type: 'string' }, base: { type: 'string' } },
})
if (!values.stream || !values.base) throw new Error('--stream and --base are required')
process.stdout.write(`${JSON.stringify(format(positionals[0], values.stream, values.base))}\n`)
