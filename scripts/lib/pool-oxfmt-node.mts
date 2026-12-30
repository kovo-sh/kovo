/**
 * The pool node's half of formatting a finished branch (pool-oxfmt.mts, asked through pool-op.mts): one pass over the
 * checkout `root` of the branch tip, committed there and answered with that commit as a git pack. The passes are the ones
 * every host with packages runs: `runPreGateOxfmtAll` and the enqueue autofix's `planAutofix`.
 */
import { spawnSync } from 'node:child_process'
import { planAutofix } from './enqueue-autofix.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { runPreGateOxfmtAll } from './kovo-dispatch-results.mjs'
import { poolOpMain } from './pool-op-main.mts'
import type { FormatAnswer, FormatQuestion, PackedCommit } from './pool-oxfmt.mts'

/** What `sha` adds to `tip`, as a thin pack: the asking host has the tip. */
function packed(root: string, tip: string, sha: string | null): PackedCommit | null {
  if (sha === null || sha === tip) return null
  const r = spawnSync('git', ['-C', root, 'pack-objects', '--revs', '--thin', '--stdout', '-q'], {
    input: `${sha}\n^${tip}\n`,
    maxBuffer: 1 << 30,
  })
  if (r.status !== 0) throw new Error(`git pack-objects: ${r.error?.message ?? String(r.stderr)}`)
  return { sha, pack: r.stdout.toString('base64') }
}

function format(root: string, { pass, stream, base }: FormatQuestion): FormatAnswer {
  const env = process.env
  const head = () => defaultGit(root, ['rev-parse', 'HEAD']).stdout
  const tip = head()
  switch (pass) {
    case 'pre-gate': {
      const branch = defaultGit(root, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
      const say = (line: string) => void process.stderr.write(`${line}\n`)
      const job = { stream, mode: 'implement', branch, localWorktree: root }
      const result = runPreGateOxfmtAll(job, { env, say, git: defaultGit, base })
      return { pass, commit: packed(root, tip, head()), result }
    }
    case 'enqueue-autofix': {
      const plan = planAutofix(root, base, tip, { git: defaultGit, env })
      return { pass, commit: packed(root, tip, plan.kind === 'planned' ? plan.commit : null), plan }
    }
    default:
      throw new Error(`unknown pass ${String(pass satisfies never)}`)
  }
}

poolOpMain(import.meta.url, format)
