/**
 * The pool node's half of formatting a finished branch (pool-oxfmt.mts, asked through pool-op.mts): one pass over the
 * checkout `root` of the branch tip, committed there and answered with that commit as a git pack. The passes are the ones
 * every host with packages runs: `runPreGateOxfmtAll` and the enqueue autofix's `planAutofix`.
 *
 * A dispatcher started before pool-op.mts landed runs this file as `<pass> --stream <name> --base <commit>` in a checkout
 * of the tip and pulls the commit back itself; without an answer it would hand the unformatted branch to the gate, which
 * blames the branch. That form can go once no such dispatcher runs.
 */
import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { planAutofix } from './enqueue-autofix.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { runPreGateOxfmtAll } from './kovo-dispatch-results.mjs'
import { poolOpMain } from './pool-op-main.mts'
import type { FormatAnswer, FormatQuestion, PackedCommit } from './pool-oxfmt.mts'

/** What `sha` adds to `tip`, as a thin pack: the asking host has the tip. */
function packed(root: string, tip: string, sha: string | null): PackedCommit | null {
  if (sha === null) return null
  const r = spawnSync('git', ['-C', root, 'pack-objects', '--revs', '--thin', '--stdout', '-q'], {
    input: `${sha}\n^${tip}\n`,
    maxBuffer: 1 << 30,
  })
  if (r.status !== 0) throw new Error(`git pack-objects: ${r.error?.message ?? String(r.stderr)}`)
  return { sha, pack: r.stdout.toString('base64') }
}

/** One pass over `root`; `commit` is what it left on the tip (null: nothing). */
function format(root: string, { pass, stream, base }: FormatQuestion) {
  const env = process.env
  const head = () => defaultGit(root, ['rev-parse', 'HEAD']).stdout
  const tip = head()
  switch (pass) {
    case 'pre-gate': {
      const branch = defaultGit(root, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
      const say = (line: string) => void process.stderr.write(`${line}\n`)
      const job = { stream, mode: 'implement', branch, localWorktree: root }
      const result = runPreGateOxfmtAll(job, { env, say, git: defaultGit, base })
      const now = head()
      return { pass, commit: now === tip ? null : now, tip, result }
    }
    case 'enqueue-autofix': {
      const plan = planAutofix(root, base, tip, { git: defaultGit, env })
      return { pass, commit: plan.kind === 'planned' ? plan.commit : null, tip, plan }
    }
    default:
      throw new Error(`unknown pass ${String(pass satisfies never)}`)
  }
}

function answer(root: string, q: FormatQuestion): FormatAnswer {
  const done = format(root, q)
  const commit = packed(root, done.tip, done.commit)
  return done.pass === 'pre-gate' ? { commit, result: done.result } : { commit, plan: done.plan }
}

const asked = process.argv[2]
if (import.meta.main && (asked === 'pre-gate' || asked === 'enqueue-autofix')) {
  const options = { stream: { type: 'string' }, base: { type: 'string' } } as const
  const { stream = '', base = '' } = parseArgs({ args: process.argv.slice(3), options }).values
  const { tip: _tip, ...done } = format(process.cwd(), { pass: asked, stream, base })
  process.stdout.write(`${JSON.stringify(done)}\n`)
} else poolOpMain(import.meta.url, answer)
