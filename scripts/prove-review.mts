#!/usr/bin/env node
/**
 * `node scripts/prove-review.mts --base <ref> --head <ref> [--proofs <dir>] [--json]`: reviews a range, landed or not,
 * with one remote job and reports only the bugs whose test this host has seen fail (scripts/lib/prove-review.mts).
 *
 * The range starts where `head` left `base`. `--proofs` is the folder for the tests of the proven bugs (default
 * `~/runs/prove-review/<job>`). The result is on stdout, with `--json` as one object; progress is on stderr.
 * Exit: 0 clean, 1 at least one proven bug, 2 usage, 75 no verdict (run it again).
 */
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { gateGitRead } from './lib/gate-git.mts'
import { assertNever, INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { poolTests } from './lib/post-merge-review-absence-proof-run.mts'
import { dispatchedReview } from './lib/prove-review-job.mts'
import { proveReview, type ProveReviewResult } from './lib/prove-review.mts'

const USAGE =
  'usage: node scripts/prove-review.mts --base <ref> --head <ref> [--proofs <dir>] [--json]\n'

function readArgs() {
  try {
    const text = { type: 'string' } as const
    const options = { base: text, head: text, proofs: text, json: { type: 'boolean' } } as const
    const { base, head, proofs, json } = parseArgs({ options }).values
    if (!base || !head || proofs === '') return null
    return { base, head, proofs: proofs ?? null, json: json ?? false }
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n`)
    return null
  }
}

/** The result as text, and the exit code. */
function report(r: ProveReviewResult): { lines: string[]; exit: number } {
  const tail = `${r.dropped} claim(s) dropped, ${r.minutes} min`
  const dropped = r.droppedClaims.map(
    ({ claim, reason, detail }) => `dropped (${reason}) ${claim.file}:${claim.line}: ${detail}`,
  )
  switch (r.kind) {
    case 'proven': {
      const bugs = r.bugs.flatMap(b => [
        `${b.severity} ${b.kind} ${b.file}:${b.line}: ${b.input} -> ${b.wrongResult}`,
        `  why: ${b.whyBug}`,
        `  test: ${b.proof} (${b.testName})`,
      ])
      const head = `PROVEN ${r.bugs.length} bug(s) in ${r.base}..${r.head}; ${tail}`
      return { lines: [head, ...bugs, ...dropped], exit: 1 }
    }
    case 'clean': {
      const how = r.reviewed ? 'no bug proven' : 'no production code, no job'
      return { lines: [`CLEAN ${r.base}..${r.head}: ${how}; ${tail}`, ...dropped], exit: 0 }
    }
    case 'error':
      return {
        lines: [`ERROR ${r.fault}: ${r.message}; ${tail}`, ...dropped],
        exit: INFRA_FAULT_EXIT,
      }
    default:
      return assertNever(r)
  }
}

const args = readArgs()
if (args === null) {
  process.stderr.write(USAGE)
  process.exitCode = 2
} else {
  const { env } = process
  const say = (line: string) => void process.stderr.write(`${line}\n`)
  const root = gateGitRead(process.cwd(), ['rev-parse', '--show-toplevel']).trim()
  const result = await proveReview(
    {
      ...{ root, base: args.base, head: args.head },
      proofsDir: args.proofs === null ? null : resolve(args.proofs),
      defaultProofs: join(homedir(), 'runs', 'prove-review'),
    },
    {
      ...{ env, now: Date.now },
      review: dispatchedReview(root, env, say),
      runTests: poolTests(root, 'prove-review', env, say),
    },
  )
  const { lines, exit } = report(result)
  process.stdout.write(`${args.json ? JSON.stringify(result, null, 2) : lines.join('\n')}\n`)
  process.exitCode = exit
}
