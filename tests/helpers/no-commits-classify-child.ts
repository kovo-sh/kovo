/**
 * One-shot process of `classifyAside` (no-commits-fixture.ts): reads one claim (JSON) on stdin, runs the real
 * `classifyNoCommits` with its real git and checker children, and prints the outcome (JSON). The classifier waits on
 * each child synchronously, so claims on separate fixtures only overlap in separate processes.
 */
import { json } from 'node:stream/consumers'
import { classifyNoCommits } from '../../scripts/lib/no-commits-outcome.mts'
import { type AsideClaim, fixtureDeps } from './no-commits-fixture.ts'

const { root, job, text, env } = (await json(process.stdin)) as AsideClaim
console.log(JSON.stringify(await classifyNoCommits(job, text, { ...fixtureDeps(root), env })))
