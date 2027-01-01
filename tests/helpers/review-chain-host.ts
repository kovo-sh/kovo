/**
 * The process of review-steps-here.ts that runs one kernel review after the other through the real child entry, with the
 * arguments, folder and environment the review's own process would have. The review finds the same wire as there: answers on
 * stdin, its events on fd 3. Between two reviews stdin has the next one to run; fd 3 also has what the review says and its end.
 * The two checks the chain starts as node scripts run in here too.
 */
import { readSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { main as checkKernelReview } from '../../scripts/check-kernel-review.ts'
import { main } from '../../scripts/lib/kovo-dispatch-kernel-steps.mts'
import { runCliBeside, type StartsHere } from './run-cli-in-process.ts'

export interface ReviewStart {
  readonly argv: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly cwd: string
}
/** Beside the chain's own events. */
export type HostLine = { readonly kind: 'says'; readonly text: string } | { readonly kind: 'end' }

const SCRIPTS = join(import.meta.dirname, '../../scripts')
const CHAIN = join(SCRIPTS, 'lib/kovo-dispatch-kernel-review.mjs')
const STEPS = join(SCRIPTS, 'lib/kovo-dispatch-kernel-steps.mts')
const { trainParityMain } = (await import(pathToFileURL(CHAIN).href)) as {
  trainParityMain: (argv: readonly string[]) => number
}
const startsHere: StartsHere = script => {
  if (script === join(SCRIPTS, 'check-kernel-review.ts')) return { main: checkKernelReview }
  if (script === CHAIN) return { main: argv => trainParityMain(argv) }
  return null
}
const tell = (line: HostLine) => void writeSync(3, `${JSON.stringify(line)}\n`)
const stderr = (text: string) => tell({ kind: 'says', text })
const review = (argv: readonly string[]) => main(argv, process).then(() => 0)

/** The next line, byte by byte: what follows it is for the review. */
function nextLine(): string | null {
  const byte = Buffer.alloc(1)
  const line: number[] = []
  while (readSync(0, byte, 0, 1, null) === 1) {
    if (byte[0] === 0x0a) return Buffer.from(line).toString('utf8')
    line.push(byte[0]!)
  }
  return null
}

for (let line = nextLine(); line !== null; line = nextLine()) {
  const { argv, ...at } = JSON.parse(line) as ReviewStart
  await runCliBeside(review, argv, { ...at, script: STEPS, startsHere, stderr })
  tell({ kind: 'end' })
}
