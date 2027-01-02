/**
 * `scripts/merge-batch.mjs <argv>` for `runCliInProcess`: its exported halves joined as its own unexported `main` joins
 * them, so a landing in a test costs no load of the script (~1 CPU-s). Suites keep one real process per exit code.
 */
import type { CliMain } from './run-cli-in-process.ts'

interface MergeBatch {
  parseArgs(argv: readonly string[]): object
  runMergeBatch(opts: object): Promise<{ readonly results: readonly { readonly status: string }[] }>
  formatTable(summary: object): string
}
// The literal specifier keeps the edge in the test import graph; the script ships no declarations.
// @ts-ignore untyped .mjs
const script: unknown = await import('../../scripts/merge-batch.mjs')
const { formatTable, parseArgs, runMergeBatch } = script as MergeBatch
const LANDED = ['MERGED', 'WOULD_MERGE', 'NOOP']

export const mergeBatchMain: CliMain = async argv => {
  const summary = await runMergeBatch(parseArgs(argv))
  process.stdout.write(formatTable(summary))
  return summary.results.every(r => LANDED.includes(r.status)) ? 0 : 1
}
