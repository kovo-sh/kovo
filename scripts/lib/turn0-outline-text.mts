/** The Turn-0 outline as a brief shows it, and the brief's exact `node --test` command. No parser: the entries are given. */

export type OutlineEntry = {
  readonly startLine: number
  readonly endLine: number
  readonly signature: string
}

const RUNNABLE_TEST_RE = /\.test\.[cm]?[jt]sx?$/

export function renderOutlineEntry({ startLine, endLine, signature }: OutlineEntry): string {
  return `  - \`L${startLine}-L${endLine}\` \`${signature}\``
}

const isRunnableTestFile = (file: string): boolean => RUNNABLE_TEST_RE.test(file)

/** Exact `node --test` command over the sorted, de-duplicated runnable test files, or `null` when there are none. */
export function formatNodeTestCommand(testFiles: readonly string[]): string | null {
  const files = [...new Set(testFiles.filter(isRunnableTestFile))].sort()
  return files.length ? `node --test ${files.join(' ')}` : null
}
