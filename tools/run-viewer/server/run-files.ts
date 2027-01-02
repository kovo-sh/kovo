/** The working files of a run (`scratch/` and `artifacts/`), and the ones the collect command had to leave behind. */
import { statSync } from 'node:fs'
import { join } from 'node:path'
import { redactExactValues } from '../../../src/server/redact.ts'
import { workingFiles } from '../collect/collect-run.ts'
import { cleanFileText, decodeText } from '../collect/redact-copy.ts'
import { readRegularFile } from '../collect/run-copy.ts'
import type { FileContent, RunFile, RunFiles } from '../shared.ts'
import type { FoundRun } from './run-index.ts'
import type { RunRecords } from './run-records.ts'

/** The manifest names the file; the collect command leaves one behind for this reason only. */
const LEFT_BEHIND =
  'not copied: could not be cleaned (it is not text, or its name holds a test login)'

const leftBehind = (path: string): RunFile => ({
  path,
  state: { kind: 'not_copied', reason: LEFT_BEHIND },
})

function* filesOf({ dataDir, runId }: RunRecords): Generator<{ path: string; from: string }> {
  for (const root of ['scratch', 'artifacts'])
    for (const { from, to } of workingFiles(join(dataDir, root, runId), join(root, runId)))
      yield { path: to, from }
}

/** A file named after a login is neither listed by that name nor opened. */
const isNamedSafely = (path: string, { text }: RunRecords): boolean =>
  text.kind !== 'in_place' || redactExactValues(path, text.secrets) === path

export function listRunFiles(run: RunRecords, { omittedFiles }: FoundRun): RunFiles {
  const omitted = omittedFiles.map(leftBehind)
  // A file's name may hold a login too.
  if (run.text.kind === 'withheld') return { text: run.text, files: omitted }
  const kept = [...filesOf(run)].flatMap(({ path, from }): RunFile[] => {
    const stat = statSync(from, { throwIfNoEntry: false }) // a live run may just have removed it
    if (!stat || !isNamedSafely(path, run)) return []
    return [{ path, state: { kind: 'kept', bytes: stat.size } }]
  })
  return {
    text: { kind: 'shown' },
    files: [...kept, ...omitted].sort((a, b) => a.path.localeCompare(b.path)),
  }
}

/** Null: the run has no such file. Only a path the listing would give is ever opened. */
export function readRunFile(
  run: RunRecords,
  { omittedFiles }: FoundRun,
  path: string,
): FileContent | null {
  if (omittedFiles.includes(path)) return { kind: 'not_copied', reason: LEFT_BEHIND }
  const { text: rule, runId } = run
  if (rule.kind === 'withheld') return rule
  const file = [...filesOf(run)].find(known => known.path === path)
  if (!file || !isNamedSafely(path, run)) return null
  const text = decodeText(readRegularFile(file.from))
  if (text === null) return { kind: 'not_text' }
  if (rule.kind === 'cleaned_copy') return { kind: 'text', text }
  const sessions = new Set(run.sessionIds())
  const isOwnId = (value: string) =>
    value === runId || value.startsWith(`${runId}:`) || sessions.has(value)
  return { kind: 'text', text: cleanFileText(text, { secrets: rule.secrets, isOwnId }) }
}
