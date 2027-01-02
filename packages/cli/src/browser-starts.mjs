// Whether Kovo's browser could start during a run, as the server tells it (`src/shared/browser-starts.ts`).

/**
 * @typedef {{ kind: 'no_failure_recorded' } | { kind: 'failed', causes: string[], note: string } | { kind: 'not_recorded' }} BrowserStarts
 *   `not_recorded`: an older server, which does not say
 */

/** @param {any} runData @returns {BrowserStarts} */
export function browserStartsOf(runData) {
  const { kind, causes, note } = runData?.browserStarts ?? {}
  if (kind === 'failed' && typeof note === 'string' && Array.isArray(causes)) {
    // One line in the report: the note never opens a line of its own.
    return { kind, causes: causes.map(String), note: note.replace(/\s+/g, ' ') }
  }
  return kind === 'no_failure_recorded' ? { kind } : { kind: 'not_recorded' }
}

/** What a person has to know of it; '' when there is nothing. @param {BrowserStarts} starts */
export const browserStartsNote = starts => (starts.kind === 'failed' ? starts.note : '')
