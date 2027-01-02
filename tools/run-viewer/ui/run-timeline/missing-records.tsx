import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import { plural } from '../../../../src/components/run/format.ts'
import { Notice } from './page-frame.tsx'

/** Why rows may be missing: records Kovo could not save, and records this viewer cannot read. */
export function MissingRecords({
  lostWrites,
  unreadableRecords,
}: Pick<RunTimeline, 'lostWrites' | 'unreadableRecords'>) {
  return (
    <>
      {lostWrites > 0 && (
        <Notice>
          {plural(lostWrites, 'timeline record')} could not be saved, so rows may be missing.
        </Notice>
      )}
      {unreadableRecords > 0 && (
        <Notice>
          {plural(unreadableRecords, 'timeline record')} could not be read, so rows may be missing.
          This viewer may be older than the run.
        </Notice>
      )}
    </>
  )
}
