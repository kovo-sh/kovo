/** The crash record of a lab run as tests read it: `null` only when there is none; one that cannot be read throws. */
import { isOk } from '../../src/server/core/fx/result.ts'
import type { LabRunRecord } from '../../src/server/runtime/sandbox/container-supervisor.ts'
import { readLabRunRecord as read } from '../../src/server/runtime/sandbox/container-supervisor-records.ts'

export function readLabRunRecord(stateDir: string, runId: string): LabRunRecord | null {
  const record = read(stateDir, runId)
  if (isOk(record)) return record.value
  if (record.error === 'missing') return null
  throw new Error(`the record of lab run ${runId} cannot be read`)
}
