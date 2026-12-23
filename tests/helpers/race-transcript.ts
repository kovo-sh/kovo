/**
 * The one canonical test factory for the `RaceTranscript` read port: an in-memory, non-evicting recorder that mints
 * the host exchange id and host `seq` the way the run fact log does (completion order, one counter). A non-empty
 * response / request body is held verbatim; an absent or empty one reads `undefined`.
 */
import type {
  RaceExchangeRecord,
  RaceTranscript,
} from '../../src/server/verify/inline/race-twin-request-identity.ts'

export type RaceRecordInput = Omit<RaceExchangeRecord, 'exchangeId' | 'seq'> & {
  readonly body?: string
  readonly rawRequestBody?: string
}

export interface RaceTranscriptRecorder extends RaceTranscript {
  record(input: RaceRecordInput): RaceExchangeRecord
}

export function raceTranscriptRecorder(runId = 'race-run'): RaceTranscriptRecorder {
  const records = new Map<string, RaceExchangeRecord>()
  const bodies = new Map<string, string>()
  const requestBodies = new Map<string, string>()
  let seq = 0
  return {
    record({ body, rawRequestBody, ...input }) {
      seq += 1
      const rec: RaceExchangeRecord = { ...input, exchangeId: `${runId}:gx-${seq}`, seq }
      records.set(rec.exchangeId, rec)
      if (body) bodies.set(rec.exchangeId, body)
      if (rawRequestBody) requestBodies.set(rec.exchangeId, rawRequestBody)
      return rec
    },
    get: id => records.get(id),
    body: id => bodies.get(id),
    requestBody: id => requestBodies.get(id),
    list: () => [...records.values()],
  }
}
