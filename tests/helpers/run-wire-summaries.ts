/** Recorded broker rows as the decoded summaries the authority flips read, through the production decoder. */
import {
  decodedWireOf,
  type RunWireSummary,
  type WireRow,
} from '../../src/server/verify/leads/run-wire-rows.ts'

/** One recorded row before it is decoded, with its wire planes. */
export interface RecordedRow extends WireRow {
  readonly id: string
  readonly finalOrigin: string | null
  readonly personaHandle: string | null
}

/** Record order is array order; a row without an answer has no summary; an absent `forkId` is unattested. */
export const wireSummariesOf = (
  rows: readonly (WireRow & {
    readonly id?: string
    readonly forkId?: string | null
    readonly finalOrigin?: string | null
  })[],
): RunWireSummary[] =>
  rows.flatMap((row, wireSeq) => {
    const wire = decodedWireOf(row)
    if (wire === null) return []
    const { id = `row-${wireSeq}`, forkId = null, origin, method, pathAndQuery } = row
    const { personaHandle = null, finalOrigin = null } = row
    const sent = { origin, finalOrigin, method, pathAndQuery, personaHandle }
    return [{ ...wire, id, wireSeq, forkId, ...sent }]
  })

/** The stored exchange of a row whose test records no headers and no bodies. */
export const bodylessExchange = () => ({
  reqHeaders: {},
  respHeaders: {},
  reqBodyArtifactId: null,
  sealedBody: { kind: 'complete' as const, text: '' },
})
