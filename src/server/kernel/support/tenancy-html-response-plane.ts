/**
 * The sealed response plane the server-rendered HTML bindings read: one record sealed alone in a legacy host-window `EvidenceView`, its decoded query
 * pairs and its response wire text, read in credit (`responseCarries`) or veto (`responseMayCarry`) polarity.
 * Pure: zero I/O, sealed facts only.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { sealFactTranscript } from './tenancy-wire-primitives.ts'
/** C60: `f` sealed alone in a legacy host-window `EvidenceView`; null when the seal refuses it (a status-less record). */
export function sealedRef(f: FactExchange) {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? { v, r } : null
}
