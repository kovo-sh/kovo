/**
 * C84-W2 (M5): read-only value-custody view (pure k2 support leaf).
 *
 * Projects a host-recorded transcript into what custody reads: each exchange's host-attested holder, its raw request
 * wire, and every plane a value can sit in, request planes (raw wire and the structured planes read through the
 * EvidenceView seal) apart from the raw reply, so a channel can order the reply alone against an effect. An exchange the seal refuses, or whose body the seal keeps only pre-parsed, is `unsealed`:
 * custody can prove nothing about it, so every absence over it fails closed. Planes are sealed lazily, at most once per
 * exchange, so a custody check that stops early never seals the rest of the transcript.
 *
 * Imports only the k1 seal and k2 type surfaces; nothing in the kernel file SCC imports this leaf.
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import type { RecordedRequest } from './evidence-binding.ts'

/** One host-recorded exchange as custody reads it. */
interface CustodyExchange {
  readonly exchangeId: string
  /** Host-attested actor that sent it (the holder of whatever it carries). */
  readonly actorId: string
  readonly request: RecordedRequest
  /** Every request plane as host-recorded (line, headers, body). */
  readonly wire: string
  /** Every response plane as host-recorded (headers, body). */
  readonly reply: string
}

/** Every plane of one exchange, or `unsealed` when the seal refuses its structured request planes. */
type CustodyPlanes =
  | { readonly kind: 'sealed'; readonly request: readonly string[]; readonly reply: string }
  | { readonly kind: 'unsealed' }

export interface CustodyEntry {
  readonly exchangeId: string
  readonly holder: string
  readonly wire: string
  readonly planes: () => CustodyPlanes
}

/** The projection, in transcript order (custody reports the first breaching exchange). */
export interface CustodyView {
  readonly entries: readonly CustodyEntry[]
}

const SEAL_EPOCH: TimelineEpoch = Object.freeze({ id: 'value-custody-request-planes' })
const UNSEALED: CustodyPlanes = Object.freeze({ kind: 'unsealed' })

/** Every structured request plane read through the EvidenceView seal; `null` fails closed on unsealable / lossy input. */
function requestPlanesOf(exchangeId: string, req: RecordedRequest): readonly string[] | null {
  if (
    !req ||
    typeof req !== 'object' ||
    typeof req.origin !== 'string' ||
    typeof req.method !== 'string' ||
    typeof req.pathAndQuery !== 'string'
  )
    return null
  const planes: string[] = [req.origin, req.method, req.pathAndQuery]
  if (req.requestHeaders !== undefined && req.requestHeaders !== null) {
    if (typeof req.requestHeaders !== 'object' || Array.isArray(req.requestHeaders)) return null
    for (const [k, v] of Object.entries(req.requestHeaders)) {
      if (typeof v !== 'string') return null
      planes.push(`${k}: ${v}`)
    }
  }
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: SEAL_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [{ ...req, exchangeId, seq: 0, status: 0 }],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = view.ref(exchangeId)
  if ('kind' in ref) return null
  const raw = view.rawBodyText(ref, 'request')
  if ('kind' in raw) {
    if (raw.suffix !== 'envelope_absent') return null
  } else {
    planes.push(view.read<string>(raw))
  }
  return planes
}

/** Projects `transcript` (ids already checked unique by the caller) into a custody view. */
export function projectCustodyView(transcript: readonly CustodyExchange[]): CustodyView {
  const entries = transcript.map((e): CustodyEntry => {
    let sealed: CustodyPlanes | null = null
    const planes = (): CustodyPlanes => {
      if (sealed === null) {
        const req = requestPlanesOf(e.exchangeId, e.request)
        sealed =
          req === null ? UNSEALED : { kind: 'sealed', request: [e.wire, ...req], reply: e.reply }
      }
      return sealed
    }
    return Object.freeze({ exchangeId: e.exchangeId, holder: e.actorId, wire: e.wire, planes })
  })
  return Object.freeze({ entries: Object.freeze(entries) })
}
