/**
 * Prove-host resolution of the `authority_twin_mass_assign` benign READ path (`layer: verify`). The benign control's
 * request body and the readbacks are different documents: a wrapped write (`variables.input.X`, `input.X`) is read
 * back as `<op>.X` in the decoded readback payload. The settlement therefore never hands the kernel an omitted
 * `benignReadPath` to default: an explicit param wins; an omitted one resolves to `benignFieldPath` only when the
 * host-recorded `role:'twinRead'` payload genuinely exposes that leaf (flat echo shape); anything else is a named
 * gap listing the exact twin-readback paths that carry the benign value, so one settlement round tells the caller
 * the path instead of a generic `benign_not_persisted`.
 */
import {
  leafPathsEqual,
  readPath,
  type Scalar,
} from '../../kernel/oracles/protocol-state-helpers.ts'
import {
  readbackPayloadOf,
  type ProtocolReadArm,
} from '../../kernel/oracles/protocol-state-readback.ts'

type JsonPath = readonly string[]

export type BenignReadPathResolution = { readonly path: JsonPath } | { readonly gap: string }

export interface BenignReadPathFacts {
  /** The caller's `benignReadPath` param (`null` = omitted). */
  readonly explicit: JsonPath | null
  readonly benignFieldPath: JsonPath
  /** Benign value the benign control's request carried at `benignFieldPath` (`undefined` = absent). */
  readonly benignValue: Scalar | undefined
  /** Host-recorded `role:'twinRead'` arm (`null` = not recorded). */
  readonly twinReadback: ProtocolReadArm | null
}

const FIX = 'pass benignReadPath via --args or kovo.bind({ params }) (readback payload coordinates)'

/** Explicit path, observed flat-echo path, or an actionable gap; never an unverified default. */
export function resolveBenignReadPath(f: BenignReadPathFacts): BenignReadPathResolution {
  if (f.explicit !== null) return { path: f.explicit }
  const payload = f.twinReadback ? readbackPayloadOf(f.twinReadback) : undefined
  if (f.benignFieldPath.length > 0 && readPath(payload, f.benignFieldPath).found) {
    return { path: f.benignFieldPath }
  }
  const lead = `benignReadPath omitted and the role:'twinRead' readback has no leaf at benignFieldPath "${f.benignFieldPath.join('.')}"`
  if (payload === undefined) {
    return {
      gap: `${lead}: role:'twinRead' is not a decodable read (REST GET, GraphQL / tRPC query); ${FIX}`,
    }
  }
  const at = f.benignValue === undefined ? [] : [...new Set(leafPathsEqual(payload, f.benignValue))]
  const where =
    at.length > 0
      ? `its payload carries the benign value at [${at.join(', ')}]`
      : 'its payload carries the benign value at no leaf (benign write not persisted, or twinRead reads another resource)'
  return { gap: `${lead}; ${where}: ${FIX}` }
}
