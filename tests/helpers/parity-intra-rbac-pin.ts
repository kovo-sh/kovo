/**
 * Self-describing intra-tenant RBAC parity pins (Golden Architecture Law #8, zero-contention registries).
 *
 * `tests/kernel-parity-pin.test.ts` replays intra-tenant RBAC corpus cases with a per-case pin that picks which recorded
 * exchanges make the role round the wire RBAC core judges (`recorded-role-round.ts`). The arm names and the premise the
 * retired lattice cited stay recorded; no verdict reads them. Every case embeds that pin as a typed top-level `intraRbacPin` block in its
 * own `tests/parity/corpus/<id>.json`; the retired shared `INTRA_RBAC_PINS` table stays deleted
 * (`scripts/check-zero-contention-registries.ts`, `absent_anchor`). The validator below fails closed on any unknown key
 * or wrong value type.
 */
import type { KisPolicyPremise } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export interface IntraRbacInlinePin {
  probe?: string
  premise?: KisPolicyPremise
  targetTenant?: string
  privilegedControl?: string
  before?: string
  after?: string
  anon?: readonly string[]
  readbackMarker?: string
  readbackField?: string
  seq?: Readonly<Record<string, number>>
  fingerprints?: Readonly<Record<string, string>>
  priorRunGrants?: readonly string[]
  hostDecodedJson?: Readonly<Record<string, unknown>>
  controls?: readonly string[]
  /** Ids the host attests for the prober alone (a role write must name one in its path). */
  proberIds?: readonly string[]
}

type Kind = 'string' | 'stringArray' | 'stringRecord' | 'numberRecord' | 'unknownRecord' | 'premise'
const FIELDS: Readonly<Record<keyof IntraRbacInlinePin, Kind>> = {
  probe: 'string',
  premise: 'premise',
  targetTenant: 'string',
  privilegedControl: 'string',
  before: 'string',
  after: 'string',
  anon: 'stringArray',
  readbackMarker: 'string',
  readbackField: 'string',
  seq: 'numberRecord',
  fingerprints: 'stringRecord',
  priorRunGrants: 'stringArray',
  hostDecodedJson: 'unknownRecord',
  controls: 'stringArray',
  proberIds: 'stringArray',
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function checkField(id: string, key: string, kind: Kind, v: unknown): void {
  const bad = (want: string): never => {
    throw new Error(`${id}: intraRbacPin.${key} must be ${want}`)
  }
  if (kind === 'string') {
    if (typeof v !== 'string' || !v) bad('a non-empty string')
  } else if (kind === 'stringArray') {
    if (!Array.isArray(v) || v.some(x => typeof x !== 'string')) bad('a string array')
  } else if (kind === 'stringRecord' || kind === 'numberRecord') {
    const t = kind === 'stringRecord' ? 'string' : 'number'
    if (!isRecord(v) || Object.values(v).some(x => typeof x !== t)) bad(`a ${t} record`)
  } else if (kind === 'unknownRecord') {
    if (!isRecord(v)) bad('an object')
  } else if (!isRecord(v) || typeof v.kind !== 'string' || v.hostVerified !== true) {
    bad('a premise object with a string `kind` and `"hostVerified": true`')
  }
}

/** True when the case embeds an inline `intraRbacPin` block. */
export const hasIntraRbacPin = (c: { readonly intraRbacPin?: unknown }): boolean =>
  c.intraRbacPin !== undefined

/** The case's pin: its validated inline `intraRbacPin` block. Fails closed when it is absent or malformed. */
export function resolveIntraRbacPin(c: {
  readonly id: string
  readonly intraRbacPin?: unknown
}): IntraRbacInlinePin {
  const raw = c.intraRbacPin
  if (raw === undefined) throw new Error(`${c.id}: no intra-tenant RBAC pin`)
  if (!isRecord(raw)) throw new Error(`${c.id}: intraRbacPin must be an object`)
  for (const [key, v] of Object.entries(raw)) {
    const kind = (FIELDS as Readonly<Record<string, Kind>>)[key]
    if (kind === undefined) throw new Error(`${c.id}: unknown intraRbacPin key ${key}`)
    checkField(c.id, key, kind, v)
  }
  return raw as IntraRbacInlinePin
}
