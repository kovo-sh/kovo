/**
 * Self-describing intra-tenant RBAC parity pins (Golden Architecture Law #8, zero-contention registries).
 *
 * `tests/kernel-parity-pin.test.ts` replays intra-tenant RBAC corpus cases with a per-case pin that picks which recorded
 * exchanges feed `evaluateIntraTenantRbac`. A new case embeds that pin as a typed top-level `intraRbacPin` block in its
 * own `tests/parity/corpus/<id>.json` instead of growing the shared `INTRA_RBAC_PINS` table. The validator below fails
 * closed on any unknown key, wrong value type, or a case pinned in both places. A premise written with
 * `"hostVerified": true` is stamped through the production minter (`hostVerifiedPremiseForTest`), never a cast.
 */
import type { IntraTenantRolePremise } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './host-verified-premise.ts'

export interface IntraRbacInlinePin {
  probe?: string
  premise?: IntraTenantRolePremise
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

/** The case's pin: the validated inline block, else its `INTRA_RBAC_PINS` entry (never both). */
export function resolveIntraRbacPin<P>(
  c: { readonly id: string; readonly intraRbacPin?: unknown },
  table: Readonly<Record<string, P>>,
): P | IntraRbacInlinePin {
  const raw = c.intraRbacPin
  if (raw === undefined) {
    const pin = table[c.id]
    if (pin === undefined) throw new Error(`${c.id}: no intra-tenant RBAC pin`)
    return pin
  }
  if (Object.hasOwn(table, c.id))
    throw new Error(`${c.id}: pinned both inline and in INTRA_RBAC_PINS`)
  if (!isRecord(raw)) throw new Error(`${c.id}: intraRbacPin must be an object`)
  for (const [key, v] of Object.entries(raw)) {
    const kind = (FIELDS as Readonly<Record<string, Kind>>)[key]
    if (kind === undefined) throw new Error(`${c.id}: unknown intraRbacPin key ${key}`)
    checkField(c.id, key, kind, v)
  }
  const pin = raw as IntraRbacInlinePin
  return pin.premise
    ? { ...pin, premise: { ...pin.premise, hostVerified: hostVerifiedPremiseForTest() } }
    : pin
}
