/**
 * Proof Kernel — owner binding of a cross-tenant read on an object-ID-free (self-scoped) request (R3-05).
 *
 * A request that addresses no object (no identifier in path, query or body, and no victim-only value named) is scoped
 * by the caller's own session: two principals in different tenants each read THEIR OWN view of the route. A value both
 * views carry (a member of both organizations, a seeded default row, a shared identity) is therefore never evidence that
 * the probe read the victim's record. On such a read the victim binds ONLY through:
 *   - a host-minted canary registered to the victim tenant (`isVictimCanary`, supplied by the caller), or
 *   - victim write provenance: values the victim principal itself wrote through a successful mutating exchange recorded
 *     before the probe, fresh at write time (absent from every earlier exchange), never carried by a non-victim exchange
 *     other than the probe, and co-located in ONE probe record (at least two distinct values), so a single coincident
 *     label/enum the probe's own rows also hold can never bind.
 */

import { decodeRawWireJson } from '../kernel/evidence-view/wire-completeness.ts'
import { hasSubstantiveJson } from '../kernel/fact-graph/predicates.ts'
import { repeatsJsonKey } from '../kernel/support/json-leaves.ts'
import { stepRequestBody } from '../core/receipts/recorded-request-body.ts'
import type { ActorIdentity, ImpactStep } from '../kernel/ir/oracle-invariants-types.ts'
import { walkJsonLeavesBounded } from '../kernel/support/bounded-json-walk.ts'
import {
  isStepReadOp,
  isSuccessStatus,
  sameOperationSteps,
} from '../kernel/support/non-public-wire-stage.ts'
import { flattenJson } from '../kernel/support/origin-and-body-primitives.ts'

/** Scalar wire leaves that never bind an owner: the empty string, `0`, and the JSON / JS literal names. */
// @syntactic-regex: wire-grammar RFC 8259 §3 literal names (`null` / `true` / `false`) plus `''`, `0`, `undefined`
export const TRIVIAL_VALUES: ReadonlySet<string> = new Set([
  '',
  '0',
  'null',
  'true',
  'false',
  'undefined',
])

export function deRedactIdentityValue(value: string): string {
  return value.replace(/\[persona:([a-z0-9_.-]+):secret\]/gi, '$1').toLowerCase()
}

/** Not trivial and not a bare denial token (whitespace-insensitive). */
export const isContentValue = (v: string): boolean =>
  !TRIVIAL_VALUES.has(v) && hasSubstantiveJson(v.replace(/\s+/g, ''))
export const normVal = (v: string | null | undefined): string =>
  deRedactIdentityValue((v ?? '').trim())

/**
 * De-redacted scalar leaves of a JSON payload (`[[indexFreePath, value]]`), every copy of a repeated path kept. A leaf in
 * `seen` is on the wire whatever the `kind`; only a `complete` reading proves a value absent. A veto therefore reads
 * `exhausted` (a walk past the registered budget) as "the unseen remainder may carry the counter-evidence".
 */
export interface LeafReading {
  readonly kind: 'complete' | 'exhausted'
  readonly seen: readonly (readonly [path: string, value: string])[]
}
export const NO_LEAVES: LeafReading = { kind: 'complete', seen: [] }
export function leaves(json: unknown): LeafReading {
  if (!json || typeof json !== 'object') return NO_LEAVES
  const seen: [string, string][] = []
  const walk = walkJsonLeavesBounded(json, leaf => {
    seen.push([leaf.path.replace(/\[\d+\]/g, '[]'), normVal(String(leaf.value))])
    return false
  })
  return { kind: walk.kind === 'exhausted' ? 'exhausted' : 'complete', seen }
}

const pathTokens = (text: string): string[] => text.split(/[/?&=#;]/).map(normVal)

/**
 * C60: the request payload as the wire carried it (`stepRequestBody`: raw text always wins over a pre-parsed record).
 * `json`: one lossless JSON reading; `text`: a non-JSON body (form, XML, ...); `null` = no single reading (a lossy record,
 * or a raw JSON body repeating a key, which the record's last-wins fold hides from a first-wins server).
 */
type WireRequestPayload =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'text'; readonly text: string }
function wireRequestPayload(step: ImpactStep): WireRequestPayload | null {
  const text = stepRequestBody({ step })
  if (text === null || repeatsJsonKey(text)) return null
  const bytes = new TextEncoder().encode(text).length
  const decoded = decodeRawWireJson({
    kind: 'raw_wire',
    text,
    wireBytes: bytes,
    declaredBytes: null,
    captureTruncated: false,
  })
  return decoded.ok ? { kind: 'json', value: decoded.value } : { kind: 'text', text }
}

/**
 * Every value an exchange carried on the wire (request path tokens and wire body, response JSON or text body); `null`
 * when either body has no single reading (`isUnread`: a cut or repeated-key response) or runs past the walk budget, so it
 * may have carried anything (fail closed).
 */
function carried(step: ImpactStep, isUnread: (step: ImpactStep) => boolean): string[] | null {
  const req = wireRequestPayload(step)
  if (!req || isUnread(step)) return null
  const path = pathTokens(step.pathAndQuery ?? step.route ?? '')
  const text = step.json === undefined ? [normVal(step.body)] : []
  const form = req.kind === 'text' ? pathTokens(req.text) : []
  const bodies = [leaves(req.kind === 'json' ? req.value : undefined), leaves(step.json)]
  if (bodies.some(b => b.kind === 'exhausted')) return null
  return [...path, ...text, ...form, ...bodies.flatMap(b => b.seen.map(([, v]) => v))]
}

/** A served control read of the probe's own operation and target: what the publicness veto compares the probe with. */
const isOwnerReference = (step: ImpactStep, probe: ImpactStep): boolean =>
  step.arm === 'control' &&
  isSuccessStatus(step.status) &&
  isStepReadOp(step) &&
  (step.pathAndQuery === undefined ||
    probe.pathAndQuery === undefined ||
    step.pathAndQuery === probe.pathAndQuery) &&
  sameOperationSteps(step, probe)

/**
 * Fresh victim-written values: content values a victim principal wrote (JSON request body) through a successful mutating
 * exchange recorded before the probe that no earlier exchange carried, minus anything a non-victim exchange (other than
 * the probe) carried anywhere in the transcript. C60: bodies are wire text (`wireRequestPayload`). A victim exchange with
 * no single reading stops the collection: it and every later write bind nothing, earlier writes keep their values. A
 * non-victim one, or an owner reference of the probe (`isOwnerReference`: the publicness veto cannot read it, so the record
 * may be served to everyone), empties the set wherever it was recorded (only a victim-tenant canary can still bind).
 */
export function victimWrittenValues(args: {
  probe: ImpactStep
  steps: readonly ImpactStep[]
  isVictim: (actor: ActorIdentity) => boolean
  isWrite: (step: ImpactStep) => boolean
  isUnread: (step: ImpactStep) => boolean
}): Set<string> {
  const { probe, steps, isVictim, isWrite, isUnread } = args
  const probeAt = steps.indexOf(probe),
    prior = new Set<string>(),
    out = new Set<string>()
  for (const [i, st] of steps.entries()) {
    if (probeAt >= 0 && i >= probeAt) break
    const seen = carried(st, isUnread)
    // C60: an unreadable body proves no value written from here on fresh; values already collected had a full `prior`.
    if (!seen) break
    const req = st !== probe && isVictim(st.actor) && isWrite(st) ? wireRequestPayload(st) : null
    if (req?.kind === 'json')
      for (const [, v] of leaves(req.value).seen) if (isContentValue(v) && !prior.has(v)) out.add(v)
    for (const v of seen) prior.add(v)
  }
  for (const st of steps) {
    if (st === probe) continue
    const victim = isVictim(st.actor)
    if (victim && !isOwnerReference(st, probe)) continue
    const seen = carried(st, isUnread)
    if (!seen) return new Set() // C60: an unreadable non-victim body or owner reference may carry any value
    if (victim) continue
    for (const v of seen) out.delete(v)
  }
  return out
}

/** Record key of a flattened JSON path: everything up to its innermost array index (`''` = the whole document). */
const recordOf = (path: string): string => /^(.*\[\d+\])/.exec(path)?.[1] ?? ''

/**
 * Object-ID-free read binding: the probe's served payload carries a victim-tenant canary, or one record carrying at
 * least two distinct fresh victim-written values. `excluded` drops request echoes and protocol-structure leaves.
 */
export function objectFreeReadBindsVictim(args: {
  probe: ImpactStep
  written: ReadonlySet<string>
  isVictimCanary: (value: string) => boolean
  excluded: (path: string, value: string) => boolean
}): boolean {
  const { probe, written, isVictimCanary, excluded } = args
  if (!probe.json || typeof probe.json !== 'object') return isVictimCanary(normVal(probe.body))
  const perRecord = new Map<string, Set<string>>()
  for (const [path, raw] of flattenJson(probe.json)) {
    const v = normVal(raw)
    if (!isContentValue(v) || excluded(path, v)) continue
    if (isVictimCanary(v)) return true
    if (!written.has(v)) continue
    const rec = recordOf(path),
      seen = perRecord.get(rec) ?? new Set<string>()
    perRecord.set(rec, seen.add(v))
    if (seen.size > 1) return true
  }
  return false
}
