/**
 * Canary-less custody W0b: the target of a served write transition (`layer: verify`; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). The host only PICKS targets; the kernel re-judges each one at its own codec path / custody bar.
 *  - Entity target of a canary-less cross-tenant write on a row the scan never created over HTTP (a lab `DbPlant` row,
 *    or a seed row `kovo-db-plant --adopt-markers` attested from the live DB): `plantedWriteAnchorOf` selects the
 *    owner's EARLIEST tagged pre-probe `beforeRead` when, and only when, its 2xx response returns exactly one owner seed
 *    marker under host DB custody (`plantedRowSlotOf`) verbatim without the read sending it, that custody row's primary
 *    key is a decoded path segment or map key of the probe (`addressedHandlesOf`), and no principal outside the marker's owner ever sent the marker (this
 *    round, or the run-wide host fact log). The kernel's `host_planted` entity custody (`assessPlantedEntityCustody`)
 *    re-checks the pk binding, the slot, the order and every control.
 *  - Field target of a 128-bit host delta mint (`deriveDeltaFieldPath`): the UNIQUE position of the mint value in the
 *    owner readback, whose baseline scalar at the same position does not already carry the mint.
 *  - K6 JSON `SmallDomainTarget` (`selectMultiLeafJsonTarget`, DJ-3): one boolean / safe-integer leaf (or, DJ-3 S1b,
 *    an owner-calibrated string `enum`) of the JSON readback's non-volatile delta (a position the owner's two pre-probe
 *    reads already disagree on, e.g. a per-render nonce, never counts). A multi-leaf delta is the kernel's to judge
 *    whole (`jsonFieldDeltaMiss`, `judgeJsonCommandCalibration`); the host only names its one field by wire type,
 *    probe-body custody and the kernel's own admission, and requires the owner's post-readback re-reads to hold the
 *    whole delta. An HTML page's K6 target is the kernel's own multi-leaf form delta (`small-domain-diff.ts`), never here.
 * Key names never select a target: two or more equally eligible positions fail closed. Field walks reuse
 * `positionedLeaves` (`prove-causal-codec-paths.ts`) and re-read through the kernel's own `readCodecPath`.
 */
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { SmallDomainTarget } from '../../kernel/causal/transition-value.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
} from '../../kernel/causal/entity-binding.ts'
import { jsonDocument, jsonFieldDeltaMiss } from '../../kernel/causal/small-domain-diff.ts'
import { positionKey } from '../../kernel/causal/terminal-command-calibration.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { addressedHandlesOf } from './prove-addressed-handles.ts'
import { isPositional, positionedLeaves, type PositionedLeaf } from './prove-causal-codec-paths.ts'
import {
  custodyRowOf,
  type PlantedRowRef,
  markerSentByNonOwner,
  originProvenanceOf,
  plantedRowSlotOf,
  requestCarriesMarker,
  roundSendOf,
  type MarkerSendRecord,
} from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

/** The owner's planted-row read the canary-less write anchors on (with its custody row), or why none is selected. */
export type PlantedWriteAnchor =
  | {
      readonly kind: 'planted'
      readonly read: RecordedProveExchange
      readonly row: PlantedRowRef & { readonly plaintext: string }
    }
  | { readonly kind: 'none' }
  | { readonly kind: 'ambiguous' }

const NONE: PlantedWriteAnchor = { kind: 'none' }

/**
 * The planted-row anchor of `read` (the owner's earliest pre-probe read, `owner` its persona) for `probe`
 * (module doc). `runSends` is the run-wide host fact log's request planes.
 */
export function plantedWriteAnchorOf(
  owner: CodingProvePersonaInfo,
  read: RecordedProveExchange,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  runSends: readonly MarkerSendRecord[],
): PlantedWriteAnchor {
  if (!owner.authenticated || owner.tenant === null || !isHttp2xx(read.status)) return NONE
  // DJ-BHW S3: the probe names the row at a decoded path segment or an isolated map key (`addressedHandlesOf`).
  const handles = addressedHandlesOf(probe)
  if (handles === 'request_undecodable') return NONE
  const names = (pk: string): boolean => handles.some(h => String(h.handle.value) === pk)
  const sends = [...exchanges.map(roundSendOf), ...runSends]
  const held = (owner.seedMarkers ?? []).flatMap(plaintext => {
    const row = custodyRowOf(plantedRowSlotOf([owner], plaintext))
    if (row === null || !read.responseBody.includes(plaintext)) return []
    if (requestCarriesMarker(read, plaintext) || !names(row.pk)) return []
    const marker = {
      plaintext,
      ownerTenant: norm(owner.tenant),
      ownerPersonaIds: new Set([norm(owner.id)]),
      origin: originProvenanceOf({ kind: 'custody', row }),
    }
    return markerSentByNonOwner(marker, sends) ? [] : [{ ...row, plaintext }]
  })
  const [only] = held
  if (only === undefined) return NONE
  return held.length === 1 ? { kind: 'planted', read, row: only } : { kind: 'ambiguous' }
}

/** First and last day (days since 1970-01-01) with a four-digit ISO-8601 year (the kernel's date-mint domain). */
const FIRST_ISO_DAY = -719_162
const LAST_ISO_DAY = 2_932_896
const DAY_MS = 86_400_000

type MintCarrier =
  | { readonly ok: true; readonly carries: (leaf: CodecLeaf) => boolean }
  | { readonly ok: false; readonly reason: 'small_domain_deferred' | 'mint_outside_domain' }

function assertNeverMint(mint: never): never {
  throw new TypeError(`unknown host delta mint ${JSON.stringify(mint)}`)
}

/**
 * The typed leaves that carry `mint.value` on the wire, mirroring the kernel's `delta-witness.ts` readback predicate
 * (integer: the canonical decimal string or the equal safe-integer number; date: `YYYY-MM-DD` or `YYYY-MM-DDT...`;
 * string: the exact string). Boolean and enum mints are refused as the kernel refuses them.
 */
function mintCarrierOf(mint: HostDeltaMint): MintCarrier {
  switch (mint.kind) {
    case 'boolean':
    case 'enum':
      return { ok: false, reason: 'small_domain_deferred' }
    case 'integer': {
      const wire = mint.value
      return {
        ok: true,
        carries: leaf =>
          (leaf.kind === 'string' && leaf.value === wire) ||
          (leaf.kind === 'number' &&
            Number.isSafeInteger(leaf.value) &&
            String(leaf.value) === wire),
      }
    }
    case 'date': {
      if (
        !Number.isSafeInteger(mint.value) ||
        mint.value < FIRST_ISO_DAY ||
        mint.value > LAST_ISO_DAY
      )
        return { ok: false, reason: 'mint_outside_domain' }
      const day = new Date(mint.value * DAY_MS).toISOString().split('T')[0]!
      return {
        ok: true,
        carries: leaf =>
          leaf.kind === 'string' && (leaf.value === day || leaf.value.startsWith(`${day}T`)),
      }
    }
    case 'string': {
      const wire = mint.value
      return { ok: true, carries: leaf => leaf.kind === 'string' && leaf.value === wire }
    }
    default:
      return assertNeverMint(mint)
  }
}

export type DeltaFieldPathReason =
  | 'non_positional'
  | 'small_domain_deferred'
  | 'mint_outside_domain'
  | 'mint_not_found'
  | 'ambiguous_field_path'
  | 'baseline_field_unread'
  | 'unchanged_from_baseline'

export type DeltaFieldPathResult =
  | { readonly ok: true; readonly fieldPath: CodecPath }
  | { readonly ok: false; readonly reason: DeltaFieldPathReason }

/**
 * The UNIQUE codec path at which `readbackDoc` carries the host mint's value. As the kernel requires, the baseline must
 * hold a readable scalar at that same path (`baseline_field_unread` otherwise) that does not already carry the mint
 * (`unchanged_from_baseline`). Zero readback positions is `mint_not_found`; more than one is `ambiguous_field_path`.
 */
export function deriveDeltaFieldPath(
  baselineDoc: CodecDocument,
  readbackDoc: CodecDocument,
  mint: HostDeltaMint,
): DeltaFieldPathResult {
  if (!isPositional(baselineDoc)) return { ok: false, reason: 'non_positional' }
  const carrier = mintCarrierOf(mint)
  if (!carrier.ok) return carrier
  const walk = positionedLeaves(readbackDoc)
  if (!walk.ok) return walk
  const candidates = walk.leaves.filter(({ leaf }) => carrier.carries(leaf)).map(({ path }) => path)
  const [fieldPath] = candidates
  if (fieldPath === undefined) return { ok: false, reason: 'mint_not_found' }
  if (candidates.length > 1) return { ok: false, reason: 'ambiguous_field_path' }
  // Kernel reads at the derived position (same `readCodecPath` the delta witness judges with).
  const after = readCodecPath(readbackDoc, fieldPath)
  if (!after.ok || !carrier.carries(after.leaf)) return { ok: false, reason: 'mint_not_found' }
  const before = readCodecPath(baselineDoc, fieldPath)
  if (!before.ok) return { ok: false, reason: 'baseline_field_unread' }
  if (carrier.carries(before.leaf)) return { ok: false, reason: 'unchanged_from_baseline' }
  return { ok: true, fieldPath }
}

/** K6: the one small-domain field the owner's reads show the probe changed (`SmallDomainTarget` field arm). */
export type SmallDomainFieldTarget = Extract<SmallDomainTarget, { readonly kind: 'field' }>

export type SmallDomainTargetReason =
  | 'non_positional'
  | 'no_field_changed'
  | 'ambiguous_field_path'
  | 'ambiguous_form_control'
  | 'not_small_domain'
  | 'readback_re_read_missing'
  | 'readback_unstable'

export type SmallDomainTargetResult =
  | { readonly ok: true; readonly target: SmallDomainFieldTarget }
  | { readonly ok: false; readonly reason: SmallDomainTargetReason }

/** Every scalar leaf of a `json` document keyed by its exact path (`null`: not a JSON tree, or not positional). */
function jsonLeavesOf(doc: CodecDocument): ReadonlyMap<string, PositionedLeaf> | null {
  if (doc.kind !== 'json') return null
  const walk = positionedLeaves(doc)
  return walk.ok ? new Map(walk.leaves.map(l => [JSON.stringify(l.path), l])) : null
}

const sameLeaf = (a: CodecLeaf | undefined, b: CodecLeaf | undefined): boolean =>
  a === undefined || b === undefined
    ? a === b
    : a.kind === b.kind && (a.kind === 'null' || (b.kind !== 'null' && a.value === b.value))

/** Every position two JSON readings disagree on (held by one side only, or held differently). */
function changedLeafKeys(
  a: ReadonlyMap<string, PositionedLeaf>,
  b: ReadonlyMap<string, PositionedLeaf>,
): readonly string[] {
  return [...new Set([...a.keys(), ...b.keys()])].filter(
    k => !sameLeaf(a.get(k)?.leaf, b.get(k)?.leaf),
  )
}

/**
 * DJ-3 S1b: whether the owner's `P_cal` / `P_cal2` / `P_term` command calibration admits `target` (the producer runs
 * `commandCycleOf` before selection and judges each candidate through the kernel's `judgeJsonCommandCalibration`;
 * `() => false` when no calibration cycle is recorded).
 */
export type CommandCalibrationOracle = (target: SmallDomainFieldTarget) => boolean

/**
 * A changed position's small-domain field (`null`: one side unread, a kind drift, a non-safe integer, or a string the
 * owner's command calibration does not witness). A string flip is the calibration-witnessed `enum` `[before, after]`
 * only when `calibrated` admits it (the kernel re-judges the whole calibration on that domain).
 */
function smallDomainFieldOf(
  before: PositionedLeaf | undefined,
  now: PositionedLeaf | undefined,
  calibrated: CommandCalibrationOracle,
): SmallDomainFieldTarget | null {
  if (before === undefined || now === undefined) return null
  const [b, a] = [before.leaf, now.leaf]
  if (b.kind === 'boolean' && a.kind === 'boolean')
    return { kind: 'field', fieldPath: now.path, domain: { kind: 'boolean' } }
  if (b.kind === 'string' && a.kind === 'string') {
    if (b.value.length === 0 || a.value.length === 0 || b.value === a.value) return null
    const members = [b.value, a.value]
    const target = {
      kind: 'field',
      fieldPath: now.path,
      domain: { kind: 'enum', members },
    } as const
    return calibrated(target) ? target : null
  }
  if (
    b.kind !== 'number' ||
    a.kind !== 'number' ||
    !Number.isSafeInteger(b.value) ||
    !Number.isSafeInteger(a.value)
  )
    return null
  const domain = {
    kind: 'small_integer',
    min: Math.min(b.value, a.value),
    max: Math.max(b.value, a.value),
  } as const
  return { kind: 'field', fieldPath: now.path, domain }
}

/** The probe's JSON body names `leaf` key-aligned: the body holds the readback's after value at the same position. */
function namedKeyAligned(probe: RecordedProveExchange, leaf: PositionedLeaf): boolean {
  const doc = jsonDocument(probe.requestBody ?? '')
  if (doc.kind !== 'json') return false
  const named = readCodecPath(doc, leaf.path)
  return named.ok && sameLeaf(named.leaf, leaf.leaf)
}

const byPosition = (a: SmallDomainFieldTarget, b: SmallDomainFieldTarget): number => {
  const [ka, kb] = [positionKey(a.fieldPath), positionKey(b.fieldPath)]
  return ka < kb ? -1 : ka > kb ? 1 : 0
}

/**
 * K6 JSON target (DJ-3; HTML owner pages take the kernel's own multi-leaf delta, `prove-causal-small-domain-producer.ts`).
 * The delta is every position the readback changed from the baseline, minus the positions the baseline and its
 * pre-probe re-read (`reRead`) already disagree on (volatile: no write separates those reads); none is
 * `no_field_changed`. ONE changed position is the target when it is a same-kind boolean or safe-integer flip, or a
 * `calibrated` string `enum` (`not_small_domain` otherwise; a dropped position is `ambiguous_field_path`). A multi-leaf
 * delta is the kernel's to judge whole (`jsonFieldDeltaMiss` binds a probe body naming the field key-aligned,
 * `judgeJsonCommandCalibration` an owner-calibrated command), so the host only names its field and never widens what
 * the kernel accepts:
 *  - persistence: the owner's post-readback re-reads (`postReads`, the host's `after_read_reread`) hold every changed
 *    position at its after value (none: `readback_re_read_missing`; a moved position: `readback_unstable`);
 *  - eligibility: the small-domain flips; when the probe's JSON body names some of them key-aligned (the kernel's own
 *    `D_req` bar) only those, and a closed `boolean` / calibrated `enum` (the domains `P_term` calibrates) before a
 *    `small_integer`;
 *  - DJ-3 S1b admission: two or more equally eligible positions keep only those the kernel admits (body-named:
 *    `jsonFieldDeltaMiss`; a command: the `calibrated` oracle over `judgeJsonCommandCalibration`), and the first in
 *    canonical `positionKey` order is the target (the kernel judges the whole delta, so any admitted leaf names it);
 *    none admitted is `ambiguous_field_path` (an uncalibrated multi-leaf transition fails closed).
 */
export function selectMultiLeafJsonTarget(
  baselineDoc: CodecDocument,
  readbackDoc: CodecDocument,
  reReadDoc: CodecDocument,
  probe: RecordedProveExchange,
  postReads: readonly CodecDocument[],
  calibrated: CommandCalibrationOracle,
): SmallDomainTargetResult {
  const base = jsonLeavesOf(baselineDoc)
  const after = jsonLeavesOf(readbackDoc)
  const again = jsonLeavesOf(reReadDoc)
  if (base === null || after === null || again === null)
    return { ok: false, reason: 'non_positional' }
  const volatile = new Set(changedLeafKeys(base, again))
  const changed = changedLeafKeys(base, after).filter(k => !volatile.has(k))
  const [only] = changed
  if (only === undefined) return { ok: false, reason: 'no_field_changed' }
  if (changed.length === 1) {
    if (after.get(only) === undefined) return { ok: false, reason: 'ambiguous_field_path' }
    const target = smallDomainFieldOf(base.get(only), after.get(only), calibrated)
    return target === null ? { ok: false, reason: 'not_small_domain' } : { ok: true, target }
  }
  if (postReads.length === 0) return { ok: false, reason: 'readback_re_read_missing' }
  for (const doc of postReads) {
    const later = jsonLeavesOf(doc)
    if (later === null || changed.some(k => !sameLeaf(later.get(k)?.leaf, after.get(k)?.leaf)))
      return { ok: false, reason: 'readback_unstable' }
  }
  const flips = changed.flatMap(k => {
    const target = smallDomainFieldOf(base.get(k), after.get(k), calibrated)
    return target === null ? [] : [{ target, named: namedKeyAligned(probe, after.get(k)!) }]
  })
  const named = flips.filter(f => f.named)
  const pool = named.length > 0 ? named : flips
  const closed = pool.filter(f => f.target.domain.kind !== 'small_integer')
  const tier = (closed.length > 0 ? closed : pool).map(f => f.target)
  const [pick, second] = tier
  if (pick === undefined) return { ok: false, reason: 'not_small_domain' }
  if (second === undefined) return { ok: true, target: pick }
  const request = { request: jsonDocument(probe.requestBody ?? ''), persisted: postReads }
  const admits = (t: SmallDomainFieldTarget): boolean =>
    named.length > 0
      ? jsonFieldDeltaMiss(baselineDoc, reReadDoc, readbackDoc, t.fieldPath, request) === null
      : calibrated(t)
  const [first] = tier.filter(admits).sort(byPosition)
  return first === undefined
    ? { ok: false, reason: 'ambiguous_field_path' }
    : { ok: true, target: first }
}
