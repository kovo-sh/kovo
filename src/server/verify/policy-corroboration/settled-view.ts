/**
 * The complete JSON state a read shows, and which of its scalars the target stamps anew on every answer. Pure over the
 * sealed facts. What drifts is measured from repeated reads alone, never told by a field's name.
 */
import { isDeepStrictEqual } from 'node:util'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isRecord } from '../../protocol/wire-error.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import { wireBodyOf } from '../../protocol/wire-payload.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'

/** Every scalar of a JSON value (`null` past the registered depth ceiling: a partial body shows no state). */
export function scalarsWithinCeiling(json: unknown): readonly ScalarLeaf[] | null {
  try {
    return scalarLeaves(json)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

/** The complete JSON state of a served read, with exact numerals, duplicate keys or a body past the ceiling left uncredited. */
export function jsonViewOf(f: KisFact): unknown {
  if (
    !isPlainOkStatus(f.status) ||
    carriesBrokerCutMark(f.responseHeaders) ||
    f.responseBinary !== undefined
  )
    return undefined
  const body = wireBodyOf(f.responseBody ?? f.responseJson)
  const view =
    body.kind === 'json_unique' && body.wire.exactNumerals.size === 0
      ? body.wire.value
      : body.kind === 'pre_parsed_lossy'
        ? body.value
        : undefined
  return view === undefined || scalarsWithinCeiling(view) === null ? undefined : view
}

type LeafPath = ScalarLeaf[0]

/** `undefined` is no scalar: it stands for a read that shows no whole state. */
const isScalar = (value: unknown): boolean =>
  value === null || (value !== undefined && typeof value !== 'object')

/**
 * The scalars that differ between two views of one shape. `null`: something else differs. Any difference within a list is
 * such a one, for a list whose entries vary by themselves shows no write.
 */
function driftBetween(a: unknown, b: unknown, path: LeafPath = []): readonly LeafPath[] | null {
  if (isDeepStrictEqual(a, b)) return []
  if (isScalar(a) && isScalar(b)) return path.length === 0 ? null : [path]
  if (!isRecord(a) || !isRecord(b)) return null
  const keys = Object.keys(a)
  if (keys.length !== Object.keys(b).length || !keys.every(k => Object.hasOwn(b, k))) return null
  const drifts = keys.map(k => driftBetween(a[k], b[k], [...path, k]))
  return drifts.every(d => d !== null) ? drifts.flat() : null
}

/** What differs between repeated reads of an unchanged state, left out of every view compared with them. */
export interface MeasuredDrift {
  /** The reads agreed in full. */
  readonly isNone: boolean
  /** `view` with every drifting scalar blanked; a scalar that is no longer there stays missing. */
  readonly settle: (view: unknown) => unknown
}

/** The drift `repeats` show against `view`, every one of them a read of the same state; `null`: they show another state. */
export function measuredDriftOf(view: unknown, repeats: readonly unknown[]): MeasuredDrift | null {
  const drifts = repeats.map(other => driftBetween(other, view))
  if (!drifts.every(d => d !== null)) return null
  const leaves = new Set(drifts.flat().map(path => JSON.stringify(path)))
  const settle = (value: unknown, path: LeafPath = []): unknown => {
    if (isRecord(value))
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, settle(v, [...path, k])]))
    return isScalar(value) && leaves.has(JSON.stringify(path)) ? null : value
  }
  return { isNone: leaves.size === 0, settle: value => settle(value) }
}
