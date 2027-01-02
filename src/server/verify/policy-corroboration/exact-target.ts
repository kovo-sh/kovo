/**
 * The exact object one recorded request reached: a wire refutation speaks for this object alone. A path that carries an id
 * (`/docs/1`) names the object itself; one that carries none (`/doc?id=1`, `POST /doc {"id":1}`) names it in the
 * arguments. Pure.
 */
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  decodedRequestOf,
  maskMinted,
  mintedValuesOf,
  pathAndQueryOf,
  probedObjectOf,
  type ProbedObject,
} from './wire-facts.ts'
import { jsonScalarsIn } from './json-scalars.ts'

type QueryPair = readonly [name: string, value: string]

/** What the arguments of a request say about its object (host mints left out). */
export type TargetArguments =
  /** A multiplexed call: `ProbedObject` holds its decoded arguments, or is `path` when they cannot be decoded in full. */
  | { readonly kind: 'protocol' }
  | {
      readonly kind: 'request'
      readonly query: readonly QueryPair[]
      readonly body: 'names_object' | 'names_nothing'
    }

/** The exact object one recorded request reached: its concrete path, and what it names beyond that path. */
export interface ExactTarget {
  readonly path: string
  readonly object: ProbedObject
  readonly args: TargetArguments
}

const queryPairsOf = (pathAndQuery: string): QueryPair[] => {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? [] : [...new URLSearchParams(pathAndQuery.slice(at))]
}

/** Nothing but blanks and host mints: a value the host invented names no object of the application. */
function namesNothing(value: unknown, minted: readonly string[]): boolean {
  const isBlank = (v: unknown): boolean =>
    v === null || v === undefined || (typeof v === 'string' && v.replaceAll('\0', '').trim() === '')
  const scalars = jsonScalarsIn(maskMinted(value, minted), null, () => null)
  return scalars.every(([, scalar]) => isBlank(scalar))
}

/** Whether the body states a value of the application's own (one no codec reads as fields states its whole text). */
function bodyNamesObject(f: KisFact, decoded: DecodedRequest, minted: readonly string[]): boolean {
  const fields = decoded.argSlots.filter(slot => slot.location === 'body')
  if (fields.length > 0) return fields.some(slot => !namesNothing(decoded.args[slot.name], minted))
  const { requestBody: body } = f
  const parsed = typeof body === 'string' ? parseJsonSafe(body) : null
  return !namesNothing(parsed?.ok === true ? parsed.value : body, minted)
}

function targetArgumentsOf(snapshot: KernelInputSnapshotV1, f: KisFact): TargetArguments {
  const decoded = decodedRequestOf(f)
  if (decoded.transport !== 'rest') return { kind: 'protocol' }
  const minted = mintedValuesOf(snapshot)
  return {
    kind: 'request',
    query: queryPairsOf(pathAndQueryOf(f)).filter(([, value]) => !namesNothing(value, minted)),
    body: bodyNamesObject(f, decoded, minted) ? 'names_object' : 'names_nothing',
  }
}

export const exactTargetOf = (snapshot: KernelInputSnapshotV1, f: KisFact): ExactTarget => ({
  path: f.path,
  object: probedObjectOf(snapshot, f),
  args: targetArgumentsOf(snapshot, f),
})
