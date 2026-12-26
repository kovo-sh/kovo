/**
 * JSON path settlement params (`--args` / `kovo.bind({ params })`) of a proof round, read before any host send
 * (`layer: verify`). A path the caller misspelled is never read as one they left out: `malformed` keeps the param name
 * and the parse reason, so the settlement can refuse it by name instead of judging an empty path.
 */
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { RoundState } from './prove-round-state.ts'

type NonEmptyJsonPath = readonly [string, ...string[]]

type SettlementPathParam =
  | { readonly kind: 'absent'; readonly name: string }
  | { readonly kind: 'malformed'; readonly name: string; readonly detail: string }
  | { readonly kind: 'path'; readonly path: NonEmptyJsonPath }

type MalformedPathParam = Extract<SettlementPathParam, { readonly kind: 'malformed' }>
type ReadablePathParam = Exclude<SettlementPathParam, MalformedPathParam>

/** Every requested param read (`absent` or `path`), or the first malformed one. */
type SettlementPathParams<K extends string> =
  | { readonly kind: 'readable'; readonly params: Readonly<Record<K, ReadablePathParam>> }
  | MalformedPathParam

function settlementPathParamOf(raw: unknown, name: string): SettlementPathParam {
  if (raw === undefined) return { kind: 'absent', name }
  try {
    // The one grammar also refuses a value that is neither a string nor an array.
    const [head, ...rest] = parseProveJsonPath(raw as string | readonly string[])
    if (head === undefined) return { kind: 'malformed', name, detail: 'json path: no segments' }
    return { kind: 'path', path: [head, ...rest] }
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { kind: 'malformed', name, detail: `${JSON.stringify(raw)}: ${err.message}` }
  }
}

export function settlementPathParamsOf<const K extends string>(
  state: Pick<RoundState, 'bindings'>,
  names: readonly K[],
): SettlementPathParams<K> {
  const args = effectiveProveArgs(state.bindings)
  const params = Object.create(null) as Record<K, ReadablePathParam>
  for (const name of names) {
    const read = settlementPathParamOf(args[name], name)
    if (read.kind === 'malformed') return read
    params[name] = read
  }
  return { kind: 'readable', params }
}
