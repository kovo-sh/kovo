/**
 * Round-unique `kovo.matrix` cell addresses (`layer: verify`). A round may make several spec-form calls (a planted
 * read, then a disposable read of another route, ...), and the host-owned `kovo-run --cell <persona>@<rowId>` filter
 * replays an explore round's script narrowed to ONE cell. A row id must therefore name its call: the round's first
 * spec-form call keeps its base row id (`id=42`, `singleton`, `disposable`), the k-th call (k >= 2) carries `#<k>`
 * (`disposable#2`). The call ordinal is the script's own spec-form call order, identical in the explore round that
 * printed the hit and in the proof round that replays it.
 *
 * Narrowing (per call): the call holding the cell narrows to it; a call the address does not name sends nothing
 * (`skip`: never a full fan-out, never a second `role: 'probe'`); a call the address names but that lacks the cell is
 * misuse (a typo'd row id or a persona that is not one of the call's probes).
 */

/** The 1-based order of one spec-form `kovo.matrix` call within its round. */
export type MatrixCallOrdinal = number & { readonly __brand: 'MatrixCallOrdinal' }

/** The round's spec-form call counter: each call takes the next ordinal (1, 2, ...). */
export function matrixCallCounter(): () => MatrixCallOrdinal {
  let calls = 0
  return () => {
    calls += 1
    return calls as MatrixCallOrdinal
  }
}

/** The first spec-form call of a round (and the host's own single-call sweeps). */
export const FIRST_MATRIX_CALL = 1 as MatrixCallOrdinal

/** The round-unique row id of `base` in call `ordinal` (`base` for the first call, `base#<ordinal>` after it). */
export function matrixCallRowId(base: string, ordinal: MatrixCallOrdinal): string {
  return ordinal === FIRST_MATRIX_CALL ? base : `${base}#${ordinal}`
}

/** The call ordinal a `--cell` row id addresses: its trailing `#<k>` (k >= 2), else the round's first call. */
function addressedCall(rowId: string): number {
  const hash = rowId.lastIndexOf('#')
  const digits = hash < 0 ? '' : rowId.slice(hash + 1)
  const isOrdinal =
    digits.length > 0 && digits[0] !== '0' && [...digits].every(c => c >= '0' && c <= '9')
  return isOrdinal && Number(digits) >= 2 ? Number(digits) : FIRST_MATRIX_CALL
}

/** What a `--cell` filter does to one spec-form call. */
export type MatrixCellNarrowing = 'narrow' | 'skip' | 'misuse'

/**
 * `narrow` when the call holds the cell (`persona` is one of its probes and `rowId` one of its rows), `skip` when the
 * address names another call, `misuse` when it names this call but the call lacks the cell.
 */
export function matrixCellNarrowing(
  cell: { readonly persona: string; readonly rowId: string },
  call: {
    readonly ordinal: MatrixCallOrdinal
    readonly probes: readonly string[]
    readonly rowIds: readonly string[]
  },
): MatrixCellNarrowing {
  if (call.rowIds.includes(cell.rowId))
    return call.probes.includes(cell.persona) ? 'narrow' : 'misuse'
  return addressedCall(cell.rowId) === call.ordinal ? 'misuse' : 'skip'
}
