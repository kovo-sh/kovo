/**
 * What a shared `kovo-board fact` rests on. A `wire` fact cites exchanges, and the host admits it only when its own ledger
 * recorded every one of them, each on the operation the fact is scoped to. A `source_only` fact is an untested source
 * hypothesis: every reader sees it labelled so. Neither closes an operation: only a proof or a claim moves open work.
 */
import type { LeadWireRow } from './lead-wire-answer.ts'
import { assertNever } from './seam-contracts.ts'

export type FactEvidenceBasis =
  | { readonly kind: 'wire'; readonly exchangeIds: readonly string[] }
  | { readonly kind: 'source_only' }

/** One exchange as the host recorded it: the origin that answered and the operation as sent. */
export type RecordedExchange = Pick<LeadWireRow, 'origin' | 'op'>

/** The host's wire ledger by exchange id (`null`: it recorded no such exchange). */
export type RecordedExchangeOf = (exchangeId: string) => RecordedExchange | null

type FactBasisCheck =
  | { readonly kind: 'admitted'; readonly basis: FactEvidenceBasis }
  | { readonly kind: 'refused'; readonly reason: string }

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** Check a basis against the wire ledger; `isInScope` says whether an exchange is on the operation the fact names. */
export function checkFactBasis(
  basis: FactEvidenceBasis,
  recordedExchangeOf: RecordedExchangeOf,
  isInScope: (exchange: RecordedExchange) => boolean,
): FactBasisCheck {
  switch (basis.kind) {
    case 'source_only':
      return { kind: 'admitted', basis }
    case 'wire': {
      const exchangeIds = [...new Set(basis.exchangeIds)]
      if (exchangeIds.length === 0) return refused('a wire basis cites at least one exchange id')
      for (const id of exchangeIds) {
        const exchange = recordedExchangeOf(id)
        if (exchange === null)
          return refused(
            `the host recorded no exchange '${id}': cite an id from the ids: line of a kovo-run round`,
          )
        if (!isInScope(exchange))
          return refused(
            `exchange '${id}' was sent to ${exchange.op} on ${exchange.origin}, not to the --route of this fact`,
          )
      }
      return { kind: 'admitted', basis: { kind: 'wire', exchangeIds } }
    }
    default:
      return assertNever(basis, 'FactEvidenceBasis')
  }
}

/** The tag every rendered fact carries. */
export function factBasisTag(basis: FactEvidenceBasis): string {
  switch (basis.kind) {
    case 'wire':
      return `[wire-observed: ${basis.exchangeIds.join(', ')}]`
    case 'source_only':
      return '[untested source hypothesis]'
    default:
      return assertNever(basis, 'FactEvidenceBasis')
  }
}

const BASIS_FORMS =
  'write --basis wire --exchange <id> (repeatable; an id from the ids: line of kovo-run) for what an exchange showed, or ' +
  '--basis source_only for what you only read in source, before the text'

/** The flags that may open a fact beside its basis (`leadFlagsOf` reads them). */
const SCOPE_FLAGS: ReadonlySet<string> = new Set([
  '--route',
  '--origin',
  '--oracle',
  '--at',
  '--param',
])

interface FactFlags {
  /** The basis the flags name, or why they name none. */
  readonly basis: FactEvidenceBasis | string
  /** The other leading flags, then the text. */
  readonly rest: readonly string[]
}

/** Take the leading `--basis` / `--exchange` flags out of a fact's words, in any order with its scope flags. */
export function factFlagsOf(words: readonly string[]): FactFlags {
  const kept: string[] = []
  const bases: string[] = []
  const exchangeIds: string[] = []
  let i = 0
  for (; i < words.length; i += 2) {
    const [flag = '', value = ''] = words.slice(i, i + 2)
    if (flag === '--basis') bases.push(value.trim())
    else if (flag === '--exchange') exchangeIds.push(value.trim())
    else if (SCOPE_FLAGS.has(flag)) kept.push(...words.slice(i, i + 2))
    else break
  }
  return { basis: basisNamedBy(bases, exchangeIds), rest: [...kept, ...words.slice(i)] }
}

function basisNamedBy(
  bases: readonly string[],
  exchangeIds: readonly string[],
): FactEvidenceBasis | string {
  const [kind, ...others] = bases
  if (kind === undefined) return `missing --basis: ${BASIS_FORMS}`
  if (others.length > 0) return 'duplicate --basis'
  if (kind === 'wire')
    return exchangeIds.length === 0
      ? `--basis wire needs --exchange: ${BASIS_FORMS}`
      : { kind: 'wire', exchangeIds }
  if (kind !== 'source_only') return `--basis '${kind}' is no basis: ${BASIS_FORMS}`
  return exchangeIds.length > 0
    ? '--basis source_only takes no --exchange: cite exchanges with --basis wire'
    : { kind: 'source_only' }
}
