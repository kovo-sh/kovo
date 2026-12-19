/**
 * C68 W1-LEDGER markup custody leaves (`layer: verify`; pure, zero-regex, zero-wordlist): the engine ledger's one bridge
 * to the kernel's unified response-leaf projection (`responseLeaves`, folded) and canonical custody anchor set
 * (`canonicalCustodyAnchors`), which the engine layer may only type-import.
 *
 * An HTML / SSR body projects to path-keyed text / attribute leaves; a leaf is custody-anchored only when its WHOLE
 * folded value equals one of the principal's canonical anchors (never a substring, never DOM proximity). Values the
 * request itself echoes (decoded path segments and query values) and the excluded values (tenant) never anchor: an
 * id-free read proves self identity only through what the server rendered on its own.
 */
import { canonicalCustodyAnchors } from '../../kernel/oracles/intra-tenant-rbac-principal.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { decodePathSegment } from '../../resource-harvest.ts'

export type MarkupCustodyLeaves =
  | {
      readonly kind: 'markup'
      /** Every folded leaf value (peer differential side). */
      readonly values: ReadonlySet<string>
      /** Leaf path -> folded value, for leaves whose value is a canonical custody anchor of the reader. */
      readonly anchored: ReadonlyMap<string, string>
    }
  | { readonly kind: 'not_markup' | 'undecodable' | 'truncated' }

/** Decoded path segments and query values the request carried (an echo is never server-rendered identity). */
function requestEchoes(pathAndQuery: string): string[] {
  if (!URL.canParse(pathAndQuery, 'http://h.invalid')) return [pathAndQuery]
  const url = new URL(pathAndQuery, 'http://h.invalid')
  const segs = url.pathname.split('/').filter(Boolean)
  return [...segs.map(decodePathSegment), ...url.searchParams.values()]
}

/** Folded markup leaves of one id-free read plus the leaves carrying the reader's canonical custody anchors. */
export function markupCustodyLeaves(input: {
  readonly body: string
  readonly pathAndQuery: string
  readonly custody: readonly string[]
  readonly excluded: readonly string[]
}): MarkupCustodyLeaves {
  const projected = responseLeaves({ body: input.body, json: undefined }, 'folded')
  if (projected.kind === 'json') return { kind: 'not_markup' }
  if (projected.kind !== 'markup') return { kind: projected.kind }
  const excluded = [...input.excluded, ...requestEchoes(input.pathAndQuery)]
  const anchors = new Set(canonicalCustodyAnchors(input.custody, excluded))
  const anchored = new Map<string, string>()
  for (const [path, value] of projected.leaves) if (anchors.has(value)) anchored.set(path, value)
  return { kind: 'markup', values: new Set(projected.leaves.values()), anchored }
}
