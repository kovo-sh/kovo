/**
 * Prove dialect catalog: the typed projection of `ORACLE_SPEC_REGISTRY` modes `CodingProveHost` settles through,
 * plus the mint-kind / boolean-style vocabularies it admits. The registry is the only source of dialect ids, modes,
 * mint premises and syntax (it already rejects unknown premise mints / flags and duplicate dialect ids); this module
 * only adds the premise invariant that a mint-free dialect needs an anonymous denied control or a host witness.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  type ProveMintKind,
  ROUTE_ORACLE_SPECS,
  type RouteOracleSpec,
  SDK_MINT_SPECS,
  type SdkMintKind,
} from './oracle-spec-registry.ts'

export type { ProveMintKind } from './oracle-spec-registry.ts'

/** Mint kinds a dialect may name as its premise (`SDK_MINT_SPECS[kind].dialectPremise`). */
export const ALLOWED_MINT_KINDS: ReadonlySet<string> = new Set<ProveMintKind>(
  (Object.keys(SDK_MINT_SPECS) as SdkMintKind[]).filter(
    (k): k is ProveMintKind => SDK_MINT_SPECS[k].dialectPremise,
  ),
)

/** Every `BooleanPairStyle` (a compile error if the kernel union gains or loses a member). */
const BOOLEAN_STYLES: Readonly<Record<BooleanPairStyle, true>> = {
  numeric: true,
  single_quote: true,
  double_quote: true,
}

export const ALLOWED_BOOLEAN_STYLES: ReadonlySet<string> = new Set<BooleanPairStyle>(
  Object.keys(BOOLEAN_STYLES) as BooleanPairStyle[],
)

export interface ProveDialectEntry {
  readonly id: string
  readonly oracle: string
  readonly mode: string
  readonly mintKinds: readonly ProveMintKind[]
  readonly requiresAnonControl: boolean
  /**
   * The premise is a host-attested witness the settlement itself checks (a white-box source handler witness param,
   * a settlement-minted sink nonce) instead of a `kovo.mint` kind or the anonymous denied control.
   */
  readonly requiresHostWitness: boolean
  readonly openDelim?: string
  readonly closeDelim?: string
  readonly booleanStyle?: BooleanPairStyle
}

export interface ProveDialectsCatalog {
  readonly dialects: readonly ProveDialectEntry[]
  readonly byId: ReadonlyMap<string, ProveDialectEntry>
}

/**
 * Project route specs onto dialect rows (dialect `oracle` = the owning route's canonical name). Fails closed on a
 * mint-free dialect with no premise at all: it must require the anonymous denied control or a host witness.
 */
export function buildProveDialectsCatalog(specs: readonly RouteOracleSpec[]): ProveDialectsCatalog {
  const dialects = specs.flatMap(spec =>
    spec.modes.map((m): ProveDialectEntry => {
      if (m.requiredMints.length === 0 && !m.requiresAnonControl && !m.requiresHostWitness) {
        throw new TypeError(
          `prove-dialects: dialect "${m.dialectId}" mints nothing, so it must require an anonymous denied control`,
        )
      }
      const { syntax } = m
      return Object.freeze({
        id: m.dialectId,
        oracle: spec.canonicalName,
        mode: m.mode,
        mintKinds: Object.freeze([...m.requiredMints]),
        requiresAnonControl: m.requiresAnonControl,
        requiresHostWitness: m.requiresHostWitness,
        ...(syntax.kind === 'delimiters'
          ? { openDelim: syntax.openDelim, closeDelim: syntax.closeDelim }
          : {}),
        ...(syntax.kind === 'boolean_style' ? { booleanStyle: syntax.booleanStyle } : {}),
      })
    }),
  )
  return Object.freeze({
    dialects: Object.freeze(dialects),
    byId: new Map(dialects.map(d => [d.id, d])),
  })
}

export const DEFAULT_PROVE_DIALECTS_CATALOG: ProveDialectsCatalog =
  buildProveDialectsCatalog(ROUTE_ORACLE_SPECS)
