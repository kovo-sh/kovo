import type { Attested, ExhaustiveHeaderProof } from '../../../shared/brands.ts'

export type { ExhaustiveHeaderProof } from '../../../shared/brands.ts'

/** Raw field name and value in wire order, with original casing and whitespace. */
export type WireHeaderLine = readonly [rawName: string, rawValue: string]
/** Raw query key and value in wire order, preserving percent encoding and empty values. */
export type QueryRawPair = readonly [rawKey: string, rawValue: string]

export type HeaderPlane =
  | {
      readonly kind: 'lines'
      readonly lines: readonly WireHeaderLine[]
      readonly captureTruncated: boolean
    }
  /** Residual Heuristic (Debt). Folded captures retain names only and yield unobserved value lookups. */
  | { readonly kind: 'folded'; readonly names: readonly string[] }
  | { readonly kind: 'unrecorded' }

export type QueryPlane =
  | {
      readonly kind: 'pairs'
      readonly pairs: readonly QueryRawPair[]
      readonly captureTruncated: boolean
    }
  | { readonly kind: 'unrecorded' }

/** The leaf fact shapes accept the narrower suffixes supplied by custody. */
export interface UnobservedFact<Suffix extends string = string> {
  readonly kind: 'unobserved'
  readonly suffix: Suffix
}

export interface ContradictedFact<Suffix extends string = string> {
  readonly kind: 'contradicted'
  readonly suffix: Suffix
}

export type WireLookup =
  | { readonly kind: 'single'; readonly value: Attested<string> }
  /** The seal can prove absence from complete raw lines or pairs. */
  | { readonly kind: 'absent'; readonly proof: ExhaustiveHeaderProof }
  | {
      readonly kind: 'duplicate'
      readonly values: readonly Attested<string>[]
      readonly fact: ContradictedFact
    }
  | UnobservedFact<'headers_unrecorded' | 'headers_folded' | 'capture_truncated'>
