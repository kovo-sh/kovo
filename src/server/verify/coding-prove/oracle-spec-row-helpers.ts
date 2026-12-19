/**
 * Per-oracle route row grammar (`layer: verify`, a runtime leaf): the row shape every auto-discovered
 * `oracles/<canonical>.route.ts` exports as `spec`, compiled by `oracle-spec-compile.ts` into `ORACLE_SPEC_REGISTRY`.
 *
 * Mode rows use one compact, load-validated `spec` = `'<dialectId> <mode> | <premise> | <roles>'`: premise =
 * space-separated mint kinds plus `+anon` (an anonymous denied control) / `+witness` (a host-attested witness);
 * roles = required roles in chronology groups separated by `>` (unordered inside a group), then `?` + optional roles.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'

export interface OracleParamSpec {
  readonly name: string
  /** `json_path` values are read with `parseProveJsonPath`; `json` = one structured JSON value. */
  readonly type: 'string' | 'json_path' | 'json'
  readonly summary: string
}

/** Script syntax the dialect fixes (template delimiters or a boolean quoting style). */
export type OracleModeSyntax =
  | { readonly kind: 'none' }
  | { readonly kind: 'delimiters'; readonly openDelim: string; readonly closeDelim: string }
  | { readonly kind: 'boolean_style'; readonly booleanStyle: BooleanPairStyle }

/** One compact mode row (see the module doc for the `spec` notation). */
export interface ModeRow {
  /** `'<dialectId> <mode> | <premise> | <roles>'`. */
  readonly spec: string
  /** Script body; the persona preamble is prepended. */
  readonly ex: string
  readonly aliases?: Readonly<Record<string, readonly string[]>>
  readonly params?: readonly OracleParamSpec[]
  readonly syntax?: OracleModeSyntax
  /** This mode's persona pairing when it differs from its route's (the route's `personas` is the default). */
  readonly personas?: PersonaPairing
}

/** One per-oracle route row: `route` = `[canonical, settlement, kernelVulnClass]`. */
export interface RouteRow {
  /**
   * Routing-table (and oracle-menu) position: the generator orders discovered routes by it and fails closed on a
   * duplicate, so a new oracle picks an unused rank in its own file instead of editing a shared order list.
   */
  readonly menuRank: number
  readonly route: readonly [canonical: string, settlement: string, kernelVulnClass: string]
  readonly personas: PersonaPairing
  readonly aliases?: readonly string[]
  readonly summary: string
  readonly defaultMode?: string
  readonly note?: string
  readonly modes: readonly ModeRow[]
}

export const p = (name: string, type: OracleParamSpec['type'], summary: string): OracleParamSpec =>
  Object.freeze({ name, type, summary })
