/**
 * `RouteGuardIR` contracts: one record per HTTP operation the repo's own API documents declare
 * (`declared-spec-routes.ts`: OpenAPI / Swagger). The agent navigates everything else (`/repos` `rg` / `ast-grep`,
 * WireTap HAR). Each record carries its path template, multiplex key, declared servers, declared security (as written,
 * never classified by vocabulary) and declared parameter slots.
 */

import type {
  DeclaredParamRead,
  DeclaredSecurity,
  DeclaredSpecReadGaps,
  OpenApiServerMount,
} from '../graph/world-graph-openapi.ts'

declare const declaredTemplateBrand: unique symbol

/** The transport path of a declared `paths` key (`:name` placeholders, no `?` / `#` suffix); minted by `routeTemplateOf`. */
export type DeclaredTransportTemplate = string & { readonly [declaredTemplateBrand]: true }

/**
 * What a declared `paths` key names beyond its transport path. Sibling keys (`/index.php?action=approve`,
 * `/index.php?action=export`) share one {@link DeclaredTransportTemplate} and are still distinct operations. The suffix
 * is verbatim from its first delimiter on.
 */
export type DeclaredMultiplex =
  | { readonly kind: 'none' }
  | { readonly kind: 'dispatch_query'; readonly query: `?${string}` }
  | { readonly kind: 'fragment'; readonly fragment: `#${string}` }

/**
 * Declared request-parameter location. `body` is a JSON request-body key; `form` is a Swagger 2 `formData` parameter
 * or a form-body (urlencoded / multipart) key; `xml` is an XML request-body key.
 */
export type RouteIRParamLocation =
  | 'path'
  | 'query'
  | 'header'
  | 'cookie'
  | 'form'
  | 'body'
  | 'xml'

export interface RouteIRParamSlot {
  readonly name: string
  readonly location: RouteIRParamLocation
}

export interface RouteGuardIRRecord {
  /** Stable operation key: `http:<METHOD> <pathTemplate>[multiplex suffix]`. */
  readonly opKey: string
  /** Upper-case HTTP method. */
  readonly method: string
  /** `/api/users/:id`. */
  readonly pathTemplate: DeclaredTransportTemplate
  readonly multiplex: DeclaredMultiplex
  /** The `paths` key as declared, before any server prefix. */
  readonly rawPath: string
  /** Declared servers the operation is deployed on, default first (`pathTemplate` is under the default's prefix). */
  readonly mounts: readonly OpenApiServerMount[]
  /** Repo-relative POSIX path of the declaring file. */
  readonly sourceFile: string
  readonly line: number
  readonly security: DeclaredSecurity
  readonly paramSlots: readonly RouteIRParamSlot[]
  /** Whether `paramSlots` holds every input the operation declares. */
  readonly paramRead: DeclaredParamRead
}

/** Physical extraction ceilings (OOM / DoS guards). Every hit is reported in `RouteIRResult.truncated`. */
export interface RouteIRBudget {
  /** Source files parsed. */
  readonly maxFiles: number
  /** Per-file byte ceiling; larger files are skipped (generated bundles, vendored code). */
  readonly maxFileBytes: number
  /** Total source bytes read across the walk. */
  readonly maxTotalBytes: number
  /** Directory depth below the root the walker descends. */
  readonly maxDepth: number
  /** Records emitted. */
  readonly maxRecords: number
}

export type RouteIRBudgetName = keyof RouteIRBudget

/** Structured truncation telemetry: which ceiling was hit and how much was left out (lower bound). */
export interface RouteIRTruncation {
  readonly budget: RouteIRBudgetName
  readonly limit: number
  readonly dropped: number
  readonly reason?: string
}

/**
 * Bounded, value-free diagnostics (counts and codes only; never file contents). An unresolved `$ref` is a missing
 * pointer, a URL, a file outside the walk (out of root, symlink, over a ceiling), or any file of an in-memory document.
 */
export interface RouteIRDiagnostics extends DeclaredSpecReadGaps {
  /** Documents carrying an OpenAPI / Swagger version marker that did not parse into a `paths` document. */
  readonly parseFailures: number
}

/**
 * Why a walk retained zero files (`null` when it retained any). Kind-generic and value-free, so an empty route IR is
 * distinguishable from a repo whose files of the requested kind declared nothing:
 * - `no_eligible_files`: the walk reached no file of the requested kind (e.g. a repo written in another language, or
 *   one with no JSON / YAML documents); `ineligibleFiles` counts the other files it did reach.
 * - `no_retained_files`: files of the kind were read, but none passed the kind's content test (no spec version marker).
 * - `truncated`: files of the kind were found, but every one was dropped by a ceiling or an unreadable entry.
 */
export type RouteIRWalkEmptyReason = 'no_eligible_files' | 'no_retained_files' | 'truncated'

/** Counts-only coverage of one walk (never paths or content). */
export interface RouteIRWalkCoverage {
  /** Files of the requested kind the walk reached (before budget and content filters). */
  readonly eligibleFiles: number
  /** Non-ignored files outside pruned / noise directories that are not of the requested kind. */
  readonly ineligibleFiles: number
  readonly emptyReason: RouteIRWalkEmptyReason | null
}

export interface RouteIRResult {
  readonly records: readonly RouteGuardIRRecord[]
  readonly filesScanned: number
  readonly truncated: readonly RouteIRTruncation[]
  readonly diagnostics: RouteIRDiagnostics
  /** Document-level servers of every document read, in read order (default first). */
  readonly documentMounts: readonly (readonly OpenApiServerMount[])[]
  /** Counts-only walk coverage, so an empty IR says why it is empty (read by the surface counters + session event). */
  readonly coverage: RouteIRWalkCoverage
}

/** In-memory source file (repo-relative POSIX path + UTF-8 text). */
export interface RouteIRSourceFile {
  readonly path: string
  readonly content: string
}
