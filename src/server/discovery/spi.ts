/**
 * Discovery surface model: the value-free `SurfaceDelta` Phase-0 persists into `endpoints` / `endpoint_params`.
 *
 * Phase-0 projects the repository's declared-spec `RouteGuardIR` (`providers/code-routes.ts` ->
 * `extractCodeRoutesDelta`) onto this model and `providers/index.ts` persists it. There is no host crawler,
 * provider SPI, or scoped discovery HTTP client: navigation and payload synthesis belong to the agent.
 *
 * Layer `discovery`: type-only module. This file is also the registry for the `discovery` extension seam
 * (`scripts/layer-map.json`).
 */
import type { ParamLocation } from '../../domain.ts'

/** Exact `file:line` code location (repo-relative POSIX path). */
export interface CodeLocation {
  readonly file: string
  readonly line: number
}

/** One statically declared HTTP endpoint, keyed by canonical route template. */
export interface EndpointObservation {
  /** Canonical origin (`scheme://host[:port]`). */
  readonly origin: string
  /** Upper-case HTTP method. */
  readonly method: string
  /** The declared path with its parameters as `:id` and its literals kept (`/api/orders/:id`). */
  readonly routeTemplate: string
  /** Declaring `file:line` in the program graph. */
  readonly code: CodeLocation
}

/** A declared parameter slot worth probing, with where it travels. */
export interface DiscoveredParamCandidate {
  readonly origin: string
  readonly method: string
  readonly routeTemplate: string
  readonly name: string
  readonly location: ParamLocation
  /** Extractor that proposed the parameter. */
  readonly source: string
}

/** Structured truncation telemetry whenever extraction hits a run-safety ceiling. */
export interface Phase0TruncationRecord {
  readonly providerId: string
  /** Budget name (`maxFiles`, `originAttribution`, ...). */
  readonly budget: string
  readonly limit: number
  /** How many items were dropped/not attempted (lower bound when unknown). */
  readonly dropped: number
  readonly reason?: string
}

/** The declared surface Phase-0 persists. */
export interface SurfaceDelta {
  readonly endpoints: readonly EndpointObservation[]
  readonly params: readonly DiscoveredParamCandidate[]
  readonly truncations: readonly Phase0TruncationRecord[]
}
