/**
 * Structural priority tier of a work unit (lower runs first):
 *   0 `policy_lead`        — a white-box role-guard lead / guard asymmetry / host role premise binds into the module;
 *   1 `protocol_mutation`  — Server Actions, tRPC mutations, GraphQL mutations;
 *   2 `mutation`           — mutating REST routes;
 *   3 `read`               — GET-only / static surface.
 */
export type SwarmUnitTier = 0 | 1 | 2 | 3

/** Host-known priority signal for a module (derived from the AppKnowledgeIndex; never a model claim). */
export interface SwarmModuleSignal {
  /** Absent = applies to the module on every origin that has it. */
  readonly origin?: string
  /** Route template, `METHOD /path` route hint, or protocol op template (`/graphql#gql:mutation:x`). */
  readonly pathTemplate: string
  readonly tier: SwarmUnitTier
  /** Compact host-known label (hunter focus kickoff); never a raw body. */
  readonly label: string
  /** Source-declared op (white-box): mints a unit when no live module binds it (`mintStaticOpModules`). */
  readonly staticOp?: boolean
}

/**
 * Weighted fair-share scheduling track of a planned unit. High-impact: `high_impact_sink` (crawled-space live-bound
 * white-box `hyp/*` sink hypotheses) and `blueprint` (other `hyp/*` sink hypotheses). CRUD sweeps: `autorize` (pre-swarm
 * Tier-0 dossiers), `policy-lead` (role-guard lead modules), `proto` (protocol clusters + protocol-mutation modules)
 * and `rest` (plain REST / read surface).
 */
export type SwarmUnitTrack =
  | 'high_impact_sink'
  | 'blueprint'
  | 'autorize'
  | 'policy-lead'
  | 'proto'
  | 'rest'
