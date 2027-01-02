/**
 * Per-oracle route row grammar (`layer: verify`, a runtime leaf): the row shape every auto-discovered
 * `oracles/<canonical>.route.ts` exports as `spec`, compiled by `oracle-spec-compile.ts` into `ORACLE_SPEC_REGISTRY`.
 *
 * Mode rows use one compact, load-validated `spec` = `'<dialectId> <mode> | <premise> | <roles>'`: premise =
 * space-separated mint kinds plus `+anon` (an anonymous denied control) / `+witness` (a host-attested witness) /
 * `+anonprobe` (the `probe` arm is a credential-free anonymous request, never an attested persona);
 * roles = required roles in chronology groups separated by `>` (unordered inside a group), then `?` + optional roles.
 */
import type { QuiesceHoldKind } from '../../boundary/transport/origin-quiesce-barrier.ts'
import type { CausalProofFamily } from '../../kernel/index.ts'
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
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
  /**
   * Roles a `kovo.probe` round of this mode leaves to the host: its `protocol_state` variant's diff hooks send each one
   * the round leaves unbound (`prove-protocol-state-diff-synthesis.ts`); a subset of the mode's roles.
   */
  readonly hostRoles?: readonly string[]
  readonly params?: readonly OracleParamSpec[]
  readonly syntax?: OracleModeSyntax
  /** This mode's persona pairing when it differs from its route's (the route's `personas` is the default). */
  readonly personas?: PersonaPairing
}

/**
 * C100 M3: the origin isolation a route's verdict needs, declared on the route's own row (a pure host fact of the
 * route, never a model choice nor a settlement-kind switch; `prove-quiet-window.ts` reads it):
 * - `quiet_window`: the kernel (or settlement) judges the round's origin quiesce window; the round takes `hold` at open
 *   (`exclusive_prove` for a mutation-epoch window, `exclusive_burst` for a burst -> control span).
 * - `token_unique`: the verdict binds a round-unique host-minted token on the wire / OOB channel (a math challenge
 *   product, an OOB / fs / blind-exec / browser-exec / redirect / CORS canary): foreign traffic cannot forge it.
 * - `plant_scoped`: isolation follows each hop's host plant provenance (`hostIsolationOf`).
 * - `origin_bound`: the verdict compares responses over shared origin state (boolean differential, timing dose):
 *   only host-minted fresh-jar sign-ins ride lock-free; every other hop holds the origin.
 */
export type IsolationClaim =
  | { readonly kind: 'quiet_window'; readonly hold: QuiesceHoldKind }
  | { readonly kind: 'token_unique' }
  | { readonly kind: 'plant_scoped' }
  | { readonly kind: 'origin_bound' }

/**
 * Where the effect a route claims shows:
 * - `sink_boundary`: at the sink the input reaches (an interpreter, a file, a callback, a browser, a header), which only
 *   the route's own custody observes. Neither an ordinary answer nor a changed row shows it. Only a non-AuthZ route may
 *   declare it.
 * - `cross_site_boundary`: in what a victim's browser did on behalf of another site's page, which only the route's own
 *   cross-site custody observes. A same-site request that changed a row or served data shows none of it.
 * - `state`: in what the probe left behind or let through (a write, a session, a served object), and for every AuthZ
 *   route whose claim needs no cross-site page.
 */
export type RouteEffectPlane = 'state' | 'sink_boundary' | 'cross_site_boundary'

/** The question about an operation a proof of the route answers. A verdict never answers another family's question. */
export type ProofFamily =
  /** Who may reach it (tenancy, role, missing authentication). */
  | 'authz'
  /** What it shows of sensitive data to a reader who may reach it (a secret, a field withheld elsewhere). */
  | 'disclosure'
  /** What its input reaches: an interpreter, a file, a callback, a browser script. */
  | 'input_execution'
  /** What its response headers let through: a redirect, a CORS grant, a split header. */
  | 'header_contract'
  /** What another site's page can do with it (CSRF, framing, socket hijack, sign-in leak). */
  | 'cross_site'
  /** Whether its state machine holds (races, tokens, session ends). */
  | 'protocol_state'
  /** Whether a limit it sets holds (request rate, failed sign-ins, a stated quota, an upload size). */
  | 'usage_limit'

/** The families of an access-control defect: who gets in, and what the ones let in are shown that they may not see. */
type AccessFamily = Extract<ProofFamily, 'authz' | 'disclosure'>

/** Whether a proof of `family` shows an access-control defect. A verdict still answers its own one of the two alone. */
export const isAccessFamily = (family: ProofFamily): family is AccessFamily =>
  family === 'authz' || family === 'disclosure'

/**
 * Who sends the anonymous denied control a route's `+anon` mode contracts read:
 * - `host_replay`: the settlement asks the negative-control planner for the host's anonymous replay of its probe.
 * - `host_role_legs`: a `kovo.probe` round leaves registry host roles (`hostRoles`) of a `+anon` mode to the host, which
 *   sends one leg per unbound role, never a same-operation replay.
 * - `script_bound`: the kernel reads the control the script binds; the host never sends one.
 * - `none`: no mode of the route reads an anonymous control.
 */
export type AnonControlPolicy = 'host_replay' | 'host_role_legs' | 'script_bound' | 'none'

/**
 * Which kernel's pre-probe arms the host may broker ahead of a probe of the route: the tenancy kernel's (a `read` /
 * `write` / `delete` hop), the same-tenant RBAC kernel's, or `none` (the route's kernel orders its own hops).
 */
export type PreProbeIntent = 'tenancy' | 'intra_tenant_rbac' | 'none'

/**
 * What an anonymous 2xx on the probed object says of a claim:
 * - `refutes`: the object is public, so nobody was let past a restriction. Implied for an AuthZ route and an unknown name;
 * - `immaterial`: the claim stands on its own custody (a sink, a session's end) or IS the anonymous serve. Implied for a
 *   non-AuthZ route.
 */
export type PublicServeBearing = 'refutes' | 'immaterial'
/** A family whose kernel round has no capsule codec, so its capsule is sealed as `kernel_direct` under the route's name. */
type DirectKernelFamily = 'auth_bypass'
/** A route's own exceptions, by the capsule family it seals its claim under. */
export type PublicServeDeclaration = Readonly<
  Partial<Record<CausalProofFamily | V8OracleFamilyId | DirectKernelFamily, PublicServeBearing>>
>

/** One per-oracle route row: `route` = `[canonical, settlement, kernelVulnClass]`. */
export interface RouteRow {
  /**
   * Routing-table (and oracle-menu) position: the generator orders discovered routes by it and fails closed on a
   * duplicate, so a new oracle picks an unused rank in its own file instead of editing a shared order list.
   */
  readonly menuRank: number
  readonly route: readonly [canonical: string, settlement: string, kernelVulnClass: string]
  readonly personas: PersonaPairing
  /**
   * The pairing every confirm of the route crossed, where a run needs less to call it: the kernel confirms an
   * authenticated probe of the route only against another tenant's refused principal.
   */
  readonly confirmedPairing?: PersonaPairing
  /** The origin isolation the route's verdict needs (see {@link IsolationClaim}). */
  readonly isolation: IsolationClaim
  /**
   * Whether the route settles a non-AuthZ class (injection, expression, timing, browser execution, protocol state,
   * file / header boundary, OOB custody) — the swarm's non-AuthZ tally; AuthZ routes declare `false`.
   */
  readonly nonAuthz: boolean
  /** Where the effect the route claims shows (see {@link RouteEffectPlane}). */
  readonly effectPlane: RouteEffectPlane
  /** The question a proof of the route answers (see {@link ProofFamily}); `proofFamiliesOf` is its one reader. */
  readonly proofFamily: ProofFamily
  /** Who sends the anonymous control the route's `+anon` modes read (see {@link AnonControlPolicy}). */
  readonly anonControlPolicy: AnonControlPolicy
  /** Which kernel's pre-probe arms the host may broker for the route (see {@link PreProbeIntent}). */
  readonly preProbeIntent: PreProbeIntent
  /**
   * What an anonymous 2xx on the probed object says of a claim sealed under each named capsule family, where that is not
   * what `nonAuthz` implies (see {@link PublicServeBearing}).
   */
  readonly publicServe?: PublicServeDeclaration
  /**
   * The route credits an id or token the attacker sent although no answer showed it. Every template clone of one VM
   * snapshot draws the same ids and tokens, so a sibling may have shown it: such a claim is decided on an independent boot.
   */
  readonly predictsTargetIds?: true
  /**
   * An AuthZ route that proves one check of the caller's credential can be skipped (a token's signature, a second factor).
   * No tenancy or role verdict on the operation answers that, so its reviews are a contract of their own.
   */
  readonly provesCredentialCheck?: true
  /**
   * The roles whose anonymous `2xx` response mints, at `params.credentialPath`, a credential the round then presents: the
   * host lets the round redeem it (`prove-redeemed-token-custody.ts`). An enrollment write may issue the new factor.
   */
  readonly credentialMintRoles?: readonly string[]
  /** The oracle name the route's kernel capsules are sealed under, when it is not the canonical one. */
  readonly sealedAs?: string
  /** The oracle name a single-hop `control` + `probe` round of the route is judged and sealed under, when another's. */
  readonly singleHopSealedAs?: string
  readonly aliases?: readonly string[]
  readonly summary: string
  readonly defaultMode?: string
  readonly note?: string
  readonly modes: readonly ModeRow[]
}

export const p = (name: string, type: OracleParamSpec['type'], summary: string): OracleParamSpec =>
  Object.freeze({ name, type, summary })
