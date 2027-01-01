/**
 * Oracle spec compiler (`layer: verify`): the compiled oracle spec types and the load-time validating compilers `oracle-spec-registry.ts` runs over every auto-discovered
 * `oracles/<canonical>.route.ts` route row (`oracle-spec-row-helpers.ts` grammar) and every kernel v8 family mode row.
 * A malformed row throws at module load (never a silent skip).
 */
import { assertNever } from '../../run-status.ts'
import { personaPreamble, type PersonaPairing } from './oracle-spec-persona-preamble.ts'
import type {
  AnonControlPolicy,
  IsolationClaim,
  ModeRow,
  OracleModeSyntax,
  OracleParamSpec,
  PublicServeDeclaration,
  RouteEffectPlane,
  RouteRow,
} from './oracle-spec-row-helpers.ts'
import type { V8KernelSubRule, V8ModeRow } from './oracle-spec-v8-rows.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import type { ProveMintKind } from './oracle-spec-registry.ts'

const SETTLEMENT_KINDS = [
  'tenancy',
  'intra_tenant_rbac',
  'query_differential',
  'compute_expr',
  'file_boundary',
  'auth_state_machine',
  'header_contract',
  'missing_authentication',
  'signed_url_upload_policy',
  'egress_exfil',
  'protocol_state',
  'cross_account_enrollment',
  'timing_dose',
  'blind_exec_sentinel',
  'browser_exec',
  'field_scope_rls',
  'terminal',
] as const
/** Host settlement a route is evaluated by (all settle through the untouched confirmation kernel). */
export type ProveSettlementKind = (typeof SETTLEMENT_KINDS)[number]

export interface OracleModeSpec {
  readonly dialectId: string
  readonly mode: string
  /** Resolved persona pairing (arity: `MINT_CONTRACT.personaArity`); the example's preamble binds it. */
  readonly personas: PersonaPairing
  readonly requiredRoles: readonly string[]
  readonly optionalRoles: readonly string[]
  /** Canonical role -> synonyms the settlement also reads (canonical first). */
  readonly roleAliases: Readonly<Record<string, readonly string[]>>
  /** Roles a `kovo.probe` round leaves to the host (its row's `hostRoles`; `[]`: the script binds every role). */
  readonly hostRoles: readonly string[]
  readonly requiredMints: readonly ProveMintKind[]
  readonly requiredParams: readonly OracleParamSpec[]
  /** Arm order: every role of group i is recorded before any role of group i + 1. */
  readonly chronologyGroups: readonly (readonly string[])[]
  readonly requiresAnonControl: boolean
  /** `+witness`: a host-attested premise the settlement checks (source handler witness, settlement-minted nonce). */
  readonly requiresHostWitness: boolean
  /** `+anonprobe`: the settlement judges only a credential-free anonymous `probe` arm (never an attested persona's). */
  readonly probePrincipal: 'attested_persona' | 'anonymous'
  readonly syntax: OracleModeSyntax
  readonly exampleScript: string
}

export interface RouteOracleSpec {
  readonly kind: 'route'
  readonly canonicalName: string
  readonly aliases: readonly string[]
  readonly summary: string
  readonly settlement: ProveSettlementKind
  /** Route persona pairing: `cross_tenant` needs two attested tenants (Run facts flags it on single-tenant runs). */
  readonly personas: PersonaPairing
  /** The pairing every confirm of the route crossed, when stricter than `personas` ({@link confirmedPairingOf}). */
  readonly confirmedPairing?: PersonaPairing
  /** The origin isolation the route's verdict needs (its row's declaration; `prove-quiet-window.ts` reads it). */
  readonly isolation: IsolationClaim
  /** Whether the route settles a non-AuthZ class (its row's declaration; `routeSettlesNonAuthz` reads it). */
  readonly nonAuthz: boolean
  /** Where the effect the route claims shows (its row's declaration; `routeEffectPlaneOf` reads it). */
  readonly effectPlane: RouteEffectPlane
  /** The capsule families an anonymous serve bears on otherwise than `nonAuthz` implies (`publicServeBearingOf` reads it). */
  readonly publicServe?: PublicServeDeclaration
  /** Whether the route credits a predicted id or token, which no template clone can decide (`prove-host.ts`). */
  readonly predictsTargetIds?: true
  /** Whether the route's reviews argue one skipped credential check, a contract of their own (`reviewedQuestionOf`). */
  readonly provesCredentialCheck?: true
  /** The oracle name the route's kernel capsules are sealed under (its row's `sealedAs`, else the canonical name). */
  readonly sealedAs: string
  /** The oracle name its single-hop rounds are sealed under (absent: `sealedAs`, like every other round). */
  readonly singleHopSealedAs?: string
  /** Script-mode default when the caller omits `mode`. */
  readonly defaultMode?: string
  /** Kernel single-hop vulnClass used when the oracle name itself has no kernel spec. */
  readonly kernelVulnClass: string
  /** Choreography sentence rendered beside the route in oracle catalogs. */
  readonly note?: string
  readonly modes: readonly OracleModeSpec[]
}

/** One kernel v8 sub-rule contract: its roles are the kernel role fields the script's `role` tags bind. */
export interface V8FamilyModeSpec extends OracleModeSpec {
  /** Role fields the family's control-legitimacy stage reads as its denied control(s). */
  readonly controlRoles: readonly string[]
  /** Role field the family's control-legitimacy stage reads as the probe. */
  readonly probeRole: string
  /** `mode_forwarded`: `mode` is the kernel's exact `mode` (settlement forwards it); `role_inferred`: never sent. */
  readonly kernelSubRule: V8KernelSubRule
}

export interface V8FamilyOracleSpec {
  readonly kind: 'v8_family'
  readonly canonicalName: string
  readonly summary: string
  /** One contract per kernel sub-rule (the kernel infers it from the bound role fields); `[]` = none registered. */
  readonly modes: readonly V8FamilyModeSpec[]
}

export type OracleSpec = RouteOracleSpec | V8FamilyOracleSpec

/** The persona pairing a confirm of the route crossed (its tenancy receipt and review scope read it). */
export const confirmedPairingOf = (
  spec: Pick<RouteOracleSpec, 'personas' | 'confirmedPairing'>,
): PersonaPairing => spec.confirmedPairing ?? spec.personas

const words = (s: string): string[] => s.split(/\s+/).filter(Boolean)
/** Whether a mint kind may be a dialect premise (`SDK_MINT_SPECS` `dialectPremise`, owned by the registry). */
export type PremiseMintGuard = (kind: string) => kind is ProveMintKind

function compileMode(
  r: ModeRow,
  personas: PersonaPairing,
  isPremiseMint: PremiseMintGuard,
): OracleModeSpec {
  const fail = (why: string): never => {
    throw new TypeError(`oracle-spec-registry: mode row "${r.spec}": ${why}`)
  }
  const segments = r.spec.split('|')
  const [head = '', premiseText = '', roles = ''] = segments
  const [dialectId = '', mode = '', more] = words(head)
  if (!mode || more !== undefined || segments.length !== 3)
    fail('expected "<dialectId> <mode> | <premise> | <roles>"')
  const premise = words(premiseText)
  const flags = premise.filter(t => t.startsWith('+'))
  const mints = premise.filter(t => !t.startsWith('+'))
  for (const f of flags)
    if (f !== '+anon' && f !== '+witness' && f !== '+anonprobe') fail(`unknown premise flag ${f}`)
  for (const k of mints) if (!isPremiseMint(k)) fail(`unknown premise mint ${k}`)
  if (r.ex.trim() === '') fail('empty example script')
  if (!Object.hasOwn(MINT_CONTRACT.personaArity, personas))
    fail(`missing personaArity entry for pair ${personas}`)
  const [required = '', optional = ''] = roles.split('?')
  // An empty required-roles column: the row's host primitive records its own evidence (no script role tag exists).
  const groups = required.trim() === '' ? [] : required.split('>').map(words)
  if (groups.some(g => g.length === 0)) fail('empty role group')
  const roleSet = new Set([...groups.flat(), ...words(optional)])
  for (const h of r.hostRoles ?? []) if (!roleSet.has(h)) fail(`host role ${h} is not a mode role`)
  return Object.freeze({
    dialectId,
    mode,
    personas,
    requiredRoles: Object.freeze(groups.flat()),
    optionalRoles: Object.freeze(words(optional)),
    roleAliases: Object.freeze(r.aliases ?? {}),
    hostRoles: Object.freeze([...(r.hostRoles ?? [])]),
    requiredMints: Object.freeze(mints.filter(isPremiseMint)),
    requiredParams: Object.freeze(r.params ?? []),
    chronologyGroups: Object.freeze(groups.map(g => Object.freeze(g))),
    requiresAnonControl: flags.includes('+anon'),
    requiresHostWitness: flags.includes('+witness'),
    probePrincipal: flags.includes('+anonprobe') ? 'anonymous' : 'attested_persona',
    syntax: Object.freeze(r.syntax ?? { kind: 'none' }),
    exampleScript: personaPreamble(personas) + r.ex.trim(),
  })
}

export function compileV8Mode(
  r: V8ModeRow,
  personas: PersonaPairing,
  isPremiseMint: PremiseMintGuard,
): V8FamilyModeSpec {
  const m = compileMode(r, personas, isPremiseMint)
  for (const role of [r.control, r.probe])
    if (!m.requiredRoles.includes(role))
      throw new TypeError(
        `oracle-spec-registry: v8 row "${r.spec}": ${role} is not a required role`,
      )
  return Object.freeze({
    ...m,
    controlRoles: Object.freeze([r.control]),
    probeRole: r.probe,
    kernelSubRule: r.kernelSubRule,
  })
}

/** A route's control policies (`ProveOracleRoute` carries them beside, never inside, its registry spec). */
export type RoutePolicy = Pick<RouteRow, 'anonControlPolicy' | 'preProbeIntent'>

/** Whether a row's mode contracts can hold its declared anonymous-control policy. */
function anonControlPolicyHolds(
  policy: AnonControlPolicy,
  modes: readonly OracleModeSpec[],
): boolean {
  const anon = modes.filter(m => m.requiresAnonControl)
  const hostLegs = anon.some(m => m.hostRoles.length > 0)
  switch (policy) {
    case 'none':
      return anon.length === 0
    case 'host_replay':
      return anon.length > 0 && !hostLegs
    case 'host_role_legs':
      return hostLegs
    case 'script_bound':
      return anon.length > 0 && !hostLegs
    default:
      return assertNever(policy)
  }
}

/**
 * The control policies a route row declares, checked against its compiled spec: an anonymous-control policy its mode
 * contracts contradict, or pre-probe arms of a kernel its settlement does not dispatch to, throws at module load.
 */
export function compileRoutePolicy(
  { anonControlPolicy, preProbeIntent }: RoutePolicy,
  { canonicalName, settlement, modes }: RouteOracleSpec,
): RoutePolicy {
  if (!anonControlPolicyHolds(anonControlPolicy, modes))
    throw new TypeError(
      `oracle-spec-registry: route "${canonicalName}" mode contracts contradict anonControlPolicy ${anonControlPolicy}`,
    )
  if (preProbeIntent !== 'none' && preProbeIntent !== settlement)
    throw new TypeError(
      `oracle-spec-registry: route "${canonicalName}" settles ${settlement}, never preProbeIntent ${preProbeIntent}`,
    )
  return Object.freeze({ anonControlPolicy, preProbeIntent })
}

/**
 * One discovered route row as its compiled spec. `id` is the row's discovery key (its `oracles/<id>.route.ts` file);
 * the row's canonical name must equal it. `menuRank` only orders discovery, never reaches the compiled spec; neither do the
 * row's control policies ({@link compileRoutePolicy} compiles them onto the routing table) and its `proofFamily`.
 */
export function compileRouteRow(
  id: string,
  row: RouteRow,
  isPremiseMint: PremiseMintGuard,
): RouteOracleSpec {
  const {
    route,
    modes,
    aliases = [],
    menuRank: _rank,
    anonControlPolicy: _anon,
    preProbeIntent: _intent,
    proofFamily: _family,
    personas,
    isolation,
    ...rest
  } = row
  const [canonicalName, settlement, kernelVulnClass] = route
  const kind = SETTLEMENT_KINDS.find(k => k === settlement)
  if (!kind || words(route.join(' ')).length !== route.length)
    throw new TypeError(`oracle-spec-registry: malformed route head "${route.join(' ')}"`)
  if (canonicalName !== id)
    throw new TypeError(
      `oracle-spec-registry: oracles/${id}.route.ts declares route "${canonicalName}"`,
    )
  // Load-time invariant: every route documents >= 1 runnable mode contract (help, kovo.d.ts, preflight --mode).
  if (modes.length === 0)
    throw new TypeError(`oracle-spec-registry: route "${canonicalName}" declares no mode row`)
  return Object.freeze({
    ...rest,
    personas,
    isolation: Object.freeze({ ...isolation }),
    kind: 'route',
    canonicalName,
    sealedAs: row.sealedAs ?? canonicalName,
    settlement: kind,
    kernelVulnClass,
    aliases: Object.freeze([...aliases]),
    modes: modes.map(m => compileMode(m, m.personas ?? personas, isPremiseMint)),
  })
}
