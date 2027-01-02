/**
 * Storage -> {boundary, discovery, runtime} inversion ports (Council 15 Phase 2B: zero
 * `boundary/discovery/runtime -> storage` and `runtime -> remediation` edges).
 *
 * - Typed row contracts + {@link BoundaryRowsPort}: the persona / canary / project-asset / run-write
 *   queries boundary code issues. `storage/repos/boundary-rows.ts` implements the port and the
 *   `Store` facade exposes it as `store.boundaryRows`, so boundary modules never touch drizzle tables.
 * - Load-time registrations (fail fast when absent, never a silent fallback):
 *   - the durable OOB relay module (class, profile error, profile resolution), registered by
 *     `storage/oob-relay.ts` when it loads (and therefore whenever `store.ts` loads);
 *   - the process-default `Store` accessor, registered by `store.ts` when it loads;
 *   - the synced-repository reader, registered by `remediation/github-connector.ts` when it loads.
 * - {@link StorageBoundaryTypeRegistry}: an open interface the registering storage modules augment with
 *   their concrete types, so ports hand back the exact class (`OobRelay`, `Store`) with no casts and
 *   no type-level import from the consuming layer.
 */
import type {
  LabGateway,
  LabSignInProvider,
  LabVendorRoutes,
  PersonaAuthKind,
  PersonaEntitlement,
  PersonaSignInCheck,
  PersonaSavedRequest,
  PersonaLoginConfig,
  PersonaPrivilege,
} from '../../../domain.ts'
import type { CanaryRowId } from '../ids/canary-row-id.ts'
import { defineLatePort } from './late-port.ts'

/**
 * Concrete storage types, filled in by declaration merging from the registering storage modules
 * (`storage/oob-relay.ts`: `oobRelayModule`; `store.ts`: `store`).
 */
export interface StorageBoundaryTypeRegistry {}

type Registered<Key extends string> =
  StorageBoundaryTypeRegistry extends Record<Key, infer T> ? T : never

/** The `storage/oob-relay.ts` exports the canary broker builds and starts its relay with. */
type OobRelayModulePort = Registered<'oobRelayModule'>
/** The durable OOB relay (`storage/oob-relay.ts` `OobRelay`). */
export type RegisteredOobRelay = InstanceType<OobRelayModulePort['OobRelay']>
/** `OobRelayOptions` accepted by the relay constructor. */
export type RegisteredOobRelayOptions = NonNullable<
  ConstructorParameters<OobRelayModulePort['OobRelay']>[0]
>
/** The concrete storage facade (`store.ts` `Store`). */
type RegisteredStore = Registered<'store'>

/** One `personas` row (`storage/schema.ts`). */
export interface PersonaRow {
  id: string
  projectId: string
  workspaceId: string
  handle: string
  roleLabel: string
  tenantRef: string | null
  /** Operator-declared parent tenant (hierarchical orgs); host-configured only, never read off the wire. */
  parentTenantRef: string | null
  /** Operator-attested platform (cross-tenant) scope; host-configured only, never read off the wire. */
  platformScope: boolean
  privilege: PersonaPrivilege | null
  /** Billing state `kovo persona subscribe` recorded (lab personas only); null for a free account. */
  entitlement: PersonaEntitlement | null
  /** The path a cookie, bearer or header persona is checked on; null for the app root (login: `loginConfig`). */
  verifyPath: string | null
  /** What checks send instead of opening the verify path: a `POST`, or a page at another address; null for none. */
  verifyRequest: PersonaSavedRequest | null
  /** The last sign-in check; null until one ran since the persona was added or edited. */
  signInCheck: PersonaSignInCheck | null
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig: PersonaLoginConfig | null
  credentialId: string
  canaryMarkers: string[]
  createdAt: number
}

/** Insert shape for a project persona; the workspace id is bound by the repository. */
export type PersonaRowInsert = Omit<PersonaRow, 'workspaceId'>

/** One `canaries` row (`storage/schema.ts`). */
export interface CanaryRow {
  id: CanaryRowId
  runId: string
  assignmentId: string
  token: string
  purpose: string
  protocol: 'http' | 'dns' | 'both'
  dnsHost: string | null
  hitCount: number
  triggered: boolean
  triggerDetail: Record<string, unknown> | null
  createdAt: number
  triggeredAt: number | null
}

/** Broker write exchange columns read by `boundary/auth/run-modified-paths.ts`. */
export interface RunWriteExchangeColumns {
  origin: string
  method: string
  pathAndQuery: string
  status: number
  mediaType: string
  reqHeaders: Record<string, string>
  /** The universe the write ran in (`core/ids/exchange-universe.ts`); `null`: unattested. */
  forkId: string | null
}

/**
 * Persona / canary / project-asset / run-write row access for the boundary layer. Every persona
 * query is scoped to the store workspace; callers keep their own retry and fault handling.
 */
export interface BoundaryRowsPort {
  insertPersona(values: PersonaRowInsert): void
  findProjectPersona(projectId: string, personaId: string): PersonaRow | undefined
  updateProjectPersona(projectId: string, personaId: string, patch: Partial<PersonaRowInsert>): void
  deletePersona(personaId: string): void
  listProjectPersonaRows(projectId: string): PersonaRow[]
  /** The lab sign-in identity providers `kovo lab boot` registered for the project (`domain/lab-sign-in.ts`). */
  projectLabSignInProviders(projectId: string): LabSignInProvider[]
  /** Replace the project's lab sign-in identity providers (one per vendor; the caller admitted every entry). */
  setProjectLabSignInProviders(projectId: string, providers: readonly LabSignInProvider[]): void
  /** The faked vendor routes `kovo lab boot` registered for the project (`domain/lab-vendor-routes.ts`). */
  projectLabVendorRoutes(projectId: string): LabVendorRoutes
  /** Replace the project's faked vendor routes (the caller admitted them). */
  setProjectLabVendorRoutes(projectId: string, routes: LabVendorRoutes): void
  /** The outside hosts the project's lab file lists, as its last `kovo lab boot` registered them. */
  projectLabListedHosts(projectId: string): string[]
  setProjectLabListedHosts(projectId: string, hosts: readonly string[]): void
  /** Where the project's lab keeps its data (`db (postgres:16)`), as its last `kovo lab boot` registered it. */
  projectLabDataStores(projectId: string): string[]
  /** Replace the project's data stores (the caller admitted every entry: they end up in a prompt). */
  setProjectLabDataStores(projectId: string, places: readonly string[]): void
  /** The API gateway `kovo lab boot` registered for the project (`domain/lab-gateway.ts`). */
  projectLabGateway(projectId: string): LabGateway
  /** Replace the project's API gateway (the caller admitted it). */
  setProjectLabGateway(projectId: string, gateway: LabGateway): void
  /** `(origin, thirdParty)` for every asset of the project. */
  projectAssetOrigins(projectId: string): Array<{ origin: string; thirdParty: boolean }>
  /** `runId` when it belongs to the project in this workspace, else `null`. */
  projectRunId(projectId: string, runId: string): string | null
  /** Project run ids (any status) that EVER approved `personaId` (append-only run keyring record), newest first. */
  projectRunIdsApprovingPersona(projectId: string, personaId: string): string[]
  /** Every persona id the run has EVER approved (append-only, never narrowed by scope edits), approval order. */
  runKeyringPersonaIds(runId: string): string[]
  /** Non-terminal (not complete/stopped/failed) project run ids, newest first. */
  nonTerminalProjectRunIds(projectId: string): string[]
  /** Non-safe-method (write) exchanges recorded for the runs. */
  runWriteExchanges(runIds: readonly string[]): RunWriteExchangeColumns[]
  insertCanary(
    values: Pick<CanaryRow, 'id' | 'runId' | 'assignmentId' | 'token' | 'purpose' | 'createdAt'>,
  ): void
  /** Canary row by token, optionally constrained to the run. */
  findCanary(token: string, runId?: string): CanaryRow | undefined
  markCanaryTriggered(
    id: CanaryRowId,
    triggerDetail: Record<string, unknown>,
    triggeredAt: number,
  ): void
}

/** Synced-repository layout reader (`remediation/github-repo-sync.ts`). */
interface MountedRepoReaderPort {
  projectReposDir(dataDir: string, projectId: string): string
  listMountedRepos(baseDir: string): string[]
}

const oobRelayModule = defineLatePort<OobRelayModulePort>(
  'The OOB relay module',
  'storage/oob-relay.ts',
)
const defaultStoreAccessor = defineLatePort<() => RegisteredStore>(
  'The default store accessor',
  'store.ts',
)
const mountedRepoReader = defineLatePort<MountedRepoReaderPort>(
  'The mounted repository reader',
  'remediation/github-connector.ts',
)

/** Installed by `storage/oob-relay.ts` at load time. */
export const registerOobRelayModule = oobRelayModule.register
export const oobRelayModulePort = oobRelayModule.get

/** Installed by `store.ts` at load time (the per-data-directory `store()` singleton). */
export const registerDefaultStoreAccessor = defaultStoreAccessor.register
export const defaultStore = (): RegisteredStore => defaultStoreAccessor.get()()

/** Installed by `remediation/github-connector.ts` at load time. */
export const registerMountedRepoReader = mountedRepoReader.register
export const mountedRepoReaderPort = mountedRepoReader.get
