/**
 * The grant of a run (what it may do) for a test that needs one: made by the product's own `buildV9Grant` over the product's
 * own run graph (`composeRun`) and a real `Store` that holds the project, its accounts and the run. The test names what an
 * operator sets. What the grant allows follows from the stored run, and it follows later changes to it too: pause the run,
 * withdraw an origin (`withdraw`) or lower its tier on `stored.store`, and the same grant answers differently.
 *
 * Three parts are not those of a live run:
 *   - no worker backend, browser or model profile is in the graph (`composeRun` allows that): each is an outside program;
 *   - the run has no lab whose copies it could write to (`remoteForkUniverse`): a real one needs Docker;
 *   - `openRunSession` does not open the run: for an app on this computer it starts Docker commands to look for a database.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { createPersona, type PersonaPrivilege } from '../../src/domain/persona.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../../src/server/boundary/custody/principal.ts'
import {
  custodyHeaderMap,
  type MintedPersonaSession,
  type PersonaCookieRecord,
} from '../../src/server/boundary/custody/vault-bundle.ts'
import {
  commitPersonaSessionSnapshot,
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { sessionPathOf } from '../../src/server/boundary/custody/session-snapshot-store.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { isLocalLabAllowed } from '../../src/server/core/config/index.ts'
import {
  buildV9Grant,
  reconIsolatedAlternativeOf,
} from '../../src/server/engine/live-seam-helpers.ts'
import { permitted } from '../../src/server/orchestration/execution-grants.ts'
import { openRunDisposableObjects } from '../../src/server/orchestration/run-disposable-objects-seed.ts'
import { sealRunEgress } from '../../src/server/orchestration/run-egress-seal.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import type { Store } from '../../src/server/store.ts'
import { remoteForkUniverse } from './forkable-at-s0.ts'
import { realRunStore, type SeededRun } from './real-run-store.ts'

/** What a sign-in left the browser with. */
export interface SignedIn {
  readonly cookies: readonly PersonaCookieRecord[]
  readonly headers?: Readonly<Record<string, string>>
}

/** An account the operator registered. A `login` one is signed in already, as `signedIn` says. */
export type RealPersona = {
  readonly handle: string
  readonly tenantRef?: string
  /** What the operator calls its role; the handle when absent. */
  readonly roleLabel?: string
  /** `member` when absent; `null`: the operator named none. */
  readonly privilege?: PersonaPrivilege | null
  /** Where its credentials may go; every origin of the run when absent. */
  readonly origins?: readonly string[]
  readonly routingHeaders?: Readonly<Record<string, string>>
  /** The markers the operator planted in this account's data; none when absent. */
  readonly canaryMarkers?: readonly string[]
} & (
  | { readonly authKind: 'cookie' | 'bearer'; readonly secret: string }
  | { readonly authKind: 'header'; readonly headerName: string; readonly secret: string }
  | {
      readonly authKind: 'login'
      readonly signedIn: SignedIn
      /** Its login is a JSON request with this email and these further body fields; absent: a sign-in page. */
      readonly jsonLogin?: {
        readonly email: string
        readonly extraBodyFields?: Readonly<Record<string, string | boolean>>
        /** The page its sign-in is checked on. */
        readonly verifyPath?: string
      }
    }
)

/** What an operator sets for a run. */
export interface RealGrantSetup {
  /** The run's id, for a lab that was booted under it; a fresh one when absent. */
  readonly runId?: string
  /** The approved origins, the run's target first. */
  readonly origins: readonly [target: string, ...others: string[]]
  readonly personas?: readonly RealPersona[]
  /** `local-lab` (the default) also needs `KOVO_ALLOW_LOCAL_LAB=1`, as in production. */
  readonly environment?: 'local-lab' | 'public'
  readonly capabilityTier?: NonNullable<SeededRun['capabilityTier']>
  readonly approvalPolicy?: NonNullable<SeededRun['approvalPolicy']>
  readonly maxRpsPerOrigin?: number
  /** Origins the operator gave the sign-in role: a redirect may pass through them, and nothing else is sent there. */
  readonly authOrigins?: readonly string[]
}

type Hook = Pick<TestContext, 'after'>

const sessionOf = ({ cookies, headers = {} }: SignedIn): MintedPersonaSession => ({
  headerType: 'cookie',
  value: cookies.map(({ name, value }) => `${name}=${value}`).join('; '),
  adapterUsed: 'browser_session',
  bundle: { cookies: [...cookies], headers: custodyHeaderMap({ ...headers }) },
})

/** Registers `persona` as the operator's form does, and stores the session of one that is signed in. */
function register(
  store: Store,
  projectId: string,
  origins: readonly string[],
  persona: RealPersona,
) {
  const { handle, tenantRef, routingHeaders, roleLabel = handle, privilege = 'member' } = persona
  const jsonLogin = persona.authKind === 'login' ? persona.jsonLogin : undefined
  const login = jsonLogin
    ? { adapter: 'json', ...jsonLogin }
    : { adapter: 'browser_session', email: `${handle}@app-a.example` }
  const input = createPersona.parse({
    ...{ requestId: randomUUID(), projectId, handle, roleLabel, privilege },
    ...{ tenantRef, originAllowlist: persona.origins ?? origins, authKind: persona.authKind },
    ...(persona.canaryMarkers ? { canaryMarkers: [...persona.canaryMarkers] } : {}),
    ...(persona.authKind === 'header' ? { headerName: persona.headerName } : {}),
    ...(persona.authKind === 'login'
      ? {
          secret: `password-of-${handle}`,
          loginConfig: { ...login, loginUrl: `${origins[0]}/login` },
        }
      : { secret: persona.secret }),
  })
  const { id } = createProjectPersona(
    store,
    input,
    undefined,
    custodyHeaderMap(routingHeaders ?? {}),
  )
  if (persona.authKind === 'login') {
    const secretPath = resolveRunPersonas(store, projectId, [id]).get(handle)?.secretPath
    assert.ok(secretPath)
    commitPersonaSessionSnapshot(sessionPathOf(secretPath), sessionOf(persona.signedIn))
  }
  return id
}

/** A new store with one running run as the operator set it up, and that run's grant. */
export function realGrant(t: Hook, setup: RealGrantSetup) {
  const { origins, environment = 'local-lab', capabilityTier = 3 } = setup
  const { approvalPolicy = 'auto_review', maxRpsPerOrigin = 30 } = setup
  if (environment === 'local-lab')
    assert.ok(isLocalLabAllowed(), 'the grant of a local lab needs KOVO_ALLOW_LOCAL_LAB=1')
  const closesStore: (() => void)[] = []
  const stored = realRunStore(fn => void closesStore.push(fn), {
    project: { seeds: [...origins], defaultScope: [...origins] },
  })
  const { store, projectId } = stored
  const candidates = origins.map(origin => ({
    ...{ id: randomUUID(), origin, source: 'operator', thirdParty: false },
  }))
  const { runId = randomUUID() } = setup
  const ended = new AbortController()
  const canaryBroker = new CanaryBroker({ storage: store })
  // Real TLS to an app of a test never has a certificate that this computer trusts.
  const broker = new RequestBroker({
    ...{ storage: store, canaryBroker, rejectUnauthorized: false },
    originBudgetBreaker: {}, // as `createBroker` of the product sets it
  })
  t.after(async () => {
    ended.abort()
    await broker.closeTransport()
    await disposeRunScope(runId)
    canaryBroker.closeOob()
    for (const close of closesStore) close()
  })
  stored.addRun({
    ...{ id: runId, candidates, approved: candidates.map(({ id }) => id) },
    ...{ capabilityTier, approvalPolicy, maxRpsPerOrigin },
    ...(setup.authOrigins ? { authOrigins: [...setup.authOrigins] } : {}),
    approvedPersonaIds: (setup.personas ?? []).map(one => register(store, projectId, origins, one)),
  })
  const run = store.run(runId)
  const graph = composeRun(
    {
      ...{ storage: store, broker, canaryBroker, personaAuth: new PersonaAuthManager() },
      ...{ profiles: [], signal: ended.signal, maxDurationMs: 60_000, permitted },
    },
    run,
  )
  const personas = resolveRunPersonas(store, projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(runId, { persistDir: store.directory })
  custody.registerPersonas(personas)
  const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
  sealRunEgress(broker, runId, {
    ...{ authority: 'run_session', approvedOrigins: origins },
    ...{ personas, forkUniverse: remoteForkUniverse },
  })
  const disposableObjects = openRunDisposableObjects({
    ...{ localLab: environment === 'local-lab', approvedOrigins: origins },
    ...{ personas, phase0Frames: graph.capturedWireVault.listReplayable() },
  })
  const { id: assignmentId } = store.makeWorker(
    ...([run, 'investigation', run.candidates[0], 'Test', 'Test'] as const),
  )
  const grant = buildV9Grant(
    ...([graph, run, assignmentId, personas, secrets] as const),
    ...([reconIsolatedAlternativeOf(remoteForkUniverse()), disposableObjects] as const),
  )
  /** `handle` signs in anew: the next session of its account is stored, as a renewal of the login does. */
  const signInAgain = (handle: string, signedIn: SignedIn): void => {
    const sessionPath = personas.get(handle)?.sessionPath
    assert.ok(sessionPath, `${handle} signs in with a login`)
    commitPersonaSessionSnapshot(sessionPath, sessionOf(signedIn))
  }
  /** The operator takes back the approval of `origin` while the run goes on. */
  const withdraw = (origin: string): void => {
    const gone = candidates.find(one => one.origin === origin)?.id
    assert.ok(gone, `${origin} is an origin of the run`)
    store.updateRun(runId, { approved: store.run(runId).approved.filter(id => id !== gone) })
  }
  return {
    ...{ grant, graph, run, assignmentId, broker, personas, secrets, disposableObjects },
    ...{ stored, signInAgain, withdraw },
  }
}

export type RealGrant = ReturnType<typeof realGrant>
