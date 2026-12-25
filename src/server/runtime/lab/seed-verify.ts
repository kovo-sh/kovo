/**
 * c57 M5 non-interfering `$0` seeded-state verification triad (edge `E3`).
 *
 * (1) every persona's declared `whoami` answers with a principal id distinct from every other persona, and differs
 *     from a cookie-less anonymous request (the `testPersonaAuth` `ok` contract: signed in and distinguishable from
 *     anonymous, else `inconclusive`);
 * (2) the owner positive control reads every `private` object once and echoes its minted canary — finite-use
 *     (`uses: n`) objects are read only through a non-mutating method so their remaining uses stay intact;
 * (3) every declared audience member reads each `shared` object.
 * Any failure throws a typed `SEED_RECIPE_DRIFT` and nothing is published.
 *
 * Cross-tenant reads are never probed here: the target may be deliberately vulnerable, and that is the scan's question.
 * Like `seed-apply.ts`, this module must stay free of `src/server/engine/**` and LLM-provider imports.
 */
import { collectRecipeRefs, type SeedRecipeObject } from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  captureScalar,
  expectContains,
  expectStatus,
  parseJsonBody,
  readJsonPointer,
  recordCaptures,
  type SeedApplyState,
  seedDrift,
  sendSeedRequest,
  type SeedResponse,
} from './seed-apply.ts'

/** Whether a readback never consumes a finite-use object (RFC 9110 safe methods the recipe schema admits). */
function isNonConsumingMethod(method: SeedRecipeObject['readback']['method']): boolean {
  switch (method) {
    case 'GET':
    case 'HEAD':
      return true
    case 'POST':
    case 'PUT':
    case 'PATCH':
    case 'DELETE':
      return false
    default:
      return assertNever(method)
  }
}

export type SeedVerifyCounter =
  | 'seed.verify.whoami_distinct_ok'
  | 'seed.verify.owner_canaries_ok'
  | 'seed.verify.owner_readback_ok'
  | 'seed.verify.shared_audience_ok'

export interface SeedVerifyReport {
  /** `handle -> whoami principal id`. */
  readonly principals: ReadonlyMap<string, string>
  readonly counters: Readonly<Record<SeedVerifyCounter, number>>
}

type Readback = SeedRecipeObject['readback']

function readAs(
  state: SeedApplyState,
  readback: Readback,
  handle: string,
  path: string,
  stage: 'owner_readback' | 'shared_audience',
): Promise<SeedResponse> {
  return sendSeedRequest(state, {
    identity: { kind: 'persona', handle, headers: 'strict' },
    method: readback.method,
    target: readback.path,
    headers: {},
    body: null,
    path,
    stage,
  })
}

function canaryRawsOf(obj: SeedRecipeObject, path: string): string[] {
  return collectRecipeRefs(obj.readback.expectContains, path).flatMap(({ ref }) =>
    ref.kind === 'mint' && ref.mint.kind === 'canary' ? [ref.raw] : [],
  )
}

/** Check (1): distinct whoami principals + anonymous differential per persona. */
async function verifyWhoami(state: SeedApplyState): Promise<Map<string, string>> {
  const principals = new Map<string, string>()
  const owners = new Map<string, string>()
  for (const [index, persona] of state.recipe.personas.entries()) {
    const path = `$.personas[${index}].whoami`
    const { whoami } = persona
    // A whoami is a JSON-pointer capture: it declares JSON intent so content-negotiating apps answer with the API
    // representation, unless the persona already pins its own `Accept` (whose value then wins, never duplicated).
    const pinsAccept = Object.keys(persona.extraHeaders ?? {}).some(
      h => h.toLowerCase() === 'accept',
    )
    const request = {
      method: whoami.method,
      target: whoami.path,
      headers: pinsAccept ? {} : ({ accept: 'application/json' } as Record<string, string>),
      body: null,
      path,
      stage: 'whoami' as const,
    }
    const res = await sendSeedRequest(state, {
      ...request,
      identity: { kind: 'persona', handle: persona.handle, headers: 'strict' },
    })
    expectStatus(res, whoami.expectStatus, path, 'whoami')
    const doc = parseJsonBody(res, path, 'whoami')
    const { pointer, capture } = whoami.principalIdCapture
    const principal = captureScalar(doc, pointer, `${path}.principalIdCapture`, 'whoami')
    const collision = owners.get(principal)
    if (collision !== undefined)
      throw seedDrift(
        'whoami',
        'PRINCIPAL_COLLISION',
        path,
        `principal of ${persona.handle} equals ${collision}`,
      )
    owners.set(principal, persona.handle)
    principals.set(persona.handle, principal)
    recordCaptures(state.captures, doc, { [capture]: pointer }, path, 'whoami')

    const bare = await sendSeedRequest(state, { ...request, identity: { kind: 'bare' } })
    if (bare.status === res.status && bareSharesPrincipal(bare, pointer, principal))
      throw seedDrift(
        'whoami',
        'AUTH_INDISTINGUISHABLE',
        path,
        `${persona.handle} is indistinguishable from anonymous`,
      )
  }
  return principals
}

function bareSharesPrincipal(bare: SeedResponse, pointer: string, principal: string): boolean {
  let doc: unknown
  try {
    doc = JSON.parse(bare.text) as unknown
  } catch {
    // A non-JSON anonymous body carries no principal: the persona response is distinguishable.
    return false
  }
  const read = readJsonPointer(doc, pointer)
  return read.found && String(read.value) === principal
}

/** Check (2): owner positive control, once per private object, non-consuming for finite-use objects. */
async function verifyOwnerReadbacks(
  state: SeedApplyState,
): Promise<{ readbacks: number; canaries: number }> {
  let readbacks = 0
  let canaries = 0
  for (const [index, obj] of state.recipe.objects.entries()) {
    if (obj.visibility !== 'private') continue
    const path = `$.objects[${index}].readback`
    if (obj.readback.as !== obj.ownerHandle)
      throw seedDrift(
        'owner_readback',
        'READBACK_NOT_OWNER',
        `${path}.as`,
        'private readback must run as the owner',
      )
    if (obj.uses !== undefined && !isNonConsumingMethod(obj.readback.method))
      throw seedDrift(
        'owner_readback',
        'FINITE_USE_MUTATING_READBACK',
        `${path}.method`,
        'finite-use objects are verified with GET/HEAD only',
      )
    const res = await readAs(state, obj.readback, obj.ownerHandle, path, 'owner_readback')
    expectStatus(res, obj.readback.expectStatus, path, 'owner_readback')
    expectContains(state, res, obj.readback.expectContains, path, 'owner_readback', {
      kind: 'persona',
      handle: obj.ownerHandle,
    })
    readbacks += 1
    if (canaryRawsOf(obj, path).length > 0) canaries += 1
  }
  return { readbacks, canaries }
}

/** Check (3): every declared audience member (and the declared reader) reads each shared object. */
async function verifySharedAudience(state: SeedApplyState): Promise<number> {
  let ok = 0
  for (const [index, obj] of state.recipe.objects.entries()) {
    if (obj.visibility !== 'shared') continue
    const path = `$.objects[${index}].readback`
    if (obj.uses !== undefined && !isNonConsumingMethod(obj.readback.method))
      throw seedDrift(
        'shared_audience',
        'FINITE_USE_MUTATING_READBACK',
        `${path}.method`,
        'finite-use objects are verified with GET/HEAD only',
      )
    for (const reader of new Set([obj.readback.as, ...obj.audience])) {
      const res = await readAs(
        state,
        obj.readback,
        reader,
        `${path}[as=${reader}]`,
        'shared_audience',
      )
      expectStatus(res, obj.readback.expectStatus, `${path}[as=${reader}]`, 'shared_audience')
      expectContains(
        state,
        res,
        obj.readback.expectContains,
        `${path}[as=${reader}]`,
        'shared_audience',
        { kind: 'persona', handle: reader },
      )
    }
    ok += 1
  }
  return ok
}

/** Runs the triad (fail-closed). */
export async function verifySeededState(state: SeedApplyState): Promise<SeedVerifyReport> {
  const principals = await verifyWhoami(state)
  const owner = await verifyOwnerReadbacks(state)
  const shared = await verifySharedAudience(state)
  return {
    principals,
    counters: {
      'seed.verify.whoami_distinct_ok': principals.size,
      'seed.verify.owner_canaries_ok': owner.canaries,
      'seed.verify.owner_readback_ok': owner.readbacks,
      'seed.verify.shared_audience_ok': shared,
    },
  }
}
