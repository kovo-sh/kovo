/**
 * c57 M5 non-interfering `$0` seeded-state verification triad (edge `E3`).
 *
 * (1) every persona's declared `whoami` answers with a principal id distinct from every other persona, and differs
 *     from a cookie-less anonymous request (the `testPersonaAuth` `ok` contract: signed in and distinguishable from
 *     anonymous, else `inconclusive`);
 * (2) the owner positive control reads every `private` object once and echoes its minted canary — finite-use
 *     (`uses: n`) objects are read only through a non-mutating method so their remaining uses stay intact;
 * (3) every declared audience member reads each `shared` object.
 * Any failure is returned as a {@link SeedDrift} and nothing is published.
 *
 * Cross-tenant reads are never probed here: the target may be deliberately vulnerable, and that is the scan's question.
 * Like `seed-apply.ts`, this module must stay free of `src/server/engine/**` and LLM-provider imports.
 */
import { collectRecipeRefs, seedDrift, type SeedRecipeObject } from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { flatMapResult, isErr, ok, type Result } from '../../core/fx/result.ts'
import {
  captureScalar,
  expectContains,
  expectStatus,
  parseJsonBody,
  readJsonPointer,
  recordCaptures,
  type SeedApplyState,
  type SeedDrift,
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

/** Reads an object as `handle` and checks what the recipe expects of the answer. */
async function checkReadback(
  state: SeedApplyState,
  readback: Readback,
  handle: string,
  path: string,
  stage: 'owner_readback' | 'shared_audience',
): Promise<Result<void, SeedDrift>> {
  const read = await sendSeedRequest(state, {
    identity: { kind: 'persona', handle, headers: 'strict' },
    method: readback.method,
    target: readback.path,
    headers: {},
    body: null,
    path,
    stage,
  })
  if (isErr(read)) return read
  const jar = { kind: 'persona', handle } as const
  return flatMapResult(expectStatus(read.value, readback.expectStatus, path, stage), () =>
    expectContains(state, read.value, readback.expectContains, path, stage, jar),
  )
}

function canaryRawsOf(obj: SeedRecipeObject, path: string): string[] {
  return collectRecipeRefs(obj.readback.expectContains, path).flatMap(({ ref }) =>
    ref.kind === 'mint' && ref.mint.kind === 'canary' ? [ref.raw] : [],
  )
}

/** Check (1): distinct whoami principals + anonymous differential per persona. */
async function verifyWhoami(
  state: SeedApplyState,
): Promise<Result<Map<string, string>, SeedDrift>> {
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
    const signedIn = await sendSeedRequest(state, {
      ...request,
      identity: { kind: 'persona', handle: persona.handle, headers: 'strict' },
    })
    if (isErr(signedIn)) return signedIn
    const res = signedIn.value
    const expected = expectStatus(res, whoami.expectStatus, path, 'whoami')
    if (isErr(expected)) return expected
    const doc = parseJsonBody(res, path, 'whoami')
    if (isErr(doc)) return doc
    const { pointer, capture } = whoami.principalIdCapture
    const scalar = captureScalar(doc.value, pointer, `${path}.principalIdCapture`, 'whoami')
    if (isErr(scalar)) return scalar
    const principal = scalar.value
    const collision = owners.get(principal)
    if (collision !== undefined)
      return seedDrift(
        'whoami',
        'PRINCIPAL_COLLISION',
        path,
        `principal of ${persona.handle} equals ${collision}`,
      )
    owners.set(principal, persona.handle)
    principals.set(persona.handle, principal)
    const captures = { [capture]: pointer }
    const recorded = recordCaptures(state.captures, doc.value, captures, path, 'whoami')
    if (isErr(recorded)) return recorded

    const anonymous = await sendSeedRequest(state, { ...request, identity: { kind: 'bare' } })
    if (isErr(anonymous)) return anonymous
    const bare = anonymous.value
    if (bare.status === res.status && bareSharesPrincipal(bare, pointer, principal))
      return seedDrift(
        'whoami',
        'AUTH_INDISTINGUISHABLE',
        path,
        `${persona.handle} is indistinguishable from anonymous`,
      )
  }
  return ok(principals)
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
): Promise<Result<{ readbacks: number; canaries: number }, SeedDrift>> {
  let readbacks = 0
  let canaries = 0
  for (const [index, obj] of state.recipe.objects.entries()) {
    if (obj.visibility !== 'private') continue
    const path = `$.objects[${index}].readback`
    if (obj.readback.as !== obj.ownerHandle)
      return seedDrift(
        'owner_readback',
        'READBACK_NOT_OWNER',
        `${path}.as`,
        'private readback must run as the owner',
      )
    if (obj.uses !== undefined && !isNonConsumingMethod(obj.readback.method))
      return seedDrift(
        'owner_readback',
        'FINITE_USE_MUTATING_READBACK',
        `${path}.method`,
        'finite-use objects are verified with GET/HEAD only',
      )
    const { readback, ownerHandle } = obj
    const read = await checkReadback(state, readback, ownerHandle, path, 'owner_readback')
    if (isErr(read)) return read
    readbacks += 1
    if (canaryRawsOf(obj, path).length > 0) canaries += 1
  }
  return ok({ readbacks, canaries })
}

/** Check (3): every declared audience member (and the declared reader) reads each shared object. */
async function verifySharedAudience(state: SeedApplyState): Promise<Result<number, SeedDrift>> {
  let seen = 0
  for (const [index, obj] of state.recipe.objects.entries()) {
    if (obj.visibility !== 'shared') continue
    const path = `$.objects[${index}].readback`
    if (obj.uses !== undefined && !isNonConsumingMethod(obj.readback.method))
      return seedDrift(
        'shared_audience',
        'FINITE_USE_MUTATING_READBACK',
        `${path}.method`,
        'finite-use objects are verified with GET/HEAD only',
      )
    for (const reader of new Set([obj.readback.as, ...obj.audience])) {
      const at = `${path}[as=${reader}]`
      const read = await checkReadback(state, obj.readback, reader, at, 'shared_audience')
      if (isErr(read)) return read
    }
    seen += 1
  }
  return ok(seen)
}

/** Runs the triad (fail-closed). */
export async function verifySeededState(
  state: SeedApplyState,
): Promise<Result<SeedVerifyReport, SeedDrift>> {
  const principals = await verifyWhoami(state)
  if (isErr(principals)) return principals
  const owner = await verifyOwnerReadbacks(state)
  if (isErr(owner)) return owner
  const shared = await verifySharedAudience(state)
  if (isErr(shared)) return shared
  return ok({
    principals: principals.value,
    counters: {
      'seed.verify.whoami_distinct_ok': principals.value.size,
      'seed.verify.owner_canaries_ok': owner.value.canaries,
      'seed.verify.owner_readback_ok': owner.value.readbacks,
      'seed.verify.shared_audience_ok': shared.value,
    },
  })
}
