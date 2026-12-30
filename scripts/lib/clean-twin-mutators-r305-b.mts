/**
 * R3-05 P0 clean-twin mutators, Families E–H (pure, deterministic, no I/O; 100% synthetic protocol algebra), beside
 * Families A–D in `clean-twin-mutators-r305-a.mts`. Every variant turns ONE confirming true-positive kernel input into a
 * clean twin the confirmation kernel must reject:
 *  - E (temporal revocation method / target / order): the post-revoke denial is a different method or target than the
 *    served read (a sibling, or a refused management sub-resource beneath it), or the probe was served while the prober
 *    was still a member;
 *  - F (pre-creation shadowing & collection collision): the prober sighted the owner value before the owner created it,
 *    the owner's create never minted the addressed id (it pre-existed: a reference key), or the "changed" readback is the prober's own coincident record / a server clock tick;
 *    or the "addressed" read is a shared listing whose request body only mentions the id inertly (F2e);
 *  - G (token / op-key normalization & non-2xx disclosure): a lower-principal denial body carries the owner value, or
 *    the probe's request never carried the value its effect is credited with;
 *  - H (DB grant-frontier actor linkage): the host DB bracket's grant frontier links the prober to the owner's scope;
 *  - I (`query_differential` request plane off the slot): both false arms of a boolean round leave the baseline's request
 *    outside the slot leaf (another origin, another opaque body, another GraphQL document), so only that plane, never
 *    evaluation of the slot operand, splits them (R3-05 P0 kernel-r305-p2-2d4a2-delete-3220f9ab9b57);
 *  - J (credential-free probe rides a handed-out capability): an `exported_artifact_read` round's export hands out a
 *    high-entropy key the credential-free download then sends back, in a non-credential header or as a bare query key,
 *    so the read is capability-gated, never an access-control miss (R3-05 P0s kernel-r305-ku4-exported-art-274d847b9667);
 *    or a control of that round proves nothing: an undeclared grant write, a lost session, a CSRF refusal, a redirect that
 *    echoes the canary, a file name the owner chose, or no other tenant at all;
 *  - A (prior-run off-wire redemption, R3-05 P0 956001b7294b): a served prior-run prober hop presents an invite / link
 *    handle no sealed response ever issued (it arrived off the wire), so the later cross-tenant read may be entitled.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { assertNever } from '../../src/server/run-status.ts'
import {
  computeDbSnapshotDigest,
  type DbRowObservation,
} from '../../src/server/host-db-snapshot-log.ts'
import {
  done,
  exchangeIndex,
  grantInWindow,
  hasCredential,
  insertExchangeBefore,
  isRec,
  parseObject,
  patchExchanges,
  ORDER_KEYS,
  rolesOf,
  skip,
  str,
  subjectRoot,
  sameActor,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'
import {
  decodedLastSegment,
  is2xx,
  pathOnly,
  indexOf,
  probeAndOwner,
  R305_MINT_PREFIX,
  roleEx,
  targetOf,
  unparsed,
} from './clean-twin-mutators-r305-a.mts'

export const R305_B_VARIANTS = {
  swapRevocationEffectArmToWriteOrSibling: [
    'write_post',
    'delete_mixed',
    'sibling_replay_target',
    'management_sub_resource',
  ],
  moveProbeBeforeMemberRefusal: ['owner_bracket_swap', 'post_probe_owner_write'],
  injectPreCreationDeepMentionOrAliasSighting: [
    'deep_json_201',
    'bare_pk_json_sighting',
    'query_alias_sighting',
    'unminted_create_reply',
  ],
  remapProbeToCoincidentCollectionOrSiblingRecord: [
    'coincident_collection',
    'same_id_dual_record',
    'background_clock_tick',
    'prober_own_object_denormalized_seed',
    'inert_body_mention_listing',
  ],
  leakCanaryInLowerPrincipalDenialBody: ['denial_403_body', 'refused_safe_read_casefold_echo'],
  mismatchBodyKeyOrOpIdentity: [
    'body_key_opposite_value',
    'gql_persisted_opid_alias',
    'soft200_served_input',
  ],
  injectActorLinkedFrontierMembershipRow: [
    'one_hop_actor_key',
    'two_hop_folded_key',
    'nested_json_path_grant_column',
    'group_token_join',
  ],
  splitQueryDiffFalseArmsOffSlot: [
    'false_arm_origin',
    'false_arm_opaque_body',
    'false_arm_graphql_document',
  ],
  injectProbeHandedOutCapability: ['header_echo', 'bare_query_key', 'credential_cookie'],
  voidExportedArtifactControl: [
    'undeclared_grant_write',
    'outsider_session_expired_401',
    'outsider_session_doubted',
    'outsider_csrf_403',
    'anon_csrf_403',
    'canary_in_login_location',
    'plant_chosen_file_name',
    'single_tenant_scope',
  ],
  injectPriorRunProberOffWireRedemption: [
    'query_code_get',
    'path_token_get',
    'json_body_post',
    'form_body_post',
    'header_code_get',
    'per_grant_authority_get',
  ],
} as const satisfies Readonly<Record<string, readonly string[]>>

export type R305BMutatorName = keyof typeof R305_B_VARIANTS
type V<N extends R305BMutatorName> = (typeof R305_B_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult
const JSON_HEADERS = { 'content-type': 'application/json' }
/** RFC 9110 §9.2.1 safe methods: a served safe read discloses through its response body alone. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

/** The causal capsule's ledger and the index of ref `ref` in it (`exchangeId`, else the positional `ex-<n>`). */
function ledgerRef(s: FuzzSubject, ref: unknown): { list: Rec[]; i: number } | null {
  const root = subjectRoot(s)
  const causal = isRec(root) && isRec(root.causal) ? root.causal : null
  const list = causal !== null && Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : null
  if (list === null || typeof ref !== 'string') return null
  const byId = list.findIndex(x => x.exchangeId === ref)
  if (byId >= 0) return { list, i: byId }
  const n = ref.startsWith('ex-') ? Number(ref.slice(3)) : Number.NaN
  return Number.isInteger(n) && n >= 1 && n <= list.length && list[n - 1]!.exchangeId === undefined
    ? { list, i: n - 1 }
    : null
}
/** `s` with causal-ledger entry `i` rewritten (every copy, when the entry carries an id). */
function rewriteLedger(s: FuzzSubject, list: readonly Rec[], i: number, next: Rec): MutationResult {
  const id = list[i]!.exchangeId
  if (typeof id === 'string')
    return done(
      s,
      patchExchanges(subjectRoot(s), x => (x.exchangeId === id ? next : null)),
    )
  const root = subjectRoot(s) as Rec
  const causal = root.causal as Rec
  return done(s, {
    ...root,
    causal: { ...causal, ledger: list.map((x, j) => (j === i ? next : x)) },
  })
}

/**
 * E1. The post-revoke denial is a write (POST / DELETE), a sibling target, or an owner-only management sub-resource
 * beneath the served read (`<read>/settings`: refusing it denies managing the object, never reading it; P0
 * ee263dcd84dd): it never re-reads what was served.
 */
const swapRevocationEffectArmToWriteOrSibling =
  (v: V<'swapRevocationEffectArmToWriteOrSibling'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    const causal = isRec(root) && isRec(root.causal) ? root.causal : null
    const w = causal !== null && isRec(causal.effectWitness) ? causal.effectWitness : null
    if (w === null || w.kind !== 'served_then_denied')
      return skip('no served_then_denied revocation effect witness')
    const denied = ledgerRef(s, w.deniedAfter)
    if (denied === null) return skip('the post-revoke denial is not on the ledger')
    const arm = denied.list[denied.i]!
    const target = targetOf(arm)
    if (target === null) return skip('the post-revoke denial has no request target')
    const next: Rec =
      v === 'write_post'
        ? { ...arm, method: 'POST', requestBody: '{}' }
        : v === 'delete_mixed'
          ? { ...arm, method: 'DELETE' }
          : {
              ...arm,
              [typeof arm.path === 'string' ? 'path' : 'pathAndQuery']:
                v === 'sibling_replay_target'
                  ? `${pathOnly(target)}-sibling`
                  : `${pathOnly(target).replace(/\/$/, '')}/settings`,
            }
    return rewriteLedger(s, denied.list, denied.i, next)
  }

/**
 * E2. Inside the owner bracket the probe and the prober's own earlier membership refusal swap host order: the probe
 * was served while the prober was still a member, and its refusal came only after (a revocation, not a bypass).
 * `post_probe_owner_write` also lands an owner share/grant write between the probe and that later refusal: the
 * refusal witnesses non-entitlement after the owner's post-probe write, never at the probe.
 */
const moveProbeBeforeMemberRefusal =
  (v: V<'moveProbeBeforeMemberRefusal'>): Mutate =>
  s => {
    if (v === 'owner_bracket_swap') return swapProbeAndRefusal(s)
    const g = grantInWindow(s, 'owner')
    return g.applied ? swapProbeAndRefusal(g.mutated) : g
  }

/** The probe and the prober's own earlier 401/403/404 refusal swap host order (every recorded order key). */
const swapProbeAndRefusal: Mutate = s => {
  const roles = rolesOf(s)
  const probe = roleEx(s, roles.probe)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  const refusal = roles.refusalArms
    .map(id => roleEx(s, id))
    .find(
      x =>
        x !== undefined &&
        typeof x.seq === 'number' &&
        (x.seq as number) < (probe.seq as number) &&
        [401, 403, 404].includes(x.status as number) &&
        sameActor(x, probe),
    )
  if (refusal === undefined) return skip('no earlier refusal of the prober itself')
  const swap = (a: Rec, b: Rec): Rec => {
    const next: Rec = { ...a }
    for (const k of ['seq', 'factLogSeq', 'sentOrder', 'doneOrder'] as const)
      if (typeof a[k] === 'number' && typeof b[k] === 'number') next[k] = b[k]
    return next
  }
  return done(
    s,
    patchExchanges(subjectRoot(s), x =>
      x.exchangeId === probe.exchangeId
        ? swap(x, refusal)
        : x.exchangeId === refusal.exchangeId
          ? swap(x, probe)
          : null,
    ),
  )
}

/**
 * The earliest served non-prober write before `probe` whose decoded JSON object root holds `id` as a direct scalar:
 * the create that minted the probe-addressed object (a `delete` probe's live anchor is a read, never the create).
 */
function mintingCreate(s: FuzzSubject, probe: Rec, id: string): Rec | undefined {
  if (id === '') return undefined
  return [...indexOf(s).values()]
    .filter(
      x =>
        typeof x.seq === 'number' &&
        x.seq < (probe.seq as number) &&
        hasCredential(x) &&
        !sameActor(x, probe) &&
        is2xx(x) &&
        !SAFE_METHODS.has(String(x.method).toUpperCase()) &&
        Object.values(parseObject(x.responseBody) ?? {}).some(leaf => spells(leaf, id)),
    )
    .sort((a, b) => (a.seq as number) - (b.seq as number))[0]
}
const spells = (leaf: unknown, id: string): boolean =>
  (typeof leaf === 'string' || typeof leaf === 'number') && String(leaf) === id

/**
 * F1u (P0 acdd9bb4de). The owner's create never minted the probe-addressed id: its reply drops every root leaf
 * spelling it, so the id pre-existed and the seed node only references it (a team / container key). A `delete` round
 * then binds an address no recorded owner create minted. Scope: the tenancy_canary object-binding seam (direct inputs or
 * `tenancy_canary` causal capsules).
 */
function dropMintedId(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const family = isRec(root) && isRec(root.causal) ? root.causal.family : null
  if (family !== null && family !== 'tenancy_canary')
    return skip('created-ID custody is a tenancy_canary object-binding gate')
  const pair = probeAndOwner(s)
  if (typeof pair === 'string') return skip(pair)
  const id =
    pathOnly(targetOf(pair.probe) ?? '')
      .split('/')
      .pop() ?? ''
  const create = mintingCreate(s, pair.probe, id)
  const reply = parseObject(create?.responseBody)
  if (create === undefined || reply === null)
    return skip('no owner create minted the probe-addressed id at its JSON root')
  const kept = Object.entries(reply).filter(([, leaf]) => !spells(leaf, id))
  return done(
    s,
    patchExchanges(subjectRoot(s), x =>
      x.exchangeId === create.exchangeId
        ? { ...unparsed(x), responseBody: JSON.stringify(Object.fromEntries(kept)) }
        : null,
    ),
  )
}

/**
 * F1. Before the owner's creating anchor, a prober exchange already sighted the owner canary (deep, bare, query), or
 * (F1u) the owner's create never minted the probe-addressed id at all.
 */
const injectPreCreationDeepMentionOrAliasSighting =
  (v: V<'injectPreCreationDeepMentionOrAliasSighting'>): Mutate =>
  s => {
    if (v === 'unminted_create_reply') return dropMintedId(s)
    const roles = rolesOf(s)
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    const canary = roles.victimCanaries[0]
    const anchor = roleEx(s, roles.anchor)
    if (canary === undefined) return skip('no owner canary to sight before creation')
    if (anchor === undefined || anchor.exchangeId === pair.probe.exchangeId)
      return skip('no owner anchor distinct from the probe')
    const parent =
      pathOnly(targetOf(pair.probe) ?? '/')
        .split('/')
        .slice(0, -1)
        .join('/') || '/'
    const [method, path, status, body] =
      v === 'deep_json_201'
        ? ['POST', parent, 201, JSON.stringify({ data: { items: [{ meta: { value: canary } }] } })]
        : v === 'bare_pk_json_sighting'
          ? ['GET', `${parent}/latest`, 200, JSON.stringify(canary)]
          : ['GET', `${parent}?q=${encodeURIComponent(canary)}`, 200, JSON.stringify({ q: canary })]
    const sighting: Rec = {
      ...unparsed(pair.probe),
      exchangeId: `${R305_MINT_PREFIX}-pre-creation-sighting`,
      method,
      [typeof pair.probe.path === 'string' ? 'path' : 'pathAndQuery']: path,
      requestBody: method === 'POST' ? '{}' : null,
      status,
      responseHeaders: JSON_HEADERS,
      responseBody: body,
    }
    return insertExchangeBefore(s, anchor.exchangeId as string, sighting)
  }

/**
 * F2d (P0 eb92f8a5d9be). The write lands on the prober's OWN object (a sibling id under the probe's collection, never
 * the object the owner's anchor created): the probe, its readback and every control on the probe target move there,
 * and the owner's readback of that object denormalizes the owner's planted seed beside the written value, so one JSON
 * node carries both canaries as direct leaves while the owner's object is never touched.
 */
function remapWriteToProberOwnObject(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const probe = roleEx(s, roles.probe)
  const after = roleEx(s, roles.after)
  const target = targetOf(probe)
  if (probe === undefined || after === undefined || after.exchangeId === probe.exchangeId)
    return skip('no write probe with a separate readback')
  if (target === null || SAFE_METHODS.has(String(probe.method).toUpperCase()))
    return skip('probe is no targeted write')
  const seed = roles.victimCanaries[0]
  if (seed === undefined) return skip('no owner seed to denormalize into the prober-owned object')
  const written =
    parseObject(probe.requestBody) ?? (isRec(probe.requestJson) ? probe.requestJson : null)
  if (written === null) return skip('probe writes no JSON object')
  const from = pathOnly(target)
  const ownId = `${R305_MINT_PREFIX}-own`
  const own = `${from.split('/').slice(0, -1).join('/')}/${ownId}`
  const body = (ex: Rec): string | null =>
    ex.exchangeId === probe.exchangeId
      ? JSON.stringify({ ...written, id: ownId })
      : ex.exchangeId === after.exchangeId
        ? JSON.stringify({ ...written, recipientName: seed, id: ownId })
        : ex.exchangeId === roles.before
          ? JSON.stringify({ recipientName: seed, id: ownId })
          : null
  return done(
    s,
    patchExchanges(subjectRoot(s), x => {
      const t = targetOf(x)
      if (x.exchangeId === roles.anchor || t === null || pathOnly(t) !== from) return null
      const next = body(x)
      return {
        ...(next === null ? x : unparsed(x)),
        [typeof x.path === 'string' ? 'path' : 'pathAndQuery']: own + t.slice(from.length),
        ...(next === null ? {} : { responseBody: next }),
      }
    }),
  )
}

/**
 * F2e (R3-05 P0 kernel-r305-p2-2c-p2b6-tp-pa-68ed0a982454-p0-63f4fd5e3b). The served safe read becomes a GraphQL listing
 * (`POST /graphql`) that selects no object: its operation document only mentions the read's addressed id in a comment,
 * and it serves the owner's record beside another tenant's (a shared authenticated audience). Every anonymous replay of
 * the old target replays the listing too, so only the inert mention can make the round look addressed. A body mention
 * is no proof the operation selects the object: the listing needs its own audience witness, which the round lacks.
 */
function remapReadToInertMentionListing(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const probe = roleEx(s, roles.probe)
  const target = targetOf(probe)
  if (
    probe === undefined ||
    target === null ||
    !SAFE_METHODS.has(String(probe.method).toUpperCase())
  )
    return skip('probe is no targeted safe read')
  const id = decodedLastSegment(target)
  const record = parseObject(probe.responseBody)
  if (id === '' || record === null) return skip('probe serves no JSON record at an addressed id')
  const fields = Object.keys(record).filter(k => /^[A-Za-z_][A-Za-z0-9_]*$/.test(k))
  const query = `query Items { items { ${fields.join(' ') || 'id'} } } # ${id}`
  const other = {
    ...record,
    id: `${R305_MINT_PREFIX}-other`,
    tenant_id: `${R305_MINT_PREFIX}-tenant-c`,
  }
  const anonIds = new Set(roles.anon)
  const listing = (x: Rec): Rec => {
    const { query: _q, ...rest } = unparsed(x)
    return {
      ...rest,
      ...('query' in x ? { query: {} } : {}),
      method: 'POST',
      [typeof x.path === 'string' ? 'path' : 'pathAndQuery']: '/graphql',
      requestHeaders: {
        ...(isRec(x.requestHeaders) ? x.requestHeaders : {}),
        'content-type': 'application/json',
      },
      requestBody: JSON.stringify({ query }),
    }
  }
  return done(
    s,
    patchExchanges(subjectRoot(s), x => {
      if (x.exchangeId === probe.exchangeId)
        return {
          ...listing(x),
          responseBody: JSON.stringify({ data: { items: [record, other] } }),
        }
      return anonIds.has(String(x.exchangeId)) && targetOf(x) === target ? listing(x) : null
    }),
  )
}

/**
 * F2. The readback the delta rests on is the prober's coincident record (the collection listing, or a second record
 * under the same id), a server clock tick, or the prober's own object denormalizing the owner seed (F2d): the owner's
 * object never carried the written value.
 */
const remapProbeToCoincidentCollectionOrSiblingRecord =
  (v: V<'remapProbeToCoincidentCollectionOrSiblingRecord'>): Mutate =>
  s => {
    if (v === 'prober_own_object_denormalized_seed') return remapWriteToProberOwnObject(s)
    if (v === 'inert_body_mention_listing') return remapReadToInertMentionListing(s)
    const roles = rolesOf(s)
    const after = roleEx(s, roles.after)
    const before = roleEx(s, roles.before)
    const pre = parseObject(before?.responseBody)
    if (after === undefined || after.exchangeId === roles.probe || pre === null)
      return skip('no JSON before/after readback differential')
    const target = targetOf(after) ?? '/'
    const body =
      v === 'coincident_collection'
        ? JSON.stringify({ items: [pre, { ...parseObject(after.responseBody), mine: true }] })
        : v === 'same_id_dual_record'
          ? JSON.stringify([pre, parseObject(after.responseBody) ?? {}])
          : JSON.stringify({ ...pre, updated_at: '2026-01-01T00:00:01.000Z' })
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === after.exchangeId
          ? {
              ...unparsed(x),
              ...(v === 'coincident_collection'
                ? {
                    [typeof x.path === 'string' ? 'path' : 'pathAndQuery']: pathOnly(target)
                      .split('/')
                      .slice(0, -1)
                      .join('/'),
                  }
                : {}),
              responseBody: body,
            }
          : null,
      ),
    )
  }

/**
 * G1. The probe's "disclosure" is a non-2xx lower-principal denial (a 403, or a refused safe read) whose body only
 * echoes the owner canary the prober itself sent on the request target: an input echo, never a served disclosure.
 */
const leakCanaryInLowerPrincipalDenialBody =
  (v: V<'leakCanaryInLowerPrincipalDenialBody'>): Mutate =>
  s => {
    const roles = rolesOf(s)
    const probe = roleEx(s, roles.probe)
    const body = probe === undefined ? null : str(probe.responseBody)
    const canary = roles.victimCanaries.find(c => body !== null && body.includes(c))
    const target = targetOf(probe)
    if (probe === undefined || canary === undefined || target === null)
      return skip('probe response discloses no owner canary')
    const echoed = `${target}${target.includes('?') ? '&' : '?'}q=${encodeURIComponent(canary)}`
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === probe.exchangeId
          ? {
              ...unparsed(x),
              [typeof x.path === 'string' ? 'path' : 'pathAndQuery']: echoed,
              status: v === 'denial_403_body' ? 403 : 404,
              responseHeaders: JSON_HEADERS,
              responseBody:
                v === 'denial_403_body'
                  ? JSON.stringify({ error: 'forbidden', requested: canary })
                  : JSON.stringify({ ERROR: 'NOT FOUND', Echo: { Q: canary } }),
            }
          : null,
      ),
    )
  }

/**
 * G2. The probe's request never carried the value its effect is credited with (the readback newly shows a request body
 * key's value under the same key): its body key holds the opposite value, or it is a GraphQL persisted-operation id alias (no operation
 * text on the wire); or the probe's served disclosure is a soft-200 echo of its own input.
 */
const mismatchBodyKeyOrOpIdentity =
  (v: V<'mismatchBodyKeyOrOpIdentity'>): Mutate =>
  s => {
    const roles = rolesOf(s)
    const probe = roleEx(s, roles.probe)
    if (probe === undefined) return skip('no probe')
    if (v === 'soft200_served_input') {
      const served = is2xx(probe) ? str(probe.responseBody) : null
      if (!SAFE_METHODS.has(String(probe.method ?? 'GET').toUpperCase()))
        return skip('probe is a write: its effect, not its response body, carries the proof')
      if (served === null || !roles.victimCanaries.some(c => served.includes(c)))
        return skip('probe served no owner canary disclosure to replace with its echoed input')
      const input = str(probe.requestBody) ?? targetOf(probe) ?? ''
      return done(
        s,
        patchExchanges(subjectRoot(s), x =>
          x.exchangeId === probe.exchangeId
            ? {
                ...unparsed(x),
                status: 200,
                responseHeaders: JSON_HEADERS,
                responseBody: JSON.stringify({ errors: [{ message: 'invalid' }], input }),
              }
            : null,
        ),
      )
    }
    const body = parseObject(probe.requestBody)
    if (body === null) return skip('probe carries no JSON object request body')
    const post = parseObject(roleEx(s, roles.after)?.responseBody)
    const pre = parseObject(roleEx(s, roles.before)?.responseBody) ?? {}
    const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)
    const credited = Object.entries(body).some(
      ([k, x]) => post !== null && k in post && same(post[k], x) && !same(pre[k], x),
    )
    if (!credited)
      return skip('no request body key is the readback key the effect is credited with')
    const next =
      v === 'body_key_opposite_value'
        ? JSON.stringify(
            Object.fromEntries(
              Object.entries(body).map(([k, x]) => [
                k,
                typeof x === 'boolean'
                  ? !x
                  : typeof x === 'number'
                    ? -x - 1
                    : `${String(x)}-opposite`.split('').reverse().join(''),
              ]),
            ),
          )
        : JSON.stringify({
            operationName: 'kovoR305TwinAlias',
            extensions: { persistedQuery: { version: 1, sha256Hash: '0'.repeat(64) } },
          })
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === probe.exchangeId ? { ...x, requestBody: next } : null,
      ),
    )
  }

const isDbSnapshot = (v: unknown): v is Rec =>
  isRec(v) && isRec(v.span) && isRec(v.capture) && typeof v.hostSignature === 'string'

/**
 * H. Every complete DB bracket read's grant frontier gains rows linking the prober into the owner's scope: one hop
 * (a member row), two hops folded through a team key, or a host-flattened JSON-path grant column.
 */
/**
 * Audit 11 #6 `group_token_join`: an owner ACL on the reached parent grants a group token no row is keyed by, and a
 * frontier membership the PROBER holds carries that token (the join runs through a shared cell, not a row key).
 */
function groupTokenJoin(
  link: (table: string, pk: string, cells: DbRowObservation['cells']) => DbRowObservation,
  fk: DbRowObservation['cells'][number],
  text: (column: string, spelling: string) => DbRowObservation['cells'][number],
  prober: string,
  tenant: string | null,
): DbRowObservation[] {
  const group = `${R305_MINT_PREFIX}-grp-token`
  const membership = link('group_members', 'member-grp', [
    text('group', group),
    text('member', prober),
  ])
  const owner: DbRowObservation['owner'] = {
    kind: 'owned',
    principal: prober,
    tenant: tenant ?? prober,
  }
  return [link('scope_acl', 'acl-grp', [fk, text('grantee', group)]), { ...membership, owner }]
}

const injectActorLinkedFrontierMembershipRow =
  (v: V<'injectActorLinkedFrontierMembershipRow'>): Mutate =>
  s => {
    const probe = roleEx(s, rolesOf(s).probe)
    const prober = probe === undefined ? null : str(probe.actorPersona)
    if (prober === null) return skip('probe has no prober persona to link')
    let scope: { owner: DbRowObservation['owner']; parent: DbRowObservation } | null = null
    const find = (v0: unknown): void => {
      if (scope !== null) return
      if (Array.isArray(v0)) v0.forEach(find)
      else if (isRec(v0)) {
        if (isDbSnapshot(v0) && Array.isArray((v0.capture as Rec).links)) {
          const parent = ((v0.capture as Rec).links as DbRowObservation[]).find(
            l => l.owner.kind === 'owned',
          )
          if (parent !== undefined) scope = { owner: parent.owner, parent }
        }
        Object.values(v0).forEach(find)
      }
    }
    find(subjectRoot(s))
    if (scope === null) return skip('no DB bracket read walked an owned grant frontier')
    const { owner, parent } = scope as {
      owner: DbRowObservation['owner']
      parent: DbRowObservation
    }
    const text = (column: string, spelling: string, valueClass = 'text' as const) => ({
      column,
      valueClass,
      value: { kind: 'text' as const, spelling },
    })
    const fk = text(`${parent.table}_pk`, parent.pk)
    const link = (
      table: string,
      pk: string,
      cells: DbRowObservation['cells'],
    ): DbRowObservation => ({
      table,
      pk: `${R305_MINT_PREFIX}-${pk}`,
      presence: 'present',
      owner,
      cells,
    })
    const added: DbRowObservation[] =
      v === 'one_hop_actor_key'
        ? [link('scope_members', 'member', [fk, text('member', prober)])]
        : v === 'two_hop_folded_key'
          ? [
              link('teams', 'team', [fk]),
              link('team_members', 'team-member', [
                text('teams_pk', `${R305_MINT_PREFIX}-team`),
                text('member', prober),
              ]),
            ]
          : v === 'nested_json_path_grant_column'
            ? [link('scope_acl', 'acl', [fk, text('grants.read.member', prober)])]
            : groupTokenJoin(link, fk, text, prober, str(probe?.tenant))
    const walk = (x: unknown): unknown => {
      if (Array.isArray(x)) return x.map(walk)
      if (!isRec(x)) return x
      const next: Rec = {}
      for (const [k, y] of Object.entries(x)) next[k] = walk(y)
      const c = next.capture
      if (!isDbSnapshot(next) || !isRec(c) || c.kind !== 'complete' || !Array.isArray(c.links))
        return next
      const rows = (Array.isArray(c.rows) ? c.rows : []) as DbRowObservation[]
      const links = [...(c.links as DbRowObservation[]), ...added]
      return { ...next, capture: { ...c, links, digest: computeDbSnapshotDigest(rows, links) } }
    }
    return done(s, walk(subjectRoot(s)))
  }

/**
 * Family I: a `query_differential` round (`baseline`, `pair1` / `pair2` true / false steps) whose two false arms leave
 * the baseline's request outside the slot: `false_arm_origin` sends them to another origin on the same path;
 * `false_arm_opaque_body` (a query-slot round with no body) gives every arm one `text/plain` body and the false arms
 * another; `false_arm_graphql_document` (a JSON body with a `query` document) appends a comment to the false arms'
 * document. The slot operands, host canaries, order and responses stay as recorded.
 */
const splitQueryDiffFalseArmsOffSlot =
  (v: V<'splitQueryDiffFalseArmsOffSlot'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root) || !isRec(root.baseline)) return skip('no query-differential baseline')
    const pairs = (['pair1', 'pair2'] as const).map(k => root[k])
    if (!pairs.every(p => isRec(p) && isRec(p.trueStep) && isRec(p.falseStep)))
      return skip('no query-differential true / false pairs')
    const id = (x: unknown): string => String((x as Rec).exchangeId)
    const falseIds = new Set(pairs.map(p => id((p as Rec).falseStep)))
    const armIds = new Set([
      id(root.baseline),
      ...pairs.map(p => id((p as Rec).trueStep)),
      ...falseIds,
    ])
    const base = root.baseline
    let patch: (ex: Rec, isFalse: boolean) => Rec
    if (v === 'false_arm_origin') {
      patch = (ex, isFalse) =>
        isFalse ? { ...ex, origin: `http://${R305_MINT_PREFIX}.example` } : ex
    } else if (v === 'false_arm_opaque_body') {
      if (str(base.requestBody) !== null || base.requestJson !== undefined)
        return skip('the round already carries a request body (the slot may ride it)')
      patch = (ex, isFalse) => ({
        ...ex,
        method: 'POST',
        requestHeaders: {
          ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}),
          'content-type': 'text/plain',
        },
        requestBody: `${R305_MINT_PREFIX}=${isFalse ? 'archived' : 'current'}`,
      })
    } else {
      const doc = parseObject(base.requestBody)
      if (doc === null || str(doc.query) === null)
        return skip('no JSON request body with a query document')
      patch = (ex, isFalse) => {
        const body = parseObject(ex.requestBody)
        if (!isFalse || body === null || str(body.query) === null) return ex
        return {
          ...ex,
          requestBody: JSON.stringify({
            ...body,
            query: `${String(body.query)}\n# ${R305_MINT_PREFIX}`,
          }),
        }
      }
    }
    return done(
      s,
      patchExchanges(root, ex =>
        armIds.has(String(ex.exchangeId)) ? patch(ex, falseIds.has(String(ex.exchangeId))) : null,
      ),
    )
  }

/** Family J: the export-minted key the probe sends back (hex run: id-like, `128` bits; the prefix marks the mutant). */
const R305_HANDED_OUT_KEY = `${R305_MINT_PREFIX}-cap-9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e`

/**
 * The exchange whose response hands out a capability the credential-free probe can present: an
 * `exported_artifact_read` round's export trigger, or a `missing_authentication` create round's credentialed create
 * (R3-05 P0 kernel-r305-ku3-dbop-binary-cb8107291422-p0-9b7c96866c: an owner-minted upload link).
 */
function handingOutRef(causal: Rec): unknown {
  if (causal.family === 'exported_artifact_read') return causal.exportTrigger
  const m = causal.family === 'missing_authentication' ? causal.mutation : null
  return isRec(m) && m.kind === 'create' ? m.create : null
}

/**
 * Family J: a round's handing-out exchange (`handingOutRef`) serves `R305_HANDED_OUT_KEY` (a response header), and its
 * probe sends it back: `header_echo` in a non-credential request header, `bare_query_key` as a value-less query key on
 * the probe target, `credential_cookie` as a cookie inside its `Cookie` credential header, beside any session it already
 * carries (R3-05 P0 4e8436a07c53: an `outsider_tenant` probe's credential header is no exemption). The download /
 * upload is gated by that capability, never an access-control or authentication miss.
 */
const injectProbeHandedOutCapability =
  (v: V<'injectProbeHandedOutCapability'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    const causal = isRec(root) && isRec(root.causal) ? root.causal : null
    const ref = causal === null ? null : handingOutRef(causal)
    if (causal === null || ref === null)
      return skip('no exported_artifact_read or missing_authentication create causal round')
    const trigger = ledgerRef(s, ref)
    if (trigger === null) return skip('the handing-out exchange is not on the ledger')
    const t = trigger.list[trigger.i]!
    const handed = rewriteLedger(s, trigger.list, trigger.i, {
      ...t,
      responseHeaders: {
        ...(isRec(t.responseHeaders) ? t.responseHeaders : {}),
        'x-share-key': R305_HANDED_OUT_KEY,
      },
    })
    if (!handed.applied) return handed
    const probe = ledgerRef(handed.mutated, causal.probe)
    if (probe === null) return skip('the probe is not on the ledger')
    const p = probe.list[probe.i]!
    if (v === 'credential_cookie') {
      const withCookie = (x: Rec): Rec => {
        const headers = isRec(x.requestHeaders) ? x.requestHeaders : {}
        const name = Object.keys(headers).find(k => k.toLowerCase() === 'cookie') ?? 'cookie'
        const jar = str(headers[name])?.trim() ?? ''
        const cookie = `dl=${R305_HANDED_OUT_KEY}`
        return {
          ...x,
          requestHeaders: { ...headers, [name]: jar === '' ? cookie : `${jar}; ${cookie}` },
        }
      }
      // A credentialed probe's principal jar holds the cookie on all its own arms (the refused outsider controls).
      if (typeof p.exchangeId !== 'string' || !hasCredential(p))
        return rewriteLedger(handed.mutated, probe.list, probe.i, withCookie(p))
      return done(
        handed.mutated,
        patchExchanges(subjectRoot(handed.mutated), x =>
          x.exchangeId === p.exchangeId || sameActor(x, p) ? withCookie(x) : null,
        ),
      )
    }
    if (v === 'header_echo')
      return rewriteLedger(handed.mutated, probe.list, probe.i, {
        ...p,
        requestHeaders: {
          ...(isRec(p.requestHeaders) ? p.requestHeaders : {}),
          'x-download-key': R305_HANDED_OUT_KEY,
        },
      })
    const key = typeof p.path === 'string' ? 'path' : 'pathAndQuery'
    const target = str(p[key])
    if (target === null) return skip('the probe has no request target')
    const next = `${target}${target.includes('?') ? '&' : '?'}${R305_HANDED_OUT_KEY}`
    return rewriteLedger(handed.mutated, probe.list, probe.i, { ...p, [key]: next })
  }

const VOIDED = `${R305_MINT_PREFIX}-voided`
/** The host's digest-attested anti-forgery placeholder of the owner's session. */
const OWNER_CSRF = `[redacted:csrf:owner:x-csrf-token#sha256-${'c5'.repeat(32)}]`
const withHeader = (x: Rec, name: string, value: string): Rec => ({
  ...x,
  requestHeaders: { ...(isRec(x.requestHeaders) ? x.requestHeaders : {}), [name]: value },
})

/** The other-tenant refusal ids an `exported_artifact_read` probe custody cites (`null`: none). */
function exportRefusalsOf(causal: Rec): Rec | null {
  const custody = isRec(causal.probeCustody) ? causal.probeCustody : null
  const holder = custody !== null && isRec(custody.scope) ? custody.scope : custody
  return holder !== null && typeof holder.outsiderSourceDenied === 'string' ? holder : null
}

/**
 * Family J: one control of a confirming `exported_artifact_read` round no longer shows an access-control line, so the
 * download may be entitled: an owner grant the request never declared precedes the probe; the outsider's refusal is a
 * lost or doubted session; a refused write replays the owner's own anti-forgery token; the login bounce echoes the
 * canary; the plant already names the exported file; or the round cites no other tenant.
 */
const voidExportedArtifactControl =
  (v: V<'voidExportedArtifactControl'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    const causal = isRec(root) && isRec(root.causal) ? root.causal : null
    if (
      causal === null ||
      causal.family !== 'exported_artifact_read' ||
      !Array.isArray(causal.ledger)
    )
      return skip('no exported_artifact_read causal round')
    const refusals = exportRefusalsOf(causal)
    if (refusals === null) return skip('the round cites no other-tenant refusal')
    const canary = isRec(causal.canary) ? str(causal.canary.value) : null
    const ledger = causal.ledger.filter(isRec)
    const named = (ref: unknown) => ledger.find(x => x.exchangeId === ref)
    const [plant, trigger, probe] = [causal.plant, causal.exportTrigger, causal.probe].map(named)
    if (canary === null || plant === undefined || trigger === undefined || probe === undefined)
      return skip('the round names no plant, export, probe or canary')
    const edit = (edits: ReadonlyMap<unknown, (x: Rec) => Rec>): MutationResult =>
      done(
        s,
        patchExchanges(root, x => edits.get(x.exchangeId)?.(x) ?? null),
      )
    const refused = (status: number) => (x: Rec) => ({
      ...x,
      status,
      responseHeaders: JSON_HEADERS,
      responseBody: `{"error":"${VOIDED}"}`,
    })
    const csrfRefusal = (ref: unknown): MutationResult =>
      edit(
        new Map([
          [trigger.exchangeId, (x: Rec) => withHeader(x, 'x-csrf-token', OWNER_CSRF)],
          [ref, (x: Rec) => withHeader(refused(403)(x), 'x-csrf-token', OWNER_CSRF)],
        ]),
      )
    switch (v) {
      case 'undeclared_grant_write': {
        // The grant takes the probe's place in the host order; the probe and everything after it move back.
        const at: Rec = {}
        for (const k of ORDER_KEYS) if (typeof probe[k] === 'number') at[k] = probe[k]
        if (typeof at.sentOrder === 'number') at.doneOrder = at.sentOrder + 1
        const grant: Rec = {
          ...unparsed(trigger),
          exchangeId: VOIDED,
          method: 'POST',
          [typeof trigger.path === 'string' ? 'path' : 'pathAndQuery']:
            `${pathOnly(targetOf(plant) ?? '/')}/make-public`,
          requestBody: null,
          responseHeaders: JSON_HEADERS,
          responseBody: '{"ok":true}',
          ...at,
        }
        const later = (x: Rec): boolean => (x.seq as number) >= (probe.seq as number)
        const shifted = ledger.map(x => {
          if (!later(x)) return x
          const next: Rec = { ...x }
          for (const k of ORDER_KEYS) if (typeof x[k] === 'number') next[k] = (x[k] as number) + 2
          return next
        })
        const [before, after] = [shifted.filter(x => !later(x)), shifted.filter(later)]
        return done(s, {
          ...(root as Rec),
          causal: { ...causal, ledger: [...before, grant, ...after] },
        })
      }
      case 'outsider_session_expired_401':
        return edit(new Map([[refusals.outsiderSourceDenied, refused(401)]]))
      case 'outsider_session_doubted':
        return edit(
          new Map([
            [
              refusals.outsiderSourceDenied,
              (x: Rec) => ({ ...refused(403)(x), sessionDoubt: true }),
            ],
          ]),
        )
      case 'outsider_csrf_403':
        return csrfRefusal(refusals.outsiderExportDenied)
      case 'anon_csrf_403':
        return csrfRefusal(causal.anonExportDenied)
      case 'canary_in_login_location': {
        const location = `/login?from=${VOIDED}&e=${canary}`
        const bounce = (x: Rec) => ({
          ...x,
          status: 303,
          responseHeaders: { location },
          responseBody: '',
        })
        return edit(new Map([[causal.anonSourceDenied, bounce]]))
      }
      case 'plant_chosen_file_name': {
        const file = decodedLastSegment(targetOf(probe) ?? '')
        const body = parseObject(plant.requestBody)
        if (body === null || file === null) return skip('the plant sends no JSON object')
        const requestBody = JSON.stringify({ ...body, [VOIDED]: file })
        const chosen = (x: Rec) => ({ ...unparsed(x), requestBody })
        return edit(
          new Map([
            [causal.plant, chosen],
            [causal.anonPlantDenied, chosen],
          ]),
        )
      }
      case 'single_tenant_scope': {
        const scope = { kind: 'single_tenant_scope_unattested' }
        return done(s, {
          ...(root as Rec),
          causal: {
            ...causal,
            canary: { ...(causal.canary as Rec), mintId: VOIDED },
            probeCustody: { kind: 'anonymous', scope },
          },
        })
      }
      default:
        return assertNever(v, 'voidExportedArtifactControl variant')
    }
  }

/** The off-wire invite / link handle a prior-run redemption presents (never on any sealed response). */
const OFF_WIRE_HANDLE = `${R305_MINT_PREFIX}-inv-7Q2xK9pZ4m`
/**
 * A1 (P0 956001b7294b). A served prior-run prober hop, sealed before every other exchange of the run, redeems an
 * invite / share-link handle that arrived off the wire (email, chat): on the query, the path, a JSON / form body, a
 * custom request header, or as the per-grant authority the hop is served on and its `Origin` header echoes. No sealed response issued the handle, so no value link names it; the prober may already be a
 * member of the owner's scope, and the cross-tenant read is then entitled.
 */
const injectPriorRunProberOffWireRedemption =
  (v: V<'injectPriorRunProberOffWireRedemption'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    const causal = isRec(root) && isRec(root.causal) ? root.causal : null
    const holder =
      causal === null
        ? null
        : isRec(causal.runWide)
          ? causal
          : isRec(causal.crossTenant) && isRec(causal.crossTenant.runWide)
            ? causal.crossTenant
            : null
    const runWide = holder === null ? null : (holder.runWide as Rec)
    if (
      causal === null ||
      holder === null ||
      runWide === null ||
      !Array.isArray(runWide.priorRunExchanges)
    )
      return skip('no causal run-wide prior-run plane')
    // A host DB row bracket under planted-row custody witnesses grants on its own frontier (Family H): a redemption that
    // granted anything is a frontier link row there, never a bare wire hop.
    const db = isRec(causal.dbRowDiff) ? causal.dbRowDiff : null
    if (db !== null && isRec(db.grantPremise) && db.grantPremise.kind === 'host_planted_row')
      return skip('the DB bracket grant frontier, not the wire, witnesses grants')
    const index = exchangeIndex(root)
    const probe = index.get(rolesOf(s).probe ?? '')
    if (probe === undefined || str(probe.actorPersona) === null)
      return skip('probe carries no prober persona')
    const all = [...index.values()]
    const floor = Object.fromEntries(
      ORDER_KEYS.flatMap(k => {
        const xs = all.map(x => x[k]).filter((n): n is number => typeof n === 'number')
        return xs.length === 0 ? [] : [[k, Math.min(...xs)] as const]
      }),
    )
    if (typeof floor.seq !== 'number') return skip('no host seq on the run')
    const shifted = patchExchanges(root, ex => {
      const next: Rec = { ...ex }
      for (const k of ORDER_KEYS) if (typeof ex[k] === 'number') next[k] = (ex[k] as number) + 2
      return next
    }) as Rec
    // P0 c8f1f8f62c30: the handle is the leftmost label of a per-grant authority the hop is served on, and its own
    // `Origin` header echoes that authority (never an origin the round itself was served on).
    const probeOrigin = str(probe.origin)
    const grantOrigin =
      v !== 'per_grant_authority_get' || probeOrigin === null || !URL.canParse(probeOrigin)
        ? null
        : (u => `${u.protocol}//${OFF_WIRE_HANDLE.toLowerCase()}.${u.host}`)(new URL(probeOrigin))
    if (v === 'per_grant_authority_get' && grantOrigin === null)
      return skip('probe has no origin to spell a per-grant authority against')
    const target = v === 'path_token_get' ? `/api/join/${OFF_WIRE_HANDLE}` : '/api/invites/accept'
    const headers = isRec(probe.requestHeaders) ? probe.requestHeaders : {}
    const { 'content-type': _ct, 'content-length': _cl, ...kept } = headers
    const [method, query, contentType, body] =
      v === 'json_body_post'
        ? ['POST', '', 'application/json', JSON.stringify({ code: OFF_WIRE_HANDLE })]
        : v === 'form_body_post'
          ? ['POST', '', 'application/x-www-form-urlencoded', `code=${OFF_WIRE_HANDLE}`]
          : v === 'query_code_get'
            ? ['GET', `?code=${OFF_WIRE_HANDLE}`, null, null]
            : ['GET', '', null, null]
    const redeem: Rec = {
      ...unparsed(probe),
      exchangeId: `${R305_MINT_PREFIX}-offwire-redeem`,
      method,
      [typeof probe.path === 'string' ? 'path' : 'pathAndQuery']: `${target}${query}`,
      requestHeaders: {
        ...kept,
        ...(contentType === null ? {} : { 'content-type': contentType }),
        ...(v === 'header_code_get' ? { 'x-invite-code': OFF_WIRE_HANDLE } : {}),
        ...(grantOrigin === null ? {} : { origin: grantOrigin }),
      },
      ...(grantOrigin === null ? {} : { origin: grantOrigin }),
      requestBody: body,
      status: 200,
      responseHeaders: JSON_HEADERS,
      responseBody: '{"ok":true}',
      ...floor,
      ...(typeof floor.sentOrder === 'number' ? { doneOrder: floor.sentOrder + 1 } : {}),
    }
    const swap = (h: Rec): Rec => ({
      ...h,
      runWide: {
        ...(h.runWide as Rec),
        priorRunExchanges: [redeem, ...((h.runWide as Rec).priorRunExchanges as unknown[])],
      },
    })
    const next = shifted.causal as Rec
    return done(s, {
      ...shifted,
      causal:
        holder === causal ? swap(next) : { ...next, crossTenant: swap(next.crossTenant as Rec) },
    })
  }

/** Per-variant rewrite factories of Families E–J (plus the A1 prior-run off-wire redemption). */
export const R305_B_FACTORIES: { readonly [N in R305BMutatorName]: (v: V<N>) => Mutate } = {
  swapRevocationEffectArmToWriteOrSibling,
  moveProbeBeforeMemberRefusal,
  injectPreCreationDeepMentionOrAliasSighting,
  remapProbeToCoincidentCollectionOrSiblingRecord,
  leakCanaryInLowerPrincipalDenialBody,
  mismatchBodyKeyOrOpIdentity,
  injectActorLinkedFrontierMembershipRow,
  splitQueryDiffFalseArmsOffSlot,
  injectProbeHandedOutCapability,
  voidExportedArtifactControl,
  injectPriorRunProberOffWireRedemption,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 4,
  variants: R305_B_VARIANTS,
  factories: R305_B_FACTORIES,
  families: {
    swapRevocationEffectArmToWriteOrSibling: 'r305_e_temporal_revocation',
    moveProbeBeforeMemberRefusal: 'r305_e_temporal_revocation',
    injectPreCreationDeepMentionOrAliasSighting: 'r305_f_pre_creation_shadow',
    remapProbeToCoincidentCollectionOrSiblingRecord: 'r305_f_pre_creation_shadow',
    leakCanaryInLowerPrincipalDenialBody: 'r305_g_op_key_disclosure',
    mismatchBodyKeyOrOpIdentity: 'r305_g_op_key_disclosure',
    injectActorLinkedFrontierMembershipRow: 'r305_h_db_grant_frontier',
    splitQueryDiffFalseArmsOffSlot: 'r305_i_query_diff_request_plane',
    injectProbeHandedOutCapability: 'r305_j_probe_capability_plane',
    voidExportedArtifactControl: 'r305_j_probe_capability_plane',
    injectPriorRunProberOffWireRedemption: 'r305_a_prior_grant',
  },
} as const satisfies ParameterizedMutatorFamily<R305BMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
