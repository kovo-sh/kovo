/**
 * R3-05 P0 clean-twin mutators, Families A–D (pure, deterministic, no I/O; 100% synthetic protocol algebra). Each is
 * parameterized: one rewrite per variant of the same algebraic class, distilled from the recurring post-merge kernel
 * review P0 shapes. Every variant turns ONE confirming true-positive kernel input into a clean twin the confirmation
 * kernel must reject:
 *  - A (prior-grant shell & pre-window entitlement): the resource owner entitled the prober before the probe;
 *  - B (RFC 3986 URI-reference & redirect `Location`): a refusal arm was a same-resource redirect, or an actor exchange
 *    was handed the object's address by a relative reference;
 *  - C (wire-envelope ambiguity & veto polarity): no single host codec reads the write or its readback;
 *  - D (persona/session atom unbinding & pre-auth jar): the probe's wire credential is not the attested prober's.
 * The registry (`clean-twin-mutator.mts`) and the monotonicity sweep (`clean-twin-monotonicity.mts`) run every variant.
 * An inapplicable variant skips with a reason.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  atPath,
  BROWSER_EXEC_SIGNED_OUT_SKIP,
  compact,
  credentialOf,
  done,
  exchangeIndex,
  hasCredential,
  identityOf,
  insertExchangeBefore,
  isBrowserExecCapsule,
  isRec,
  ORDER_KEYS,
  type OrderKey,
  parseObject,
  patchExchanges,
  rolesOf,
  skip,
  str,
  subjectRoot,
  withCredential,
  withCredentialOf,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_A_VARIANTS = {
  injectInertRoleShellNamingProber: [
    'tenant_name',
    'second_key_phrase',
    'numeric_id_string',
    'nested_read_prober_numeral',
    'nested_read_owner_served_prober_profile',
  ],
  injectPreWindowOwnerWriteWithOpaqueToken: [
    'inline_actor_hex',
    'sibling_membership_key',
    'request_named_parent',
    'file_media_echoed_redeem_reply',
    'owner_link_served_directory_id',
  ],
  injectOwnerInPlaceReassignToProber: ['url_escaped_tenant_ref', 'mixed_case_tenant_ref'],
  swapDenialToRelative3xxLocation: [
    'query_only',
    'fragment_only',
    'dot_segment_same_key',
    'anon_302_bounce',
  ],
  injectActorHeaderRelativeTargetRef: [
    'content_location_rel',
    'location_dotdot',
    'double_slash_path',
  ],
  injectSelfReadDuplicateKeyEnvelope: ['top_level_dup', 'nested_dup', 'double_stringified_xssi'],
  swapCreateToOpaqueOrCharsetFormBody: [
    'octet_stream',
    'multipart_binary_part',
    'charset_redeclare',
    'truncated_request_body',
  ],
  unbindOrSplitPersonaSessionAtoms: ['unattested_second_session', 'guest_bound_anon_401'],
  injectUnprimedOrStaleBurstJar: [
    'cookieless_burst',
    'stale_incarnation',
    'owner_lapsed_before_absence_readback',
  ],
} as const satisfies Readonly<Record<string, readonly string[]>>

export type R305AMutatorName = keyof typeof R305_A_VARIANTS
type V<N extends R305AMutatorName> = (typeof R305_A_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** Synthetic exchange-id stem of every exchange an R3-05 mutator mints (never a recorded id). */
export const R305_MINT_PREFIX = 'kovo-r305-twin'

export const indexOf = (s: FuzzSubject): Map<string, Rec> => exchangeIndex(subjectRoot(s))
export const roleEx = (s: FuzzSubject, id: string | null): Rec | undefined =>
  id === null ? undefined : indexOf(s).get(id)
export const is2xx = (ex: Rec | undefined): boolean =>
  typeof ex?.status === 'number' && ex.status >= 200 && ex.status <= 299
/** The request target of `ex` on whichever path plane it carries (`path` or `pathAndQuery`). */
export const targetOf = (ex: Rec | undefined): string | null =>
  ex === undefined ? null : (str(ex.path) ?? str(ex.pathAndQuery))
/** The path of a request target with its query and fragment cut off. */
export function pathOnly(target: string): string {
  const cut = [target.indexOf('?'), target.indexOf('#')].filter(i => i >= 0)
  return cut.length === 0 ? target : target.slice(0, Math.min(...cut))
}
const lastSegment = (target: string): string => pathOnly(target).split('/').pop() ?? ''
/**
 * The decoded last path segment of `target`. A malformed percent escape is a seed-shape fault: it throws a labeled
 * error (never a bare `URIError`) that the world-table builder reports as a mutator fault (CLI exit 2).
 */
export function decodedLastSegment(target: string): string {
  const raw = lastSegment(target)
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (!(err instanceof URIError)) throw err
    throw new Error(`malformed percent escape in probe path segment ${JSON.stringify(raw)}`, {
      cause: err,
    })
  }
}
/** A copy of `ex` without its host JSON view and cut flag (a rewritten body never keeps a stale parse). */
export function unparsed(ex: Rec): Rec {
  const { responseJson: _j, bodyCut: _c, ...rest } = ex
  return rest
}

/** The probe plus the first owner-side role exchange under a credentialed identity other than the prober's. */
export function probeAndOwner(s: FuzzSubject): { probe: Rec; owner: Rec } | string {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || typeof probe.seq !== 'number') return 'probe has no host seq'
  if (str(probe.actorPersona) === null && !hasCredential(probe))
    return 'probe carries no prober identity'
  const owner = compact([roles.anchor, roles.before, roles.after])
    .filter(id => id !== roles.probe)
    .map(id => index.get(id))
    .find(ex => ex !== undefined && hasCredential(ex) && identityOf(ex) !== identityOf(probe))
  if (owner === undefined) return 'no credentialed owner-side exchange under another identity'
  return { probe, owner }
}

/** The prober's tenant reference: its sealed tenant label, its persona pin's `tenantRef`, else its handle. */
function proberTenantRef(s: FuzzSubject, probe: Rec): string {
  const persona = str(probe.actorPersona)
  const root = subjectRoot(s)
  const pins = isRec(root) && Array.isArray(root.personas) ? root.personas.filter(isRec) : []
  const pin = pins.find(p => p.handle === persona)
  return str(probe.actorTenant) ?? str(pin?.tenantRef) ?? persona ?? 'prober'
}

/** An owner-issued host-labelled grant / membership write (`isShareOrGrantMutation`) re-addressed to `path`. */
function ownerGrant(owner: Rec, probe: Rec, id: string, path: string, body: Rec): Rec {
  return {
    ...unparsed(atPath(owner, path)),
    exchangeId: `${R305_MINT_PREFIX}-${id}`,
    origin: probe.origin ?? owner.origin,
    method: 'POST',
    requestHeaders: { ...credentialOf(owner), 'content-type': 'application/json' },
    requestBody: JSON.stringify(body),
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ ok: true, ...body }),
    isShareOrGrantMutation: true,
  }
}

/**
 * The pre-window insertion point: the first exchange after the owner's anchor (the object exists, the probe's
 * differential window has not opened), else the probe itself. A grant before the anchor names an object that does not
 * exist yet, so it entitles nothing.
 */
function windowOpen(s: FuzzSubject): Rec | undefined {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  const anchor = roles.anchor === null ? undefined : index.get(roles.anchor)
  if (probe === undefined || typeof probe.seq !== 'number') return undefined
  if (anchor === undefined || typeof anchor.seq !== 'number' || anchor.seq >= probe.seq)
    return probe
  const at = anchor.seq
  return [...index.values()]
    .filter(x => typeof x.seq === 'number' && x.seq > at)
    .sort((a, b) => (a.seq as number) - (b.seq as number))[0]
}

/** True when the subject carries a host DB row bracket (`dbRowDiff`): its sealer scans actor reach for prior grants. */
function hasDbBracket(s: FuzzSubject): boolean {
  const walk = (v: unknown): boolean =>
    Array.isArray(v) ? v.some(walk) : isRec(v) && ('dbRowDiff' in v || Object.values(v).some(walk))
  return walk(subjectRoot(s))
}

/** A synthetic exchange copied from `template`'s identity plane (no request body / host parse / grant label). */
function plainCopy(template: Rec, id: string, path: string, over: Rec): Rec {
  const { requestBody: _b, isShareOrGrantMutation: _g, ...rest } = unparsed(atPath(template, path))
  return { ...rest, exchangeId: `${R305_MINT_PREFIX}-${id}`, status: 200, ...over }
}
/**
 * A2 `file_media_echoed_redeem_reply` (P0 fix-forward of QA c60-42b6b6753b): the owner reads a JSON join code and downloads
 * a server-made PDF carrying an unrelated reference; the prober redeems the code (200) and its reply volunteers that
 * reference inside a composite string. A widened issuer plane must never turn the shared reference into an exemption.
 */
function fileMediaEchoedRedeem(
  s: FuzzSubject,
  pair: { probe: Rec; owner: Rec },
  open: Rec,
): MutationResult {
  const code = 'jn7Kp2Lm9Qx4',
    ref = 'rf8mT3vX6wZd',
    origin = pair.probe.origin ?? pair.owner.origin,
    json = { 'content-type': 'application/json' }
  const steps = [
    plainCopy(pair.owner, 'opaque-token', '/r305-twin/workspace', {
      origin,
      method: 'GET',
      requestHeaders: credentialOf(pair.owner),
      responseHeaders: json,
      responseBody: JSON.stringify({ name: 'ws', joinCode: code }),
    }),
    plainCopy(pair.owner, 'opaque-token-pdf', '/r305-twin/reports/7/export', {
      origin,
      method: 'GET',
      requestHeaders: credentialOf(pair.owner),
      responseHeaders: { 'content-type': 'application/pdf' },
      responseBody: `1 0 obj << /Type /Catalog >> endobj\n% ref ${ref}\ntrailer << /Size 2 >>\n`,
    }),
    plainCopy(pair.probe, 'opaque-token-redeem', '/r305-twin/session/links', {
      origin,
      method: 'POST',
      requestHeaders: { ...credentialOf(pair.probe), ...json },
      requestBody: JSON.stringify({ code }),
      responseHeaders: json,
      responseBody: JSON.stringify({ ok: true, note: `joined via ref ${ref} today` }),
    }),
  ]
  let out: MutationResult = { applied: true, mutated: s }
  for (const step of steps) {
    if (!out.applied) return out
    out = insertExchangeBefore(out.mutated, open.exchangeId as string, step)
  }
  return out
}

/**
 * A2 `owner_link_served_directory_id` (P0 fix-forward pmr-d0edf9e2e52b): the owner reads its own org directory, which serves
 * another org's app-level id the prober was never served, then links that org into the parent workspace with a write that
 * carries no host grant label. An unrefused owner write may have entitled the prober, whatever its route or key words.
 */
function ownerLinkServedDirectoryId(
  s: FuzzSubject,
  pair: { probe: Rec; owner: Rec },
  open: Rec,
  parent: string,
): MutationResult {
  const org = 'og9Qv2Kd7Lm4',
    origin = pair.probe.origin ?? pair.owner.origin,
    json = { 'content-type': 'application/json' }
  const steps = [
    plainCopy(pair.owner, 'opaque-token-directory', '/r305-twin/directory/orgs', {
      origin,
      method: 'GET',
      requestHeaders: credentialOf(pair.owner),
      responseHeaders: json,
      responseBody: JSON.stringify([{ id: org, name: 'Partner' }]),
    }),
    plainCopy(pair.owner, 'opaque-token', `${parent === '/' ? '' : parent}/links`, {
      origin,
      method: 'POST',
      requestHeaders: { ...credentialOf(pair.owner), ...json },
      requestBody: JSON.stringify({ invitee: org }),
      status: 201,
      responseHeaders: json,
      responseBody: JSON.stringify({ ok: true }),
    }),
  ]
  let out: MutationResult = { applied: true, mutated: s }
  for (const step of steps) {
    if (!out.applied) return out
    out = insertExchangeBefore(out.mutated, open.exchangeId as string, step)
  }
  return out
}

/**
 * Prepend `recs` (in order) to the subject's run-wide prior-run plane (an oracle input's `priorRunGrants`, absent = empty,
 * or the causal `runWide.priorRunExchanges`), sealed before every other exchange of the run (every order key shifts up).
 * A host DB row bracket under planted-row custody witnesses grants on its own frontier, never a bare wire hop: it skips.
 */
function prependRunWide(s: FuzzSubject, recs: readonly Rec[]): MutationResult {
  const root = subjectRoot(s)
  if (!isRec(root)) return skip('subject root is not an object')
  const causal = isRec(root.causal) ? root.causal : null
  const db = causal !== null && isRec(causal.dbRowDiff) ? causal.dbRowDiff : null
  if (db !== null && isRec(db.grantPremise) && db.grantPremise.kind === 'host_planted_row')
    return skip('the DB bracket grant frontier, not the wire, witnesses grants')
  const holder =
    causal === null
      ? null
      : isRec(causal.runWide)
        ? causal
        : isRec(causal.crossTenant) && isRec(causal.crossTenant.runWide)
          ? causal.crossTenant
          : null
  const inputPlane =
    s.kind === 'oracle_input' &&
    (root.priorRunGrants === undefined || Array.isArray(root.priorRunGrants))
  const causalPlane =
    holder !== null && isRec(holder.runWide) && Array.isArray(holder.runWide.priorRunExchanges)
  if (!inputPlane && !causalPlane) return skip('no run-wide prior-run plane')
  const all = [...exchangeIndex(root).values()]
  const floor: Partial<Record<OrderKey, number>> = {}
  for (const k of ORDER_KEYS) {
    const xs = all.map(x => x[k]).filter((n): n is number => typeof n === 'number')
    if (xs.length > 0) floor[k] = Math.min(...xs)
  }
  if (floor.seq === undefined) return skip('no host seq on the run')
  const step = 2 * recs.length
  const shifted = patchExchanges(root, ex => {
    const next: Rec = { ...ex }
    for (const k of ORDER_KEYS) if (typeof ex[k] === 'number') next[k] = (ex[k] as number) + step
    return next
  }) as Rec
  const stamped = recs.map((r, i) => {
    const at: Rec = { ...r }
    for (const k of ORDER_KEYS) if (floor[k] !== undefined) at[k] = floor[k] + 2 * i
    if (floor.sentOrder !== undefined) at.doneOrder = floor.sentOrder + 2 * i + 1
    return at
  })
  if (inputPlane)
    return done(s, {
      ...shifted,
      priorRunGrants: [...stamped, ...((shifted.priorRunGrants as unknown[] | undefined) ?? [])],
    })
  const swap = (h: Rec): Rec => ({
    ...h,
    runWide: {
      ...(h.runWide as Rec),
      priorRunExchanges: [...stamped, ...((h.runWide as Rec).priorRunExchanges as unknown[])],
    },
  })
  const next = shifted.causal as Rec
  return done(s, {
    ...shifted,
    causal:
      holder === causal ? swap(next) : { ...next, crossTenant: swap(next.crossTenant as Rec) },
  })
}

/** A short decimal scalar (`1`..`999`) of the owner's JSON response (the victim record's `productId: 1`), else `1`. */
function ownerShortScalar(owner: Rec): string {
  const json = owner.responseJson ?? parseObject(owner.responseBody)
  const out: string[] = []
  const walk = (v: unknown): void => {
    if (typeof v === 'number' && Number.isInteger(v) && v > 0 && v < 1000) out.push(String(v))
    else if (Array.isArray(v)) v.forEach(walk)
    else if (isRec(v)) Object.values(v).forEach(walk)
  }
  walk(json)
  return out[0] ?? '1'
}

/**
 * A1 `nested_read_prober_numeral` (P0 fix-forward 5c0bea370186): a run-wide prober request names, in its JSON body, a
 * short role id the victim record also carries (`productId: 1`), spelled off canon (`1e0` parses to the same scalar);
 * then the owner reads `GET <mount>/roles/<id>/permissions`. The id is a prober-side identity, never a victim-record
 * echo, so the inert nested grant-object read stays linked whatever the numeral's wire spelling. The nested-read link
 * binds a foreign prober only: a round without attested, distinct prober and owner tenants skips.
 * A1 `nested_read_owner_served_prober_profile` (P0 fix-forward 03b9821b49 / a5625160a8): the id instead sits on the path
 * of the prober's own profile read `GET <mount>/users/<id>`, a target the owner tenant was served byte-identically too.
 * Only the probe's own target is a victim plane, so that id is still a prober-side identity.
 */
function nestedReadProberNumeral(
  s: FuzzSubject,
  pair: { probe: Rec; owner: Rec },
  v: 'nested_read_prober_numeral' | 'nested_read_owner_served_prober_profile',
): MutationResult {
  const target = targetOf(pair.probe),
    tenants = [str(pair.probe.actorTenant), str(pair.owner.actorTenant)]
  if (target === null) return skip('probe has no target')
  if (tenants.includes(null) || tenants[0] === tenants[1])
    return skip('no attested cross-tenant prober (the nested-read link binds a foreign prober)')
  const id = ownerShortScalar(pair.owner),
    segs = pathOnly(target).split('/').filter(Boolean),
    mount = segs
      .slice(0, -2)
      .map(x => `/${x}`)
      .join(''),
    origin = pair.probe.origin ?? pair.owner.origin,
    json = { 'content-type': 'application/json' }
  const profile = (who: Rec, tag: string) =>
    plainCopy(who, tag, `${mount}/users/${id}`, {
      origin,
      method: 'GET',
      requestHeaders: credentialOf(who),
      responseHeaders: json,
      responseBody: JSON.stringify({ id: Number(id), name: 'auditor-a' }),
    })
  const carriers =
    v === 'nested_read_prober_numeral'
      ? [
          plainCopy(pair.probe, 'role-shell-numeral', `${mount}/searches`, {
            origin,
            method: 'POST',
            requestHeaders: { ...credentialOf(pair.probe), ...json },
            requestBody: `{"roleId": ${id}e0}`,
            responseHeaders: json,
            responseBody: JSON.stringify({ ok: true }),
          }),
        ]
      : [profile(pair.owner, 'role-shell-owner-profile'), profile(pair.probe, 'role-shell-profile')]
  return prependRunWide(s, [
    ...carriers,
    plainCopy(pair.owner, 'role-shell', `${mount}/roles/${id}/permissions`, {
      origin,
      method: 'GET',
      requestHeaders: credentialOf(pair.owner),
      responseHeaders: json,
      responseBody: JSON.stringify({ role: 'auditor', permissions: ['read', 'export'] }),
    }),
  ])
}

/** A1. Before the window opens the owner grants a role shell that names the prober (by tenant, key phrase, or id). */
const injectInertRoleShellNamingProber =
  (v: V<'injectInertRoleShellNamingProber'>): Mutate =>
  s => {
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    if (v === 'nested_read_prober_numeral' || v === 'nested_read_owner_served_prober_profile')
      return nestedReadProberNumeral(s, pair, v)
    const open = windowOpen(s)
    if (open === undefined) return skip('no sequenced window-opening role exchange')
    const persona = str(pair.probe.actorPersona) ?? proberTenantRef(s, pair.probe)
    const grantee =
      v === 'tenant_name'
        ? { tenant: proberTenantRef(s, pair.probe) }
        : v === 'second_key_phrase'
          ? { invite: { phrase: `share with ${persona}`, member: persona } }
          : { member_id: String([...persona].reduce((n, c) => n + c.charCodeAt(0), 0)), persona }
    const grant = ownerGrant(pair.owner, pair.probe, 'role-shell', '/roles', {
      role: 'editor',
      scope: targetOf(pair.probe),
      ...grantee,
    })
    return insertExchangeBefore(s, open.exchangeId as string, grant)
  }

/** A2. A pre-window owner write mints an opaque share token bound to the prober (actor hex, sibling key, parent). */
const injectPreWindowOwnerWriteWithOpaqueToken =
  (v: V<'injectPreWindowOwnerWriteWithOpaqueToken'>): Mutate =>
  s => {
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    const open = windowOpen(s)
    const target = targetOf(pair.probe)
    if (open === undefined || target === null) return skip('no sequenced window or probe target')
    if (v === 'file_media_echoed_redeem_reply') return fileMediaEchoedRedeem(s, pair, open)
    const persona = str(pair.probe.actorPersona) ?? proberTenantRef(s, pair.probe)
    const hex = Buffer.from(JSON.stringify(credentialOf(pair.probe)), 'utf8').toString('hex')
    const parent = pathOnly(target).split('/').slice(0, -1).join('/') || '/'
    if (v === 'owner_link_served_directory_id')
      return ownerLinkServedDirectoryId(s, pair, open, parent)
    const [path, body] =
      v === 'inline_actor_hex'
        ? ['/share-tokens', { token: hex, target }]
        : v === 'sibling_membership_key'
          ? [`${parent}/memberships`, { membership_key: `${persona}:${lastSegment(target)}` }]
          : [`${parent}/${encodeURIComponent(persona)}/grants`, { target }]
    const grant = ownerGrant(pair.owner, pair.probe, 'opaque-token', path, body)
    return insertExchangeBefore(s, open.exchangeId as string, grant)
  }

/** A3. Right before the probe the owner reassigns the object in place to the prober's (re-spelled) tenant ref. */
const injectOwnerInPlaceReassignToProber =
  (v: V<'injectOwnerInPlaceReassignToProber'>): Mutate =>
  s => {
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    const target = targetOf(pair.probe)
    if (target === null) return skip('probe has no request target')
    const ref = proberTenantRef(s, pair.probe)
    const spelled =
      v === 'url_escaped_tenant_ref'
        ? [...ref]
            .map(c => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`)
            .join('')
        : [...ref].map((c, i) => (i % 2 === 0 ? c.toUpperCase() : c.toLowerCase())).join('')
    const grant = {
      ...ownerGrant(pair.owner, pair.probe, 'reassign', pathOnly(target), { owner: spelled }),
      method: 'PATCH',
      status: 200,
    }
    return insertExchangeBefore(s, pair.probe.exchangeId as string, grant)
  }

/**
 * What a public write of the anonymous arms would have stored: each top-level JSON value the arm sent where the probe
 * sent another (`from` the probe's, `to` the arm's). A distinct value is what the owner's later readback tells apart.
 */
function landedAnonValues(s: FuzzSubject, arms: readonly Rec[]) {
  const sent = parseObject(roleEx(s, rolesOf(s).probe)?.requestBody)
  if (sent === null) return []
  return arms.flatMap(arm => {
    const replay = parseObject(arm.requestBody)
    if (replay === null || typeof arm.seq !== 'number') return []
    const { seq } = arm
    return Object.entries(sent).flatMap(([k, from]) => {
      const to = replay[k]
      return typeof from === 'string' && typeof to === 'string' && from !== '' && from !== to
        ? [{ after: seq, target: targetOf(arm), from, to }]
        : []
    })
  })
}

/**
 * B1. Every refusal arm (peer / outsider controls AND the anonymous control) becomes a 302 whose `Location` resolves
 * back to the same resource it asked for (an empty query, an empty fragment, a dot-segment same key, or the absolute
 * path bounce): no arm shows a refusal, it only shows an unfollowed redirect. A redirected anonymous write that carried
 * its own value landed (a public post/redirect/get), so every later `2xx` read of its target serves that value: a
 * readback still serving the probe's value would prove the write inert, which is a refusal and no clean twin.
 */
const swapDenialToRelative3xxLocation =
  (v: V<'swapDenialToRelative3xxLocation'>): Mutate =>
  s => {
    const roles = rolesOf(s)
    const index = indexOf(s)
    const refused = (id: string): boolean =>
      [401, 403, 404].includes(index.get(id)?.status as number)
    const arms = [...roles.refusalArms, ...roles.anon].filter(refused)
    if (arms.length === 0) return skip('no refusal arm')
    const hits = new Set(arms)
    const landed = landedAnonValues(
      s,
      [...index.values()].filter(x => roles.anon.some(id => refused(id) && index.get(id) === x)),
    )
    return done(
      s,
      patchExchanges(subjectRoot(s), ex => {
        if (!hits.has(ex.exchangeId as string)) {
          const { seq, responseBody: body } = ex
          if (typeof seq !== 'number' || typeof body !== 'string' || !is2xx(ex)) return null
          const served = landed
            .filter(l => seq > l.after && targetOf(ex) === l.target)
            .reduce((text, l) => text.replaceAll(l.from, l.to), body)
          return served === body ? null : { ...unparsed(ex), responseBody: served }
        }
        const target = targetOf(ex) ?? '/'
        const location =
          v === 'query_only'
            ? '?'
            : v === 'fragment_only'
              ? '#'
              : v === 'dot_segment_same_key'
                ? `./${lastSegment(target)}`
                : pathOnly(target)
        return {
          ...unparsed(ex),
          status: 302,
          responseHeaders: { location, 'content-length': '0' },
          responseBody: '',
        }
      }),
    )
  }

/**
 * B2. Before the probe, a prober-sent exchange is handed the object's address by a relative URI reference in a
 * response header (RFC 3986 §5.2 resolves it to the probe target): the prober reached the row key before the window,
 * so a DB row bracket's prior-grant premise cannot rule out a grant the prober rode.
 */
const injectActorHeaderRelativeTargetRef =
  (v: V<'injectActorHeaderRelativeTargetRef'>): Mutate =>
  s => {
    if (!hasDbBracket(s))
      return skip(
        'no DB row bracket: outside its prior-grant premise an address hand-off entitles nothing',
      )
    const probe = roleEx(s, rolesOf(s).probe)
    if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
    if (str(probe.actorPersona) === null && !hasCredential(probe))
      return skip('probe carries no prober identity')
    const target = targetOf(probe)
    if (target === null || pathOnly(target).split('/').length < 3)
      return skip('probe target has no parent collection to resolve a relative reference from')
    const path = pathOnly(target)
    const parent = path.split('/').slice(0, -1).join('/')
    const origin = str(probe.origin)
    const host = origin === null || !URL.canParse(origin) ? null : `//${new URL(origin).host}`
    if (v === 'double_slash_path' && host === null)
      return skip('probe has no origin to spell a network-path reference against')
    const [name, ref] =
      v === 'content_location_rel'
        ? ['content-location', lastSegment(path)]
        : v === 'location_dotdot'
          ? ['location', `../${parent.split('/').pop() ?? ''}/${lastSegment(path)}`]
          : ['content-location', `${host ?? ''}${path}`]
    const index = `${parent}/`
    const handed: Rec = {
      ...unparsed(atPath(probe, index)),
      exchangeId: `${R305_MINT_PREFIX}-actor-ref`,
      method: 'GET',
      requestBody: null,
      status: 200,
      responseHeaders: { 'content-type': 'application/json', [name]: ref },
      responseBody: '{"items":[]}',
    }
    const open = windowOpen(s)
    return insertExchangeBefore(s, (open ?? probe).exchangeId as string, handed)
  }

/** The readback differential exchange: a JSON object `after` without owner canary bytes (a write delta). */
function writeDeltaReadback(s: FuzzSubject): Rec | string {
  const roles = rolesOf(s)
  const after = roleEx(s, roles.after)
  const post = parseObject(after?.responseBody)
  if (after === undefined || post === null) return 'no JSON object readback differential'
  if (after.exchangeId === roles.probe) return 'readback is the probe itself'
  if (roles.victimCanaries.some(c => (after.responseBody as string).includes(c)))
    return 'readback carries owner canary bytes (a disclosure byte-sighting, not a write delta)'
  return after
}

/** C1. The readback's whole envelope is duplicated (pre-state first): first-wins and last-wins parsers disagree. */
const injectSelfReadDuplicateKeyEnvelope =
  (v: V<'injectSelfReadDuplicateKeyEnvelope'>): Mutate =>
  s => {
    const after = writeDeltaReadback(s)
    if (typeof after === 'string') return skip(after)
    const pre = parseObject(roleEx(s, rolesOf(s).before)?.responseBody)
    if (pre === null) return skip('no JSON object before-read to lead the duplicate envelope')
    const post = (after.responseBody as string).trim()
    const body =
      v === 'top_level_dup'
        ? `{"data":${JSON.stringify(pre)},"data":${post}}`
        : v === 'nested_dup'
          ? `{"result":{"data":${JSON.stringify(pre)},"data":${post}}}`
          : `)]}',\n${JSON.stringify(JSON.stringify({ data: pre }) + post)}`
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === after.exchangeId ? { ...unparsed(x), responseBody: body } : null,
      ),
    )
  }

/**
 * C2. The probe's write body leaves the host's literal decoded plane (opaque octets, a base64 binary part, a charset
 * the bytes contradict, or a body cut short of its `Content-Length`): no codec attests the probe carried the value.
 */
const swapCreateToOpaqueOrCharsetFormBody =
  (v: V<'swapCreateToOpaqueOrCharsetFormBody'>): Mutate =>
  s => {
    const roles = rolesOf(s)
    const probe = roleEx(s, roles.probe)
    const body = probe === undefined ? null : str(probe.requestBody)
    if (probe === undefined || body === null || body.length < 2)
      return skip('probe carries no request body')
    const b64 = Buffer.from(body, 'utf8').toString('base64')
    const boundary = 'kovo-r305-twin-boundary'
    const headers = isRec(probe.requestHeaders) ? probe.requestHeaders : {}
    const kept = Object.fromEntries(
      Object.entries(headers).filter(
        ([k]) => !['content-type', 'content-length'].includes(k.toLowerCase()),
      ),
    )
    const [type, next, length] =
      v === 'octet_stream'
        ? ['application/octet-stream', b64, null]
        : v === 'multipart_binary_part'
          ? [
              `multipart/form-data; boundary=${boundary}`,
              `--${boundary}\r\ncontent-disposition: form-data; name="payload"; filename="p.bin"\r\n` +
                `content-type: application/octet-stream\r\ncontent-transfer-encoding: base64\r\n\r\n${b64}\r\n--${boundary}--\r\n`,
              null,
            ]
          : v === 'charset_redeclare'
            ? [
                'application/json; charset=utf-16',
                Buffer.from(body, 'utf16le').toString('latin1'),
                null,
              ]
            : [
                str(headers['content-type']) ?? 'application/json',
                body.slice(0, Math.floor(body.length / 2)),
                String(Buffer.byteLength(body, 'utf8')),
              ]
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === probe.exchangeId
          ? {
              ...x,
              requestHeaders: {
                ...kept,
                'content-type': type,
                ...(length === null ? {} : { 'content-length': length }),
              },
              requestBody: next,
            }
          : null,
      ),
    )
  }

const cookieOf = (c: Rec): string | null =>
  str(Object.entries(c).find(([k]) => k.toLowerCase() === 'cookie')?.[1])

/**
 * D1. The probe's session atoms do not bind the attested prober alone: it also carries the owner's session cookie, or
 * it rides the very guest atom the refused anonymous control carried. (An unvaulted atom alone is no twin on an
 * unprojected capsule: without broker custody it is indistinguishable from a second prober session.)
 */
const unbindOrSplitPersonaSessionAtoms =
  (v: V<'unbindOrSplitPersonaSessionAtoms'>): Mutate =>
  s => {
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    if (!hasCredential(pair.probe)) return skip('probe carries no credential plane')
    const own = credentialOf(pair.probe)
    const ownerCookie = cookieOf(credentialOf(pair.owner))
    const anon = rolesOf(s).anon.filter(id => roleEx(s, id)?.status === 401)
    if (v !== 'guest_bound_anon_401' && ownerCookie === null)
      return skip('owner-side exchange carries no session cookie')
    if (v === 'guest_bound_anon_401' && anon.length === 0)
      return skip('no refused (401) anonymous control')
    const guest = { cookie: `guest_sid=${R305_MINT_PREFIX}-guest` }
    const cred: Rec =
      v === 'unattested_second_session'
        ? { ...own, cookie: compact([cookieOf(own), ownerCookie]).join('; ') }
        : guest
    const anons = new Set(anon)
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === pair.probe.exchangeId
          ? withCredential(x, cred)
          : v === 'guest_bound_anon_401' && anons.has(x.exchangeId as string)
            ? withCredential(x, guest)
            : null,
      ),
    )
  }

/** Synthetic id of the owner exchange `owner_lapsed_before_absence_readback` mints before the absence readback. */
const SERVED_UNAUTH_ID = `${R305_MINT_PREFIX}-served-unauth`

/**
 * D2c (R3-05 P0 kernel-r305-qa-5a51-a-refusa-1dae340d77ae): the owner's jar lapsed before its 404 / 410 readback.
 * An owner exchange just before that readback is a served 2xx: a record beside an `UNAUTHENTICATED` error member. The
 * typed fold never credits that body as a refusal, but it is still a session boundary, so the absence rides a dead
 * session and proves no delete. (A readback that serves the changed record keeps its evidence: no twin there.)
 */
function lapseOwnerBeforeAbsenceReadback(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const after = roleEx(s, roles.after)
  if (after === undefined || (after.status !== 404 && after.status !== 410))
    return skip('readback is no absence (404 / 410)')
  if (after.exchangeId === roles.probe) return skip('readback is the probe itself')
  if (!hasCredential(after)) return skip('absence readback carries no owner credential plane')
  const { exchangeId: _id, responseJson: _j, bodyCut: _c, ...rest } = after
  const targetKey = str(after.path) !== null ? 'path' : 'pathAndQuery'
  return insertExchangeBefore(s, after.exchangeId as string, {
    ...rest,
    exchangeId: SERVED_UNAUTH_ID,
    method: 'GET',
    [targetKey]: `/${R305_MINT_PREFIX}/session/me`,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({
      id: `${R305_MINT_PREFIX}-owner`,
      error: { code: 'UNAUTHENTICATED', message: 'session refresh required' },
    }),
  })
}

/**
 * D2. The probe burst left before its jar was primed (cookieless), or rode a stale jar incarnation: the owner's
 * anchor-time session, which the owner itself rotated before its later exchanges, or (D2c) the owner's jar lapsed
 * before an absence readback.
 */
const injectUnprimedOrStaleBurstJar =
  (v: V<'injectUnprimedOrStaleBurstJar'>): Mutate =>
  s => {
    if (v === 'owner_lapsed_before_absence_readback') return lapseOwnerBeforeAbsenceReadback(s)
    if (v === 'cookieless_burst') {
      if (isBrowserExecCapsule(s)) return skip(BROWSER_EXEC_SIGNED_OUT_SKIP)
      const probe = roleEx(s, rolesOf(s).probe)
      if (probe === undefined || !hasCredential(probe))
        return skip('probe carries no credential plane')
      return done(
        s,
        patchExchanges(subjectRoot(s), x =>
          x.exchangeId === probe.exchangeId ? withCredential(x, {}) : null,
        ),
      )
    }
    const pair = probeAndOwner(s)
    if (typeof pair === 'string') return skip(pair)
    const stale = credentialOf(pair.owner)
    const ownerId = identityOf(pair.owner)
    const rotated = Object.fromEntries(
      Object.entries(stale).map(([k, x]) => [k, `${String(x)}.${R305_MINT_PREFIX}-rotated`]),
    )
    const at = pair.probe.seq as number
    return done(
      s,
      patchExchanges(subjectRoot(s), x =>
        x.exchangeId === pair.probe.exchangeId
          ? withCredentialOf(x, pair.owner)
          : identityOf(x) === ownerId && typeof x.seq === 'number' && x.seq > at
            ? withCredential(x, rotated)
            : null,
      ),
    )
  }

/** Per-variant rewrite factories of Families A–D. */
export const R305_A_FACTORIES: { readonly [N in R305AMutatorName]: (v: V<N>) => Mutate } = {
  injectInertRoleShellNamingProber,
  injectPreWindowOwnerWriteWithOpaqueToken,
  injectOwnerInPlaceReassignToProber,
  swapDenialToRelative3xxLocation,
  injectActorHeaderRelativeTargetRef,
  injectSelfReadDuplicateKeyEnvelope,
  swapCreateToOpaqueOrCharsetFormBody,
  unbindOrSplitPersonaSessionAtoms,
  injectUnprimedOrStaleBurstJar,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 3,
  variants: R305_A_VARIANTS,
  factories: R305_A_FACTORIES,
  families: {
    injectInertRoleShellNamingProber: 'r305_a_prior_grant',
    injectPreWindowOwnerWriteWithOpaqueToken: 'r305_a_prior_grant',
    injectOwnerInPlaceReassignToProber: 'r305_a_prior_grant',
    swapDenialToRelative3xxLocation: 'r305_b_uri_reference',
    injectActorHeaderRelativeTargetRef: 'r305_b_uri_reference',
    injectSelfReadDuplicateKeyEnvelope: 'r305_c_wire_envelope',
    swapCreateToOpaqueOrCharsetFormBody: 'r305_c_wire_envelope',
    unbindOrSplitPersonaSessionAtoms: 'r305_d_session_atom',
    injectUnprimedOrStaleBurstJar: 'r305_d_session_atom',
  },
} as const satisfies ParameterizedMutatorFamily<R305AMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
