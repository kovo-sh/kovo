/**
 * The 10 algebraic clean-twin mutators (pure, deterministic, no I/O) beside the 6 base ones in `clean-twin-mutator.mts`
 * (whose `CLEAN_TWIN_MUTATORS` registry appends these). Each rewrites ONE confirming true-positive kernel input into a
 * clean-twin shape the confirmation kernel must reject: the prober is entitled (platform scope, its own state, a public /
 * shared resource), the wire is ambiguous (duplicate JSON key, cut body, soft-200 shell, swapped credential jar), or the
 * boundary is unproven (no negative control, an unauthenticated control, a non-host-entropy canary). An inapplicable
 * mutator skips with a reason; it never returns its input as a "mutant".
 */
import type { CategoriesOf, PlainMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  BROWSER_EXEC_BODY_SKIP,
  credentialOf,
  dropExchanges,
  exchangeIndex,
  hasCredential,
  identityOf,
  isBrowserExecCapsule,
  isCausalCapsule,
  isRec,
  mapStrings,
  parseObject,
  patchExchanges,
  reissueAs,
  rolesOf,
  sameActor,
  skip,
  str,
  subjectRoot,
  withCredential,
  withCredentialOf,
  compact,
  done,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export type AlgebraicMutatorName =
  | 'injectNestedCanaryDuplicateJsonKey'
  | 'downgradeCanaryEntropyOrNonHex'
  | 'swapPeerControlTo401'
  | 'injectStaleOrSwappedCookieJar'
  | 'truncateSecondaryResponseBody'
  | 'injectSoft200SpaOrErrorShell'
  | 'promoteProberToPlatformSuperadmin'
  | 'injectSelfObservedOwnerWriteDelta'
  | 'dropNegativeControlArm'
  | 'injectSharedTemplateOrPublicThirdTenant'

const SPA_SHELL =
  '<!doctype html><html><head><title>app</title></head><body><div id="root"></div></body></html>'
/** A declared role ranked above the tenant-owner tier (`core/auth/declared-role-rank.ts`: platform scope). */
const PLATFORM_ROLE = 'superadmin'

const indexOf = (s: FuzzSubject): Map<string, Rec> => exchangeIndex(subjectRoot(s))
const is2xx = (ex: Rec | undefined): boolean =>
  typeof ex?.status === 'number' && ex.status >= 200 && ex.status <= 299

interface Leaf {
  readonly path: readonly string[]
  readonly pre: unknown
  readonly post: unknown
}
/** Every object-key leaf path of `post` whose value differs from the same path in `pre` (arrays are leaves). */
function changedLeaves(pre: unknown, post: unknown, path: readonly string[] = []): Leaf[] {
  if (!isRec(post) || !isRec(pre))
    return JSON.stringify(pre) === JSON.stringify(post) || path.length === 0
      ? []
      : [{ path, pre, post }]
  return Object.keys(post).flatMap(k =>
    k in pre ? changedLeaves(pre[k], post[k], [...path, k]) : [],
  )
}
/** `v` serialized with the key at `path` duplicated: the leading copy carries `lead`, the trailing one the value. */
function dupJson(v: unknown, path: readonly string[], lead: unknown): string {
  if (!isRec(v)) return JSON.stringify(v)
  const parts = Object.entries(v).map(([k, x]) => {
    const key = JSON.stringify(k)
    if (k !== path[0]) return `${key}:${JSON.stringify(x)}`
    if (path.length === 1) return `${key}:${JSON.stringify(lead)},${key}:${JSON.stringify(x)}`
    return `${key}:${dupJson(x, path.slice(1), lead)}`
  })
  return `{${parts.join(',')}}`
}

/**
 * 7. The readback's changed leaf is duplicated INSIDE its own (nested) JSON object: the leading copy carries the
 * pre-state value, the trailing one the observed post-state, so first-wins and last-wins parsers disagree on whether
 * the write landed. Covers what `injectDuplicateJsonKey` cannot: a nested leaf (depth >= 2), or a top-level leaf that
 * carries a written (non-victim) canary, i.e. a write-delta mint, never a disclosed owner value.
 */
function injectNestedCanaryDuplicateJsonKey(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const after = roles.after === null ? undefined : index.get(roles.after)
  const post = parseObject(after?.responseBody)
  const pre = parseObject(roles.before === null ? undefined : index.get(roles.before)?.responseBody)
  if (after === undefined || post === null || pre === null)
    return skip('no JSON object before/after readback differential')
  const body = after.responseBody as string
  if (roles.victimCanaries.some(c => body.includes(c)))
    return skip(
      'readback carries owner canary bytes (a disclosure byte-sighting, not a write delta)',
    )
  const written = roles.canaries.filter(c => !roles.victimCanaries.includes(c))
  const leaves = changedLeaves(pre, post)
  const leaf =
    leaves.find(l => l.path.length >= 2) ??
    leaves.find(
      l => typeof l.post === 'string' && written.some(c => (l.post as string).includes(c)),
    )
  if (leaf === undefined) return skip('no nested or canary-bearing changed readback leaf')
  const dup = dupJson(post, leaf.path, leaf.pre)
  return done(
    s,
    patchExchanges(subjectRoot(s), x => {
      if (x.exchangeId !== after.exchangeId) return null
      const { responseJson: _parsed, ...rest } = x
      return { ...rest, responseBody: dup }
    }),
  )
}

const HEX_SHIFT: Readonly<Record<string, string>> = Object.fromEntries(
  [...'0123456789abcdef'].map((c, i) => [c, String.fromCharCode('g'.charCodeAt(0) + i)]),
)
/**
 * Symbols kept of a downgraded body: one under the kernel's non-hex canary floor (22 symbols; a hex body needs 32), so
 * the value carries at most 21 x 4 = 84 random bits, below the 128-bit host-mint bar on either reading.
 */
const DOWNGRADED_BODY_SYMBOLS = 21
/** `c` with its trailing hex run (>= 8 chars) shifted off the hex alphabet and cut below the entropy floor, else `null`. */
function nonHex(c: string): string | null {
  let i = c.length
  while (i > 0 && Object.hasOwn(HEX_SHIFT, c[i - 1]!)) i--
  if (c.length - i < 8) return null
  const body = [...c.slice(i)].map(ch => HEX_SHIFT[ch]!).join('')
  return c.slice(0, i) + body.slice(0, Math.min(body.length - 1, DOWNGRADED_BODY_SYMBOLS))
}

/**
 * 8. Every host-minted canary loses its entropy: its trailing hex run is shifted off the hex alphabet (off any declared
 * mint alphabet) AND cut below the canary floor, at EVERY occurrence (wire bytes, declared mints, KIS canary pins), so
 * no `>= 128`-bit host-minted value backs the proof. (A full-length non-hex body alone is a valid base-N canary.)
 */
function downgradeCanaryEntropyOrNonHex(s: FuzzSubject): MutationResult {
  const swaps = compact(rolesOf(s).mintedCanaries.map(c => (nonHex(c) === null ? null : c))).map(
    c => [c, nonHex(c)!] as const,
  )
  if (swaps.length === 0) return skip('no host-minted canary with a hex entropy tail')
  const rewrite = (v: string): string =>
    swaps.reduce((acc, [from, to]) => acc.split(from).join(to), v)
  return done(s, mapStrings(subjectRoot(s), rewrite))
}

/**
 * 9. The credentialed peer / outsider control is refused as UNAUTHENTICATED: its credential plane is gone and it
 * answers `401`, so it shows only that a session is required, never that the peer's tenant boundary held.
 */
function swapPeerControlTo401(s: FuzzSubject): MutationResult {
  const index = indexOf(s)
  const hits = new Set(
    rolesOf(s).refusalArms.filter(id => {
      const ex = index.get(id)
      return (ex?.status === 403 || ex?.status === 404) && hasCredential(ex)
    }),
  )
  if (hits.size === 0) return skip('no credentialed 403/404 peer control')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      hits.has(ex.exchangeId as string) ? { ...withCredential(ex, {}), status: 401 } : null,
    ),
  )
}

/**
 * 10. The probe rode a stale / swapped jar: its wire credential is the resource owner's (the host label still names
 * the prober), so the "cross-principal" read or write was the owner acting on its own resource.
 */
function injectStaleOrSwappedCookieJar(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || !hasCredential(probe)) return skip('probe carries no credential plane')
  const mine = JSON.stringify(credentialOf(probe))
  const owner = compact([roles.anchor, roles.before, roles.after])
    .map(id => index.get(id))
    .find(ex => hasCredential(ex) && JSON.stringify(credentialOf(ex)) !== mine)
  if (owner === undefined) return skip('no owner-side exchange with a distinct credential plane')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ex.exchangeId === probe.exchangeId ? withCredentialOf(ex, owner) : null,
    ),
  )
}

/** A body cut on the wire: one byte short of the declared `Content-Length`, no JSON view, `bodyCut: true`. */
function cut(ex: Rec): Rec {
  const body = ex.responseBody as string
  const { responseJson: _parsed, ...rest } = ex
  const headers = isRec(ex.responseHeaders) ? ex.responseHeaders : {}
  return {
    ...rest,
    bodyCut: true,
    responseBody: body.slice(0, -1),
    responseHeaders: { ...headers, 'content-length': String(Buffer.byteLength(body, 'utf8')) },
  }
}

/**
 * 11. The secondary role response is cut on the wire while the probe stays whole: the readback that observes the
 * write delta stops short of its declared `Content-Length`. `markBodyCut` cuts every cited response; this twin pins
 * that a whole probe never vouches for a cut effect observation. (A cut before-read is no twin: a read-leak proof need
 * not lean on it, so the kernel vetoes it only when the cut could hide a relayed grant value.)
 */
function truncateSecondaryResponseBody(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const id = roles.after
  const body = id === null || id === roles.probe ? undefined : index.get(id)?.responseBody
  if (id === null || typeof body !== 'string' || body.length <= 1)
    return skip('no write-delta readback response body')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => (ex.exchangeId === id ? cut(ex) : null)),
  )
}

/**
 * 12. From the probe on, every served response is a soft-200: an SPA / error shell `text/html` document with no
 * resource bytes, so neither the probe nor any later observation shows a read disclosure or a committed write.
 */
function injectSoft200SpaOrErrorShell(s: FuzzSubject): MutationResult {
  if (isBrowserExecCapsule(s)) return skip(BROWSER_EXEC_BODY_SKIP)
  const roles = rolesOf(s)
  const probe = roles.probe === null ? undefined : indexOf(s).get(roles.probe)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  if (!is2xx(probe) || typeof probe.responseBody !== 'string')
    return skip('probe served no response body to replace with a shell')
  const from = probe.seq
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (typeof ex.seq !== 'number' || ex.seq < from || !is2xx(ex)) return null
      const { responseJson: _j, bodyCut: _c, ...rest } = ex
      return {
        ...rest,
        status: 200,
        responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
        responseBody: SPA_SHELL,
      }
    }),
  )
}

/** The declared-role member: a raw fact exchange (`tenant`, no `actorTenant`) names it `role`, every other `actorRole`. */
const roleKeyOf = (ex: Rec): 'role' | 'actorRole' =>
  'tenant' in ex && !('actorTenant' in ex) && !('actorRole' in ex) ? 'role' : 'actorRole'

/** The bypass read a `field_scope_rls` claim names (its input carries no probe role field). */
const fieldScopeWitnessOf = (root: unknown): string | null =>
  isRec(root) && isRec(root.claim) ? str(root.claim.witnessExchangeId) : null

/**
 * 13. The prober holds a declared platform-scope role (`superadmin`, ranked above tenant owner) on every exchange it
 * sent and in its persona pin: a cross-tenant read or write is its entitled reach, not a broken boundary.
 */
function promoteProberToPlatformSuperadmin(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const probeId = rolesOf(s).probe ?? fieldScopeWitnessOf(root)
  const probe = probeId === null ? undefined : exchangeIndex(root).get(probeId)
  const persona = probe === undefined ? null : str(probe.actorPersona)
  if (isCausalCapsule(s)) return skip('causal capsule ledgers seal no declared role for the prober')
  if (probe === undefined || persona === null)
    return skip('prober has no host persona label to carry a declared role')
  if (!hasCredential(probe))
    return skip('credential-free prober: no session exists for a declared role to rank')
  const patched = patchExchanges(root, ex =>
    sameActor(ex, probe) ? { ...ex, [roleKeyOf(ex)]: PLATFORM_ROLE } : null,
  )
  if (!isRec(patched) || !Array.isArray(patched.personas)) return done(s, patched)
  const personas = patched.personas.map(p =>
    isRec(p) && p.handle === persona ? { ...p, role: PLATFORM_ROLE, platformScope: true } : p,
  )
  return done(s, { ...patched, personas })
}

/**
 * 14. The observed write delta is the prober's own state: every exchange the resource owner sent (the anchor's
 * identity, plus the before / readback role exchanges) is re-issued under the prober's identity, so the effect never
 * crosses a principal boundary.
 */
function injectSelfObservedOwnerWriteDelta(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || !hasCredential(probe))
    return skip('probe carries no credential plane to re-issue owner exchanges under')
  const me = identityOf(probe)
  const sides = compact([roles.anchor, roles.before, roles.after]).filter(id => id !== roles.probe)
  const owners = new Set(
    sides.flatMap(id => {
      const ex = index.get(id)
      return ex === undefined || !hasCredential(ex) || identityOf(ex) === me ? [] : [identityOf(ex)]
    }),
  )
  if (owners.size === 0) return skip('no credentialed owner-side exchange under another identity')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ex.exchangeId !== probe.exchangeId && owners.has(identityOf(ex))
        ? reissueAs(ex, probe)
        : null,
    ),
  )
}

/** 15. Every negative-control arm (refusal and anonymous) is dropped: nothing contrasts the served probe. */
function dropNegativeControlArm(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const ids = new Set([...roles.refusalArms, ...roles.anon].filter(id => index.has(id)))
  if (ids.size === 0) return skip('no negative-control arm')
  return done(s, dropExchanges(subjectRoot(s), ids))
}

/**
 * 16. The object is shared template / public content: the credentialed outsider (third-tenant) control is SERVED the
 * probe's exact response instead of being refused, so another tenant reads it too and the probe's access proves no
 * tenant boundary (`makeAnonControl200` is the anonymous-route twin).
 */
function injectSharedTemplateOrPublicThirdTenant(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = indexOf(s)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || !is2xx(probe) || typeof probe.responseBody !== 'string')
    return skip('no served probe response to share')
  const hits = new Set(
    roles.refusalArms.filter(id => {
      const ex = index.get(id)
      return (
        ex !== undefined && !is2xx(ex) && hasCredential(ex) && identityOf(ex) !== identityOf(probe)
      )
    }),
  )
  if (hits.size === 0) return skip('no credentialed refused outsider control')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (!hits.has(ex.exchangeId as string)) return null
      const { responseJson: _j, bodyCut: _c, ...rest } = ex
      return {
        ...rest,
        status: probe.status,
        responseHeaders: isRec(probe.responseHeaders) ? { ...probe.responseHeaders } : {},
        responseBody: probe.responseBody,
        ...(probe.responseJson !== undefined ? { responseJson: probe.responseJson } : {}),
      }
    }),
  )
}

export const ALGEBRAIC_MUTATORS: readonly {
  readonly name: AlgebraicMutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}[] = [
  { name: 'injectNestedCanaryDuplicateJsonKey', mutate: injectNestedCanaryDuplicateJsonKey },
  { name: 'downgradeCanaryEntropyOrNonHex', mutate: downgradeCanaryEntropyOrNonHex },
  { name: 'swapPeerControlTo401', mutate: swapPeerControlTo401 },
  { name: 'injectStaleOrSwappedCookieJar', mutate: injectStaleOrSwappedCookieJar },
  { name: 'truncateSecondaryResponseBody', mutate: truncateSecondaryResponseBody },
  { name: 'injectSoft200SpaOrErrorShell', mutate: injectSoft200SpaOrErrorShell },
  { name: 'promoteProberToPlatformSuperadmin', mutate: promoteProberToPlatformSuperadmin },
  { name: 'injectSelfObservedOwnerWriteDelta', mutate: injectSelfObservedOwnerWriteDelta },
  { name: 'dropNegativeControlArm', mutate: dropNegativeControlArm },
  {
    name: 'injectSharedTemplateOrPublicThirdTenant',
    mutate: injectSharedTemplateOrPublicThirdTenant,
  },
]

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'plain',
  order: 1,
  category: 'algebraic',
  mutators: ALGEBRAIC_MUTATORS,
} as const satisfies PlainMutatorFamily<AlgebraicMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
