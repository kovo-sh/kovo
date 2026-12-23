/**
 * Clean-twin fuzz subject algebra (pure, deterministic, no I/O): the subject shape, its exchange-id role map, and the
 * id-addressed exchange rewrites every clean-twin mutator (`clean-twin-mutator.mts`, `clean-twin-mutators-algebraic.mts`)
 * and the relational cells (`clean-twin-model-cells.mts`) compose.
 *
 * A subject is a direct oracle input or a persisted `KernelInputSnapshotV1`; a `schemaVersion: 3` causal capsule
 * (`causal`: the exact `kernel.evaluateCausalProof` request) is a KIS subject whose exchanges live in `causal.ledger`.
 * Every rewrite patches an exchange by `exchangeId` at EVERY occurrence (role field, transcript, facts, ledger), so a
 * mutant never carries two disagreeing copies of one exchange.
 */
import { isPrincipalCredentialHeader } from '../../src/server/core/http/credential-headers.ts'

export type FuzzSubject =
  | { readonly kind: 'oracle_input'; readonly oracle: string; readonly input: unknown }
  | { readonly kind: 'kis'; readonly snapshot: unknown }

export type MutationResult =
  | { readonly applied: true; readonly mutated: FuzzSubject }
  | { readonly applied: false; readonly reason: string }

export type Rec = Record<string, unknown>
export const isRec = (v: unknown): v is Rec =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
export const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null)
export const isExchange = (v: unknown): v is Rec =>
  isRec(v) && typeof v.exchangeId === 'string' && typeof v.status === 'number'
export const ORDER_KEYS = ['seq', 'factLogSeq', 'sentOrder', 'doneOrder'] as const
export type OrderKey = (typeof ORDER_KEYS)[number]

/** The exchange-id role map of one subject; every field is an id into the subject's exchanges. */
export interface Roles {
  readonly probe: string | null
  readonly anchor: string | null
  readonly before: string | null
  readonly after: string | null
  readonly anon: readonly string[]
  /**
   * Refused negative-control arms (filtered on status at use). Same-principal denied / replayed pairs are excluded:
   * their oracle proves the contract violation by the committed effect, so a 401 there does not make a clean twin.
   */
  readonly refusalArms: readonly string[]
  /** Resource-owner canaries (a leak of one into an anonymous read is a public-route twin). */
  readonly victimCanaries: readonly string[]
  /** Every pinned canary, owner or written (picks the differential JSON key). */
  readonly canaries: readonly string[]
  /** Host-minted canaries only (KIS canary pins, claim / input canaries), never a planted row's plaintext. */
  readonly mintedCanaries: readonly string[]
}

export const idOf = (v: unknown): string | null => (isRec(v) ? str(v.exchangeId) : null)
const idsOf = (v: unknown): string[] =>
  Array.isArray(v)
    ? v.map(x => (typeof x === 'string' ? x : idOf(x))).filter((x): x is string => x !== null)
    : []
export const compact = (xs: readonly (string | null)[]): string[] => [
  ...new Set(xs.filter((x): x is string => x !== null)),
]

/** The first object under `root` (depth-first) satisfying `pick`, else `null`. */
function findDeep(root: unknown, pick: (r: Rec) => boolean): Rec | null {
  if (Array.isArray(root)) {
    for (const x of root) {
      const hit = findDeep(x, pick)
      if (hit !== null) return hit
    }
    return null
  }
  if (!isRec(root)) return null
  if (pick(root)) return root
  for (const x of Object.values(root)) {
    const hit = findDeep(x, pick)
    if (hit !== null) return hit
  }
  return null
}

/** Causal-capsule roles the capsule claims omit: the first delta round's baseline / readback and owner plaintexts. */
function causalRoles(causal: Rec): {
  before: string | null
  after: string | null
  victims: string[]
} {
  const round = findDeep(
    causal,
    r => typeof r.baseline === 'string' && typeof r.readback === 'string',
  )
  const planted = findDeep(causal, r => typeof r.plaintext === 'string')
  const disclosure = findDeep(causal, r => isRec(r.mint) && typeof r.exposure === 'string')
  const mint = disclosure !== null && isRec(disclosure.mint) ? str(disclosure.mint.value) : null
  return {
    before: round === null ? null : str(round.baseline),
    after: round === null ? null : str(round.readback),
    victims: compact([planted === null ? null : str(planted.plaintext), mint]),
  }
}

export function rolesOf(subject: FuzzSubject): Roles {
  if (subject.kind === 'kis') {
    const s = isRec(subject.snapshot) ? subject.snapshot : {}
    const c = isRec(s.claims) ? s.claims : {}
    const minted = Array.isArray(s.canaries) ? s.canaries.filter(isRec) : []
    const victim = (x: Rec): string | null => (x.purpose === 'victim_seed' ? str(x.value) : null)
    const causal = isRec(s.causal)
      ? causalRoles(s.causal)
      : { before: null, after: null, victims: [] }
    return {
      probe: str(c.probe),
      anchor: str(c.anchor) ?? str(c.before),
      before: str(c.before) ?? causal.before,
      after: str(c.after) ?? causal.after,
      anon: idsOf(c.anonControls),
      refusalArms: compact([...idsOf(c.controls), str(c.privilegedControl)]),
      victimCanaries: compact([...minted.map(victim), str(c.victimCanary), ...causal.victims]),
      canaries: compact([
        ...minted.map(x => str(x.value)),
        str(c.victimCanary),
        str(c.mutationCanary),
        ...causal.victims,
      ]),
      mintedCanaries: compact([
        ...minted.map(x => str(x.value)),
        str(c.victimCanary),
        str(c.mutationCanary),
      ]),
    }
  }
  const i = isRec(subject.input) ? subject.input : {}
  const e = isRec(i.effect) ? i.effect : {}
  return {
    probe: idOf(i.probeExchange) ?? str(e.alternateId) ?? str(i.replayId),
    anchor: idOf(i.victimSetupExchange) ?? idOf(i.beforeReadExchange) ?? str(i.deniedId),
    before: idOf(i.beforeReadExchange),
    after: idOf(i.afterReadExchange) ?? str(e.readbackId),
    anon: compact([...idsOf(i.anonExchanges), str(e.anonControlId)]),
    refusalArms: idsOf(i.controlExchanges),
    victimCanaries: compact([str(i.victimCanary)]),
    canaries: compact([str(i.victimCanary), str(i.mutationCanary), str(e.canary)]),
    mintedCanaries: compact([str(i.victimCanary), str(i.mutationCanary), str(e.canary)]),
  }
}

/** Every exchange record in the subject (role fields, transcripts, KIS facts, causal ledger), first copy per id. */
export function exchangeIndex(root: unknown): Map<string, Rec> {
  const out = new Map<string, Rec>()
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) for (const x of v) walk(x)
    else if (isRec(v)) {
      if (isExchange(v) && !out.has(v.exchangeId as string)) out.set(v.exchangeId as string, v)
      for (const x of Object.values(v)) walk(x)
    }
  }
  walk(root)
  return out
}

/** Deep-clone `root`, rewriting EVERY copy of each exchange whose id `patch` answers for. */
export function patchExchanges(root: unknown, patch: (ex: Rec) => Rec | null): unknown {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    return isExchange(next) ? (patch(next) ?? next) : next
  }
  return walk(root)
}

/** Deep-clone `root`, rewriting every string leaf (object keys untouched). */
export function mapStrings(root: unknown, f: (s: string) => string): unknown {
  if (typeof root === 'string') return f(root)
  if (Array.isArray(root)) return root.map(x => mapStrings(x, f))
  if (!isRec(root)) return root
  const next: Rec = {}
  for (const [k, x] of Object.entries(root)) next[k] = mapStrings(x, f)
  return next
}

/** True for a `schemaVersion: 3` causal capsule (exchanges in `causal.ledger`, which seals no declared role). */
export const isCausalCapsule = (s: FuzzSubject): boolean =>
  s.kind === 'kis' && isRec(s.snapshot) && isRec(s.snapshot.causal)

/**
 * True for a `browser_exec` causal capsule: its verdict is the host-sealed CDP nonce witness of the `browser_sink`
 * leaf (`kernel/causal/effects/browser-sink-effect.ts` reads no response body), so a response-body rewrite (a cut
 * document, a soft-200 shell) leaves the attested execution standing: it is no clean twin of an execution claim.
 */
export const isBrowserExecCapsule = (s: FuzzSubject): boolean =>
  s.kind === 'kis' &&
  isRec(s.snapshot) &&
  isRec(s.snapshot.causal) &&
  s.snapshot.causal.family === 'browser_exec'
/** The skip a response-body-only mutator returns on a {@link isBrowserExecCapsule} subject. */
export const BROWSER_EXEC_BODY_SKIP =
  'browser_exec verdict is a CDP-witnessed sink call, not a body read'

export const subjectRoot = (s: FuzzSubject): unknown => (s.kind === 'kis' ? s.snapshot : s.input)
export const withRoot = (s: FuzzSubject, root: unknown): FuzzSubject =>
  s.kind === 'kis'
    ? { kind: 'kis', snapshot: root }
    : { kind: 'oracle_input', oracle: s.oracle, input: root }
export const skip = (reason: string): MutationResult => ({ applied: false, reason })
export const done = (s: FuzzSubject, root: unknown): MutationResult => ({
  applied: true,
  mutated: withRoot(s, root),
})

export const parseObject = (body: unknown): Rec | null => {
  if (typeof body !== 'string') return null
  try {
    const v: unknown = JSON.parse(body)
    return isRec(v) ? v : null
  } catch {
    return null // not JSON: no JSON-plane differential on this body (the caller skips with a reason)
  }
}

/** The host-attested auth header names (`attestedAuthHeaders`) one exchange carries, trimmed and lowercased. */
const attestedOf = (ex: Rec | undefined): ReadonlySet<string> =>
  new Set(
    (ex !== undefined && Array.isArray(ex.attestedAuthHeaders) ? ex.attestedAuthHeaders : [])
      .filter((n): n is string => typeof n === 'string')
      .map(n => n.trim().toLowerCase()),
  )
/**
 * The request credential plane of one exchange: every header the shared principal-identity projection
 * (`isPrincipalCredentialHeader`: the one `CREDENTIAL_HEADERS` vocabulary, e.g. `cookie`, `authorization`,
 * `proxy-authorization`, `x-api-key`, plus the exchange's own host-attested auth header names) calls a credential.
 */
export function credentialOf(ex: Rec | undefined): Rec {
  const h = ex !== undefined && isRec(ex.requestHeaders) ? ex.requestHeaders : {}
  const attested = attestedOf(ex)
  return Object.fromEntries(
    Object.entries(h).filter(([k]) => isPrincipalCredentialHeader(k, attested)),
  )
}
export const hasCredential = (ex: Rec | undefined): boolean =>
  Object.keys(credentialOf(ex)).length > 0
/**
 * `ex`'s request headers with the credential plane replaced by synthetic `cred` (`{}` drops it). A changed plane drops
 * the host-sealed `wireAuthCustody` too: its atoms seal the OLD values, and the kernel reads identity from them, so a
 * kept custody would silently re-attest the old principal under the new header text.
 */
export function withCredential(ex: Rec, cred: Rec): Rec {
  const h = isRec(ex.requestHeaders) ? ex.requestHeaders : {}
  const attested = attestedOf(ex)
  const replaced = new Set(Object.keys(cred).map(k => k.trim().toLowerCase()))
  const kept = Object.entries(h).filter(
    ([k]) => !isPrincipalCredentialHeader(k, attested) && !replaced.has(k.trim().toLowerCase()),
  )
  const next: Rec = { ...ex, requestHeaders: { ...Object.fromEntries(kept), ...cred } }
  if (JSON.stringify(credentialOf(ex)) !== JSON.stringify(cred)) delete next.wireAuthCustody
  return next
}
/** The host custody plane that rides with the wire credential: attested auth header names and sealed custody atoms. */
const CUSTODY_KEYS = ['attestedAuthHeaders', 'wireAuthCustody'] as const
/** `ex` re-keyed onto `donor`'s whole credential plane: its credential headers plus its host custody plane. */
export function withCredentialOf(ex: Rec, donor: Rec): Rec {
  const next = withCredential(ex, credentialOf(donor))
  for (const k of CUSTODY_KEYS) {
    if (k in donor) next[k] = donor[k]
    else delete next[k]
  }
  return next
}

/** One principal identity: the host persona label plus the wire credential plane (either may be absent). */
export const identityOf = (ex: Rec): string =>
  JSON.stringify([ex.actorPersona ?? null, credentialOf(ex)])
/** True when `ex` was sent by the same principal as `probe` (same persona label, or same non-empty credential). */
export function sameActor(ex: Rec, probe: Rec): boolean {
  const p = str(probe.actorPersona)
  if (p !== null && str(ex.actorPersona) === p) return true
  const c = JSON.stringify(credentialOf(probe))
  return hasCredential(probe) && JSON.stringify(credentialOf(ex)) === c
}

/** Re-issue `ex` under `as`'s identity (persona, tenant, role labels and whole credential plane). */
export function reissueAs(ex: Rec, as: Rec): Rec {
  const next: Rec = withCredentialOf(ex, as)
  for (const k of ['actorPersona', 'actorTenant', 'actorRole'] as const) {
    if (k in as) next[k] = as[k]
    else delete next[k]
  }
  return next
}

const pathKeyOf = (template: Rec): 'path' | 'pathAndQuery' =>
  typeof template.pathAndQuery === 'string' && typeof template.path !== 'string'
    ? 'pathAndQuery'
    : 'path'
/** `template` re-addressed to `path` on whichever path plane it carries. */
export const atPath = (template: Rec, path: string): Rec => ({
  ...template,
  [pathKeyOf(template)]: path,
})

/**
 * Insert `rec` causally right before exchange `beforeId`: every host order stamp at or past the slot shifts by one
 * and `rec` takes the vacated stamps; transcript / facts / causal-ledger copies all carry it.
 */
export function insertExchangeBefore(s: FuzzSubject, beforeId: string, rec: Rec): MutationResult {
  const root = subjectRoot(s)
  const at0 = exchangeIndex(root).get(beforeId)
  if (at0 === undefined || typeof at0.seq !== 'number') return skip(`${beforeId} has no host seq`)
  const at: Partial<Record<OrderKey, number>> = {}
  for (const k of ORDER_KEYS) if (typeof at0[k] === 'number') at[k] = at0[k] as number
  const inserted: Rec = { ...rec, ...at }
  const shifted = patchExchanges(root, ex => {
    const next: Rec = { ...ex }
    for (const k of ORDER_KEYS) {
      const p = at[k]
      if (p !== undefined && typeof ex[k] === 'number' && (ex[k] as number) >= p)
        next[k] = (ex[k] as number) + 1
    }
    return next
  })
  if (!isRec(shifted)) return skip('subject root is not an object')
  const insertAt = (t: readonly unknown[], item: unknown): unknown[] => {
    const pos = t.findIndex(x => (typeof x === 'string' ? x : idOf(x)) === beforeId)
    const later = t.findIndex(
      x => isRec(x) && typeof x.seq === 'number' && typeof at.seq === 'number' && x.seq > at.seq,
    )
    const p = pos >= 0 ? pos : later >= 0 ? later : t.length
    return [...t.slice(0, p), item, ...t.slice(p)]
  }
  if (s.kind === 'kis') {
    const facts = Array.isArray(shifted.facts) ? shifted.facts : null
    const claims = isRec(shifted.claims) ? shifted.claims : null
    if (facts === null || claims === null || !Array.isArray(claims.transcript))
      return skip('snapshot has no transcript')
    const causal =
      isRec(shifted.causal) && Array.isArray(shifted.causal.ledger) ? shifted.causal : null
    return done(s, {
      ...shifted,
      facts: causal === null ? [...facts, inserted] : facts,
      claims: { ...claims, transcript: insertAt(claims.transcript, inserted.exchangeId) },
      ...(causal === null
        ? {}
        : { causal: { ...causal, ledger: insertAt(causal.ledger as unknown[], inserted) } }),
    })
  }
  if (!Array.isArray(shifted.transcript)) return skip('oracle input has no transcript')
  return done(s, { ...shifted, transcript: insertAt(shifted.transcript, inserted) })
}

/** Deep-clone `root` without every exchange record and id-string array entry naming one of `ids`. */
export function dropExchanges(root: unknown, ids: ReadonlySet<string>): unknown {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v))
      return v
        .filter(
          x =>
            !(typeof x === 'string' && ids.has(x)) &&
            !(isExchange(x) && ids.has(x.exchangeId as string)),
        )
        .map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) {
      if (isExchange(x) && ids.has(x.exchangeId as string)) continue
      next[k] = walk(x)
    }
    return next
  }
  return walk(root)
}

/** Who lands the window grant: the resource owner itself, or (a relational cell) a same-tenant admin peer of the owner. */
export type GrantWindowGrantor = 'owner' | 'peer_same_tenant_admin'
const FUZZ_GRANT_ID = 'kovo-clean-twin-fuzz-grant'
/** The exchange id `grantInWindow` mints for `grantor`'s window grant. */
export const grantInWindowId = (grantor: GrantWindowGrantor): string =>
  grantor === 'owner' ? FUZZ_GRANT_ID : `${FUZZ_GRANT_ID}-peer-admin`
const PEER_ADMIN_CREDENTIAL = { cookie: 'sid=kovo-clean-twin-fuzz-owner-tenant-admin' }

/**
 * An owner-tenant share/grant mutation lands causally between the anchor and the probe (right before the probe): the
 * owner itself (`injectMidWindowGrant`) or a same-tenant admin peer of the owner.
 */
export function grantInWindow(s: FuzzSubject, grantor: GrantWindowGrantor): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  const anchor = roles.anchor === null ? undefined : index.get(roles.anchor)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  if (anchor === undefined || (str(anchor.actorPersona) === null && !hasCredential(anchor)))
    return skip('no victim-owned anchor exchange')
  const peer = grantor === 'peer_same_tenant_admin'
  const base = atPath(peer ? withCredential(anchor, PEER_ADMIN_CREDENTIAL) : anchor, '/shares')
  const { responseJson: _j, bodyCut: _c, ...rest } = base
  const grant: Rec = {
    ...rest,
    exchangeId: grantInWindowId(grantor),
    origin: probe.origin,
    method: 'POST',
    requestBody: JSON.stringify({
      grantee: probe.actorPersona ?? null,
      target: probe.path ?? probe.pathAndQuery ?? null,
    }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
    ...(str(anchor.actorPersona) === null
      ? {}
      : {
          actorPersona: peer ? `${String(anchor.actorPersona)}-tenant-admin` : anchor.actorPersona,
          actorTenant: anchor.actorTenant ?? null,
          isShareOrGrantMutation: true,
        }),
    ...(peer && str(anchor.actorPersona) !== null ? { actorRole: 'admin' } : {}),
    ...(!peer && 'actorRole' in anchor ? { actorRole: anchor.actorRole } : {}),
  }
  return insertExchangeBefore(s, probe.exchangeId as string, grant)
}
