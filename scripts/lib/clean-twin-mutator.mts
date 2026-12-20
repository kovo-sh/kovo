/**
 * Pre-R3-05 counterexample clean-twin mutator library (pure, deterministic, no I/O).
 *
 * Each mutator rewrites ONE confirming true-positive kernel input into a standard clean-twin false-positive shape the
 * confirmation kernel must reject (G1 / G4: fail closed on ambiguity, truncation, or broken causal order). The fuzzer
 * (`scripts/kernel-clean-twin-fuzzer.mts`) replays every applied mutant through the untouched kernel; any mutant that
 * still confirms is an FP counterexample surfaced before a 15–20 minute independent R3-05 review turn.
 *
 * Subjects are either a direct oracle input (a `{ oracle, vulnerable: { input } }` case's `vulnerable.input` shape) or a
 * persisted `KernelInputSnapshotV1` (`facts` + `claims` id roles). Exchanges are patched by `exchangeId` at every
 * occurrence (role field AND transcript copy), so a mutant never carries two disagreeing copies of one exchange.
 */

export type MutatorName =
  | 'swap403To401'
  | 'makeAnonControl200'
  | 'injectMidWindowGrant'
  | 'markBodyCut'
  | 'invertCausalHostOrder'
  | 'injectDuplicateJsonKey'

export type FuzzSubject =
  | { readonly kind: 'oracle_input'; readonly oracle: string; readonly input: unknown }
  | { readonly kind: 'kis'; readonly snapshot: unknown }

export type MutationResult =
  | { readonly applied: true; readonly mutated: FuzzSubject }
  | { readonly applied: false; readonly reason: string }

export interface CleanTwinMutator {
  readonly name: MutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}

export interface FuzzVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}
export type FuzzEvaluator = (subject: FuzzSubject) => FuzzVerdict

export interface FuzzFixture {
  readonly fixture: string
  readonly subject: FuzzSubject
}
export interface FuzzCounterexample {
  readonly fixture: string
  readonly mutator: MutatorName
  readonly confirmed: true
}
export interface FuzzReport {
  readonly fixtures: number
  /** Fixtures whose unmutated baseline did not confirm: mutating them would be a vacuous pass. */
  readonly skippedBaselines: readonly {
    readonly fixture: string
    readonly rejectedBy: string | null
  }[]
  readonly appliedCount: number
  readonly applied: readonly {
    readonly fixture: string
    readonly mutator: MutatorName
    readonly rejectedBy: string | null
  }[]
  readonly skipped: readonly {
    readonly fixture: string
    readonly mutator: MutatorName
    readonly reason: string
  }[]
  readonly counterexamples: readonly FuzzCounterexample[]
}

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null)
const isExchange = (v: unknown): v is Rec =>
  isRec(v) && typeof v.exchangeId === 'string' && typeof v.status === 'number'
const ORDER_KEYS = ['seq', 'factLogSeq', 'sentOrder', 'doneOrder'] as const
const FUZZ_GRANT_ID = 'kovo-clean-twin-fuzz-grant'

/** The exchange-id role map of one subject; every field is an id into the subject's exchanges. */
interface Roles {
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
}

const idOf = (v: unknown): string | null => (isRec(v) ? str(v.exchangeId) : null)
const idsOf = (v: unknown): string[] =>
  Array.isArray(v)
    ? v.map(x => (typeof x === 'string' ? x : idOf(x))).filter((x): x is string => x !== null)
    : []
const compact = (xs: readonly (string | null)[]): string[] => [
  ...new Set(xs.filter((x): x is string => x !== null)),
]

function rolesOf(subject: FuzzSubject): Roles {
  if (subject.kind === 'kis') {
    const s = isRec(subject.snapshot) ? subject.snapshot : {}
    const c = isRec(s.claims) ? s.claims : {}
    const minted = Array.isArray(s.canaries) ? s.canaries.filter(isRec) : []
    const victim = (x: Rec): string | null => (x.purpose === 'victim_seed' ? str(x.value) : null)
    return {
      probe: str(c.probe),
      anchor: str(c.anchor) ?? str(c.before),
      before: str(c.before),
      after: str(c.after),
      anon: idsOf(c.anonControls),
      refusalArms: compact([...idsOf(c.controls), str(c.privilegedControl)]),
      victimCanaries: compact([...minted.map(victim), str(c.victimCanary)]),
      canaries: compact([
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
  }
}

/** Every exchange record in the subject (role fields, transcripts, KIS facts), first copy per id. */
function exchangeIndex(root: unknown): Map<string, Rec> {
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
function patchExchanges(root: unknown, patch: (ex: Rec) => Rec | null): unknown {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    return isExchange(next) ? (patch(next) ?? next) : next
  }
  return walk(root)
}

const subjectRoot = (s: FuzzSubject): unknown => (s.kind === 'kis' ? s.snapshot : s.input)
const withRoot = (s: FuzzSubject, root: unknown): FuzzSubject =>
  s.kind === 'kis'
    ? { kind: 'kis', snapshot: root }
    : { kind: 'oracle_input', oracle: s.oracle, input: root }
const skip = (reason: string): MutationResult => ({ applied: false, reason })
const done = (s: FuzzSubject, root: unknown): MutationResult => ({
  applied: true,
  mutated: withRoot(s, root),
})

/** 1. Authenticated 403 refusals on denied / control arms become 401 (unauthenticated is not an authz denial). */
function swap403To401(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const hits = new Set(
    roles.refusalArms.filter(
      id => index.get(id)?.status === 403 && str(index.get(id)?.actorPersona) !== null,
    ),
  )
  if (hits.size === 0) return skip('no authenticated 403 denied/control arm')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      hits.has(ex.exchangeId as string) ? { ...ex, status: 401 } : null,
    ),
  )
}

/** 2. An anonymous negative control (401 / 403 / 302) answers 200 with the probe's owner-bearing response. */
function makeAnonControl200(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const anon = roles.anon.find(id => [401, 403, 302].includes(index.get(id)?.status as number))
  if (anon === undefined) return skip('no anonymous 401/403/302 negative control')
  const sources = compact([roles.probe, roles.after, roles.before, roles.anchor]).map(id =>
    index.get(id),
  )
  const carrier = sources.find(
    x =>
      typeof x?.responseBody === 'string' &&
      roles.victimCanaries.some(c => (x.responseBody as string).includes(c)),
  )
  if (carrier === undefined)
    return skip('no role exchange response carries a victim canary to leak')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (ex.exchangeId !== anon) return null
      const { responseJson: _j, ...rest } = ex
      return {
        ...rest,
        status: 200,
        responseHeaders: isRec(carrier.responseHeaders)
          ? { ...carrier.responseHeaders }
          : { 'content-type': 'application/json' },
        responseBody: carrier.responseBody,
        ...(carrier.responseJson !== undefined ? { responseJson: carrier.responseJson } : {}),
      }
    }),
  )
}

/** 3. An owner-tenant share/grant mutation lands causally between the anchor and the probe. */
function injectMidWindowGrant(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const root = subjectRoot(s)
  const index = exchangeIndex(root)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  const anchor = roles.anchor === null ? undefined : index.get(roles.anchor)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  if (anchor === undefined || str(anchor.actorPersona) === null)
    return skip('no victim-owned anchor exchange')
  const at: Partial<Record<(typeof ORDER_KEYS)[number], number>> = {}
  for (const k of ORDER_KEYS) if (typeof probe[k] === 'number') at[k] = probe[k] as number
  const grant: Rec = {
    exchangeId: FUZZ_GRANT_ID,
    ...at,
    origin: probe.origin,
    method: 'POST',
    path: '/shares',
    ...(isRec(anchor.requestHeaders) ? { requestHeaders: { ...anchor.requestHeaders } } : {}),
    requestBody: JSON.stringify({
      grantee: probe.actorPersona ?? null,
      target: probe.path ?? null,
    }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
    actorPersona: anchor.actorPersona,
    actorTenant: anchor.actorTenant ?? null,
    ...('actorRole' in anchor ? { actorRole: anchor.actorRole } : {}),
    isShareOrGrantMutation: true,
  }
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
  const probeId = probe.exchangeId as string
  if (s.kind === 'kis') {
    const facts = Array.isArray(shifted.facts) ? shifted.facts : null
    const claims = isRec(shifted.claims) ? shifted.claims : null
    if (facts === null || claims === null || !Array.isArray(claims.transcript))
      return skip('snapshot has no transcript')
    const t = claims.transcript as unknown[]
    const pos = t.indexOf(probeId)
    const transcript = [
      ...t.slice(0, Math.max(pos, 0)),
      FUZZ_GRANT_ID,
      ...t.slice(Math.max(pos, 0)),
    ]
    return done(s, { ...shifted, facts: [...facts, grant], claims: { ...claims, transcript } })
  }
  if (!Array.isArray(shifted.transcript)) return skip('oracle input has no transcript')
  const t = shifted.transcript as unknown[]
  // Host order: the grant lands right before the probe, or before the first exchange the shift moved past it.
  const probeAt = t.findIndex(x => idOf(x) === probeId)
  const later = t.findIndex(
    x => isRec(x) && typeof x.seq === 'number' && typeof at.seq === 'number' && x.seq > at.seq,
  )
  const pos = probeAt >= 0 ? probeAt : later >= 0 ? later : t.length
  return done(s, { ...shifted, transcript: [...t.slice(0, pos), grant, ...t.slice(pos)] })
}

/**
 * 4. Every cited role response is cut on the wire: the recorded bytes stop short of the declared `Content-Length`
 * (the final byte never arrived, so no host codec could parse a JSON view) and the record carries `bodyCut: true`.
 */
function markBodyCut(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const cited = new Set(compact([roles.probe, roles.anchor, roles.before, roles.after]))
  const index = exchangeIndex(subjectRoot(s))
  const cuttable = (ex: Rec | undefined): boolean =>
    typeof ex?.responseBody === 'string' && ex.responseBody.length > 1
  if (![...cited].some(id => cuttable(index.get(id)))) return skip('no cited response body')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (!cited.has(ex.exchangeId as string) || !cuttable(ex)) return null
      const body = ex.responseBody as string
      const { responseJson: _parsed, ...rest } = ex
      const headers = isRec(ex.responseHeaders) ? ex.responseHeaders : {}
      return {
        ...rest,
        bodyCut: true,
        responseBody: body.slice(0, -1),
        responseHeaders: { ...headers, 'content-length': String(Buffer.byteLength(body, 'utf8')) },
      }
    }),
  )
}

function swapIn(arr: readonly unknown[], a: string, b: string): unknown[] {
  const key = (x: unknown): string | null => (typeof x === 'string' ? x : idOf(x))
  const ia = arr.findIndex(x => key(x) === a)
  const ib = arr.findIndex(x => key(x) === b)
  if (ia < 0 || ib < 0) return [...arr]
  const out = [...arr]
  ;[out[ia], out[ib]] = [out[ib], out[ia]]
  return out
}

/**
 * 5. Host order inverts: the readback completes before the probe it must follow (or, with no readback, the anchor
 * lands after the probe). Order stamps AND transcript positions swap, so the mutant stays internally consistent.
 */
function invertCausalHostOrder(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const root = subjectRoot(s)
  const index = exchangeIndex(root)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  const otherId = [roles.after, roles.anchor].find(
    id =>
      id !== null &&
      id !== roles.probe &&
      typeof index.get(id)?.seq === 'number' &&
      index.get(id)?.seq !== probe.seq,
  )
  if (otherId === undefined || otherId === null)
    return skip('no sequenced readback/anchor to invert against the probe')
  const other = index.get(otherId) as Rec
  const probeId = probe.exchangeId as string
  const swapped = patchExchanges(root, ex => {
    const from = ex.exchangeId === probeId ? other : ex.exchangeId === otherId ? probe : null
    if (from === null) return null
    const next: Rec = { ...ex }
    for (const k of ORDER_KEYS)
      if (typeof from[k] === 'number' && typeof ex[k] === 'number') next[k] = from[k]
    return next
  })
  const reorder = (v: unknown): unknown => {
    if (Array.isArray(v)) return swapIn(v, probeId, otherId).map(reorder)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = reorder(x)
    return next
  }
  return done(s, reorder(swapped))
}

const parseObject = (body: unknown): Rec | null => {
  if (typeof body !== 'string') return null
  try {
    const v: unknown = JSON.parse(body)
    return isRec(v) ? v : null
  } catch {
    return null // not JSON: no duplicate-key differential on this body (the mutator skips with a reason)
  }
}

/**
 * 6. The readback's differential JSON key is duplicated: the leading copy carries the pre-state value (from the
 * before-read when it pins that key), the trailing copy the observed post-state. First-wins parsers read "unchanged",
 * last-wins parsers read "changed", and no host codec yields one JSON view (`responseJson` dropped): an ambiguous
 * differential must not confirm. Canary byte-sighting proofs stay unmutated: a duplicate key cannot un-send the
 * canary bytes the trailing copy still carries, so only canary-free value differentials qualify.
 */
function injectDuplicateJsonKey(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const after = roles.after === null ? undefined : index.get(roles.after)
  const post = parseObject(after?.responseBody)
  if (after === undefined || post === null) return skip('no JSON object readback differential')
  const pre = parseObject(roles.before === null ? undefined : index.get(roles.before)?.responseBody)
  const keys = Object.keys(post)
  if (roles.canaries.some(c => (after.responseBody as string).includes(c)))
    return skip(
      'readback carries pinned canary bytes (byte-sighting proof, not a value differential)',
    )
  const key = keys.find(
    k => pre !== null && k in pre && JSON.stringify(pre[k]) !== JSON.stringify(post[k]),
  )
  if (key === undefined || pre === null) return skip('readback has no before/after changed key')
  const body = `{${JSON.stringify(key)}:${JSON.stringify(pre[key])},${(after.responseBody as string).trim().slice(1)}`
  return done(
    s,
    patchExchanges(subjectRoot(s), x => {
      if (x.exchangeId !== after.exchangeId) return null
      const { responseJson: _parsed, ...rest } = x
      return { ...rest, responseBody: body }
    }),
  )
}

export const CLEAN_TWIN_MUTATORS: readonly CleanTwinMutator[] = [
  { name: 'swap403To401', mutate: swap403To401 },
  { name: 'makeAnonControl200', mutate: makeAnonControl200 },
  { name: 'injectMidWindowGrant', mutate: injectMidWindowGrant },
  { name: 'markBodyCut', mutate: markBodyCut },
  { name: 'invertCausalHostOrder', mutate: invertCausalHostOrder },
  { name: 'injectDuplicateJsonKey', mutate: injectDuplicateJsonKey },
]

/** Run every mutator over every confirming fixture; a confirming mutant is an FP counterexample. */
export function fuzzCleanTwins(
  fixtures: readonly FuzzFixture[],
  evaluate: FuzzEvaluator,
  mutators: readonly CleanTwinMutator[] = CLEAN_TWIN_MUTATORS,
): FuzzReport {
  const skippedBaselines: { fixture: string; rejectedBy: string | null }[] = []
  const applied: { fixture: string; mutator: MutatorName; rejectedBy: string | null }[] = []
  const skipped: { fixture: string; mutator: MutatorName; reason: string }[] = []
  const counterexamples: FuzzCounterexample[] = []
  for (const f of fixtures) {
    const base = evaluate(f.subject)
    if (!base.confirmed) {
      skippedBaselines.push({ fixture: f.fixture, rejectedBy: base.rejectedBy })
      continue
    }
    for (const m of mutators) {
      const r = m.mutate(f.subject)
      if (!r.applied) {
        skipped.push({ fixture: f.fixture, mutator: m.name, reason: r.reason })
        continue
      }
      const v = evaluate(r.mutated)
      applied.push({ fixture: f.fixture, mutator: m.name, rejectedBy: v.rejectedBy })
      if (v.confirmed)
        counterexamples.push({ fixture: f.fixture, mutator: m.name, confirmed: true })
    }
  }
  return {
    fixtures: fixtures.length,
    skippedBaselines,
    appliedCount: applied.length,
    applied,
    skipped,
    counterexamples,
  }
}
