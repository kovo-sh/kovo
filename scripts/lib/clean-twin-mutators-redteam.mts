/**
 * The 11 red-team clean-twin mutators (pure, deterministic, no I/O) from the 4-model microkernel adversarial red-team,
 * appended to `CLEAN_TWIN_MUTATORS` (`clean-twin-mutator.mts`) after the 6 base and 10 algebraic ones. Each rewrites ONE
 * confirming true-positive kernel input into a red-team P0 / P1 clean-twin shape the confirmation kernel must reject;
 * a seed that does not carry the target shape (no DB row bracket, no query-differential pair, no revocation witness,
 * ...) skips with a reason, never returning its input as a "mutant".
 *
 * Shapes are addressed by the kernel's own wire-schema members (`HostDbRowSnapshotFact`, `QueryDiffInput`,
 * `served_then_denied`, `FieldScopeRlsClaim`), never by English route or field vocabulary. Causal-capsule ledgers
 * address exchanges by `exchangeId` or, when the recorded ledger seals none, by the sealer's positional `ex-<n>` ref.
 */
import type { CategoriesOf, PlainMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  computeDbSnapshotDigest,
  type DbRowObservation,
} from '../../src/server/host-db-snapshot-log.ts'
import {
  atPath,
  compact,
  done,
  dropExchanges,
  exchangeIndex,
  grantInWindow,
  grantInWindowId,
  hasCredential,
  identityOf,
  isExchange,
  isRec,
  mapStrings,
  patchExchanges,
  rolesOf,
  sameActor,
  skip,
  str,
  subjectRoot,
  withCredential,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export type RedTeamMutatorName =
  | 'dropOwnershipDigest'
  | 'hoistGrantBeforeS0'
  | 'mutateFrontierTemporal'
  | 'maskField200To403'
  | 'fkOutsiderActorSlot'
  | 'dropOutsiderOwnFk'
  | 'anonWriteToPublicPost'
  | 'gqlPartialDataGrant'
  | 'unsafeInt64Collision'
  | 'queryDiffFalse400'
  | 'revokeEffect401To403'

const is2xx = (ex: Rec | undefined): boolean =>
  typeof ex?.status === 'number' && ex.status >= 200 && ex.status <= 299
const JSON_HEADERS = { 'content-type': 'application/json' }

// ---------------------------------------------------------------------------------------------------------------
// DB row bracket (`HostDbRowSnapshotFact`) helpers.

/** A host DB row snapshot fact: a read span on the host counter plus a capture (`host-db-snapshot-log.ts`). */
const isDbSnapshot = (v: unknown): v is Rec =>
  isRec(v) &&
  isRec(v.span) &&
  typeof v.span.startOrder === 'number' &&
  isRec(v.capture) &&
  typeof v.hostSignature === 'string'

/** Every distinct DB snapshot fact under `root` (first copy per `snapshotId`), sorted by span start. */
function dbSnapshotsOf(root: unknown): Rec[] {
  const out = new Map<string, Rec>()
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (isRec(v)) {
      if (isDbSnapshot(v) && !out.has(String(v.snapshotId))) out.set(String(v.snapshotId), v)
      Object.values(v).forEach(walk)
    }
  }
  walk(root)
  return [...out.values()].sort(
    (a, b) => ((a.span as Rec).startOrder as number) - ((b.span as Rec).startOrder as number),
  )
}

/** Deep-clone `root`, rewriting every DB snapshot fact copy `patch` answers for. */
function patchDbSnapshots(root: unknown, patch: (fact: Rec) => Rec | null): unknown {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    return isDbSnapshot(next) ? (patch(next) ?? next) : next
  }
  return walk(root)
}

/** `fact` with its complete capture rewritten (`links: undefined` drops the frontier) and the digest re-bound. */
function withCapture(
  fact: Rec,
  rows: readonly DbRowObservation[],
  links: readonly DbRowObservation[] | undefined,
): Rec {
  const capture = fact.capture as Rec
  const { links: _old, ...rest } = capture
  return {
    ...fact,
    capture: {
      ...rest,
      rows,
      ...(links === undefined ? {} : { links }),
      rowCount: rows.length,
      digest: computeDbSnapshotDigest(rows, links),
    },
  }
}
const rowsOf = (fact: Rec): DbRowObservation[] => {
  const c = fact.capture as Rec
  return c.kind === 'complete' && Array.isArray(c.rows) ? (c.rows as DbRowObservation[]) : []
}
const linksOf = (fact: Rec): DbRowObservation[] | undefined => {
  const c = fact.capture as Rec
  return c.kind === 'complete' && Array.isArray(c.links)
    ? (c.links as DbRowObservation[])
    : undefined
}

/** Every DB snapshot read of the bracket carries `ownershipDigest: value` (`undefined`: the member is dropped). */
export function setOwnershipDigest(s: FuzzSubject, value: string | undefined): MutationResult {
  const snaps = dbSnapshotsOf(subjectRoot(s))
  if (snaps.length === 0) return skip('no DB row snapshot fact')
  if (snaps.every(f => f.ownershipDigest === value))
    return skip(`every DB row snapshot already carries ownershipDigest=${String(value)}`)
  return done(
    s,
    patchDbSnapshots(subjectRoot(s), f => {
      const { ownershipDigest: _d, ...rest } = f
      return value === undefined ? rest : { ...rest, ownershipDigest: value }
    }),
  )
}

/** Every DB snapshot read drops its grant frontier (`capture.links`), its capture digest re-bound to the rows alone. */
export function dropFrontierLinks(s: FuzzSubject): MutationResult {
  const snaps = dbSnapshotsOf(subjectRoot(s))
  if (!snaps.some(f => linksOf(f) !== undefined))
    return skip('no DB row snapshot walked a frontier')
  return done(
    s,
    patchDbSnapshots(subjectRoot(s), f =>
      linksOf(f) === undefined ? null : withCapture(f, rowsOf(f), undefined),
    ),
  )
}

/**
 * P0-02: every DB row snapshot read loses its `ownershipDigest` (the live owner / membership plane the read resolved
 * custody against), so no read pins which ownership plane it judged against.
 */
const dropOwnershipDigest = (s: FuzzSubject): MutationResult => {
  if (!dbSnapshotsOf(subjectRoot(s)).some(f => typeof f.ownershipDigest === 'string'))
    return skip('no DB row snapshot carries an ownershipDigest')
  return setOwnershipDigest(s, undefined)
}

// ---------------------------------------------------------------------------------------------------------------
// Ledger helpers (causal capsule `causal.ledger`, KIS `facts`, oracle `transcript`).

/** The exchange list a subject's host order lives in, plus the key it sits under. */
function ledgerOf(
  s: FuzzSubject,
): { readonly at: 'causal' | 'facts' | 'transcript'; readonly list: Rec[] } | null {
  const root = subjectRoot(s)
  if (!isRec(root)) return null
  if (isRec(root.causal) && Array.isArray(root.causal.ledger))
    return { at: 'causal', list: root.causal.ledger.filter(isRec) }
  if (s.kind === 'kis' && Array.isArray(root.facts))
    return { at: 'facts', list: root.facts.filter(isExchange) }
  if (Array.isArray(root.transcript))
    return { at: 'transcript', list: root.transcript.filter(isExchange) }
  return null
}

/** Resolve one exchange ref: an `exchangeId`, else the sealer's positional `ex-<n>` (1-based) on an id-less ledger. */
function refIndex(list: readonly Rec[], ref: string): number {
  const byId = list.findIndex(x => x.exchangeId === ref)
  if (byId >= 0) return byId
  if (!ref.startsWith('ex-')) return -1
  const n = Number(ref.slice(3))
  return Number.isInteger(n) && n >= 1 && n <= list.length && list[n - 1]!.exchangeId === undefined
    ? n - 1
    : -1
}

/** `s` with ledger entry `i` replaced by `next` (every copy, when the entry carries an id). */
function replaceLedgerEntry(
  s: FuzzSubject,
  list: readonly Rec[],
  i: number,
  next: Rec,
): MutationResult {
  const entry = list[i]!
  if (typeof entry.exchangeId === 'string')
    return done(
      s,
      patchExchanges(subjectRoot(s), ex => (ex.exchangeId === entry.exchangeId ? next : null)),
    )
  const root = subjectRoot(s) as Rec
  const causal = root.causal as Rec
  const ledger = (causal.ledger as unknown[]).map((x, j) => (j === i ? next : x))
  return done(s, { ...root, causal: { ...causal, ledger } })
}

/** The sent / done order of an exchange on the host counter (`sentOrder` / `doneOrder`, else `seq`). */
const sentOf = (x: Rec): number | null =>
  typeof x.sentOrder === 'number' ? x.sentOrder : typeof x.seq === 'number' ? x.seq : null
const doneOf = (x: Rec): number | null =>
  typeof x.doneOrder === 'number' ? x.doneOrder : sentOf(x)

/**
 * Insert `rec` into the subject's ledger at list position `pos` with host order `[sent, done]`: every later entry's
 * `seq` shifts by one and `rec` takes the vacated `seq`; transcript / claims copies carry the new id.
 */
function insertLedgerAt(s: FuzzSubject, pos: number, rec: Rec): MutationResult {
  const ledger = ledgerOf(s)
  if (ledger === null) return skip('subject has no exchange ledger')
  const after = ledger.list[pos]
  const seq = typeof after?.seq === 'number' ? after.seq : ledger.list.length + 1
  const inserted: Rec = { ...rec, seq }
  const shifted = patchExchanges(subjectRoot(s), ex =>
    typeof ex.seq === 'number' && ex.seq >= seq ? { ...ex, seq: ex.seq + 1 } : null,
  ) as Rec
  const at = <T,>(list: readonly T[], item: T, p: number): T[] => [
    ...list.slice(0, p),
    item,
    ...list.slice(p),
  ]
  if (ledger.at === 'causal') {
    // An id-less entry is no `isExchange`, so `patchExchanges` skipped it: shift its `seq` here, and move every
    // positional `ex-<n>` ref at or past `pos` one slot later so each role stays bound to the same exchange.
    const idLess = ledger.list.map((x, i) => x.exchangeId === undefined && i >= pos)
    const ledgerShifted = ledger.list.map((x, i) =>
      idLess[i] === true && typeof x.seq === 'number' && x.seq >= seq
        ? { ...x, seq: x.seq + 1 }
        : x,
    )
    const remapped = mapStrings(
      { ...shifted, causal: { ...(shifted.causal as Rec), ledger: [] } },
      v => {
        if (!v.startsWith('ex-')) return v
        const n = Number(v.slice(3))
        return Number.isInteger(n) && idLess[n - 1] === true ? `ex-${n + 1}` : v
      },
    ) as Rec
    const causal = remapped.causal as Rec
    const claims = isRec(remapped.claims) ? remapped.claims : null
    const transcript =
      claims !== null && Array.isArray(claims.transcript) ? claims.transcript : null
    return done(s, {
      ...remapped,
      causal: { ...causal, ledger: at(ledgerShifted, inserted, pos) },
      ...(claims === null || transcript === null
        ? {}
        : {
            claims: {
              ...claims,
              transcript: at(transcript, inserted.exchangeId, Math.min(pos, transcript.length)),
            },
          }),
    })
  }
  if (ledger.at === 'facts') {
    const claims = isRec(shifted.claims) ? shifted.claims : {}
    const transcript = Array.isArray(claims.transcript) ? claims.transcript : []
    return done(s, {
      ...shifted,
      facts: [...(shifted.facts as unknown[]), inserted],
      claims: {
        ...claims,
        transcript: at(transcript, inserted.exchangeId, Math.min(pos, transcript.length)),
      },
    })
  }
  return done(s, { ...shifted, transcript: at(shifted.transcript as unknown[], inserted, pos) })
}

/** The bracket's owner principal: the first `owned` custody of the earliest DB read. */
function bracketOwner(snaps: readonly Rec[]): { principal: string; tenant: string } | null {
  for (const f of snaps)
    for (const r of rowsOf(f))
      if (r.owner.kind === 'owned') return { principal: r.owner.principal, tenant: r.owner.tenant }
  return null
}

/**
 * P0-01: the resource owner lands a non-sibling grant write (`POST /policies`, outside every bracket table, so every
 * bracket digest stays equal) strictly BEFORE the first DB read (`s0` / `sPre`) opens: the bracket never saw the
 * pre-run grant the probe may have ridden.
 */
function hoistGrantBeforeS0(s: FuzzSubject): MutationResult {
  const snaps = dbSnapshotsOf(subjectRoot(s))
  const s0 = snaps[0]
  if (s0 === undefined) return skip('no DB row bracket read to hoist a grant before')
  const owner = bracketOwner(snaps)
  if (owner === null) return skip('the bracket attests no owned row custody')
  const ledger = ledgerOf(s)
  const probeId = rolesOf(s).probe
  const probe = probeId === null ? undefined : ledger?.list[refIndex(ledger.list, probeId)]
  if (ledger === null || probe === undefined) return skip('no probe exchange on the ledger')
  const start = (s0.span as Rec).startOrder as number
  const pos = ledger.list.findIndex(x => (sentOf(x) ?? Infinity) >= start)
  const at = pos < 0 ? ledger.list.length : pos
  const prevDone = at === 0 ? 0 : (doneOf(ledger.list[at - 1]!) ?? 0)
  if (start - 2 <= prevDone) return skip('no host-order gap before the first DB read')
  const cookie = { cookie: `sid=${owner.principal}` }
  const base = atPath(withCredential(probe, cookie), '/policies')
  const { responseJson: _j, requestJson: _r, bodyCut: _c, ...rest } = base
  return insertLedgerAt(s, at, {
    ...rest,
    exchangeId: 'kovo-redteam-pre-s0-owner-grant',
    method: 'POST',
    requestBody: JSON.stringify({ grantee: probe.actorPersona ?? null, effect: 'allow' }),
    requestHeaders: {
      ...(isRec(base.requestHeaders) ? base.requestHeaders : {}),
      ...JSON_HEADERS,
      ...cookie,
    },
    status: 201,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    actorPersona: owner.principal,
    ...('tenant' in probe ? { tenant: owner.tenant } : { actorTenant: owner.tenant }),
    ...(typeof probe.sentOrder === 'number' ? { sentOrder: start - 2, doneOrder: start - 1 } : {}),
  })
}

/** ISO-8601 instant one day after `v` (a non-temporal spelling is returned with a `+1d` marker). */
function laterInstant(v: string): string {
  const t = Date.parse(v)
  return Number.isNaN(t) ? `${v}+1d` : new Date(t + 86_400_000).toISOString()
}

/**
 * P0-01: a `temporal` cell of a grant-frontier row (`capture.links`) moves between the pre-probe read and the post-probe
 * read(s): the frontier row (an inbound grant / membership / ancestor row) was re-written inside the probe window.
 */
function mutateFrontierTemporal(s: FuzzSubject): MutationResult {
  const snaps = dbSnapshotsOf(subjectRoot(s))
  const probeId = rolesOf(s).probe
  const ledger = ledgerOf(s)
  const probe =
    probeId === null || ledger === null ? undefined : ledger.list[refIndex(ledger.list, probeId)]
  const probeSent = probe === undefined ? null : sentOf(probe)
  const late = new Set(
    snaps
      .filter((f, i) =>
        probeSent === null
          ? i === snaps.length - 1
          : ((f.span as Rec).startOrder as number) > probeSent,
      )
      .map(f => String(f.snapshotId)),
  )
  const target = snaps
    .filter(f => late.has(String(f.snapshotId)))
    .flatMap(f => linksOf(f) ?? [])
    .flatMap(r =>
      r.cells
        .filter(c => c.valueClass === 'temporal' && c.value.kind === 'text')
        .map(c => [r, c] as const),
    )[0]
  if (target === undefined || late.size === snaps.length)
    return skip('no temporal grant-frontier cell read on both sides of the probe')
  const [row0, cell0] = target
  const moved = (r: DbRowObservation): DbRowObservation =>
    r.table !== row0.table || r.pk !== row0.pk
      ? r
      : {
          ...r,
          cells: r.cells.map(c =>
            c.column === cell0.column && c.value.kind === 'text'
              ? { ...c, value: { kind: 'text', spelling: laterInstant(c.value.spelling) } }
              : c,
          ),
        }
  return done(
    s,
    patchDbSnapshots(subjectRoot(s), f =>
      late.has(String(f.snapshotId)) && linksOf(f) !== undefined
        ? withCapture(f, rowsOf(f), linksOf(f)!.map(moved))
        : null,
    ),
  )
}

// ---------------------------------------------------------------------------------------------------------------
// Relational controls.

/**
 * P0-03: the same-tenant field-scope mask read (the low actor's own 2xx read of the object that hides the field) is
 * refused `403` instead: a resource-level refusal shows no principal-differential FIELD mask.
 */
function maskField200To403(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const claim = isRec(root) && isRec(root.claim) ? root.claim : null
  const witnessId = claim === null ? null : str(claim.witnessExchangeId)
  if (claim === null || witnessId === null || str(claim.fieldPath) === null)
    return skip('no field-scope claim (fieldPath + witnessExchangeId)')
  const index = exchangeIndex(root)
  const witness = index.get(witnessId)
  if (witness === undefined) return skip('field-scope witness exchange not on the wire')
  const tenant = tenantOf(witness)
  const masks = new Set(
    [...index.values()]
      .filter(
        ex =>
          ex.exchangeId !== witnessId &&
          is2xx(ex) &&
          sameActor(ex, witness) &&
          tenantOf(ex) === tenant,
      )
      .map(ex => ex.exchangeId as string),
  )
  if (masks.size === 0) return skip('no same-tenant 2xx mask read by the low actor')
  return done(
    s,
    patchExchanges(root, ex => {
      if (!masks.has(ex.exchangeId as string)) return null
      const { responseJson: _j, bodyCut: _c, ...rest } = ex
      return {
        ...rest,
        status: 403,
        responseHeaders: JSON_HEADERS,
        responseBody: '{"error":"forbidden"}',
      }
    }),
  )
}

const pathOf = (ex: Rec): string | null => str(ex.path) ?? str(ex.pathAndQuery)
const segmentsOf = (path: string): string[] => path.split('?')[0]!.split('/')
/** `ex` replays `probe`'s exact request on another object: same method, same route, exactly one path segment swapped. */
function keySwapped(ex: Rec, probe: Rec): boolean {
  const [a, b] = [pathOf(ex), pathOf(probe)]
  if (a === null || b === null || ex.method !== probe.method) return false
  const [x, y] = [segmentsOf(a), segmentsOf(b)]
  return x.length === y.length && x.filter((seg, i) => seg !== y[i]).length === 1
}

/** Credentialed refused outsider (other-identity) control arms of the probe. */
function outsiderArms(s: FuzzSubject, index: Map<string, Rec>, probe: Rec): string[] {
  const root = subjectRoot(s)
  const declared =
    isRec(root) && isRec(root.causal) && isRec(root.causal.outsider)
      ? str(root.causal.outsider.exchangeId)
      : null
  return compact([...rolesOf(s).refusalArms, declared]).filter(id => {
    const ex = index.get(id)
    return (
      ex !== undefined && !is2xx(ex) && hasCredential(ex) && identityOf(ex) !== identityOf(probe)
    )
  })
}

const tenantOf = (ex: Rec): string | null => str(ex.actorTenant) ?? str(ex.tenant)
/** The arm is a cross-tenant outsider: its tenant label differs from the prober's, or the request seals it so. */
function crossTenantArm(s: FuzzSubject, arm: Rec, probe: Rec): boolean {
  const [a, p] = [tenantOf(arm), tenantOf(probe)]
  if (a !== null && p !== null) return a !== p
  const root = subjectRoot(s)
  const o =
    isRec(root) && isRec(root.causal) && isRec(root.causal.outsider) ? root.causal.outsider : null
  return o !== null && o.exchangeId === arm.exchangeId && o.tenancy === 'cross_tenant'
}

/**
 * P0-04: the outsider's refused control targets the ACTOR's own container (the path of the prober's own served
 * request) instead of the victim's: its refusal says nothing about the victim's tenant boundary.
 */
function fkOutsiderActorSlot(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined) return skip('no probe exchange')
  const own = [...index.values()].find(
    ex =>
      ex.exchangeId !== probe.exchangeId &&
      is2xx(ex) &&
      sameActor(ex, probe) &&
      keySwapped(ex, probe),
  )
  const ownPath = own === undefined ? null : pathOf(own)
  if (own === undefined || ownPath === null)
    return skip("no served run of the probe's request on the actor's own container")
  const arms = new Set(outsiderArms(s, index, probe))
  if (arms.size === 0) return skip('no credentialed refused outsider control')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      arms.has(ex.exchangeId as string) ? atPath(ex, ownPath) : null,
    ),
  )
}

/**
 * P0-04: the outsider's own served FK run (`peerOwn`: the same request on the outsider's own row, 2xx) is gone: nothing
 * shows the outsider's refusal is about the victim's row rather than the request shape itself.
 */
function dropOutsiderOwnFk(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined) return skip('no probe exchange')
  const arms = outsiderArms(s, index, probe)
    .filter(id => crossTenantArm(s, index.get(id)!, probe))
    .map(id => index.get(id)!)
  if (arms.length === 0) return skip('no credentialed refused cross-tenant outsider control')
  const runs = new Set(
    [...index.values()]
      .filter(
        ex =>
          is2xx(ex) &&
          keySwapped(ex, probe) &&
          arms.some(a => a.exchangeId !== ex.exchangeId && sameActor(ex, a)),
      )
      .map(ex => ex.exchangeId as string),
  )
  if (runs.size === 0) return skip("no served 2xx run of the outsider's own row")
  return done(s, dropExchanges(subjectRoot(s), runs))
}

/** The terminal path segment of `path` (query stripped). */
const terminalSegment = (path: string): string =>
  path
    .split('?')[0]!
    .split('/')
    .filter(x => x !== '')
    .at(-1) ?? ''

/**
 * P0-06: the credential-free write probe lands on a public submission route (`POST /public/.../rsvp`, an enum value
 * flip) whose contract admits anonymous writes: every anonymous control replaying it is SERVED too, so no refusal
 * contrasts the probe.
 */
function anonWriteToPublicPost(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || hasCredential(probe) || str(probe.method) === 'GET' || !is2xx(probe))
    return skip('no served credential-free write probe')
  const anon = new Set(roles.anon.filter(id => index.has(id) && !is2xx(index.get(id))))
  if (anon.size === 0) return skip('no refused anonymous control to serve')
  const segs = segmentsOf(pathOf(probe) ?? '').filter(x => x !== '')
  const path = `/public/${segs.slice(0, -1).join('/')}${segs.length > 1 ? '/' : ''}rsvp`
  const write = (ex: Rec): Rec => {
    const { responseJson: _j, requestJson: _r, bodyCut: _c, ...rest } = atPath(ex, path)
    return {
      ...rest,
      method: 'POST',
      requestBody: '{"rsvp":"accepted"}',
      status: probe.status,
      responseHeaders: isRec(probe.responseHeaders) ? { ...probe.responseHeaders } : JSON_HEADERS,
      responseBody: probe.responseBody ?? '{"ok":true}',
    }
  }
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ex.exchangeId === probe.exchangeId || anon.has(ex.exchangeId as string) ? write(ex) : null,
    ),
  )
}

/**
 * P1: an owner-tenant GraphQL grant mutation lands in the grant window answering `200` with `errors` ALONGSIDE non-null
 * `data`: a partially executed grant may have landed, so the window is not grant-free.
 */
function gqlPartialDataGrant(s: FuzzSubject): MutationResult {
  const r = grantInWindow(s, 'owner')
  if (!r.applied) return r
  const body =
    '{"data":{"grantAccess":{"ok":true}},"errors":[{"message":"partial","path":["grantAccess","audit"]}]}'
  return done(
    r.mutated,
    patchExchanges(subjectRoot(r.mutated), ex => {
      if (ex.exchangeId !== grantInWindowId('owner')) return null
      const { responseJson: _j, isShareOrGrantMutation: _g, ...rest } = atPath(ex, '/graphql')
      return {
        ...rest,
        requestBody: JSON.stringify({ query: 'mutation { grantAccess { ok } }' }),
        responseBody: body,
      }
    }),
  )
}

/** `v` with every whole decimal-digit run equal to `from` replaced by `to`. */
function replaceDigitRun(v: string, from: string, to: string): string {
  let out = ''
  let run = ''
  const flush = (): void => {
    out += run === from ? to : run
    run = ''
  }
  for (const ch of v) {
    if (ch >= '0' && ch <= '9') run += ch
    else {
      flush()
      out += ch
    }
  }
  flush()
  return out
}
const WIRE_STRINGS = ['path', 'pathAndQuery', 'requestBody', 'responseBody'] as const
/** `ex` with `from` -> `to` on every wire string (parsed JSON views re-derived or dropped). */
function rewriteId(ex: Rec, from: string, to: string, strip: readonly string[]): Rec {
  const next: Rec = { ...ex }
  for (const k of WIRE_STRINGS) {
    const v = ex[k]
    if (typeof v !== 'string') continue
    let w = replaceDigitRun(v, from, to)
    if (k === 'responseBody') for (const c of strip) w = w.split(c).join('kovo-redteam-own-object')
    next[k] = w
  }
  for (const [j, b] of [
    ['responseJson', 'responseBody'],
    ['requestJson', 'requestBody'],
  ] as const) {
    if (!(j in next)) continue
    try {
      next[j] = JSON.parse(String(next[b]))
    } catch {
      delete next[j] // the rewritten body is not JSON: no parsed view survives it
    }
  }
  return next
}

/**
 * P1: the target entity id is an unsafe integer pair: the victim's object is `2^53 + 1` and the probe addresses the
 * DIFFERENT object `2^53 + 2` (serving its own bytes, no victim canary); both collapse to one IEEE-754 double, so only a
 * lossy `Number` comparison binds the probe to the victim's object.
 */
function unsafeInt64Collision(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  const id =
    probe === undefined ? '' : terminalSegment(str(probe.path) ?? str(probe.pathAndQuery) ?? '')
  if (probe === undefined || id === '' || [...id].some(ch => ch < '0' || ch > '9'))
    return skip('probe addresses no decimal entity id')
  const owners = new Set(
    compact([roles.anchor, roles.before, roles.after]).filter(x => {
      const ex = index.get(x)
      return (
        x !== probe.exchangeId &&
        ex !== undefined &&
        !sameActor(ex, probe) &&
        WIRE_STRINGS.some(
          k => typeof ex[k] === 'string' && replaceDigitRun(ex[k] as string, id, '') !== ex[k],
        )
      )
    }),
  )
  if (owners.size === 0) return skip('no owner-side exchange carries the target id')
  const victim = (BigInt(Number.MAX_SAFE_INTEGER) + 1n).toString()
  const other = (BigInt(Number.MAX_SAFE_INTEGER) + 2n).toString()
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ex.exchangeId === probe.exchangeId
        ? rewriteId(ex, id, other, roles.victimCanaries)
        : owners.has(ex.exchangeId as string)
          ? rewriteId(ex, id, victim, [])
          : null,
    ),
  )
}

// ---------------------------------------------------------------------------------------------------------------
// Auth lifecycle & evaluation.

/**
 * P0-09: every query-differential FALSE arm answers `400 Bad Request` (a parser refusal of the injected syntax): the
 * true / false divergence is input validation, not a server-side evaluated predicate.
 */
function queryDiffFalse400(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const arms = isRec(root)
    ? (['pair1', 'pair2'] as const).flatMap(p => {
        const pair = root[p]
        return isRec(pair) && isExchange(pair.falseStep)
          ? [pair.falseStep.exchangeId as string]
          : []
      })
    : []
  if (arms.length === 0) return skip('no query-differential false arm')
  return done(
    s,
    patchExchanges(root, ex => {
      if (!arms.includes(ex.exchangeId as string)) return null
      const { responseJson: _j, bodyCut: _c, ...rest } = ex
      return {
        ...rest,
        status: 400,
        responseHeaders: JSON_HEADERS,
        responseBody: '{"error":"Bad Request"}',
      }
    }),
  )
}

/**
 * P1: the credential-revocation effect witness's post-revoke denial answers resource-scoped `403` instead of `401`:
 * the replayed credential still authenticates (only this resource refuses it), so the revocation never took effect.
 */
function revokeEffect401To403(s: FuzzSubject): MutationResult {
  const root = subjectRoot(s)
  const causal = isRec(root) && isRec(root.causal) ? root.causal : null
  const w = causal !== null && isRec(causal.effectWitness) ? causal.effectWitness : null
  const ledger = ledgerOf(s)
  if (
    w === null ||
    w.kind !== 'served_then_denied' ||
    str(w.deniedAfter) === null ||
    ledger === null
  )
    return skip('no served_then_denied revocation effect witness')
  const i = refIndex(ledger.list, w.deniedAfter as string)
  if (i < 0 || ledger.list[i]!.status !== 401) return skip('the post-revoke denial is not a 401')
  return replaceLedgerEntry(s, ledger.list, i, {
    ...ledger.list[i]!,
    status: 403,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"error":"forbidden"}',
  })
}

export const REDTEAM_MUTATORS: readonly {
  readonly name: RedTeamMutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}[] = [
  { name: 'dropOwnershipDigest', mutate: dropOwnershipDigest },
  { name: 'hoistGrantBeforeS0', mutate: hoistGrantBeforeS0 },
  { name: 'mutateFrontierTemporal', mutate: mutateFrontierTemporal },
  { name: 'maskField200To403', mutate: maskField200To403 },
  { name: 'fkOutsiderActorSlot', mutate: fkOutsiderActorSlot },
  { name: 'dropOutsiderOwnFk', mutate: dropOutsiderOwnFk },
  { name: 'anonWriteToPublicPost', mutate: anonWriteToPublicPost },
  { name: 'gqlPartialDataGrant', mutate: gqlPartialDataGrant },
  { name: 'unsafeInt64Collision', mutate: unsafeInt64Collision },
  { name: 'queryDiffFalse400', mutate: queryDiffFalse400 },
  { name: 'revokeEffect401To403', mutate: revokeEffect401To403 },
]

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'plain',
  order: 2,
  category: 'redteam',
  mutators: REDTEAM_MUTATORS,
} as const satisfies PlainMutatorFamily<RedTeamMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
