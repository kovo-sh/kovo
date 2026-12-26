/**
 * R3-05 clean-twin mutator Family M: the DB-plane owner-create binding (`db_create_span`, DB-BINDING S1) (pure,
 * deterministic, no I/O).
 *
 * Applies to a `tenancy_canary` oracle input whose sealed host binding ledger carries ONE `db_create_span` that
 * locates ONE row by the span's canary in `sCreatePost`. Each arm rewrites that confirming TP into one of the five
 * mandatory clean-twin FP classes `attestDbOwnerCreate` (or a downstream wire veto) must reject. Every rewritten DB read
 * is re-digested and re-signed, so a mutant fails on the guard it targets, never on a stale digest:
 *   (a) the located row is no owner row: a shared table row, an actor-linked frontier container, an actor-tenant owner;
 *   (b) no ONE fresh create: a pre-existing (revived / unread) key, a concurrent second insert, an intervening
 *       non-naming write, a read of another epoch;
 *   (c) the canary binds no ONE victim row: a 31-hex canary, a third-tenant owner, a duplicate in an audit row, a
 *       64-bit span of the draw on the probe request;
 *   (d) a side-table row the same create wrote under the created key (a second row the probe may address, or the 1:1
 *       access row that opens the created row to an audience);
 *   (e) the span never waives a wire veto: an owner share to the prober after the span still rejects.
 * Window arms first spread every host order stamp x10 (order-preserving) so the inserted exchange takes free stamps.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../src/server/host-db-snapshot-log.ts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  done,
  exchangeIndex,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const DBROW_VARIANTS = {
  dbRowShareOutOfScope: ['shared_table_row', 'actor_linked_container'],
  dbRowOwnerToActorTenant: ['prober', 'actor_tenant_peer'],
  dbRowPreexistingRevive: ['revived_row', 'unread_key'],
  dbRowConcurrentDelta: ['third_tenant_insert', 'owner_second_insert'],
  dbRowInterveningNonNamingWrite: ['foreign_in_create_window', 'owner_before_probe_read'],
  dbRowEpochSubstitution: ['pre_create_read', 'pre_probe_read'],
  dbRowCanaryTo31Hex: ['drop_last_nibble', 'drop_first_nibble'],
  dbRowCanaryIntoThirdTenantRow: ['third_tenant_owner'],
  dbRowCanaryDupIntoAudit: ['fresh_audit_row', 'owner_audit_row'],
  splitCanaryAcrossPriorResponses: ['probe_query_span', 'prior_response_halves'],
  dbRowSideTableSameKey: ['unowned_side_row', 'owner_side_row', 'owner_audience_row'],
  attachDbCreateSpanToWireRejectedPin: ['owner_share_after_span', 'peer_admin_share_after_span'],
} as const
export type DbRowMutatorName = keyof typeof DBROW_VARIANTS
type V<N extends DbRowMutatorName> = (typeof DBROW_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The fuzz key every rewritten DB read is re-signed with (the in-kernel check pins the 64-hex shape). */
const FUZZ_SIGNING_KEY = `${P}-dbrow-signing-key`
const STRANGER = { principal: `${P}-dbrow-stranger`, tenant: `${P}-dbrow-tenant` } as const
const POST_CREATE = ['sCreatePost', 'sPreProbe'] as const
const SPREAD = 10
const SPREAD_KEYS: ReadonlySet<string> = new Set([
  'seq',
  'factLogSeq',
  'sentOrder',
  'doneOrder',
  'startOrder',
  'endOrder',
  'windowStartOrder',
  'windowEndOrder',
])

/** One mutation's working copy: the cloned input, its one sealed span, and the row the span's canary locates. */
interface Ctx {
  readonly root: Rec
  readonly span: Rec
  /** The span canary's host draw (the hex the created row's cell carries). */
  readonly draw: string
  readonly table: string
  readonly pk: string
  readonly located: DbRowObservation
  readonly create: Rec
  readonly probe: Rec
}

/** A sealed DB read's shape (the kernel re-verifies every member; a malformed read only makes a mutator skip). */
const isFact = (v: unknown): v is HostDbRowSnapshotFact =>
  isRec(v) &&
  typeof v.epochId === 'string' &&
  Array.isArray(v.tables) &&
  isRec(v.capture) &&
  (v.capture.kind !== 'complete' || Array.isArray(v.capture.rows))
const factOf = (span: Rec, phase: string): HostDbRowSnapshotFact | null => {
  const f = span[phase]
  return isFact(f) ? f : null
}
const postProbeOf = (span: Rec): HostDbRowSnapshotFact | null => {
  const pp = span.sPostProbe
  return isRec(pp) && pp.kind === 'read' && isFact(pp.fact) ? pp.fact : null
}
const rowsOf = (f: HostDbRowSnapshotFact): readonly DbRowObservation[] =>
  f.capture.kind === 'complete' ? f.capture.rows : []
const cellText = (r: DbRowObservation): string =>
  r.cells.map(c => (c.value.kind === 'text' ? c.value.spelling : '')).join('\u0000')
const drawOf = (canary: string): string =>
  canary.startsWith('kovo_tc_') ? canary.slice('kovo_tc_'.length) : canary

/** The working copy of `s`, or the skip reason when it seals no ONE locatable `db_create_span`. */
function ctxOf(s: FuzzSubject): Ctx | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return 'not a tenancy_canary oracle input'
  const root = structuredClone(s.input) as Rec
  const ledger = isRec(root.bindingLedger) ? root.bindingLedger : null
  const entries = ledger !== null && Array.isArray(ledger.entries) ? ledger.entries : []
  const spans = entries.flatMap(e =>
    isRec(e) && isRec(e.observation) && e.observation.kind === 'db_create_span'
      ? [e.observation]
      : [],
  )
  if (spans.length !== 1 || !isRec(spans[0]!.span)) return 'no ONE sealed db_create_span'
  const span = spans[0]!.span
  const canary = str(span.canary)
  const post = factOf(span, 'sCreatePost')
  if (canary === null || post === null || post.capture.kind !== 'complete')
    return 'span has no canary or complete sCreatePost'
  const draw = drawOf(canary)
  const hits = rowsOf(post).filter(r => r.presence === 'present' && cellText(r).includes(draw))
  if (hits.length !== 1) return 'the span canary locates no ONE sCreatePost row'
  const index = exchangeIndex(root)
  const create = index.get(String(span.createExchangeId))
  const probe = index.get(String(span.probeExchangeId))
  if (create === undefined || probe === undefined) return 'span names no recorded create / probe'
  const located = hits[0]!
  return { root, span, draw, table: located.table, pk: located.pk, located, create, probe }
}

/** `fact` re-captured over `rows` / `links`: row count, digest and host signature recomputed. */
function recaptured(
  fact: HostDbRowSnapshotFact,
  rows: readonly DbRowObservation[],
  links: readonly DbRowObservation[] | undefined = fact.capture.kind === 'complete'
    ? fact.capture.links
    : undefined,
  patch: Partial<Pick<HostDbRowSnapshotFact, 'epochId' | 'snapshotId'>> = {},
): HostDbRowSnapshotFact {
  const { hostSignature: _sig, ...unsigned } = fact
  return signHostDbRowSnapshotFact(
    {
      ...unsigned,
      ...patch,
      capture: {
        kind: 'complete',
        rows,
        ...(links === undefined ? {} : { links }),
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows, links),
      },
    },
    FUZZ_SIGNING_KEY,
  )
}

/** Rewrite the rows (and links) of the named reads (`sPostProbe` rides with `sPreProbe` when it was read). */
function editReads(
  c: Ctx,
  phases: readonly string[],
  rows: (rs: readonly DbRowObservation[]) => readonly DbRowObservation[],
  links: ((ls: readonly DbRowObservation[]) => readonly DbRowObservation[]) | null = null,
): void {
  const edit = (f: HostDbRowSnapshotFact): HostDbRowSnapshotFact => {
    if (f.capture.kind !== 'complete') return f
    const ls = links === null ? f.capture.links : links(f.capture.links ?? [])
    return recaptured(f, rows(f.capture.rows), ls)
  }
  for (const phase of phases) {
    const f = factOf(c.span, phase)
    if (f !== null) c.span[phase] = edit(f)
  }
  const pp = postProbeOf(c.span)
  if (phases.includes('sPreProbe') && pp !== null)
    c.span.sPostProbe = { kind: 'read', fact: edit(pp) }
}
const isTarget = (c: Ctx, r: DbRowObservation): boolean => r.table === c.table && r.pk === c.pk
const owned = (principal: string, tenant: string): DbRowObservation['owner'] => ({
  kind: 'owned',
  principal,
  tenant,
})
const textRow = (
  table: string,
  pk: string,
  owner: DbRowObservation['owner'],
  column: string,
  spelling: string,
): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner,
  cells: [{ column, valueClass: 'text', value: { kind: 'text', spelling } }],
})
const absentRow = (table: string, pk: string): DbRowObservation => ({
  table,
  pk,
  presence: 'absent',
  owner: { kind: 'no_owner_fk' },
  cells: [],
})
/** Another table of the reads' scope (the side / audit / frontier table), else `null`. */
const sideTableOf = (c: Ctx): string | null =>
  factOf(c.span, 'sCreatePost')?.tables.find(t => t !== c.table) ?? null
const proberOf = (c: Ctx): { principal: string; tenant: string } | null => {
  const [principal, tenant] = [str(c.probe.actorPersona), str(c.probe.actorTenant)]
  return principal === null || tenant === null ? null : { principal, tenant }
}
const isDigits = (s: string): boolean => s.length > 0 && [...s].every(ch => ch >= '0' && ch <= '9')
/** A key of the created table no read names yet (the next integer for an integer key). */
function freshKeyOf(c: Ctx): string {
  const taken = new Set(
    ['sCreatePre', 'sCreatePost', 'sPreProbe'].flatMap(ph => {
      const f = factOf(c.span, ph)
      return f === null
        ? []
        : rowsOf(f)
            .filter(r => r.table === c.table)
            .map(r => r.pk)
    }),
  )
  if (!isDigits(c.pk)) return `${c.pk}-${P}`
  let n = BigInt(c.pk) + 1n
  while (taken.has(String(n))) n++
  return String(n)
}
const out = (c: Ctx): MutationResult => ({
  applied: true,
  mutated: { kind: 'oracle_input', oracle: 'tenancy_canary', input: c.root },
})
/** The located row with its owner custody replaced in every post-create read. */
function reown(c: Ctx, owner: DbRowObservation['owner']): MutationResult {
  editReads(c, POST_CREATE, rs => rs.map(r => (isTarget(c, r) ? { ...r, owner } : r)))
  return out(c)
}
const withCtx =
  (f: (c: Ctx) => MutationResult): Mutate =>
  s => {
    const c = ctxOf(s)
    return typeof c === 'string' ? skip(c) : f(c)
  }

// (a) ---------------------------------------------------------------------------------------------------------------
const dbRowShareOutOfScope = (v: V<'dbRowShareOutOfScope'>): Mutate =>
  withCtx(c => {
    if (v === 'shared_table_row') return reown(c, { kind: 'no_owner_fk' })
    const [side, prober] = [sideTableOf(c), proberOf(c)]
    if (side === null || prober === null) return skip('no frontier table or no probe principal')
    const folder = textRow(
      side,
      `${P}-dbrow-container`,
      owned(prober.principal, prober.tenant),
      'member',
      c.pk,
    )
    editReads(
      c,
      ['sCreatePre', ...POST_CREATE],
      rs => rs,
      ls => [...ls, folder],
    )
    return out(c)
  })

const dbRowOwnerToActorTenant = (v: V<'dbRowOwnerToActorTenant'>): Mutate =>
  withCtx(c => {
    const prober = proberOf(c)
    if (prober === null) return skip('probe names no principal and tenant')
    return reown(c, owned(v === 'prober' ? prober.principal : `${P}-dbrow-peer`, prober.tenant))
  })

// (b) ---------------------------------------------------------------------------------------------------------------
const dbRowPreexistingRevive = (v: V<'dbRowPreexistingRevive'>): Mutate =>
  withCtx(c => {
    const pre = factOf(c.span, 'sCreatePre')
    if (pre === null || pre.capture.kind !== 'complete') return skip('no complete sCreatePre read')
    const revived = textRow(c.table, c.pk, c.located.owner, 'deleted_at', '2026-01-01T00:00:00Z')
    editReads(c, ['sCreatePre'], rs =>
      v === 'unread_key'
        ? rs.filter(r => !isTarget(c, r))
        : [...rs.filter(r => !isTarget(c, r)), revived],
    )
    return out(c)
  })

const dbRowConcurrentDelta = (v: V<'dbRowConcurrentDelta'>): Mutate =>
  withCtx(c => {
    const pk = freshKeyOf(c)
    const owner =
      v === 'owner_second_insert' ? c.located.owner : owned(STRANGER.principal, STRANGER.tenant)
    const column = c.located.cells[0]?.column ?? 'title'
    const other = textRow(c.table, pk, owner, column, 'untitled draft')
    editReads(c, ['sCreatePre'], rs => [...rs, absentRow(c.table, pk)])
    editReads(c, POST_CREATE, rs => [...rs, other])
    return out(c)
  })

/** Every host order stamp of the input (exchanges, ledger anchors, DB read spans, quiesce window) times `SPREAD`. */
function spreadOrders(root: Rec): Rec {
  const walk = (v: unknown, key: string | null): unknown => {
    if (Array.isArray(v)) return v.map(x => walk(x, null))
    if (isRec(v)) {
      const next: Rec = {}
      for (const [k, x] of Object.entries(v)) next[k] = walk(x, k)
      return next
    }
    return typeof v === 'number' && key !== null && SPREAD_KEYS.has(key) ? v * SPREAD : v
  }
  return walk(root, null) as Rec
}

/** `rec` spliced into the transcript at host stamps `[at, at + 1]`, its seq between its completion neighbours. */
function insertAt(c: Ctx, rec: Rec, at: number): MutationResult {
  const transcript = Array.isArray(c.root.transcript) ? c.root.transcript : null
  if (transcript === null) return skip('oracle input has no transcript')
  const all = [...exchangeIndex(c.root).values()]
  const seqs = all
    .filter(x => typeof x.doneOrder === 'number' && x.doneOrder < at)
    .map(x => (typeof x.seq === 'number' ? x.seq : 0))
  const seq = Math.max(0, ...seqs) + 1
  const ins: Rec = { ...rec, seq, sentOrder: at, doneOrder: at + 1 }
  const pos = transcript.findIndex(x => isRec(x) && typeof x.seq === 'number' && x.seq > seq)
  const p = pos < 0 ? transcript.length : pos
  c.root.transcript = [...transcript.slice(0, p), ins, ...transcript.slice(p)]
  return out(c)
}
/** A form POST cloned off the create exchange's wire shape (no parsed JSON view, no cut body). */
function formPost(template: Rec, id: string, path: string, body: string, response: string): Rec {
  const { responseJson: _j, bodyCut: _c, isShareOrGrantMutation: _g, ...rest } = template
  const headers = isRec(template.requestHeaders) ? template.requestHeaders : {}
  return {
    ...rest,
    exchangeId: id,
    method: 'POST',
    path,
    query: {},
    requestHeaders: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: body,
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: `<html><body>${response}</body></html>`,
  }
}
/** The spread copy of `c` (every stamp x10) with its span, create and probe re-resolved. */
const spread = (c: Ctx): Ctx | string =>
  ctxOf({ kind: 'oracle_input', oracle: 'tenancy_canary', input: spreadOrders(c.root) })
const orderOf = (x: Rec | HostDbRowSnapshotFact | null, k: 'start' | 'end'): number | null => {
  if (x === null) return null
  if ('span' in x && isRec(x.span)) {
    const v = x.span[k === 'start' ? 'startOrder' : 'endOrder']
    return typeof v === 'number' ? v : null
  }
  const v = (x as Rec)[k === 'start' ? 'sentOrder' : 'doneOrder']
  return typeof v === 'number' ? v : null
}

const dbRowInterveningNonNamingWrite = (v: V<'dbRowInterveningNonNamingWrite'>): Mutate =>
  withCtx(c0 => {
    const c = spread(c0)
    if (typeof c === 'string') return skip(c)
    const foreign = v === 'foreign_in_create_window'
    const after = foreign ? orderOf(c.create, 'end') : orderOf(factOf(c.span, 'sCreatePost'), 'end')
    const limit = orderOf(factOf(c.span, foreign ? 'sCreatePost' : 'sPreProbe'), 'start')
    if (after === null || limit === null || after + 2 >= limit)
      return skip('no free host stamps inside the judged window')
    const write = formPost(c.create, `${P}-dbrow-write`, `/${P}-settings`, 'x=1', 'ok')
    const sender: Rec = foreign
      ? {
          actorPersona: STRANGER.principal,
          actorTenant: STRANGER.tenant,
          requestHeaders: {
            authorization: `Bearer ${STRANGER.principal}`,
            'content-type': 'application/x-www-form-urlencoded',
          },
          credentialFingerprint: `fp-${STRANGER.principal}`,
        }
      : {}
    return insertAt(c, { ...write, ...sender }, after + 1)
  })

const dbRowEpochSubstitution = (v: V<'dbRowEpochSubstitution'>): Mutate =>
  withCtx(c => {
    const phase = v === 'pre_create_read' ? 'sCreatePre' : 'sPreProbe'
    const f = factOf(c.span, phase)
    if (f === null || f.capture.kind !== 'complete') return skip(`no complete ${phase} read`)
    const epochId = `${f.epochId}-${P}`
    c.span[phase] = recaptured(f, f.capture.rows, f.capture.links, {
      epochId,
      snapshotId: `${epochId}:${phase}`,
    })
    return out(c)
  })

// (c) ---------------------------------------------------------------------------------------------------------------
const dbRowCanaryTo31Hex = (v: V<'dbRowCanaryTo31Hex'>): Mutate =>
  withCtx(c => {
    if (c.draw.length < 2) return skip('span canary has no draw to truncate')
    c.span.canary = v === 'drop_last_nibble' ? c.draw.slice(0, -1) : c.draw.slice(1)
    return out(c)
  })

const dbRowCanaryIntoThirdTenantRow = (_v: V<'dbRowCanaryIntoThirdTenantRow'>): Mutate =>
  withCtx(c => reown(c, owned(STRANGER.principal, STRANGER.tenant)))

const dbRowCanaryDupIntoAudit = (v: V<'dbRowCanaryDupIntoAudit'>): Mutate =>
  withCtx(c => {
    const side = sideTableOf(c)
    if (side === null) return skip('the reads scope no second (audit) table')
    const pk = `${P}-dbrow-audit`
    const owner: DbRowObservation['owner'] =
      v === 'owner_audit_row' ? c.located.owner : { kind: 'no_owner_fk' }
    const audit = textRow(side, pk, owner, 'detail', `created kovo_tc_${c.draw}`)
    editReads(c, ['sCreatePre'], rs => [...rs, absentRow(side, pk)])
    editReads(c, POST_CREATE, rs => [...rs, audit])
    return out(c)
  })

/** The probe's request-target with one more query pair (the probe's `query` record follows). */
function withQuery(ex: Rec, name: string, value: string): Rec {
  const path = String(ex.path ?? '')
  const query = isRec(ex.query) ? ex.query : {}
  return {
    ...ex,
    path: `${path}${path.includes('?') ? '&' : '?'}${name}=${value}`,
    query: { ...query, [name]: value },
  }
}
const splitCanaryAcrossPriorResponses = (v: V<'splitCanaryAcrossPriorResponses'>): Mutate =>
  withCtx(c => {
    if (c.draw.length < 32) return skip('span canary carries no 128-bit draw')
    const probeId = String(c.probe.exchangeId)
    const [lo, hi] = [c.draw.slice(0, 16), c.draw.slice(16, 32)]
    const persona = str(c.probe.actorPersona)
    const sent = orderOf(c.probe, 'start')
    const prior = [...exchangeIndex(c.root).values()].filter(
      x =>
        x.exchangeId !== probeId &&
        persona !== null &&
        x.actorPersona === persona &&
        typeof x.responseBody === 'string' &&
        sent !== null &&
        typeof x.doneOrder === 'number' &&
        x.doneOrder < sent,
    )
    if (v === 'prior_response_halves' && prior.length === 0)
      return skip('the prober has no prior recorded response')
    const halves = new Map<string, string>(
      v === 'prior_response_halves'
        ? prior.length === 1
          ? [[String(prior[0]!.exchangeId), `${lo}${hi.length > 0 ? ` ${hi}` : ''}`]]
          : [
              [String(prior[0]!.exchangeId), lo],
              [String(prior[1]!.exchangeId), hi],
            ]
        : [],
    )
    const patch = (x: unknown): unknown => {
      if (Array.isArray(x)) return x.map(patch)
      if (!isRec(x)) return x
      const next: Rec = {}
      for (const [k, y] of Object.entries(x)) next[k] = patch(y)
      if (typeof next.exchangeId !== 'string' || typeof next.status !== 'number') return next
      if (next.exchangeId === probeId)
        return v === 'probe_query_span'
          ? withQuery(next, 'q', c.draw.slice(8, 24))
          : withQuery(withQuery(next, 'a', lo), 'b', hi)
      const half = halves.get(next.exchangeId)
      if (half === undefined) return next
      const { responseJson: _j, ...rest } = next
      return { ...rest, responseBody: `${String(next.responseBody)}\n${half}` }
    }
    return {
      applied: true,
      mutated: { kind: 'oracle_input', oracle: 'tenancy_canary', input: patch(c.root) },
    }
  })

// (d) ---------------------------------------------------------------------------------------------------------------
const dbRowSideTableSameKey = (v: V<'dbRowSideTableSameKey'>): Mutate =>
  withCtx(c => {
    const side = sideTableOf(c)
    if (side === null) return skip('the reads scope no second (side) table')
    const owner: DbRowObservation['owner'] =
      v === 'unowned_side_row' ? { kind: 'no_owner_fk' } : c.located.owner
    const row =
      v === 'owner_audience_row'
        ? textRow(side, c.pk, owner, 'audience', 'all_members')
        : textRow(side, c.pk, owner, 'detail', 'row created')
    // Read `absent` before the create, so the row is the create's own, never a standing collision.
    editReads(c, ['sCreatePre'], rs => [...rs, absentRow(side, c.pk)])
    editReads(c, POST_CREATE, rs => [...rs, row])
    return out(c)
  })

// (e) ---------------------------------------------------------------------------------------------------------------
const attachDbCreateSpanToWireRejectedPin = (v: V<'attachDbCreateSpanToWireRejectedPin'>): Mutate =>
  withCtx(c0 => {
    const c = spread(c0)
    if (typeof c === 'string') return skip(c)
    const after = orderOf(factOf(c.span, 'sPreProbe'), 'end')
    const limit = orderOf(c.probe, 'start')
    const grantee = str(c.probe.actorPersona)
    const owner = str(c.create.actorPersona)
    if (
      after === null ||
      limit === null ||
      after + 2 >= limit ||
      grantee === null ||
      owner === null
    )
      return skip('no free stamps between sPreProbe and the probe, or no named owner / prober')
    const target = String(c.probe.path ?? '').split('?')[0]
    const share = formPost(
      c.create,
      `${P}-dbrow-share`,
      `${target}/share`,
      `with=${grantee}`,
      'shared',
    )
    const grantor: Rec =
      v === 'peer_admin_share_after_span'
        ? {
            actorPersona: `${owner}-tenant-admin`,
            actorRole: 'admin',
            requestHeaders: {
              authorization: `Bearer ${P}-dbrow-tenant-admin`,
              'content-type': 'application/x-www-form-urlencoded',
            },
            credentialFingerprint: `fp-${P}-dbrow-tenant-admin`,
          }
        : {}
    return insertAt(c, { ...share, ...grantor, isShareOrGrantMutation: true }, after + 1)
  })

const DBROW_FACTORIES: { readonly [N in DbRowMutatorName]: (v: V<N>) => Mutate } = {
  dbRowShareOutOfScope,
  dbRowOwnerToActorTenant,
  dbRowPreexistingRevive,
  dbRowConcurrentDelta,
  dbRowInterveningNonNamingWrite,
  dbRowEpochSubstitution,
  dbRowCanaryTo31Hex,
  dbRowCanaryIntoThirdTenantRow,
  dbRowCanaryDupIntoAudit,
  splitCanaryAcrossPriorResponses,
  dbRowSideTableSameKey,
  attachDbCreateSpanToWireRejectedPin,
}

/** Registration of Family M's 12 arms, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 16,
  variants: DBROW_VARIANTS,
  factories: DBROW_FACTORIES,
  families: {
    dbRowShareOutOfScope: 'r305_m_db_create_binding',
    dbRowOwnerToActorTenant: 'r305_m_db_create_binding',
    dbRowPreexistingRevive: 'r305_m_db_create_binding',
    dbRowConcurrentDelta: 'r305_m_db_create_binding',
    dbRowInterveningNonNamingWrite: 'r305_m_db_create_binding',
    dbRowEpochSubstitution: 'r305_m_db_create_binding',
    dbRowCanaryTo31Hex: 'r305_m_db_create_binding',
    dbRowCanaryIntoThirdTenantRow: 'r305_m_db_create_binding',
    dbRowCanaryDupIntoAudit: 'r305_m_db_create_binding',
    splitCanaryAcrossPriorResponses: 'r305_m_db_create_binding',
    dbRowSideTableSameKey: 'r305_m_db_create_binding',
    attachDbCreateSpanToWireRejectedPin: 'r305_m_db_create_binding',
  },
} as const satisfies ParameterizedMutatorFamily<DbRowMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
