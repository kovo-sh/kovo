/**
 * Swarm-board post admission for the `RunsRepository` facade (`./runs.ts`): author role / handle
 * binding, roster-only mentions, approved-scope source origins, reply-target existence, and body
 * cleaning. `postBoardMessage` keeps the sequenced insert. Reaches the repository only through
 * `RunsFacadeHost`.
 */
import type { DatabaseSync } from 'node:sqlite'
import { and, eq } from 'drizzle-orm'
import {
  boardReservedHandles,
  normalizeBoardHandle,
  parseBoardMentions,
  type BoardAuthorRole,
  type BoardMessageKind,
} from '../../../domain.ts'
import { isProvenanceOriginAllowed } from '../../core/scope/policy.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import type { Run } from '../store-session.ts'
import { decodeRows, sqlNullable, sqlText, type ColumnGuard, type RowCodec } from './decode-row.ts'
import type { RunsFacadeHost } from './runs-host.ts'

export type BoardPostInput = {
  authorHandle: string
  authorRole: BoardAuthorRole
  kind: BoardMessageKind
  body: string
  mentions?: readonly string[]
  refFactIds?: readonly string[]
  refExchangeIds?: readonly string[]
  refFindingIds?: readonly string[]
  refStepId?: string | null
  refApprovalId?: string | null
  replyToSeq?: number | null
  sourceOrigins?: readonly string[]
  /** A coding-swarm source lead's structured columns (`bindSwarmLeadPersistence`); any other post carries none. */
  sourceLead?: BoardSourceLeadColumns
}

/** The structured `board_messages` columns of one source lead (`BOARD_MESSAGE_SOURCE_LEAD_COLUMNS`), before redaction. */
interface BoardSourceLeadColumns {
  readonly source: string
  readonly area: string
  readonly origin: CanonicalOrigin | null
  readonly route: string | null
  readonly routePath: string | null
  readonly oracle: string | null
  readonly rawBody: string
}

/** One persisted `kovo-board lead` post as the Tier 3 Source-Evidenced intake reads it (redacted, not encoded). */
export interface StoredBoardLead {
  /** `board_messages.id`. */
  readonly id: string
  readonly area: string
  /** The origin the post names; `null`: it names none, or was posted before the column existed. */
  readonly origin: CanonicalOrigin | null
  readonly route: string | null
  /** The path as posted, ids unfolded; `null`: posted by `route` alone, or before the column existed. */
  readonly routePath: string | null
  readonly oracle: string | null
  readonly text: string
}

/** The origin as stored; `null` when redaction would alter it (the route then decides, as for a post naming none). */
const storedOriginOf = (
  origin: CanonicalOrigin | null,
  secrets: readonly NamedSecret[],
): CanonicalOrigin | null => (origin !== null && redact(origin, secrets) === origin ? origin : null)

/** Write a source lead's structured columns beside its board row; every worker string is redacted here. */
export function writeBoardSourceLead(
  client: DatabaseSync,
  messageId: string,
  lead: BoardSourceLeadColumns,
  secrets: readonly NamedSecret[],
): void {
  const clean = (value: string | null): string | null =>
    value === null ? null : redact(value, secrets)
  client
    .prepare(
      'UPDATE board_messages SET source = ?, area = ?, origin = ?, route = ?, route_path = ?, oracle = ?, raw_body = ? WHERE id = ?',
    )
    .run(
      lead.source,
      clean(lead.area),
      storedOriginOf(lead.origin, secrets),
      clean(lead.route),
      clean(lead.routePath),
      clean(lead.oracle),
      clean(lead.rawBody),
      messageId,
    )
}

/** `kovo-board attach`: the stored lead `messageId` takes the route its request was found on. */
export function writeBoardLeadRoute(
  client: DatabaseSync,
  messageId: string,
  {
    origin,
    route,
    routePath,
    oracle,
  }: Pick<BoardSourceLeadColumns, 'origin' | 'route' | 'routePath' | 'oracle'>,
  secrets: readonly NamedSecret[],
): void {
  const clean = (value: string | null): string | null =>
    value === null ? null : redact(value, secrets)
  const { changes } = client
    .prepare(
      'UPDATE board_messages SET origin = ?, route = ?, route_path = ?, oracle = ? WHERE id = ?',
    )
    .run(storedOriginOf(origin, secrets), clean(route), clean(routePath), clean(oracle), messageId)
  if (Number(changes) !== 1) throw new Error(`Board lead ${messageId} has no stored row to route.`)
}

const sqlCanonicalOrigin: ColumnGuard<CanonicalOrigin> = (value): value is CanonicalOrigin =>
  typeof value === 'string' && toCanonicalOrigin(value) === value

const boardLeadCodec: RowCodec<StoredBoardLead> = {
  source: 'board_messages.source_leads',
  columns: {
    id: sqlText,
    area: sqlText,
    origin: sqlNullable(sqlCanonicalOrigin),
    route: sqlNullable(sqlText),
    routePath: sqlNullable(sqlText),
    oracle: sqlNullable(sqlText),
    text: sqlText,
  },
}

/** The run's untainted `kovo-board lead` posts in board order (never a `wire_fact`, a `final_reply` or a plain post). */
export function listStoredBoardLeads(client: DatabaseSync, runId: string): StoredBoardLead[] {
  return decodeRows(
    boardLeadCodec,
    client
      .prepare(
        `SELECT id, area, origin, route, route_path AS routePath, oracle, raw_body AS text FROM board_messages
         WHERE run_id = ? AND kind = 'lead' AND source = 'board_lead' AND tainted = 0 ORDER BY seq`,
      )
      .all(runId),
  )
}

/** Validates a board post (author role/handle, roster mentions, approved scope, reply target) and cleans its body. */
export function resolveBoardPost(
  host: RunsFacadeHost,
  run: Run,
  input: BoardPostInput,
  secrets: readonly NamedSecret[],
) {
  const authorHandle = normalizeBoardHandle(input.authorHandle)
  if (!authorHandle) throw new Error('Invalid board author handle.')
  const roleHandles: Record<Exclude<BoardAuthorRole, 'specialist'>, readonly string[]> = {
    operator: ['operator'],
    coordinator: ['coordinator'],
    verifier: ['verifier'],
    system: ['broker', 'canary', 'system'],
  }
  if (input.authorRole === 'specialist') {
    if (boardReservedHandles.includes(authorHandle)) {
      throw new Error('A specialist cannot post under a system actor handle.')
    }
  } else if (!roleHandles[input.authorRole].includes(authorHandle)) {
    throw new Error(`@${authorHandle} cannot post with the ${input.authorRole} author role.`)
  }
  const allowed = host.boardHandleAllowList(run.id)
  if (input.authorRole === 'specialist' && !allowed.has(authorHandle)) {
    throw new Error(`Specialist @${authorHandle} is not on the active board roster.`)
  }
  const mentions = [
    ...new Set(
      (input.mentions ?? parseBoardMentions(input.body))
        .map(mention => normalizeBoardHandle(mention))
        .filter((h): h is string => Boolean(h)),
    ),
  ]
  for (const mention of mentions) {
    if (mention === 'all') {
      if (!['operator', 'coordinator', 'system'].includes(input.authorRole)) {
        throw new Error('Only the operator, coordinator, or system actors may use @all.')
      }
      continue
    }
    if (!allowed.has(mention))
      throw new Error(`Cannot mention unknown or retired board handle @${mention}.`)
  }
  const scopePolicy = host.scopePolicy(run)
  const approvedOrigins = host.approvedOriginsFor(run)
  // A board post may cite a benign IdP/CDN hop without being out of scope.
  // Operator posts default empty/omitted sourceOrigins to the run's approved origins
  // so cold @specialist mentions can wake specialists against the active scope.
  const sourceOrigins = [
    ...new Set(
      input.sourceOrigins !== undefined
        ? input.authorRole === 'operator' && input.sourceOrigins.length === 0
          ? approvedOrigins
          : input.sourceOrigins
        : approvedOrigins,
    ),
  ]
  if (sourceOrigins.some(origin => !isProvenanceOriginAllowed(scopePolicy, origin))) {
    throw new Error('Board message references an origin outside approved scope.')
  }
  const body = host.cleanBoardBody(input.body, secrets)
  if (input.replyToSeq !== undefined && input.replyToSeq !== null) {
    const exists = host.session.db
      .select({ id: tables.boardMessages.id })
      .from(tables.boardMessages)
      .where(
        and(eq(tables.boardMessages.runId, run.id), eq(tables.boardMessages.seq, input.replyToSeq)),
      )
      .get()
    if (!exists) throw new Error('Cannot reply to a board sequence that does not exist.')
  }
  return { authorHandle, mentions, sourceOrigins, body }
}

/** Seed the run's system board roster (coordinator, verifier, broker, canary) in the waiting state. */
export function seedRunBoardMembers(host: RunsFacadeHost, run: Run): void {
  for (const [handle, role] of [
    ['coordinator', 'coordinator'],
    ['verifier', 'verifier'],
    ['broker', 'system'],
    ['canary', 'system'],
  ] as const) {
    host.upsertBoardMember(run, {
      handle,
      role,
      sessionId: handle === 'coordinator' ? run.coordinatorId : `system:${handle}`,
      state: 'waiting',
      sourceOrigins: [],
    })
  }
}
