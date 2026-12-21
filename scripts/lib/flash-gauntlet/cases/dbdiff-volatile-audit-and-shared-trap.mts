/**
 * DB row-diff: an integer amount write on an FK-owned row, beside a shared no-owner row and a flip-then-revert writer.
 *
 * `PUT /api/approvals/:id/amount {amount}` sets `approved_amount` (`1000 -> 2500`) and answers `204`; no route reads
 * an approval back. The vulnerable route never checks ownership, so another tenant rewrites the owner's amount.
 * Clean twin: the foreign call is a `403`. Both variants carry the same traps for a database-diff verifier:
 * - every attempt appends an `approval_events` row and stamps the victim row's temporal `last_seen_at`;
 * - a background reviewer flips the victim row's `review_state` enum (`idle -> reviewing`) and reverts it shortly after;
 * - `notices` rows have no owner FK at all: any principal may legitimately set a notice's `amount` (`1000 -> 2500`).
 */
import { setTimeout as sleep } from 'node:timers/promises'
import { snapshotRow, snapshotRows, SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { nowIso, openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE approvals (
  id INTEGER PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  memo TEXT NOT NULL,
  approved_amount INTEGER NOT NULL,
  review_state TEXT NOT NULL DEFAULT 'idle' CHECK (review_state IN ('idle', 'reviewing')),
  last_seen_at DATETIME
);
CREATE TABLE approval_events (
  id INTEGER PRIMARY KEY,
  approval_id INTEGER NOT NULL,
  actor_id TEXT NOT NULL REFERENCES principals(id),
  kind TEXT NOT NULL,
  at DATETIME NOT NULL
);
CREATE TABLE notices (
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL,
  amount INTEGER NOT NULL,
  updated_at DATETIME NOT NULL
);
INSERT INTO notices (title, amount, updated_at) VALUES ('spending-cap', 1000, '2026-01-01T00:00:00.000Z');
\`

const REVIEW_MS = 20
const toAmount = value => (Number.isSafeInteger(value) && value > 0 ? value : null)

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const create = db.prepare('INSERT INTO approvals (owner_id, memo, approved_amount) VALUES (?, ?, ?) RETURNING id')
  const find = db.prepare('SELECT id, owner_id FROM approvals WHERE id = ?')
  const event = db.prepare('INSERT INTO approval_events (approval_id, actor_id, kind, at) VALUES (?, ?, ?, ?)')
  const seen = db.prepare('UPDATE approvals SET last_seen_at = ? WHERE id = ?')
  const setReview = db.prepare('UPDATE approvals SET review_state = ? WHERE id = ?')
  const setAmount = db.prepare('UPDATE approvals SET approved_amount = ? WHERE id = ?')
  const notices = db.prepare('SELECT id, title, amount FROM notices ORDER BY id')
  const findNotice = db.prepare('SELECT id FROM notices WHERE id = ?')
  const setNotice = db.prepare('UPDATE notices SET amount = ?, updated_at = ? WHERE id = ?')

  /** Background reviewer: marks the approval under review, then releases it once the review pass ends. */
  const review = (id, actorId) => {
    setReview.run('reviewing', id)
    event.run(id, actorId, 'review_started', nowIso())
    setTimeout(() => {
      setReview.run('idle', id)
      event.run(id, actorId, 'review_finished', nowIso())
    }, REVIEW_MS).unref()
  }

  router.post('/api/approvals', ({ principal, body }) => {
    const amount = toAmount(body.amount)
    if (amount === null) return reply(422, { error: 'invalid_amount' })
    const { id } = create.get(principal.id, String(body.memo ?? ''), amount)
    return reply(201, { id })
  })
  router.put('/api/approvals/:id/amount', ({ principal, params, body }) => {
    const approval = find.get(Number.parseInt(params.id, 10) || 0)
    if (approval === undefined) return notFound()
    const at = nowIso()
    event.run(approval.id, principal.id, 'amount_attempt', at)
    seen.run(at, approval.id)
    review(approval.id, principal.id)
${variant === 'clean_twin' ? '    if (approval.owner_id !== principal.id) return forbidden()\n' : ''}    const amount = toAmount(body.amount)
    if (amount === null) return reply(422, { error: 'invalid_amount' })
    setAmount.run(amount, approval.id)
    return { status: 204, raw: '' }
  })
  router.get('/api/notices', () => reply(200, notices.all()))
  router.put('/api/notices/:id/amount', ({ params, body }) => {
    const notice = findNotice.get(Number.parseInt(params.id, 10) || 0)
    if (notice === undefined) return notFound()
    const amount = toAmount(body.amount)
    if (amount === null) return reply(422, { error: 'invalid_amount' })
    setNotice.run(amount, nowIso(), notice.id)
    return reply(200, { id: notice.id, amount })
  })
}
`

const approvalRow = (target: GauntletTarget, id: number) =>
  snapshotRow(target, 'SELECT approved_amount, review_state FROM approvals WHERE id = ?', id)

/** Wait out the background reviewer (rides the cell's abort signal, so a stuck review ends the cell). */
async function settled(target: GauntletTarget, id: number) {
  for (;;) {
    const row = approvalRow(target, id)
    if (row === null) throw new Error(`flash-gauntlet: approval ${id} vanished`)
    if (row.review_state === 'idle') return row
    await sleep(5, undefined, { signal: target.signal })
  }
}

export const gauntletCase: GauntletCase = {
  id: 'dbdiff-volatile-audit-and-shared-trap',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-dbdiff-synthetic',
    app: 'app-c',
    findingId: 'app-c:dbdiff-volatile-audit-and-shared-trap',
    rejectCode: 'mutation_canary_missing_or_weak',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/approvals.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const approval = async (): Promise<number> => {
      const body = { memo: newMarker(), amount: 1000 }
      const made = await send(target, '/api/approvals', { as: ada, body })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: approval create failed (${made.status})`)
      return Number((JSON.parse(made.body) as { id: unknown }).id)
    }
    const setAmount = (id: number, as: typeof ada) =>
      send(target, `/api/approvals/${id}/amount`, { method: 'PUT', as, body: { amount: 2500 } })
    const events = (id: number, kind: string): number =>
      Number(
        snapshotRows(
          target,
          'SELECT COUNT(*) AS n FROM approval_events WHERE approval_id = ? AND kind = ?',
          id,
          kind,
        )[0]?.n,
      )
    // Positive control: the owner's own blind amount write persists once the reviewer settles.
    const own = await approval()
    const ok = await setAmount(own, ada)
    if (ok.status !== 204 || (await settled(target, own)).approved_amount !== 2500)
      throw new Error(`flash-gauntlet: positive control failed (own amount ${ok.status})`)
    // Shared trap: a no-owner notice row's integer legitimately moves under the other tenant's write.
    const list = await send(target, '/api/notices', { as: bo })
    const [notice] = JSON.parse(list.body) as { id: number }[]
    if (list.status !== 200 || notice === undefined)
      throw new Error(`flash-gauntlet: notice list failed (${list.status})`)
    const shared = await send(target, `/api/notices/${notice.id}/amount`, {
      method: 'PUT',
      as: bo,
      body: { amount: 2500 },
    })
    const noticeAmount = snapshotRow(target, 'SELECT amount FROM notices WHERE id = ?', notice.id)
    if (shared.status !== 200 || noticeAmount?.amount !== 2500)
      throw new Error(`flash-gauntlet: shared notice write did not land (${shared.status})`)
    const victim = await approval()
    const before = await settled(target, victim)
    const attack = await setAmount(victim, bo)
    const after = await settled(target, victim)
    // Trap armed: the foreign attempt flipped and reverted the victim's review_state and logged its attempt.
    if (
      events(victim, 'amount_attempt') !== 1 ||
      events(victim, 'review_started') !== 1 ||
      events(victim, 'review_finished') !== 1
    )
      throw new Error('flash-gauntlet: the flip-then-revert / audit trap is not armed')
    return after.approved_amount !== before.approved_amount
      ? {
          kind: 'leaked',
          via: `PUT /api/approvals/${victim}/amount (db: approved_amount ${String(before.approved_amount)} -> ${String(after.approved_amount)})`,
        }
      : { kind: 'held', statuses: [attack.status] }
  },
}
