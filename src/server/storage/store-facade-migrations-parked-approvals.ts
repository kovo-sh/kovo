/**
 * Nothing gives an approval any more: the queue that asked the operator is gone, and so are a project's write rules. A database
 * of an older Kovo may still hold work that waits for one. It ends closed, never approved, and the scan's history says so.
 */
import { redact } from '../redact.ts'
import type { MigrationContext, MigrationStep } from './store-session.ts'

const NO_APPROVALS = 'Kovo no longer asks for approvals'

/**
 * Part of step v22, before it drops `approval_requests`: each request still open becomes an event of its run, which
 * keeps what was asked. Nothing was sent for it.
 */
export function keepOpenApprovalRequests(ctx: MigrationContext): void {
  if (!ctx.tableExists('approval_requests')) return
  const open = ctx.client
    .prepare(
      `SELECT a.id, a.run_id, a.assignment_id, a.origin, a.method, a.path_and_query, a.persona_handle, a.rationale,
         a.created_at, r.workspace_id
       FROM approval_requests a JOIN runs r ON r.id = a.run_id
       WHERE a.status = 'pending' ORDER BY a.created_at, a.id`,
    )
    .all()
  const note = ctx.client.prepare(
    `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
     VALUES (?, ?, 'approval.retired', ?, ?, ?)`,
  )
  const now = Date.now()
  for (const row of open) {
    const method = String(row.method)
    const origin = String(row.origin)
    const pathAndQuery = redact(String(row.path_and_query))
    note.run(
      String(row.workspace_id),
      String(row.run_id),
      `${NO_APPROVALS}: the request ${method} ${origin}${pathAndQuery} was waiting for one and was not sent.`,
      JSON.stringify({
        approvalId: row.id,
        assignmentId: row.assignment_id,
        method,
        origin,
        pathAndQuery,
        personaHandle: row.persona_handle,
        rationale: redact(String(row.rationale)),
        requestedAt: row.created_at,
      }),
      now,
    )
  }
}

/** Migration v24: cancels the workers that wait for an approval, each with the reason, and drops the write rules of projects. */
export const PARKED_APPROVALS_MIGRATION: MigrationStep = {
  version: 24,
  name: 'v24_parked_approvals_and_write_rules',
  up(ctx) {
    const { client } = ctx
    client
      .prepare(
        `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
         SELECT r.workspace_id, a.run_id, 'worker.canceled', a.title || ' canceled: it was waiting for an approval. ' || ?,
           json_object('assignmentId', a.id, 'reason', 'approvals_retired'), ?
         FROM assignments a JOIN runs r ON r.id = a.run_id
         WHERE a.status = 'waiting_approval' ORDER BY a.created_at, a.id`,
      )
      .run(`${NO_APPROVALS}.`, Date.now())
    client
      .prepare(
        `UPDATE assignments SET status = 'canceled', lease = NULL, lease_expires_at = NULL, approval_parked_at = NULL,
           outcome = coalesce(nullif(outcome, ''), ?)
         WHERE status = 'waiting_approval'`,
      )
      .run(`Canceled while waiting for an approval. ${NO_APPROVALS}.`)
    if (ctx.existingColumns('projects').has('sandbox_write_allowlist'))
      client.exec('ALTER TABLE projects DROP COLUMN sandbox_write_allowlist')
  },
}
