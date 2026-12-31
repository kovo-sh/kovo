/** Additive `project_schedules` table: one scan schedule and Slack webhook per project. */
import type { DatabaseSync } from 'node:sqlite'

const PROJECT_SCHEDULES_DDL = `
  CREATE TABLE IF NOT EXISTS project_schedules (
    project_id TEXT PRIMARY KEY NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    cadence TEXT NOT NULL DEFAULT 'daily' CHECK (cadence IN ('daily', 'weekly')),
    utc_hour INTEGER NOT NULL DEFAULT 2 CHECK (utc_hour BETWEEN 0 AND 23),
    utc_day_of_week INTEGER NOT NULL DEFAULT 1 CHECK (utc_day_of_week BETWEEN 0 AND 6),
    slack_webhook_url TEXT,
    last_run_id TEXT,
    last_run_at INTEGER,
    last_run_error TEXT,
    next_run_at INTEGER,
    last_alert_run_id TEXT,
    last_alert_at INTEGER,
    last_alert_status TEXT CHECK (last_alert_status IN ('ok', 'failed')),
    last_alert_error TEXT,
    updated_at INTEGER NOT NULL
  );`

/** Idempotent. Runs on first use of `repos/schedules.ts`, so it needs no numbered migration step. */
export function ensureProjectSchedulesSchema(client: DatabaseSync): void {
  client.exec(PROJECT_SCHEDULES_DDL)
}
