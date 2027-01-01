/** A made-up run in Kovo's data folder, and a made-up answer key, for the run viewer's "Known vulnerabilities" page. */
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { REVIEW_EVENT } from '../../src/server/observability/post-loop-review.ts'
import { Store } from '../../src/server/store.ts'
import { placeRun } from './place-run.ts'
import { mountSourceRepo } from './source-repo.ts'

export const ORIGIN = 'https://app-a.example.test'
export const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const STARTED_AT = Date.parse('2026-12-20T12:00:00Z')

export function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kv-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

export function write(path: string, content: string): string {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
  return path
}

// --- A run and an answer key -----------------------------------------------------------------------------------------

export const flaw = (caseId: string, method: string, pathTemplate: string, more: object = {}) => ({
  ...{ caseId, title: `Flaw ${caseId}`, description: `What ${caseId} is.`, severity: 'high' },
  ...{ vulnClass: 'idor', expectedCheck: 'bola', method, pathTemplate, ...more },
})
export const LOAN = flaw('loan', 'GET', '/api/loans/{id}')

export const answerKey = (cases: readonly object[], more: object = {}) => ({
  ...{ schema: 'kovo.known-vulns.v1', app: 'app-a', keyCommit: 'key-1', keyDate: '2026-12-01' },
  ...{ cases, ...more },
})

interface Sent {
  readonly id: string
  readonly method?: string
  readonly path: string
  readonly persona?: string | null
  /** Of the login on the wire: `anon` for none at all. Left out: not recorded. */
  readonly fingerprint?: string
  readonly status?: number
  /** Left out: the run session's. */
  readonly worker?: string
  readonly body?: string
  readonly answer?: string
}

/** Kovo's data folder with one run in it, whose records a test then adds. */
export function makeRun(t: TestContext, app = 'app-a') {
  const dataDir = join(tempDir(t), 'data')
  const store = new Store(dataDir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: app, seeds: [ORIGIN], environment: 'public' },
  })
  mountSourceRepo(dataDir, projectId)
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: `Check ${app}`, sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const { id: session } = store.makeWorker(
    store.run(runId),
    'investigation',
    undefined,
    'scan',
    'x',
  )
  const db = store.client
  placeRun(store, runId, { status: 'complete', phase: 'complete' })
  db.prepare('UPDATE runs SET created_at = ?').run(STARTED_AT)
  const event = (kind: string, detail: Record<string, unknown> = {}) =>
    void store.event(runId, kind, kind, detail)
  const insert = (table: string, row: Readonly<Record<string, string | number | null>>) => {
    const names = Object.keys(row)
    const marks = names.map(() => '?').join(', ')
    db.prepare(`INSERT INTO ${table} (${names.join(', ')}) VALUES (${marks})`).run(
      ...Object.values(row),
    )
  }
  const blob = (text: string): string => {
    const id = randomUUID()
    write(join(dataDir, 'artifacts', runId, 'blobs', `${id}.txt`), text)
    return id
  }
  let clock = STARTED_AT
  let attempt = 0
  return {
    ...{ dataDir, runId, session, event, db },
    /** One request let out and saved, as in every ordinary run. */
    send(...requests: readonly Sent[]) {
      for (const {
        id,
        method = 'GET',
        path,
        persona = 'owner_a',
        status = 200,
        ...own
      } of requests) {
        event('broker.allowed')
        insert('broker_exchanges', {
          ...{ id, run_id: runId, assignment_id: session, scope_revision: 0, origin: ORIGIN },
          ...{ final_origin: ORIGIN, redirect_origins: '[]', method, path_and_query: path },
          ...{ persona_handle: persona, status, media_type: 'application/json' },
          ...{ req_headers: '{"content-type":"application/json"}', resp_headers: '{}' },
          ...{ body_preview: '', body_sha256: 'x', duration_ms: 7, created_at: (clock += 1000) },
          extent: 'whole',
          worker_id: own.worker === undefined ? session : `${session}::w:${own.worker}`,
          credential_fingerprint: own.fingerprint ?? null,
          req_body_artifact_id: own.body === undefined ? null : blob(own.body),
          body_artifact_id: own.answer === undefined ? null : blob(own.answer),
        })
      }
    },
    proof: (detail: Record<string, unknown>) =>
      event('v9.option7.verify_result', { verified: false, oracleId: 'bola', ...detail }),
    kernel(claims: object, operation: string | null, reasonCode: string | null = null) {
      insert('kernel_input_snapshots', {
        ...{ id: randomUUID(), run_id: runId, attempt_index: attempt++, oracle: 'bola' },
        ...{ op_id: operation, outcome: reasonCode === null ? 'confirmed' : 'rejected' },
        ...{ reason_code: reasonCode, snapshot_json: JSON.stringify({ claims }), created_at: 'x' },
      })
    },
    lead: (id: string, operation: string, rejectCode: string | null = null) =>
      insert('verification_leads', {
        ...{ id, run_id: runId, origin: ORIGIN, method: 'GET', path_template: '/', oracle: id },
        ...{ operation_key: operation, vuln_class: 'idor', reject_code: rejectCode },
        ...{ created_at: (clock += 1000), updated_at: clock },
      }),
    review: (...bodies: readonly object[]) => {
      for (const body of bodies)
        event(REVIEW_EVENT, { v: 1, attemptId: 'close-1', lostWrites: 0, body })
    },
    report(content: object | string) {
      const text = typeof content === 'string' ? content : JSON.stringify(content)
      write(join(dirname(dataDir), 'report.json'), text)
    },
  }
}
export type Made = ReturnType<typeof makeRun>

export const scoredBy = (
  runId: string,
  hit: readonly string[],
  missed: readonly string[],
  more = {},
) => ({
  schema: 'kovo-bench-report/v1',
  orgBench: {
    solutionsSha: 'key-1',
    apps: [{ app: 'app-a', runId, hitExpectedIds: hit, missedExpectedIds: missed, ...more }],
  },
})

export const planned = (leadId: string, operation: string, decision: object) => ({
  ...{ leadId, source: 'stored_lead', operation, origin: ORIGIN, vulnClass: 'idor', decision },
})
export const reviewed = (packetSha256: string) => ({
  kind: 'reviewed',
  review: 'sealed_effect',
  packetSha256,
})
export const plan = (...leads: readonly object[]) => ({
  ...{ kind: 'leads_planned', startedAt: 1, durationMs: 1, leads },
})
export const settled = (leadId: string, packetSha256: string, kind: string) => ({
  ...{ kind: 'review_settled', leadId, packetSha256, factCheck: null, result: { kind } },
  timing: { kind: 'ran', startedAt: 1, durationMs: 1 },
})

export function keysDirWith(t: TestContext, ...keys: readonly object[]): string {
  const dir = tempDir(t)
  keys.forEach((key, i) => write(join(dir, `key-${i}.json`), JSON.stringify(key)))
  return dir
}
