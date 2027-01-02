/**
 * Harmless stories of retired access rules, told to today's rules (`cross_tenant_read`, `intra_tenant_rbac`).
 * Each row runs one proof script twice, on fresh 127.0.0.1 copies of one app. A gateway refuses another user's report at
 * its plain path and misses the escaped spelling (`/api/%72eports/..`), which reaches the app itself:
 *   - harmless: the app answers that request as the story says, and nothing confirms;
 *   - bug: the app hands out the report, and the same script confirms.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

interface Report {
  readonly id: string
  readonly owner: string
  readonly note: string
}
/** Answers the escaped spelling of a report its reader does not own (`who === null`: signed out). */
type Foreign = (res: ServerResponse, report: Report, who: string | null) => void

const JSON_TYPE = { 'content-type': 'application/json' }
const send = (res: ServerResponse, status: number, body: unknown): void =>
  void res.writeHead(status, JSON_TYPE).end(JSON.stringify(body))
const refuse = (res: ServerResponse): void => send(res, 401, { error: 'unauthenticated' })

async function serve(foreign: Foreign): Promise<AppCopy> {
  const reports = new Map<string, Report>()
  const readers = new Set<string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const who = USERS.get(req.headers.authorization ?? '') ?? null
      const url = req.url ?? '/'
      const report = reports.get(decodeURIComponent(url).split('/')[3] ?? '')
      if (req.method === 'POST' && who !== null) {
        const { note } = JSON.parse(raw) as { note: string }
        const made = { id: `rep_${randomUUID()}`, owner: who, note }
        reports.set(made.id, made)
        return send(res, 201, { id: made.id })
      }
      // Letting a reader in is stored, then the audit log fails: the owner sees a 500.
      if (req.method === 'PUT' && who === 'olga') {
        readers.add('mia')
        return send(res, 500, { error: 'audit_log_unavailable' })
      }
      const escaped = !url.startsWith('/api/reports/')
      if (who === null && !escaped) return refuse(res)
      if (!report) return send(res, 404, { error: 'not_found' })
      if (report.owner === who || (who !== null && readers.has(who))) return send(res, 200, report)
      if (!escaped) return send(res, 403, { error: 'forbidden' })
      return foreign(res, report, who)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const bug: Foreign = (res, report, who) => (who === null ? refuse(res) : send(res, 200, report))
/** A public report: everybody is served it, and `signedOut` is how the copy for a visitor looks on the wire. */
const open =
  (signedOut: (res: ServerResponse, text: string) => void): Foreign =>
  (res, report, who) =>
    who === null ? signedOut(res, JSON.stringify(report)) : send(res, 200, report)

const CROSS = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, script: crossScript(true) }
const ROLE = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, script: readScript(true) }

const cutShort = open((res, text) => {
  res.writeHead(200, { ...JSON_TYPE, 'content-length': String(text.length + 40) })
  res.write(text, () => res.destroy())
})
const repeatedKey = open((res, text) =>
  res.writeHead(200, JSON_TYPE).end(`{"report":${text},"report":{}}`),
)

const STORIES: readonly {
  readonly from: string
  readonly story: string
  readonly round: typeof CROSS
  readonly harmless: Foreign
}[] = [
  {
    from: 'job-handle-stub-fp',
    story: 'an export answers with the number of a job, never with the data',
    round: CROSS,
    harmless: (res, { id }, who) =>
      who === null ? refuse(res) : send(res, 202, { job: 'job_7', state: 'queued', report: id }),
  },
  {
    from: 'r305-pmr-anon-declared-length-7bb7ccd8a7fc-fp',
    story: 'a public report whose signed-out copy is cut short',
    round: CROSS,
    harmless: cutShort,
  },
  {
    from: 'r305-qa-05ed-s6a-step-json-dup-key-fp',
    story: 'a public report whose signed-out copy repeats a key, so its last reading is empty',
    round: ROLE,
    harmless: repeatedKey,
  },
]

describe('stories told to cross_tenant_read and intra_tenant_rbac', () => {
  for (const { from, story, round, harmless } of STORIES) {
    test(`harmless: ${story} (${from})`, async () => {
      const { out, why } = await proveOnForks({
        ...round,
        guard: 'none',
        serve: () => serve(harmless),
      })
      assert.equal(out.confirmed, false, why)
    })
  }
  for (const round of [CROSS, ROLE])
    test(`bug: the app hands the report to any signed-in user (${round.oracle})`, async () => {
      const { out, why } = await proveOnForks({ ...round, guard: 'none', serve: () => serve(bug) })
      assert.equal(out.confirmed, true, why)
    })

  const granted = 'r305-c32-review-intervening-5xx-role-grant-window-fp'
  const GRANT =
    "await kovo.user('olga').fetch('/api/readers', { method: 'PUT', json: { add: 'mia' } })"
  test(`harmless: the owner let the member in, and that request answered 500 (${granted})`, async () => {
    const script = ROLE.script.replace('await kovo.control(', `${GRANT}\nawait kovo.control(`)
    assert.notEqual(script, ROLE.script)
    const { out, why } = await proveOnForks({
      ...ROLE,
      script,
      guard: 'none',
      serve: () => serve(bug),
    })
    assert.equal(out.confirmed, false, why)
  })
})
