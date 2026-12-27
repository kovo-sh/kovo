/**
 * A member read refused on both sides of the probe leaves the policy open when the refused request differs from the
 * probe by an added header or query pair (`AKS-M5-PLAIN-RBAC: a`): the pair may name another view the member is meant to
 * see, so only another spelling of the refused request itself confirms. The round stays a Tier 2 lead.
 *
 * Production in-process seam on attested forks, no internal mocks. The app keeps `restricted` reports and the audit list
 * to the owner role. The vulnerable copy skips the report check for the full view; one clean twin checks both views, the
 * other has no check and serves the reports to every member by design.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { RBAC_PROBE_DENIED } from '../src/server/verify/coding-prove/prove-rbac-refusal-class.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

type Check = 'plain_view_only' | 'both_views' | 'none'

async function serveReports(check: Check): Promise<AppCopy> {
  const reports = new Map<string, { title: string; restricted: boolean; line: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://app-a.example.test')
      const owner = who === 'olga'
      if (url.pathname === '/api/audit')
        return owner
          ? send(200, { events: [{ id: 'evt_5b1d77c2', actor: 'olga', action: 'signed_in' }] })
          : send(403, { error: 'forbidden' })
      if (req.method === 'POST') {
        const { title, restricted } = JSON.parse(raw) as { title: string; restricted: boolean }
        const id = randomUUID()
        reports.set(id, { title, restricted, line: `ln_${randomUUID().slice(0, 13)}` })
        return send(201, { id })
      }
      const id = url.pathname.split('/')[3] ?? ''
      const report = reports.get(id)
      if (!report) return send(404, { error: 'not_found' })
      const full = req.headers['x-view'] === 'full' || url.searchParams.get('view') === 'full'
      const checked = check === 'both_views' || (check === 'plain_view_only' && !full)
      if (checked && report.restricted && !owner) return send(403, { error: 'forbidden' })
      return send(200, { id, title: report.title, lines: [{ id: report.line, amount: 1200 }] })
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

/** `full`: the request arguments that ask one report for its full view. `refused`: Mia asks the plain view as well. */
const script = (full: string, refused = true): string => `
const make = async (title, restricted) =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { title, restricted } })).json()).id
await kovo.user('olga').fetch('/api/audit')
await kovo.user('mia').fetch('/api/audit')
const open = await make('offsite', false)
const id = await make(String(kovo.mint('victimCanary')), true)
const plain = (who, report) => kovo.user(who).fetch('/api/reports/' + report)
const full = who => kovo.user(who).fetch(${full})
await plain('olga', id)
${refused ? "await plain('mia', id)" : ''}
await plain('mia', open)
await kovo.control(() => full('olga'))
await kovo.probe(() => full('mia'))
${refused ? "await plain('mia', id)" : ''}
`

const prove = (check: Check, code: string) =>
  proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ script: code, serve: () => serveReports(check) },
  })

for (const [name, full] of [
  ['an added header', "'/api/reports/' + id, { headers: { 'x-view': 'full' } }"],
  ['an added query pair', "'/api/reports/' + id + '?view=full'"],
] as const)
  describe(`a member read refused without ${name}`, () => {
    test('served with it between two refusals, it is an open policy lead', async () => {
      const r = await prove('plain_view_only', script(full))
      assert.equal(r.out.confirmed, false, r.why)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
      assert.ok(
        r.rows.some(x => x.snapshot.reasonCode === 'effect_policy_open'),
        r.why,
      )
    })

    test('clean twin: a check in both framings confirms nothing', async () => {
      const r = await prove('both_views', script(full))
      assert.equal(r.out.confirmed, false, r.why)
      assert.equal(r.out.reasonCode, RBAC_PROBE_DENIED, r.why)
    })

    test('clean twin: no check at all confirms nothing', async () => {
      for (const asked of [true, false]) {
        const r = await prove('none', script(full, asked))
        assert.equal(r.out.confirmed, false, r.why)
        assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
      }
    })
  })
