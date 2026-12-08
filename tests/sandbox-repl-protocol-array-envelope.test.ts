/**
 * JSON-array mass-assignment choreography (hermetic, <5s).
 *
 * - Server Action `[input]` array mass-assignment choreography: vulnerable twin confirms, clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-${randomBytes(12).toString('hex')}`,
  org_a_member: `mem-${randomBytes(12).toString('hex')}`,
}
const WHO = new Map(Object.entries(SECRETS).map(([handle, secret]) => [secret, handle]))
const ACTION_ID = randomBytes(20).toString('hex')
// R3-05: host-verified readOnly premise on the restricted field, bound to the decoded Server Action.
const MA_PREMISES = onOps(
  readOnlyPremises('POST', '/settings', ['role']),
  `next-action:${ACTION_ID}`,
)
const FLIGHT = 'text/x-component'
const flight = (data: unknown) => `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`

// ---- Loopback app ---------------------------------------------------------------------------------------------

type Mode = 'vulnerable' | 'clean'
let mode: Mode = 'vulnerable'
const profiles = new Map<string, { displayName: string; role: string }>()
const resetProfiles = () => {
  for (const who of Object.keys(SECRETS)) profiles.set(who, { displayName: who, role: 'member' })
}
resetProfiles()

function send(res: ServerResponse, status: number, body: string, type = 'application/json'): void {
  res.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

async function route(req: IncomingMessage, who: string): Promise<[number, string, string?]> {
  const [pathname = '/', search = ''] = (req.url ?? '/').split('?')
  if (pathname === '/flight')
    return [200, flight({ data: { id: 'd1' }, serverError: null }), FLIGHT]
  if (pathname === '/flight-partial')
    return [200, `${flight({ data: { id: 'd2' } })}2:{"truncated\n`, FLIGHT]
  if (pathname === '/flight-malformed') return [200, '0:{"a":"$@1"\n1:[unterminated\n', FLIGHT]
  if (pathname === '/superjson')
    return [200, JSON.stringify({ result: { data: { json: { n: 1 }, meta: { values: {} } } } })]
  if (pathname.startsWith('/rpc/')) {
    const input = JSON.parse(new URLSearchParams(search).get('input') ?? 'null')
    return [200, JSON.stringify({ result: { data: { procedure: pathname.slice(5), input } } })]
  }
  if (pathname === '/drafts' && req.method === 'POST') {
    const args = JSON.parse(await readBody(req)) as unknown
    return [200, flight({ data: { action: req.headers['next-action'], args, who } }), FLIGHT]
  }
  if (pathname === '/profile') return [200, flight(profiles.get(who)), FLIGHT]
  if (pathname === '/settings' && req.method === 'POST') {
    if (req.headers['next-action'] !== ACTION_ID) return [404, '{"error":"unknown action"}']
    const [dto] = JSON.parse(await readBody(req)) as [Record<string, string>]
    const profile = profiles.get(who)!
    if (typeof dto.displayName === 'string') profile.displayName = dto.displayName
    if (mode === 'vulnerable' && typeof dto.role === 'string') profile.role = dto.role
    return [200, flight({ data: { ok: true } }), FLIGHT]
  }
  return [404, '{"error":"not found"}']
}

const app = createServer(async (req, res) => {
  const who = WHO.get(String(req.headers['x-user'] ?? ''))
  if (!who) return send(res, 401, '{"error":"unauthenticated"}')
  const [status, body, type] = await route(req, who)
  send(res, status, body, type)
})
await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
const port = (app.address() as AddressInfo).port
const origin = `http://127.0.0.1:${port}`
test.after(() => new Promise<void>(r => app.close(() => r())))

// ---- Server Action [input] array mass-assignment choreography ------------------------------------------------

let exchangeSeq = 0
const transport: LiveChoreographTransport = async req => {
  const handle = req.principalId && SECRETS[req.principalId] ? req.principalId : null
  const res = await fetch(`${req.origin}${req.path}`, {
    method: req.method,
    headers: { ...req.headers, ...(handle ? { 'x-user': SECRETS[handle]! } : {}) },
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  return {
    status: res.status,
    exchangeId: `gx-choreo-${++exchangeSeq}`,
    headers: Object.fromEntries(res.headers),
    bodyText: await res.text(),
  }
}

function citedServerActionTrace(): { factLog: HostFactLog; ids: string[] } {
  const factLog = new HostFactLog()
  const write = factLog.recordExchange({
    exchangeId: 'gx-cited-write',
    origin,
    method: 'POST',
    pathAndQuery: '/settings',
    status: 200,
    requestHeaders: {
      'next-action': ACTION_ID,
      'content-type': 'text/plain;charset=UTF-8',
      accept: FLIGHT,
    },
    rawRequestBody: JSON.stringify([{ displayName: 'Owner Renamed', role: 'admin' }]),
    responseHeaders: { 'content-type': FLIGHT },
    rawResponseBody: flight({ data: { ok: true } }),
    actor: 'org_a_member',
  })
  const read = factLog.recordExchange({
    exchangeId: 'gx-cited-read',
    origin,
    method: 'GET',
    pathAndQuery: '/profile',
    status: 200,
    requestHeaders: { accept: FLIGHT },
    rawRequestBody: null,
    responseHeaders: { 'content-type': FLIGHT },
    rawResponseBody: flight({ displayName: 'org_a_member', role: 'member' }),
    actor: 'org_a_member',
  })
  return { factLog, ids: [write.exchangeId, read.exchangeId] }
}

for (const [label, m, expected] of [
  ['vulnerable Server Action array frame confirms', 'vulnerable', true],
  ['clean twin rejects (0 FP)', 'clean', false],
] as const) {
  test(`mass_assignment over a Next-Action [input] array: ${label}`, async () => {
    mode = m
    resetProfiles()
    const { factLog, ids } = citedServerActionTrace()
    const verdict = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog,
      exchangeIds: ids,
      transport,
    })
    assert.equal(verdict.verified, expected, JSON.stringify(verdict))
    if (!expected) {
      assert.match(
        String((verdict as { failureCode?: string }).failureCode),
        /restricted_not_persisted$/,
      )
      assert.equal(profiles.get('org_a_member')!.role, 'member')
    } else {
      assert.equal(profiles.get('org_a_member')!.role, 'admin')
    }
  })
}
