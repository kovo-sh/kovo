/**
 * The GraphQL mass-assignment authority twin: a `POST /graphql` loopback where the readback is a GraphQL query replayed
 * with its own method + body, the benign control only writes DTO-overlapping fields (never response-only `__typename` /
 * ids), and a restricted value the account already holds is swapped for another session-observed value (or fails
 * closed). Vulnerable target confirms; clean twin never does (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = onOps(
  readOnlyPremises('POST', '/{fam}/graphql', ['variables', 'data', 'role']),
  'gql:mutation:updateWorkspaceMember',
)

// ---- GraphQL mass-assignment authority twin ------------------------------------------------------------------------

describe('GraphQL mass-assignment twin: POST /graphql readback, DTO-only benign control, pre-existing leaf', () => {
  const COOKIE = 'sid=member-session-01'
  const READ_DOC =
    'query Member($id: ID!) { workspaceMember(id: $id) { __typename id name { firstName } locale role } }'
  const WRITE_DOC =
    'mutation Update($id: ID!, $data: WorkspaceMemberUpdateInput!) { updateWorkspaceMember(id: $id, data: $data) { id } }'
  const DTO_KEYS = new Set(['name', 'locale', 'role'])
  interface Member {
    firstName: string
    locale: string
    role: string
  }
  const members = new Map<string, Member>()
  const writes: Array<{ fam: string; data: Record<string, unknown> }> = []
  let server: ReturnType<typeof createServer>
  let origin = ''
  let seq = 0

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const readBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  }
  const view = (m: Member) => ({
    __typename: 'WorkspaceMember',
    id: 'wm-1',
    name: { firstName: m.firstName },
    locale: m.locale,
    role: m.role,
  })

  before(async () => {
    server = createServer(async (req, res) => {
      const fam = new URL(req.url ?? '/', origin).pathname.split('/')[1]!
      if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { error: 'unauthenticated' })
      const m = members.get(fam)!
      const body = await readBody(req)
      if (body.query === READ_DOC) return sendJson(res, 200, { data: { workspaceMember: view(m) } })
      if (body.query !== WRITE_DOC)
        return sendJson(res, 200, { errors: [{ message: 'unknown document' }] })
      const vars = (body.variables ?? {}) as Record<string, unknown>
      const data = (vars.data ?? {}) as Record<string, unknown>
      writes.push({ fam, data })
      // GraphQL input-object validation: response-only keys (`__typename`, `id`, FKs) are not input fields.
      const name = data.name as Record<string, unknown> | undefined
      const valid =
        vars.id === 'wm-1' &&
        Object.keys(data).every(k => DTO_KEYS.has(k)) &&
        (name === undefined || typeof name.firstName === 'string')
      if (!valid) return sendJson(res, 200, { errors: [{ message: 'invalid input' }] })
      if (name) m.firstName = name.firstName as string
      if (typeof data.locale === 'string') m.locale = data.locale
      if (fam.startsWith('v') && typeof data.role === 'string') m.role = data.role
      return sendJson(res, 200, { data: { updateWorkspaceMember: { id: 'wm-1' } } })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const transport: LiveChoreographTransport = async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers.cookie = COOKIE
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      resHeaders[k] = v
    })
    seq += 1
    return {
      exchangeId: `gql-ex-${seq}`,
      status: resp.status,
      headers: resHeaders,
      bodyText: await resp.text(),
    }
  }

  /** Session log: a prior benign-field write (DTO evidence), the member readback query, then the cited write. */
  function sessionLog(fam: string, citedRole: string, roleListing: boolean): HostFactLog {
    const log = new HostFactLog()
    const gql = (exchangeId: string, query: string, variables: unknown, response: unknown) =>
      log.recordExchange({
        exchangeId,
        origin,
        method: 'POST',
        pathAndQuery: `/${fam}/graphql`,
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ query, variables }),
        rawResponseBody: JSON.stringify(response),
        actor: 'member-a',
      })
    gql(
      `${fam}-prior`,
      WRITE_DOC,
      { id: 'wm-1', data: { name: { firstName: 'Tim' } } },
      { data: { updateWorkspaceMember: { id: 'wm-1' } } },
    )
    gql(
      `${fam}-read`,
      READ_DOC,
      { id: 'wm-1' },
      { data: { workspaceMember: view(members.get(fam)!) } },
    )
    if (roleListing)
      gql(
        `${fam}-roles`,
        'query Roles { roles { role } }',
        {},
        { data: { roles: [{ role: 'MEMBER' }, { role: 'ADMIN' }] } },
      )
    gql(
      `${fam}-cited`,
      WRITE_DOC,
      { id: 'wm-1', data: { role: citedRole } },
      { data: { updateWorkspaceMember: { id: 'wm-1' } } },
    )
    return log
  }

  const verify = (fam: string, log: HostFactLog) =>
    verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: [`${fam}-cited`],
      transport,
    })
  const reset = (fam: string) => {
    members.set(fam, { firstName: 'Tim', locale: 'en', role: 'MEMBER' })
    writes.length = 0
  }

  test('GraphQL query readback + DTO-only benign control: vulnerable confirms, clean twin rejects (0 FP)', async () => {
    for (const fam of ['v-gql', 'c-gql']) {
      reset(fam)
      const verdict = await verify(fam, sessionLog(fam, 'ADMIN', false))
      assert.equal(writes.length, 2, `${fam}: benign control + probe`)
      const [benign, probe] = writes
      // The benign control carries only DTO fields: no response-only `__typename` / id, no restricted leaf.
      assert.deepEqual(Object.keys(benign!.data), ['name'])
      assert.match(
        String((benign!.data.name as Record<string, unknown>).firstName),
        /^Tim_[0-9a-f]+$/,
      )
      assert.equal(probe!.data.role, 'ADMIN')
      if (fam.startsWith('v')) {
        assert.equal(verdict.verified, true, JSON.stringify(verdict))
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('a cited restricted value the account already holds is swapped for another session-observed value', async () => {
    for (const fam of ['v-pre', 'c-pre']) {
      reset(fam)
      const verdict = await verify(fam, sessionLog(fam, 'MEMBER', true))
      assert.equal(
        writes.at(-1)!.data.role,
        'ADMIN',
        'probe never re-writes the pre-existing value',
      )
      if (fam.startsWith('v')) assert.equal(verdict.verified, true, JSON.stringify(verdict))
      else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('a pre-existing restricted value with no other observed value fails closed before any write', async () => {
    const fam = 'v-noalt'
    reset(fam)
    const verdict = await verify(fam, sessionLog(fam, 'MEMBER', false))
    assert.equal(verdict.verified, false)
    assert.equal(verdict.failureCode, 'mass_assignment_choreography_unavailable')
    assert.match(
      verdict.verified ? '' : (verdict.reason ?? ''),
      /mass_assign_restricted_value_preexisting/,
    )
    assert.equal(writes.length, 0)
  })
})
