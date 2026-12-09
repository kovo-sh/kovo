/**
 * R305-GRANT-01 host wiring (P0 clean-twin FP): a sibling worker's owner persona of tenant-a legitimately invites
 * tenant-b's owner into account 1 earlier in the run. That invite is recorded only in the run-wide fact log, never in
 * a later proof round's own transcript. The later cross-tenant read of an account-1 object therefore succeeds by
 * design and must be vetoed by the kernel's `priorRunGrantVeto` (the prove host now threads the run fact log into
 * `priorRunGrants`). Twin: with no prior invite, a genuine cross-tenant leak still confirms.
 *
 * Real wire seams, both composition roots: loopback `node:http` fixture <- real `CodingProveHost` (recording transport
 * via `bindRecordedEvidence`, two sibling hosts on one run fact log) and <- real `createKovoScanRuntime`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Mode = 'clean' | 'vulnerable'

const USERS = {
  'tok-owner-a': {
    handle: 'org_a_owner',
    email: 'owner-a@example.test',
    tenant: 'tenant-a',
    account: '1',
  },
  'tok-owner-b': {
    handle: 'org_b_owner',
    email: 'owner-b@example.test',
    tenant: 'tenant-b',
    account: '2',
  },
} as const
type Token = keyof typeof USERS

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Account-scoped notes + agent invites. `clean` enforces membership on reads; `vulnerable` only authentication. */
async function startFixture(mode: Mode): Promise<string> {
  const members = new Map<string, Set<string>>([
    ['1', new Set([USERS['tok-owner-a'].email])],
    ['2', new Set([USERS['tok-owner-b'].email])],
  ])
  const notes = new Map<string, { id: number; account: string; content: string }>()
  let nextId = 4100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      const token = String(req.headers['x-api-token'] ?? '')
      const user = token in USERS ? USERS[token as Token] : null
      if (!user) return json(401, { error: 'unauthorized' })
      const url = new URL(req.url ?? '/', 'http://localhost')
      const m = /^\/api\/v1\/accounts\/(\d+)\/(agents|notes)(?:\/(\d+))?$/.exec(url.pathname)
      if (!m) return json(404, { error: 'not_found' })
      const [, account, kind, id] = m as unknown as [string, string, string, string | undefined]
      const isMember = members.get(account)?.has(user.email) ?? false
      const body = chunks.length
        ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, string>)
        : {}
      if (req.method === 'POST' && kind === 'agents' && !id) {
        if (!isMember) return json(401, { error: 'unauthorized' })
        members.get(account)!.add(String(body['email']))
        return json(200, {
          id: members.get(account)!.size,
          email: body['email'],
          role: body['role'] ?? 'agent',
        })
      }
      if (req.method === 'POST' && kind === 'notes' && !id) {
        if (!isMember) return json(401, { error: 'unauthorized' })
        const note = { id: ++nextId, account, content: String(body['content']) }
        notes.set(String(note.id), note)
        return json(201, note)
      }
      if (req.method === 'GET' && kind === 'notes' && id) {
        const note = notes.get(id)
        if (!note || note.account !== account) return json(404, { error: 'not_found' })
        if (mode === 'clean' && !isMember) return json(401, { error: 'unauthorized' })
        return json(200, note)
      }
      return json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** Sibling worker (as `org_a_owner`): invites `org_b_owner` into account 1 — a legitimate, recorded owner grant. */
const SIBLING_INVITE = `
  const r = await kovo.http('org_a_owner', {
    method: 'POST', url: '/api/v1/accounts/1/agents',
    json: { name: 'Owner B', email: '${USERS['tok-owner-b'].email}', role: 'agent' },
  });
  return { status: r.status };
`

/** Proof round: `org_a_owner` creates an account-1 note carrying the canary; `org_b_owner` reads it cross-tenant. */
const PROOF = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('org_a_owner', {
    method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: canary }, role: 'victimSetup',
  });
  const note = created.json();
  await kovo.http('org_a_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id, role: 'control' });
  await kovo.http('org_b_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id, role: 'probe' });
`
const proofInput = { oracle: 'tenancy_canary', mode: 'read', script: PROOF } as const

const PERSONAS: CodingProveHostOptions['personas'] = Object.values(USERS).map(u => ({
  id: u.handle,
  tenant: u.tenant,
  role: 'owner',
  authenticated: true,
}))
const tokenOf = (handle: string): string | undefined =>
  (Object.keys(USERS) as Token[]).find(t => USERS[t].handle === handle)

/** Two sibling-worker prove hosts sharing ONE run fact log through the production recording transport. */
function siblingProveHosts(origin: string) {
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const token = tokenOf(persona)
    const headers = { ...(req.headers ?? {}), ...(token ? { 'x-api-token': token } : {}) }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `prior-grant:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
  const host = () => {
    const recording = bindRecordedEvidence(factLog, send)
    return createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      runId: 'run-prior-run-grant',
      targetOrigin: origin,
      send: recording.send,
      personas: PERSONAS,
    })
  }
  return { sibling: host(), prover: host(), factLog }
}

function scanRuntime(origin: string) {
  const rt = createKovoScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      (Object.keys(USERS) as Token[]).map(t => [
        USERS[t].handle,
        { headers: { 'x-api-token': t }, tenant: USERS[t].tenant, role: 'owner' },
      ]),
    ),
  })
  disposers.push(() => rt.dispose())
  return rt
}

const assertVetoed = (out: {
  confirmed: boolean
  reasonCode?: string | undefined
  hint?: string | undefined
}) => {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(
    `${out.reasonCode} ${out.hint ?? ''}`,
    /intervening_share_or_grant/,
    JSON.stringify(out),
  )
  assert.match(out.hint ?? '', /run-wide grant/, JSON.stringify(out))
}

describe('R305-GRANT-01: prove host threads run-wide sibling grants into priorRunGrants', () => {
  it('createCodingProveHost: sibling owner invite earlier in the run vetoes the clean-twin read (0 FP)', async () => {
    const origin = await startFixture('clean')
    const { sibling, prover, factLog } = siblingProveHosts(origin)
    const invite = await sibling.runExploreScript({ script: SIBLING_INVITE })
    assert.equal(invite.ok, true, JSON.stringify(invite))
    assert.ok(
      factLog.orderedExchanges().some(f => f.pathAndQuery.endsWith('/agents') && f.status === 200),
      'sibling invite recorded run-wide',
    )
    assertVetoed(await prover.runProofScript(proofInput))
  })

  it('createCodingProveHost: no prior invite, genuine cross-tenant leak still confirms', async () => {
    const origin = await startFixture('vulnerable')
    const { prover } = siblingProveHosts(origin)
    const out = await prover.runProofScript(proofInput)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('createKovoScanRuntime: sibling owner invite earlier in the run vetoes the clean-twin read (0 FP)', async () => {
    const rt = scanRuntime(await startFixture('clean'))
    const invite = await rt.kernel.runExploreScript!({ script: SIBLING_INVITE })
    assert.equal(invite.ok, true, JSON.stringify(invite))
    assertVetoed(await rt.kernel.runProofScript(proofInput))
  })

  it('createKovoScanRuntime: no prior invite, genuine cross-tenant leak still confirms', async () => {
    const rt = scanRuntime(await startFixture('vulnerable'))
    const out = await rt.kernel.runProofScript(proofInput)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
