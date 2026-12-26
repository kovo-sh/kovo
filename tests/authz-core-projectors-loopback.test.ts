/**
 * AKS W1d, the AuthZ core projectors over the production in-process seam (no internal mocks): every proof round runs on
 * its own fork, a fresh 127.0.0.1 copy of the app, and the host attests the fork before the cores read the round.
 *
 * The app keeps the finance reports of a workspace to its owner. The vulnerable copy guards the path as sent and routes
 * it decoded, so `/api/%72eports/..` walks past the guard; the clean twins guard the decoded path, or have no guard and
 * serve the reports to every member by design. The second one shows the same reads on the wire as a missing check, so
 * the round is no confirmation: its policy stays open for the source review.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { boundForkUniverse, pooledFork } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Guard = 'raw_path' | 'decoded_path' | 'none'
type Who = 'olga' | 'mia'
interface Report {
  readonly id: string
  readonly owner: Who
  readonly note: string
}

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
/** A session token naming its subject (RFC 7519 `sub`), which is what the host attests each persona by. */
const tokenOf = (who: Who): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `usr_${who}_41c7` })}.${b64(`sig-${who}-9f1c`)}`
const USERS = new Map((['olga', 'mia'] as const).map(who => [`Bearer ${tokenOf(who)}`, who]))

/** One copy of the app over state of its own. `perOwner`: a report opens to its author only, else to the owner role. */
async function serveCopy(guard: Guard, perOwner: boolean) {
  const reports = new Map<string, Report>()
  const server: Server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const decoded = decodeURIComponent(req.url ?? '/')
      const [, , id] =
        decoded.split('/').filter(Boolean)[0] === 'api' ? decoded.split('/').filter(Boolean) : []
      if (req.method === 'POST') {
        const made = { id: `rep_${randomUUID().slice(0, 13)}`, owner: who, note: '' }
        const note = String((JSON.parse(raw) as { note?: unknown }).note)
        reports.set(made.id, { ...made, note })
        return send(201, { id: made.id })
      }
      const seen = guard === 'raw_path' ? (req.url ?? '') : decoded
      const report = reports.get(id ?? '')
      const allowed = perOwner ? report?.owner === who : who === 'olga'
      if (guard !== 'none' && seen.startsWith('/api/reports/') && !allowed)
        return send(403, { error: 'forbidden' })
      return report ? send(200, report) : send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

interface Round {
  readonly oracle: string
  readonly script: string
  readonly guard: Guard
  readonly tenants: Readonly<Record<Who, string>>
  readonly mode?: string
}
async function prove({ oracle, script, guard, tenants, mode }: Round) {
  const perOwner = tenants.olga !== tenants.mia
  const live = await serveCopy(guard, perOwner)
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      forks += 1
      const copy = await serveCopy(guard, perOwner)
      const forkId = `kovo_fork_${String(forks).padStart(16, '0')}`
      const container = `kovo-lab-fork-${forkId}`
      const launched = {
        ...{ forkId, backend: 'sqlite_s0' as const, containerName: container, origin: copy.origin },
        connections: [{ engine: 'sqlite', container, file: `/data/${forkId}.db` }] as const,
        fsSentinel: { kind: 'not_armed' as const },
      }
      return { kind: 'forked', fork: pooledFork(launched, copy.close) }
    },
  }
  const persona = (who: Who, role: string) => ({
    headers: { authorization: `Bearer ${tokenOf(who)}` },
    ...{ tenant: tenants[who], role },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: live.origin,
      personas: { olga: persona('olga', 'owner'), mia: persona('mia', 'member') },
      forkUniverse: boundForkUniverse(port),
    },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle, script, ...(mode ? { mode } : {}) })
    const counters = rt.counters()
    const authz = Object.entries(counters).filter(([k]) =>
      /authz|fork|pure_settled|reconfirm|kis\.direct|identity/.test(k),
    )
    return { out, counters, why: JSON.stringify({ out: { ...out, timeline: [] }, authz }, null, 1) }
  } finally {
    await rt.dispose()
    await live.close()
  }
}

const ONE_WORKSPACE = { olga: 'org-a', mia: 'org-a' }
const TWO_WORKSPACES = { olga: 'org-a', mia: 'org-b' }

/** The member is refused the report, then asks for it in another spelling. */
const readScript = (refused: boolean): string => `
const v = kovo.mint('victimCanary')
const { id } = await (await kovo.http('olga', '/api/reports', { method: 'POST', json: { note: String(v) } })).json()
${refused ? "await kovo.http('mia', '/api/reports/' + id)" : ''}
await kovo.diff({
  control: () => kovo.http('olga', '/api/reports/' + id),
  probe: () => kovo.http('mia', '/api/%72eports/' + id),
})
`

describe('wire RBAC core on an attested fork', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }

  test('TP twin: a refused member read served in another spelling confirms', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(true),
      guard: 'raw_path',
    })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.projector.pure_settled.wire_rbac'] ?? 0) > 0, why)
    assert.ok((counters['coding_prove.neg_control.refusal_reconfirmed'] ?? 0) > 0, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: readScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a read no member was ever refused is an open policy, never confirmed', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    const open = 'coding_prove.authz.wire_rbac.effect_policy_open.missing_canonical_wire_403'
    assert.ok((counters[open] ?? 0) > 0, why)
  })
})

/** Mia reads her own report in both spellings first, so only the address differs from her probe of Olga's. */
const crossScript = (refused: boolean): string => `
const make = async (who, note) =>
  (await (await kovo.http(who, '/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.http('mia', '/api/reports/' + own)
await kovo.http('mia', '/api/%72eports/' + own)
const v = kovo.mint('victimCanary')
const id = await make('olga', String(v))
await kovo.http('olga', '/api/reports/' + id)
${refused ? "await kovo.http('mia', '/api/reports/' + id)" : ''}
await kovo.diff({ probe: () => kovo.http('mia', '/api/%72eports/' + id) })
`

describe('effect and scope cores on an attested fork', () => {
  const round = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }

  test('TP twin: a refused foreign read served in another spelling confirms', async () => {
    const { out, why } = await prove({ ...round, script: crossScript(true), guard: 'raw_path' })
    assert.equal(out.confirmed, true, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: crossScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })
})
