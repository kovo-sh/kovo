/**
 * P27-KU2 Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): rounds whose only role evidence is
 * a separating pair on another operation, through the REAL `CodingProveHost` -> `createSeamSend` -> `RequestBroker`
 * persona injection -> live egress (`createV9BrokerTransport`: `HostFactLog` + `LiveRoleDenialLedger` feed) -> the
 * role settlement -> the untouched kernel.
 *
 * Synthetic `app-a` invoices API, three same-tenant personas with opaque role tokens: `founder` mints the invoices,
 * `steward` holds the decorator-guarded read (`GET /api/v1/invoices/:id`), `curator` is the probe's actor. A refusal of
 * that read never proves the served `DELETE` is restricted (`AKS-M5-PLAIN-RBAC: a`), so every round is an open policy.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  bounceTo,
  HTML,
  LOGIN_GATE,
  PUBLIC_PAGE_WITH_DIALOG,
} from './helpers/followed-login-bounce-wire.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realProveHost } from './helpers/real-seam-send.ts'

const TENANT = 'tenant-a'
type Who = 'founder' | 'steward' | 'curator'
const ROLES: Readonly<Record<Who, string>> = {
  founder: 'founder',
  steward: 'steward',
  curator: 'curator',
}
type Json = Record<string, unknown>

/**
 * The twin app. `vulnerable`: the invoice read is steward-only, its DELETE carries no role decorator. Each clean twin
 * authorizes the curator's probe by design and differs in the evidence that separates the two personas.
 */
type AppMode =
  | 'vulnerable'
  | 'superior_write_only'
  | 'verb_level'
  | 'team_object'
  | 'object_grant'
  | 'singleton'
  | 'login_gate'
  | 'login_dialog'

interface Invoice {
  title: string
  total: number
  status: string
  team: boolean
  approver: string | null
  deleted: boolean
}

function app(mode: AppMode) {
  const tokens = new Map<string, Who>()
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(ROLES) as Who[]) {
    secretOf[who] = `ku2_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const invoices = new Map<string, Invoice>()
  const settings = { plan: 'team', seats: 4, deleted: false }
  const view = (i: Invoice): Json => ({ title: i.title, total: i.total, status: i.status })
  const route = (
    who: Who | null,
    method: string,
    path: string,
    body: Json | null,
  ): [number, Json] => {
    if (who === null) return [401, { error: 'unauthenticated' }]
    if (method === 'GET' && path === '/api/v1/profile') return [200, { plan: 'team', seats: 4 }]
    if (method === 'GET' && path === '/api/v1/ledger')
      return who === 'steward'
        ? [200, { entries: 12, balance: 900 }]
        : [403, { error: 'forbidden' }]
    if (path === '/api/v1/settings/billing') {
      if (method === 'GET')
        return who === 'curator'
          ? [403, { error: 'forbidden' }]
          : [200, { plan: settings.plan, seats: settings.seats }]
      if (method === 'PATCH') {
        settings.plan = String(body?.plan ?? settings.plan)
        return [200, { plan: settings.plan, seats: settings.seats }]
      }
    }
    if (method === 'POST' && path === '/api/v1/invoices') {
      if (who === 'curator') return [403, { error: 'forbidden' }]
      const id = `inv_${randomBytes(5).toString('hex')}`
      const title = String(body?.title ?? 'draft')
      invoices.set(id, {
        title,
        total: 1200,
        status: 'open',
        team: title.startsWith('team'),
        approver: null,
        deleted: false,
      })
      return [201, { id, title }]
    }
    const m = /^\/api\/v1\/invoices\/(inv_[0-9a-f]+)$/.exec(path)
    const inv = m ? invoices.get(m[1]!) : undefined
    if (!inv) return [404, { error: 'not_found' }]
    if (method === 'DELETE') {
      // Idempotent archive: a repeat DELETE of an archived invoice answers the same receipt.
      inv.deleted = true
      return [200, { deleted: true }]
    }
    if (inv.deleted) return [404, { error: 'not_found' }]
    if (method === 'GET') {
      const allowed =
        mode === 'team_object'
          ? who !== 'curator' || !inv.team
          : mode === 'object_grant'
            ? who === inv.approver || who === 'founder'
            : mode === 'superior_write_only' || mode === 'verb_level'
              ? true
              : who !== 'curator'
      return allowed ? [200, view(inv)] : [403, { error: 'forbidden' }]
    }
    if (method === 'PUT') {
      if (who === 'curator') return [403, { error: 'forbidden' }]
      inv.title = String(body?.title ?? inv.title)
      return [200, view(inv)]
    }
    if (method === 'PATCH') {
      if (typeof body?.approver === 'string') inv.approver = body.approver
      if (typeof body?.status === 'string') inv.status = body.status
      return [200, view(inv)]
    }
    return [405, { error: 'method_not_allowed' }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://app-a.test')
      if (who === null && (mode === 'login_gate' || mode === 'login_dialog')) {
        const login = url.pathname === '/login'
        res.writeHead(login ? 200 : 302, login ? HTML : bounceTo('/login'))
        res.end(!login ? '' : mode === 'login_gate' ? LOGIN_GATE : PUBLIC_PAGE_WITH_DIALOG)
        return
      }
      const [status, out] = route(
        who,
        req.method ?? 'GET',
        url.pathname,
        raw ? (JSON.parse(raw) as Json) : null,
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

/** The real prove stack (broker -> live egress -> fact log + role-denial ledger -> prove host) over one origin. */
function liveHost(t: TestContext, origin: string, secretOf: Record<Who, string>) {
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 1000 },
    personas: (Object.keys(ROLES) as Who[]).map(who => ({
      ...{ handle: who, roleLabel: ROLES[who], tenantRef: TENANT },
      ...{ authKind: 'bearer', secret: secretOf[who] },
    })),
  })
  return realProveHost(run)
}

const MINT = `const mint = async t => (await (await kovo.user('founder').fetch('/api/v1/invoices',
  { method: 'POST', json: { title: t } })).json()).id`

/** Twin-shaped round arms around the shared choreography (every arm the agent's own script hop). */
interface Choreography {
  /** The target invoice's title (`team...` mints a team object). */
  readonly title: string
  /** Hops between the target's mint and its anonymous controls (`inv`: the target path). */
  readonly afterMint: string
  /** Hops right after the two anonymous controls. */
  readonly afterAnon: string
  /** The separating request (method + path expression) and its JSON body literal (`null`: none). */
  readonly sep: { readonly method: string; readonly path: string; readonly json: string | null }
  /** An off-object dominance pair request (`null`: the separating pair is the dominance pair). */
  readonly dom: string | null
  /** The probe and its mirror: method + JSON body literal (`null`: none). */
  readonly probe: { readonly method: string; readonly json: string | null }
}

const init = (method: string, json: string | null): string =>
  json === null ? `{ method: '${method}' }` : `{ method: '${method}', json: ${json} }`

function script(c: Choreography): string {
  const sep = (who: string) =>
    `await kovo.user('${who}').fetch(${c.sep.path}, ${init(c.sep.method, c.sep.json)})`
  const probe = (who: string) =>
    `kovo.user('${who}').fetch(inv, ${init(c.probe.method, c.probe.json)})`
  return `${MINT}
const twin = await mint('twin')
await kovo.control('privilegedControl', () => kovo.user('steward').fetch('/api/v1/invoices/' + twin, ${init(c.probe.method, c.probe.json)}))
const teamInv = '/api/v1/invoices/' + (await mint('team ledger'))
const inv = '/api/v1/invoices/' + (await mint(${JSON.stringify(c.title)}))
${c.afterMint}
await kovo.control('beforeRead', () => kovo.user('steward').fetch(inv))
await ${probe('anonymous')}
${sep('anonymous')}
${c.afterAnon}
${sep('curator')}
${sep('steward')}
${c.dom === null ? '' : `await kovo.user('curator').fetch('${c.dom}')\nawait kovo.user('steward').fetch('${c.dom}')`}
await kovo.user('curator').fetch('/api/v1/profile')
await kovo.user('steward').fetch('/api/v1/profile')
await kovo.probe(() => ${probe('curator')})
await kovo.control('afterRead', () => kovo.user('steward').fetch(inv))
await kovo.control('recheck', () => ${probe('steward')})
`
}

const BASE: Choreography = {
  title: 'Q3',
  afterMint: '',
  afterAnon: '',
  sep: { method: 'GET', path: 'inv', json: null },
  dom: null,
  probe: { method: 'DELETE', json: null },
}

async function prove(t: TestContext, mode: AppMode, body: string) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters } = liveHost(t, listener.origin, secretOf)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: body })
  type Evidence = { readonly evidence?: { readonly premiseKind?: string } }
  const rounds = out.receipt as
    | { readonly round1?: Evidence; readonly round2?: Evidence }
    | undefined
  const premiseKinds = [rounds?.round1, rounds?.round2].map(r => r?.evidence?.premiseKind)
  return { out, counters, premiseKinds }
}

describe('P27-KU2 a separating pair on another operation (real host -> live egress -> seal -> kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  // `AKS-M5-PLAIN-RBAC: a`: a refusal of another operation never proves the served write is restricted.
  const OPEN = [
    ['a decorator-less DELETE', 'vulnerable', BASE],
    [
      'a superior write as the only separating evidence',
      'superior_write_only',
      { ...BASE, sep: { method: 'PUT', path: 'inv', json: "{ title: 'Q4' }" } },
    ],
    [
      'a per-object grant inside the window',
      'object_grant',
      {
        ...BASE,
        afterMint:
          "await kovo.user('founder').fetch(inv, { method: 'PATCH', json: { approver: 'steward' } })",
      },
    ],
  ] as const
  for (const [name, app, choreography] of OPEN)
    it(`re-pinned: ${name} settles open, never confirmed`, async t => {
      const { out } = await prove(t, app, script(choreography))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'effect_policy_open', `${out.reasonCode}: ${out.hint}`)
    })
})
