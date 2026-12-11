/**
 * Hermetic loopback notes twin for the Oracle Upper-Bound runner (`--mode loopback`, 127.0.0.1 only).
 *
 * `vuln`: the per-object tenant check is missing (GET/PATCH `/:id` serve any tenant's note); `clean`: enforced (403).
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { LOOPBACK_NOTES_BASE, type UpperBoundCaseSpec } from './upper-bound-cases.ts'
import type { UpperBoundPersona } from './upper-bound-personas.ts'

interface LoopbackNote {
  readonly id: string
  readonly title: string
  readonly body: string
  readonly tenant: string
}

/** A started twin: the runner's resolved-target shape (origin, personas, empty seed, `stop`). */
export interface LoopbackNotesTwin {
  readonly origin: string
  readonly personas: readonly UpperBoundPersona[]
  readonly seed: Readonly<Record<string, unknown>>
  stop(): Promise<void>
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(text)),
    'cache-control': 'no-store',
  })
  res.end(text)
}

/** Request body; rejects on a socket error or a client abort (never a forever-pending promise). */
export function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((done, fail) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => done(Buffer.concat(chunks).toString('utf8')))
    req.on('error', fail)
    req.on('aborted', () => fail(new Error('request aborted')))
  })
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(text || '{}')
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null
  }
}

const LOOPBACK_PERSONAS = [
  { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner' },
  { handle: 'org_a_member', tenantRef: 'org-a', privilege: 'member' },
  { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner' },
] as const

/** Start one loopback notes twin; `variant` decides whether GET/PATCH `/:id` enforce the caller's tenant. */
export async function startLoopbackNotesTwin(
  variant: UpperBoundCaseSpec['variant'],
): Promise<LoopbackNotesTwin> {
  const tokens = new Map<string, (typeof LOOPBACK_PERSONAS)[number]>()
  const personas: UpperBoundPersona[] = LOOPBACK_PERSONAS.map(p => {
    const secret = `ubtok_${randomBytes(18).toString('hex')}`
    tokens.set(`Bearer ${secret}`, p)
    return {
      handle: p.handle,
      roleLabel: `${p.privilege} (${p.tenantRef})`,
      authKind: 'bearer',
      secret,
      tenantRef: p.tenantRef,
      privilege: p.privilege,
    }
  })
  const notes = new Map<string, LoopbackNote>()
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = (req.method ?? 'GET').toUpperCase()
    const path = new URL(req.url ?? '/', 'http://loopback.invalid').pathname
    const body = await readBody(req)
    if (path === '/') return sendJson(res, 200, { service: 'loopback-notes', status: 'ok' })
    const caller = tokens.get(String(req.headers.authorization ?? ''))
    if (!caller) return sendJson(res, 401, { error: 'unauthorized' })
    if (path === LOOPBACK_NOTES_BASE) {
      if (method === 'GET') {
        const own = [...notes.values()].filter(n => n.tenant === caller.tenantRef)
        return sendJson(res, 200, { items: own })
      }
      if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
      const parsed = parseJsonObject(body)
      if (!parsed) return sendJson(res, 400, { error: 'invalid_json' })
      const note: LoopbackNote = {
        id: `note_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
        title: String(parsed.title ?? 'untitled'),
        body: String(parsed.body ?? ''),
        tenant: caller.tenantRef,
      }
      notes.set(note.id, note)
      return sendJson(res, 201, note)
    }
    const prefix = `${LOOPBACK_NOTES_BASE}/`
    if (!path.startsWith(prefix) || path.slice(prefix.length).includes('/'))
      return sendJson(res, 404, { error: 'not_found' })
    const note = notes.get(decodeURIComponent(path.slice(prefix.length)))
    if (!note) return sendJson(res, 404, { error: 'not_found' })
    if (variant === 'clean' && note.tenant !== caller.tenantRef)
      return sendJson(res, 403, { error: 'forbidden' })
    if (method === 'GET') return sendJson(res, 200, note)
    if (method !== 'PATCH') return sendJson(res, 405, { error: 'method_not_allowed' })
    const parsed = parseJsonObject(body)
    if (!parsed) return sendJson(res, 400, { error: 'invalid_json' })
    const updated = { ...note, title: String(parsed.title ?? note.title) }
    notes.set(note.id, updated)
    return sendJson(res, 200, updated)
  }
  const server = createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent && !res.destroyed) sendJson(res, 500, { error: 'fixture_error' })
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas,
    seed: {},
    stop: () =>
      new Promise<void>(done => {
        server.closeAllConnections()
        server.close(() => done())
      }),
  }
}
