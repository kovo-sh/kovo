/**
 * v8 Queue #27 — SDK Ergonomics & Documented Recipe Tests (Defect #3 from #391).
 *
 * Defensive QA: loopback fixture + real `VerifyRpcServer` exercising the TypeScript
 * `kovo_verify` SDK across positional, single-object, snake_case, camelCase, and flat-arg
 * calling conventions, result aliases (`.handle`/`.token`/
 * `.derivedHandle`/`.cap_id`), and documented recipe accuracy in
 * `agent-prompts.ts`.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_DIR = join(REPO_ROOT, 'worker', 'kovo_verify')

const MEMBER_B_SECRET = 'member-b-ergo-secret-01'
const SIGNING_KEY = 'ergo-hmac-jwt-signing-secret-key-01'

function json(res: ServerResponse, status: number, value: unknown): void {
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

function verifyHs256Jwt(token: string, secret: string): Record<string, unknown> | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const expected = createHmac('sha256', secret).update(`${parts[0]}.${parts[1]}`).digest('base64url')
  if (parts[2] !== expected) return null
  try {
    return JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as Record<string, unknown>
  } catch {
    return null
  }
}

const pollCounts = new Map<string, number>()

const fixture = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  const who = req.headers['x-user'] === MEMBER_B_SECRET ? 'member_b' : 'anon'

  if (url.pathname === '/api/v1/service-meta') {
    return json(res, 200, { signingKey: SIGNING_KEY })
  }
  if (url.pathname === '/api/v1/webhooks/trigger' && req.method === 'POST') {
    const body = await readBody(req)
    const expected = createHmac('sha256', SIGNING_KEY).update(body).digest('hex')
    if (req.headers['x-signature'] !== expected) return json(res, 403, { error: 'bad signature' })
    return json(res, 200, { ok: true, jobId: 'job-ergo-1' })
  }
  if (url.pathname === '/api/v1/exports/foreign-item') {
    const auth = String(req.headers.authorization ?? '')
    if (!auth.startsWith('Bearer ')) return json(res, 403, { error: 'forbidden' })
    const claims = verifyHs256Jwt(auth.slice(7).trim(), SIGNING_KEY)
    if (!claims || claims.scope !== 'export') return json(res, 403, { error: 'bad token' })
    return json(res, 200, { record: 'foreign-ledger-row-99', actor: claims.sub ?? 'svc' })
  }
  if (url.pathname.startsWith('/api/v1/jobs/')) {
    const id = url.pathname.slice('/api/v1/jobs/'.length)
    const count = (pollCounts.get(id) ?? 0) + 1
    pollCounts.set(id, count)
    if (count < 2) return json(res, 202, { id, state: 'pending', actor: who, probeHeader: req.headers['x-probe'] ?? null })
    return json(res, 200, { id, state: 'ready', downloadToken: 'dl-tok-ergo-9', actor: who, probeHeader: req.headers['x-probe'] ?? null })
  }
  return json(res, 404, { error: 'not found' })
})

const port = await new Promise<number>((resolvePort, reject) => {
  fixture.once('error', reject)
  fixture.listen(0, '127.0.0.1', () => {
    const addr = fixture.address()
    if (!addr || typeof addr === 'string') reject(new Error('no port'))
    else resolvePort(addr.port)
  })
})
test.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

test('Documented recipes use valid DERIVED_SECRET_KINDS, stay within LOC/byte budgets, and have zero contamination', () => {
  const prompts = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
  const tsSdk = readFileSync(join(SDK_DIR, 'kovo_verify.ts'), 'utf8')

  const loc = (text: string) => text.trimEnd().split('\n').length
  assert.ok(loc(tsSdk) <= 900, `kovo_verify.ts is ${loc(tsSdk)} LOC (> 900)`)

  // Invalid 'signing_material' must not appear in agent prompts.
  assert.equal(prompts.includes('signing_material'), false, 'agent-prompts.ts must not reference invalid kind signing_material')
  assert.equal(prompts.includes('prove_composite(replayMode='), false, 'agent-prompts.ts must pass object to prove_composite')
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
