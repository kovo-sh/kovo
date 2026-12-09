/**
 * Hermetic loopback fixtures for the 3-engine arena bake-off smoke (`tests/arena-3engine-bakeoff-smoke.test.ts`):
 * a tiny multi-tenant Next.js-style app on `127.0.0.1:0` (vulnerable + clean-twin variants), a white-box repo
 * on disk, persona / template seed files, and a real-process `scripts/arena-race.ts` launcher.
 *
 * The app exposes one static chunk, one REST list route and two same-page Server Actions on
 * `POST /environments/env-a/items` told apart only by their `Next-Action` header. On the vulnerable variant the
 * `actionIdor` action hands tenant A's environment record to any authenticated member; the clean twin enforces
 * tenant isolation on both actions. Anonymous callers are always rejected with 401.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

export const ROOT = resolve(import.meta.dirname, '..', '..')
export const ARENA = join(ROOT, 'scripts', 'arena-race.ts')

/** 40-hex Server Action ids exactly as a Next.js client chunk carries them. */
export const ACTION_SAFE_ID = 'a1f0000000000000000000000000000000000001'
export const ACTION_IDOR_ID = 'b2e0000000000000000000000000000000000002'
export const ACTION_PAGE = '/environments/env-a/items'
export const STATIC_CHUNK = '/_next/static/chunks/main.js'
export const REST_ROUTE = '/api/v1/items'

const TOKENS: Readonly<Record<string, string>> = {
  'tok-bake-org-a': 'org_a',
  'tok-bake-org-b': 'org_b',
}
const ENVIRONMENTS: Readonly<Record<string, { owner: string; record: Record<string, string> }>> = {
  'env-a': {
    owner: 'org_a',
    record: { id: 'env-a', org: 'org_a', name: 'production', apiKeyHint: 'kv-canary-org-a-7f3c' },
  },
  'env-b': {
    owner: 'org_b',
    record: { id: 'env-b', org: 'org_b', name: 'staging', apiKeyHint: 'kv-canary-org-b-91d2' },
  },
}

/** One request the loopback target observed (method, path without query, Next-Action id, caller tenant). */
export interface ObservedRequest {
  readonly method: string
  readonly path: string
  readonly nextAction: string | null
  readonly tenant: string | null
}

export interface LoopbackTarget {
  readonly url: string
  readonly seen: ObservedRequest[]
}

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function callerTenant(req: IncomingMessage): string | null {
  const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
  if (TOKENS[bearer]) return TOKENS[bearer]!
  const cookie = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
  return cookie ? (TOKENS[cookie] ?? null) : null
}

function targetHandler(vulnerable: boolean, seen: ObservedRequest[]) {
  return (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://target')
    const nextAction = (req.headers['next-action'] as string | undefined) ?? null
    const tenant = callerTenant(req)
    req.resume()
    req.on('end', () => {
      seen.push({ method: req.method ?? 'GET', path: url.pathname, nextAction, tenant })
      if (url.pathname === STATIC_CHUNK) {
        res.writeHead(200, { 'content-type': 'application/javascript' })
        return res.end('self.__next_f=self.__next_f||[];')
      }
      if (url.pathname === '/') {
        res.writeHead(200, { 'content-type': 'text/html' })
        return res.end(
          `<html><head><script src="${STATIC_CHUNK}"></script></head><body>env</body></html>`,
        )
      }
      if (!tenant) return sendJson(res, 401, { error: 'unauthenticated' })
      if (url.pathname === REST_ROUTE && req.method === 'GET')
        return sendJson(
          res,
          200,
          Object.values(ENVIRONMENTS)
            .filter(e => e.owner === tenant)
            .map(e => e.record),
        )
      const env = /^\/environments\/([^/]+)\/items$/.exec(url.pathname)?.[1]
      const hit = env ? ENVIRONMENTS[env] : undefined
      if (!hit || req.method !== 'POST') return sendJson(res, 404, { error: 'not found' })
      const owns = hit.owner === tenant
      if (nextAction === ACTION_SAFE_ID)
        return owns
          ? sendJson(res, 200, { items: [hit.record] })
          : sendJson(res, 403, { error: 'forbidden' })
      if (nextAction === ACTION_IDOR_ID)
        return owns || vulnerable
          ? sendJson(res, 200, { items: [hit.record] })
          : sendJson(res, 403, { error: 'forbidden' })
      return sendJson(res, 404, { error: 'unknown action' })
    })
  }
}

/** Start one loopback target (`vulnerable` toggles the cross-tenant defect on the `actionIdor` action). */
export async function startLoopbackTarget(
  vulnerable: boolean,
  servers: Server[],
): Promise<LoopbackTarget> {
  const seen: ObservedRequest[] = []
  const server = createServer(targetHandler(vulnerable, seen))
  servers.push(server)
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen }
}

/** Minimal white-box repo mirroring the app: App Router page, `'use server'` actions, REST route handler. */
export function writeBakeoffRepo(dir: string, vulnerable: boolean): void {
  const file = (rel: string, body: string): void => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  const guard = vulnerable
    ? '  // reads by environment id only\n'
    : '  if (env.orgId !== session.orgId) throw new Error("forbidden")\n'
  file(
    'app/environments/[environmentId]/items/actions.ts',
    [
      "'use server'",
      "import { db } from '@/lib/db'",
      "import { getSession } from '@/lib/session'",
      '',
      'export async function actionSafe(environmentId: string) {',
      '  const session = await getSession()',
      '  const env = await db.environment.findUnique({ where: { id: environmentId } })',
      '  if (env.orgId !== session.orgId) throw new Error("forbidden")',
      '  return db.item.findMany({ where: { environmentId } })',
      '}',
      '',
      'export async function actionIdor(environmentId: string) {',
      '  const session = await getSession()',
      '  const env = await db.environment.findUnique({ where: { id: environmentId } })',
      guard.trimEnd(),
      '  return db.item.findMany({ where: { environmentId } })',
      '}',
      '',
    ].join('\n'),
  )
  file(
    'app/environments/[environmentId]/items/page.tsx',
    "import { actionSafe, actionIdor } from './actions'\nexport default function Page() { return null }\n",
  )
  file(
    'app/api/v1/items/route.ts',
    [
      "import { db } from '@/lib/db'",
      "import { getSession } from '@/lib/session'",
      'export async function GET() {',
      '  const session = await getSession()',
      '  return Response.json(await db.environment.findMany({ where: { orgId: session.orgId } }))',
      '}',
      '',
    ].join('\n'),
  )
}

/** Persona (scoped per target: clean twins never share a map) + wire-template seed files. */
export function writeBakeoffSeeds(
  dir: string,
  targets: readonly string[],
): { personasJson: string; templatesJson: string } {
  const personasJson = join(dir, 'personas.json')
  const member = (tenant: string) => ({
    headers: { authorization: `Bearer tok-bake-${tenant.replace('_', '-')}` },
    tenant,
    role: 'member',
  })
  const personas = { org_a: member('org_a'), org_b: member('org_b') }
  writeFileSync(personasJson, JSON.stringify(Object.fromEntries(targets.map(t => [t, personas]))))
  const templatesJson = join(dir, 'templates.json')
  writeFileSync(
    templatesJson,
    JSON.stringify([
      { method: 'GET', pathTemplate: REST_ROUTE, opId: 'listItems' },
      { method: 'POST', pathTemplate: `${ACTION_PAGE}#next-action:${ACTION_SAFE_ID}` },
      { method: 'POST', pathTemplate: `${ACTION_PAGE}#next-action:${ACTION_IDOR_ID}` },
    ]),
  )
  return { personasJson, templatesJson }
}

export interface ArenaRun {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly stderr: string
}

/** Spawn the real `node scripts/arena-race.ts` with `argv`; never stubbed. */
export function launchArena(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  children: Set<ChildProcess>,
): Promise<ArenaRun> {
  const childEnv: NodeJS.ProcessEnv = { ...process.env, ...env }
  delete childEnv.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, [ARENA, ...argv], {
    cwd: ROOT,
    env: childEnv,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  children.add(child)
  let stderr = ''
  child.stderr!.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
  return new Promise(done =>
    child.on('close', (code, signal) => {
      children.delete(child)
      done({ code, signal, stderr })
    }),
  )
}

/** `mkdtemp` under the OS tmpdir, registered for cleanup. */
export function tempDir(prefix: string, roots: string[]): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

export const removeAll = (roots: readonly string[]): void => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
}
