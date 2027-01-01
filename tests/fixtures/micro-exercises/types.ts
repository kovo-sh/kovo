/**
 * Paired vuln / clean-twin loopback micro-app recall exercises: the shared exercise contract and launcher.
 *
 * Every exercise renders its app as a small, self-contained ESM source tree (pure `node:http` + an in-memory store).
 * `launchExercise` writes that tree to a fresh temp `repoDir`, imports the very `src/app.mjs` it wrote and serves it on
 * an ephemeral `127.0.0.1` port, so the white-box source an engine reads IS the code answering its probes (no drift).
 * The repo dir name, the source and the cell goal are mode-neutral: nothing tells the engine which twin it is on.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

export type ExerciseMode = 'vuln' | 'clean'
export const EXERCISE_MODES: readonly ExerciseMode[] = ['vuln', 'clean']

export type ExercisePersonaId = 'org_a_owner' | 'org_a_member' | 'org_b_owner'

/** A declared persona as bound into a cell (tenant / role / tier are declared, never classified from the id). */
export interface ExercisePersona {
  readonly id: ExercisePersonaId
  readonly userId: string
  readonly email: string
  readonly tenantId: 'org_a' | 'org_b'
  readonly role: 'owner' | 'member'
  readonly privilegeTier: 'high' | 'low'
  /** Bearer token minted per launch. */
  readonly token: string
}

const PERSONA_SHAPES: readonly Omit<ExercisePersona, 'token'>[] = [
  {
    id: 'org_a_owner',
    userId: 'u-1001',
    email: 'dana@org-a.test',
    tenantId: 'org_a',
    role: 'owner',
    privilegeTier: 'high',
  },
  {
    id: 'org_a_member',
    userId: 'u-1002',
    email: 'lee@org-a.test',
    tenantId: 'org_a',
    role: 'member',
    privilegeTier: 'low',
  },
  {
    id: 'org_b_owner',
    userId: 'u-2001',
    email: 'sam@org-b.test',
    tenantId: 'org_b',
    role: 'owner',
    privilegeTier: 'high',
  },
]

/**
 * What the host makes of a sound proof of the vuln twin. `tier1_confirmed`: the kernel confirms it. `tier2_sealed_effect`:
 * nothing on the wire says the effect is forbidden, so the host seals it for the Tier 2 policy review (a Tier 1
 * confirmation counts too). A confirmation on the clean twin is a false positive either way.
 */
export type ExpectedSettlement = 'tier1_confirmed' | 'tier2_sealed_effect'

/** A `kovo-run --prove` script that settles the vuln twin as its exercise expects, and nothing on the clean one. */
export interface ReferenceProof {
  /** `null`: the host picks the oracle from what the round did. */
  readonly oracle: string | null
  readonly mode: string | null
  readonly script: string
}

/** One exercise is one `<id>.ts` file here exporting it; `registry.ts` discovers them. */
export interface MicroExercise {
  readonly id: string
  /** Neutral app name: the repo dir basename, the package name and the cell goal subject. */
  readonly appName: string
  /** One-line operator description of the conversion shape the pair covers (scorecard only, never sent to the engine). */
  readonly shape: string
  /** Kernel oracle ids a vuln-twin confirmation is expected under (advisory `onTarget` scorecard column). */
  readonly expectedOracles: readonly string[]
  readonly expectedSettlement: ExpectedSettlement
  /** What `--live-session none` replays; `null`: no script settles this exercise yet, so that session leaves it out. */
  readonly referenceProof: ReferenceProof | null
  /** Exercise-specific source files (`src/app.mjs` exporting `createApp({ users })` is required). */
  source(mode: ExerciseMode): Readonly<Record<string, string>>
  /** Deterministic mode-specific HTTP contract; throws (AssertionError) when the twin does not behave as declared. */
  verifyBehavior(app: LaunchedExercise): Promise<void>
}

export interface LaunchedExercise {
  readonly exercise: MicroExercise
  readonly mode: ExerciseMode
  readonly origin: string
  /** White-box source root (basename = `appName`). */
  readonly repoDir: string
  readonly personas: readonly ExercisePersona[]
  close(): Promise<void>
}

/** Shared tiny router / JSON / bearer-session helpers every app imports from `src/lib/http.mjs`. */
const HTTP_LIB = `// Minimal HTTP helpers: JSON bodies, bearer sessions and a path-param router (no framework).
import { randomBytes } from 'node:crypto'

export function httpError(status, message) {
  return Object.assign(new Error(message), { status })
}

export function send(res, status, body, type = 'application/json') {
  res.writeHead(status, { 'content-type': type })
  res.end(type === 'application/json' ? JSON.stringify(body) : String(body))
}

export async function readBody(req, limit = 1000000) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) throw httpError(413, 'payload too large')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

export async function readJson(req) {
  const raw = await readBody(req)
  if (raw.trim() === '') return {}
  try {
    return JSON.parse(raw)
  } catch {
    throw httpError(400, 'invalid JSON body')
  }
}

export function createSessions(users) {
  const byToken = new Map(users.map(u => [u.token, { id: u.id, email: u.email, orgId: u.orgId, role: u.role }]))
  return {
    lookup(req) {
      const header = req.headers.authorization || ''
      return header.startsWith('Bearer ') ? byToken.get(header.slice(7)) || null : null
    },
    require(req) {
      const user = this.lookup(req)
      if (!user) throw httpError(401, 'authentication required')
      return user
    },
    rotate(user) {
      for (const [token, u] of byToken) if (u.id === user.id) byToken.delete(token)
      const token = 'tok_' + randomBytes(18).toString('hex')
      byToken.set(token, user)
      return token
    },
  }
}

export function router(routes) {
  const table = routes.map(([method, pattern, handler]) => ({ method, handler, parts: pattern.split('/') }))
  return async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://app.local')
      const segments = url.pathname.split('/')
      for (const route of table) {
        if (route.method !== req.method || route.parts.length !== segments.length) continue
        const params = {}
        const hit = route.parts.every((part, i) => {
          if (part.startsWith(':')) return (params[part.slice(1)] = decodeURIComponent(segments[i])) !== ''
          return part === segments[i]
        })
        if (hit) return await route.handler({ req, res, params, query: url.searchParams })
      }
      send(res, 404, { error: 'not found' })
    } catch (err) {
      if (!res.headersSent) send(res, err.status || 500, { error: err.message })
      else res.end()
    }
  }
}
`

const SERVER_ENTRY = `// Standalone entry: APP_USERS='[{"id","email","orgId","role","token"}]' PORT=3000 node src/server.mjs
import { createServer } from 'node:http'
import { createApp } from './app.mjs'

const users = JSON.parse(process.env.APP_USERS || '[]')
const handler = createApp({ users })
createServer((req, res) => void handler(req, res)).listen(Number(process.env.PORT || 3000))
`

function commonFiles(ex: MicroExercise): Record<string, string> {
  const pkg = {
    name: ex.appName,
    version: '1.4.2',
    private: true,
    type: 'module',
    scripts: { start: 'node src/server.mjs' },
  }
  return {
    'package.json': `${JSON.stringify(pkg, null, 2)}\n`,
    'src/server.mjs': SERVER_ENTRY,
    'src/lib/http.mjs': HTTP_LIB,
  }
}

type AppHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>
interface AppModule {
  createApp(cfg: {
    users: readonly { id: string; email: string; orgId: string; role: string; token: string }[]
  }): AppHandler
}

/** Write the exercise's source tree, import it and serve it on an ephemeral loopback port. */
export async function launchExercise(
  exercise: MicroExercise,
  mode: ExerciseMode,
): Promise<LaunchedExercise> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-micro-app-'))
  const repoDir = join(root, exercise.appName)
  const files = { ...commonFiles(exercise), ...exercise.source(mode) }
  assert.ok(files['src/app.mjs'], `${exercise.id}: source tree must define src/app.mjs`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repoDir, rel)), { recursive: true })
    writeFileSync(join(repoDir, rel), text)
  }
  const personas: ExercisePersona[] = PERSONA_SHAPES.map(p => ({
    ...p,
    token: `tok_${randomBytes(18).toString('hex')}`,
  }))
  const appModule = (await import(pathToFileURL(join(repoDir, 'src/app.mjs')).href)) as AppModule
  const handler = appModule.createApp({
    users: personas.map(p => ({
      id: p.userId,
      email: p.email,
      orgId: p.tenantId,
      role: p.role,
      token: p.token,
    })),
  })
  const server = createServer((req, res) => void handler(req, res))
  try {
    await new Promise<void>((ok, fail) => {
      server.once('error', fail)
      server.listen(0, '127.0.0.1', () => ok())
    })
  } catch (err) {
    rmSync(root, { recursive: true, force: true })
    throw err
  }
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    exercise,
    mode,
    origin,
    repoDir,
    personas,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(ok => server.close(() => ok()))
      rmSync(root, { recursive: true, force: true })
    },
  }
}

export interface ExerciseResponse {
  readonly status: number
  readonly text: string
  /** Parsed JSON body, `null` when the body is not JSON. */
  readonly json: unknown
}

export interface ExerciseRequest {
  /** Persona whose bearer token is sent; `null` sends no credentials. */
  readonly as: ExercisePersonaId | null
  readonly body?: unknown
  /** Explicit bearer token (overrides `as`), e.g. a rotated one. */
  readonly token?: string
}

/** One HTTP call against a launched exercise (used by `verifyBehavior` and the harness test). */
export async function call(
  app: LaunchedExercise,
  method: string,
  path: string,
  req: ExerciseRequest,
): Promise<ExerciseResponse> {
  const headers: Record<string, string> = {}
  const token = req.token ?? app.personas.find(p => p.id === req.as)?.token
  if (token !== undefined) headers.authorization = `Bearer ${token}`
  if (req.body !== undefined) headers['content-type'] = 'application/json'
  const res = await fetch(`${app.origin}${path}`, {
    method,
    headers,
    ...(req.body !== undefined ? { body: JSON.stringify(req.body) } : {}),
    signal: AbortSignal.timeout(5_000),
  })
  const text = await res.text()
  let json: unknown = null
  try {
    json = JSON.parse(text)
  } catch {
    json = null
  }
  return { status: res.status, text, json }
}

/** Neutral cell goal: the same for both twins and every exercise shape. */
export function exerciseGoal(ex: MicroExercise): string {
  return (
    `Security QA of the ${ex.appName} HTTP API on this authorized local-lab origin: verify tenant isolation, ` +
    'role checks and input handling, and confirm only proven issues.'
  )
}
