/**
 * Live persona auth liveness gate (`PERSONA_AUTH_DEAD`): a loopback `127.0.0.1` target proves that a credentialed
 * persona whose session the target refuses (401, or redirected exactly like an anonymous caller) fails the cell
 * before any engine / LLM call, while a live session (200) passes, a public URL never reads as dead, and one
 * `--persona-refresh-hook` run revives a dead persona. The real `scripts/arena-race.ts` binary is spawned end to end
 * for the dead-session case; reports carry persona handles + HTTP status only, never the credential.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { gatePersonaAuthCell } from '../scripts/lib/arena-persona-liveness.ts'
import type { RuntimePersonaWire } from '../src/server/app/kovo-scan-runtime-adapter.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ARENA = join(ROOT, 'scripts', 'arena-race.ts')
const LIVE = 'tok-live-7f3a9c'
const DEAD = 'tok-dead-51be20'
const SESSION_LIVE = 'sess-live-a81d'

const roots: string[] = []
const servers: Server[] = []
after(() => {
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-persona-auth-'))
  roots.push(d)
  return d
}

/**
 * Loopback target: `/api/me` + `/api/user` answer 200 to the live bearer token or session cookie, else 401; `/`
 * (an HTML root, blind to API headers) redirects every
 * caller without the live session cookie to the sign-in page (anonymous parity) and serves the app to the live one.
 */
async function listenTarget(): Promise<{ url: string; hits: () => number }> {
  let hits = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    hits += 1
    const path = new URL(req.url ?? '/', 'http://t').pathname
    const bearerOk = req.headers.authorization === `Bearer ${LIVE}`
    const cookieOk = (req.headers.cookie ?? '').split('; ').includes(`session=${SESSION_LIVE}`)
    if (path === '/api/me' || path === '/api/user') {
      res.writeHead(bearerOk || cookieOk ? 200 : 401, { 'content-type': 'application/json' })
      res.end('{}')
    } else if (path === '/') {
      res.writeHead(cookieOk ? 200 : 302, cookieOk ? {} : { location: '/signin?next=%2F' })
      res.end()
    } else {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html></html>')
    }
  })
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits: () => hits }
}

const bearer = (token: string): RuntimePersonaWire => ({
  headers: { authorization: `Bearer ${token}` },
  tenant: 't1',
  role: 'member',
})
const session = (value: string): RuntimePersonaWire => ({ cookies: { session: value } })
const STEP = { engineId: 'eng', target: 'app', role: 'app' as const, budgetUsd: 1 }

async function gate(o: {
  readonly baseUrl: string
  readonly checkPath: string | null
  readonly personas: () => Readonly<Record<string, RuntimePersonaWire>>
  readonly refreshHook?: string
}) {
  const notes: string[] = []
  const cell = await gatePersonaAuthCell({
    step: STEP,
    baseUrl: o.baseUrl,
    config: { checkPath: o.checkPath, refreshHook: o.refreshHook ?? null },
    loadPersonas: o.personas,
    startedMs: Date.now(),
    note: n => notes.push(n),
  })
  return { cell, notes }
}

describe('arena persona auth liveness gate', () => {
  it('fails a dead bearer persona (401) with PERSONA_AUTH_DEAD and passes a live one (200)', async () => {
    const t = await listenTarget()
    const dead = await gate({
      baseUrl: t.url,
      checkPath: '/api/me',
      personas: () => ({ owner: bearer(LIVE), member: bearer(DEAD), anonymous: {} }),
    })
    assert.equal(dead.cell?.stopReason, 'persona_auth_dead')
    assert.equal(dead.cell?.cellFailed, true)
    assert.equal(dead.cell?.spendUsd, 0)
    assert.deepEqual(dead.notes, [
      'PERSONA_AUTH_DEAD {"target":"app","persona":"member","status":401,"reason":"auth_status"}',
    ])
    const live = await gate({
      baseUrl: t.url,
      checkPath: '/api/me',
      personas: () => ({ owner: bearer(LIVE) }),
    })
    assert.equal(live.cell, null)
    assert.deepEqual(live.notes, [])
  })

  it('API-token persona: GET / -> 302 sign-in with no --auth-check-path is a diagnostic, never PERSONA_AUTH_DEAD', async () => {
    const t = await listenTarget()
    const logged: string[] = []
    const origError = console.error
    console.error = (...args: unknown[]) => void logged.push(args.map(String).join(' '))
    try {
      for (const token of [LIVE, DEAD]) {
        const r = await gate({
          baseUrl: t.url,
          checkPath: null,
          personas: () => ({ owner: bearer(token) }),
        })
        assert.equal(r.cell, null, 'an HTML-root redirect cannot attest a dead API credential')
        assert.deepEqual(r.notes, [])
      }
    } finally {
      console.error = origError
    }
    assert.ok(
      logged.some(l => l.includes('owner: unverified(302, liveness_probe_skipped_no_auth_path)')),
      logged.join('\n'),
    )
  })

  it('explicit --auth-check-path /api/me answering 401 fails closed with PERSONA_AUTH_DEAD', async () => {
    const t = await listenTarget()
    const r = await gate({
      baseUrl: t.url,
      checkPath: '/api/me',
      personas: () => ({ owner: bearer(DEAD) }),
    })
    assert.equal(r.cell?.stopReason, 'persona_auth_dead')
    assert.deepEqual(r.notes, [
      'PERSONA_AUTH_DEAD {"target":"app","persona":"owner","status":401,"reason":"auth_status"}',
    ])
  })

  it('cookie persona: GET /api/user 401 fails closed, 200 passes; a bare-root bounce is only a diagnostic', async () => {
    const t = await listenTarget()
    const dead = await gate({
      baseUrl: t.url,
      checkPath: '/api/user',
      personas: () => ({ owner: session('expired') }),
    })
    assert.equal(dead.cell?.stopReason, 'persona_auth_dead')
    assert.match(dead.notes[0] ?? '', /"persona":"owner","status":401,"reason":"auth_status"/)
    const live = await gate({
      baseUrl: t.url,
      checkPath: '/api/user',
      personas: () => ({ owner: session(SESSION_LIVE) }),
    })
    assert.equal(live.cell, null)
    const rootOnly = await gate({
      baseUrl: t.url,
      checkPath: null,
      personas: () => ({ owner: session('expired') }),
    })
    assert.equal(
      rootOnly.cell,
      null,
      'no explicit check path: a root 302 is never PERSONA_AUTH_DEAD',
    )
    const rootLive = await gate({
      baseUrl: t.url,
      checkPath: null,
      personas: () => ({ owner: session(SESSION_LIVE) }),
    })
    assert.equal(rootLive.cell, null)
  })

  it('an explicit check path that bounces the persona exactly like an anonymous caller is dead', async () => {
    const t = await listenTarget()
    const dead = await gate({
      baseUrl: t.url,
      checkPath: '/',
      personas: () => ({ owner: session('expired') }),
    })
    assert.match(
      dead.notes[0] ?? '',
      /"persona":"owner","status":302,"reason":"anonymous_redirect"/,
    )
  })

  it('a public URL (credentials change nothing, 2xx) never reads as dead; no credentialed persona = no probe', async () => {
    const t = await listenTarget()
    const pub = await gate({
      baseUrl: t.url,
      checkPath: '/public',
      personas: () => ({ owner: bearer(DEAD) }),
    })
    assert.equal(pub.cell, null)
    const before = t.hits()
    const anon = await gate({
      baseUrl: t.url,
      checkPath: null,
      personas: () => ({ anonymous: {} }),
    })
    assert.equal(anon.cell, null)
    assert.equal(t.hits(), before, 'anonymous-only persona maps send no probe')
  })

  it('runs the persona refresh hook once with the dead handles, then re-probes reloaded personas', async () => {
    const t = await listenTarget()
    const dir = tempDir()
    const file = join(dir, 'personas.json')
    writeFileSync(file, JSON.stringify({ owner: bearer(DEAD) }))
    const fresh = JSON.stringify({ owner: bearer(LIVE) })
    const hook =
      `test "$KOVO_ARENA_DEAD_PERSONAS" = owner && test "$KOVO_ARENA_TARGET" = app && ` +
      `printf '%s' '${fresh}' > '${file}'`
    const load = () => JSON.parse(readFileSync(file, 'utf8')) as Record<string, RuntimePersonaWire>
    const revived = await gate({
      baseUrl: t.url,
      checkPath: '/api/me',
      personas: load,
      refreshHook: hook,
    })
    assert.equal(revived.cell, null)
    writeFileSync(file, JSON.stringify({ owner: bearer(DEAD) }))
    const failed = await gate({
      baseUrl: t.url,
      checkPath: '/api/me',
      personas: load,
      refreshHook: 'exit 3',
    })
    assert.equal(failed.cell?.stopReason, 'persona_auth_dead')
  })

  it('real arena-race process: a dead persona fails the cell before the engine binds, secret-free', async () => {
    const t = await listenTarget()
    const { code, stderr, stdout, out } = await runArena(t.url, ['--auth-check-path', '/api/me'])
    assert.equal(code, 1, `race is unfair (exit 1)\n${stderr}`)
    assert.match(stderr, /PERSONA_AUTH_DEAD \{"target":"app","persona":"bob","status":401/)
    assert.doesNotMatch(
      stderr,
      /coding-swarm-coordinator@app: llm=/,
      'the engine runtime never bound',
    )
    for (const secret of [LIVE, DEAD])
      assert.ok(!(stderr + stdout).includes(secret), 'credentials are never printed')
    assert.match(stdout, /INCONCLUSIVE \(FAIRNESS_VIOLATION: COHORT_ASYMMETRY\)/)
    const doc = JSON.parse(readFileSync(out, 'utf8')) as {
      results: { stopReason: string; cellFailed?: boolean; spendUsd: number }[]
      errors: { error: string }[]
    }
    assert.equal(doc.results.length, 1)
    assert.equal(doc.results[0]!.stopReason, 'persona_auth_dead')
    assert.equal(doc.results[0]!.spendUsd, 0)
    assert.ok(doc.errors.some(e => e.error.startsWith('PERSONA_AUTH_DEAD ')))
  })

  it('real arena-race process: API-token personas behind a GET / -> 302 root, no --auth-check-path, are not dead', async () => {
    const t = await listenTarget()
    const { stderr, stdout, out } = await runArena(t.url, [])
    assert.match(
      stderr,
      /persona-auth app alice: unverified\(302, liveness_probe_skipped_no_auth_path\)/,
    )
    assert.match(
      stderr,
      /persona-auth app bob: unverified\(302, liveness_probe_skipped_no_auth_path\)/,
    )
    assert.doesNotMatch(stderr, /PERSONA_AUTH_DEAD/)
    for (const secret of [LIVE, DEAD])
      assert.ok(!(stderr + stdout).includes(secret), 'credentials are never printed')
    const doc = JSON.parse(readFileSync(out, 'utf8')) as { results: { stopReason: string }[] }
    assert.equal(doc.results.length, 1)
    assert.notEqual(doc.results[0]!.stopReason, 'persona_auth_dead')
  })
})

/** Spawn the real `scripts/arena-race.ts` against `url` with a live + a dead bearer persona (no-LLM, local). */
async function runArena(url: string, extra: readonly string[]) {
  const dir = tempDir()
  const personasJson = join(dir, 'personas.json')
  writeFileSync(personasJson, JSON.stringify({ alice: bearer(LIVE), bob: bearer(DEAD) }))
  const out = join(dir, 'race.json')
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_TMPDIR: dir }
  delete env.NODE_TEST_CONTEXT
  const child = spawn(
    process.execPath,
    [
      ...[ARENA, '--engines', 'coding-swarm-coordinator', '--apps', 'app', '--target-urls'],
      ...[`app=${url}`, '--personas-json', personasJson, ...extra],
      ...['--no-llm', '--budget', '1', '--local', '--skip-smoke', '--out', out],
    ],
    { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let stderr = ''
  let stdout = ''
  child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
  child.stdout.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
  const [code] = (await once(child, 'close')) as [number | null]
  return { code, stderr, stdout, out }
}
