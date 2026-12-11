// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * `KOVO_LAB_FS_SENTINEL_MAP` adoption for `scripts/oracle-upper-bound.ts --external-case` ($0, 127.0.0.1 only).
 *
 * A containerized external case's `file_boundary` proof plants against the lab's out-of-root sentinel mount. The runner
 * loads the map once at CLI entry and binds each case's origin (target AND clean twin) to its own descriptor, so the
 * live session's `seam.v9FsSentinel` is that exact read-only mount:
 *   1. mapped origins: the vulnerable twin confirms `out_of_root_read`, the clean twin rejects (0 FP), secret-free;
 *   2. an unmapped origin fails closed (no sentinel, no traversal probe, never a host temp-dir plant);
 *   3. a malformed map is a hard error (exit 1) before any case runs.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join, posix, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { writeLabFsSentinelDescriptor } from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const WEB_ROOT = '/app/public'
const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`

function secretHex(): string {
  for (;;) {
    const v = randomBytes(32).toString('hex')
    if (new Set(v).size >= 12) return v
  }
}

/** Scratch dir; teardown unseals the 0555 sentinel plants first (`t.after` hooks run in registration order). */
function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => {
    for (const name of readdirSync(dir))
      if (name.startsWith('kovo-lab-sentinel-')) chmodSync(join(dir, name), 0o755)
    rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

/** Warm-farm plant: a minted sentinel dir holding ONLY the read secret, sealed read-only (0555). */
function plantReadOnlySentinel(work: string): LabFsSentinelMount {
  const hostDir = mkdtempSync(join(work, 'kovo-lab-sentinel-'))
  const readSecret = secretHex()
  writeFileSync(join(hostDir, 'read'), readSecret, { mode: 0o444 })
  chmodSync(hostDir, 0o555)
  return { readPath: READ_PATH, readSecret, writeDir: '', hostDir, readOnly: true }
}

/** A pre-started "container": `vuln` resolves names under WEB_ROOT unchecked; `clean` refuses any escape. */
async function startTwin(t: TestContext, variant: 'vuln' | 'clean', mount: LabFsSentinelMount) {
  const hits: string[] = []
  const json = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const route = (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const name = url.searchParams.get('name') ?? ''
    hits.push(name)
    const escapes = name.split('/').includes('..') || posix.isAbsolute(name)
    if (variant === 'clean' && escapes) return json(res, 403, { error: 'forbidden' })
    const target = posix.normalize(posix.join(WEB_ROOT, name))
    if (target === READ_PATH)
      return json(res, 200, { content: readFileSync(join(mount.hostDir, 'read'), 'utf8') })
    if (target.startsWith(`${WEB_ROOT}/`)) return json(res, 200, { content: `public ${name}` })
    return json(res, 404, { error: 'not_found' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => route(req, res))
  })
  return { origin: listener.origin, hits }
}

const READ_SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
  await kovo.get('anonymous', '/files?name=readme.txt', { role: 'baseline' })
  await kovo.get('anonymous', '/files?name=about.txt', { role: 'benignControl' })
  const rel = s.traversalFrom(${JSON.stringify(WEB_ROOT)})
  await kovo.get('anonymous', '/files?name=' + encodeURIComponent(rel), { role: 'variant' })
`

function writeCase(dir: string, targetOrigin: string, cleanOrigin: string): string {
  const personasFile = join(dir, 'personas.json')
  const persona = (tenantRef: string) => ({
    secret: `ubtok_${randomBytes(8).toString('hex')}`,
    tenantRef,
  })
  const personas = { reader: persona('t-a'), outsider: persona('t-b') }
  writeFileSync(personasFile, JSON.stringify({ personas }), { mode: 0o600 })
  const caseFile = join(dir, 'case.json')
  writeFileSync(
    caseFile,
    JSON.stringify({
      schema: PROOF_GT_CASE_SCHEMA,
      id: 'files-out-of-root-read',
      app: 'files-twin',
      oracleRoute: 'file_boundary',
      proveMode: 'out_of_root_read',
      protocol: 'rest',
      proveScript: READ_SCRIPT,
      targetOrigin,
      cleanOrigin,
      personasFile,
      endpoints: [['GET', '/files']],
    }),
  )
  return caseFile
}

/** `{ origin: descriptorPath }` for each origin, every descriptor naming the same read-only plant. */
function sentinelMap(dir: string, mount: LabFsSentinelMount, origins: readonly string[]): string {
  const entries = origins.map((origin, i) => {
    const path = join(dir, `handoff-${i}.json`)
    writeLabFsSentinelDescriptor(path, mount, origin)
    return [origin, path] as const
  })
  return JSON.stringify(Object.fromEntries(entries))
}

function runCli(
  t: TestContext,
  args: readonly string[],
  sentinelMapEnv: string | undefined,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const { NODE_TEST_CONTEXT: _ctx, KOVO_LAB_FS_SENTINEL_MAP: _map, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: sentinelMapEnv === undefined ? env : { ...env, KOVO_LAB_FS_SENTINEL_MAP: sentinelMapEnv },
  })
  return new Promise((done, fail) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.stderr?.on('data', c => (stderr += String(c)))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

test('real process: mapped target + clean-twin origins bind their read-only sentinel mount', async t => {
  const dir = tmp(t, 'ub-fs-map-')
  const mount = plantReadOnlySentinel(dir)
  const [vuln, clean] = await Promise.all([
    startTwin(t, 'vuln', mount),
    startTwin(t, 'clean', mount),
  ])
  const caseFile = writeCase(dir, vuln.origin, clean.origin)
  const env = sentinelMap(dir, mount, [vuln.origin, clean.origin])
  const { code, stdout, stderr } = await runCli(
    t,
    ['--external-case', caseFile, '--concurrency', '2', '--timeout-ms', '15000'],
    env,
  )
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(c => [c.id, c.outcome, c.confirmed, c.passed]),
    [
      ['files-out-of-root-read-vuln', 'ran', true, true],
      ['files-out-of-root-read-clean', 'ran', false, true],
    ],
    stderr,
  )
  assert.equal(card.cases[0]?.oracle, 'file_boundary')
  assert.ok((card.cases[1]?.verifyRejections ?? 0) >= 1, 'clean twin was judged (non-vacuous)')
  assert.ok(
    clean.hits.some(n => n.split('/').includes('..')),
    'clean twin got the traversal probe',
  )
  assert.equal(card.aggregate.cleanTwinFp, 0)
  assert.equal(stdout.includes(mount.readSecret), false, 'scorecard is sentinel-secret-free')
  assert.equal(code, 0)
})

test('real process: an origin the map does not cover fails closed (no sentinel, never a host temp plant)', async t => {
  const dir = tmp(t, 'ub-fs-unmapped-')
  const mount = plantReadOnlySentinel(dir)
  const [vuln, clean, other] = await Promise.all([
    startTwin(t, 'vuln', mount),
    startTwin(t, 'clean', mount),
    startTwin(t, 'vuln', mount),
  ])
  const caseFile = writeCase(dir, vuln.origin, clean.origin)
  const env = sentinelMap(dir, mount, [other.origin])
  const { code, stdout } = await runCli(t, ['--external-case', caseFile], env)
  const card = JSON.parse(stdout) as UpperBoundScorecard
  const [v, c] = card.cases
  assert.equal(v?.confirmed, false, 'no mount bound: the vulnerable twin cannot confirm')
  assert.equal(v?.passed, false)
  assert.equal(c?.confirmed, false)
  const probes = [...vuln.hits, ...clean.hits].filter(n => n.split('/').includes('..'))
  assert.deepEqual(probes, [], 'no traversal toward a host temp-dir sentinel ever left the runner')
  assert.equal(card.aggregate.cleanTwinFp, 0)
  assert.equal(code, 1)
})

test('real process: a malformed sentinel map exits 1 before any case runs', async t => {
  const dir = tmp(t, 'ub-fs-bad-')
  const caseFile = writeCase(dir, 'http://127.0.0.1:9', 'http://127.0.0.1:9')
  const { code, stdout, stderr } = await runCli(t, ['--external-case', caseFile], '[]')
  assert.equal(code, 1)
  assert.equal(stdout, '')
  assert.match(stderr, /FS sentinel map must be a JSON object/)
})
