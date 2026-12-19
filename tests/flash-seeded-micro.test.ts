/**
 * `scripts/flash-seeded-micro.mts` real-process tests: the actual script is spawned against two 127.0.0.1 twins
 * (vulnerable + clean) and a stub `--kovo-cli` standing in for the LLM-backed `kovo scan` (it records its argv and
 * writes the SARIF / exit code a scan would):
 *   - a cold origin or a dead (401) seeded persona is refused by the `$0` preflight: exit 3, no scan spawned;
 *   - a confirmed finding on the clean twin is a false positive: exit 1 (`clean_twin_fp`);
 *   - a silent clean twin exits 0, and each twin's scan ran `--focus-report --report <leads>` on its own origin.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/flash-seeded-micro.mts', import.meta.url))
const roots: string[] = []
const servers: Server[] = []
after(() => {
  for (const s of servers) s.close()
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

/** A warm twin: 200 to everyone except the `sid=dead` session, which is answered 401. */
async function twin(): Promise<string> {
  const server = createServer((req, res) => {
    res.statusCode = (req.headers.cookie ?? '').includes('sid=dead') ? 401 : 200
    res.end('ok')
  })
  servers.push(server)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** A port nothing listens on (a cold container). */
async function coldOrigin(): Promise<string> {
  const server = createServer()
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const { port } = server.address() as AddressInfo
  await new Promise<void>(r => server.close(() => r()))
  return `http://127.0.0.1:${port}`
}

function seedManifest(origin: string, sid = 'live'): string {
  const dir = tempDir('kovo-micro-seed-')
  const custody = {
    bootGenerationId: 'boot-1',
    recipeSha256: '0'.repeat(64),
    personas: [{ handle: 'alice', origin, cookies: [{ name: 'sid', value: sid }], headers: {} }],
    canaries: [],
  }
  writeFileSync(join(dir, 'personas.json'), JSON.stringify(custody))
  chmodSync(join(dir, 'personas.json'), 0o600)
  return dir
}

/** Stub `kovo scan`: logs argv per origin; the clean twin confirms `cleanFindings` findings (exit 2 when > 0). */
function stubCli(cleanOrigin: string, cleanFindings: number): { cli: string; log: string } {
  const dir = tempDir('kovo-micro-cli-')
  const log = join(dir, 'argv')
  mkdirSync(log)
  const cli = join(dir, 'kovo-cli.mjs')
  writeFileSync(
    cli,
    `import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
const argv = process.argv.slice(2)
const at = f => argv[argv.indexOf(f) + 1]
const origin = at('--origin')
writeFileSync(join(${JSON.stringify(log)}, encodeURIComponent(origin)), JSON.stringify(argv))
const n = origin === ${JSON.stringify(cleanOrigin)} ? ${cleanFindings} : 1
mkdirSync(dirname(at('--sarif')), { recursive: true })
writeFileSync(at('--sarif'), JSON.stringify({ runs: [{ results: Array.from({ length: n }, () => ({ ruleId: 'r' })) }] }))
process.exit(n > 0 ? 2 : 0)
`,
  )
  return { cli, log }
}

interface Run {
  readonly code: number | null
  readonly report: { verdict: string; [k: string]: unknown }
  readonly stderr: string
}

function runMicro(args: readonly string[]): Promise<Run> {
  return new Promise(done => {
    const child = spawn(process.execPath, [SCRIPT, ...args, '--json'], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => (stdout += d))
    child.stderr.on('data', d => (stderr += d))
    child.on('close', code => done({ code, report: JSON.parse(stdout || '{"verdict":"none"}'), stderr }))
  })
}

function microArgs(o: { origin: string; clean: string; cli: string; sid?: string }): string[] {
  const leads = join(tempDir('kovo-micro-leads-'), 'leads.sarif')
  writeFileSync(leads, '{"runs":[]}\n')
  return [
    '--app',
    'app-a',
    '--origin',
    o.origin,
    '--clean-origin',
    o.clean,
    '--repo',
    tempDir('kovo-micro-repo-'),
    '--seed-manifest',
    seedManifest(o.origin, o.sid),
    '--clean-seed-manifest',
    seedManifest(o.clean),
    '--leads',
    leads,
    '--output-dir',
    tempDir('kovo-micro-out-'),
    '--kovo-cli',
    o.cli,
  ]
}

describe('flash-seeded-micro real process', { concurrency: true }, () => {
  it('a cold origin fails the $0 preflight closed (exit 3) and spawns no scan', async () => {
    const [origin, clean] = [await coldOrigin(), await twin()]
    const { cli, log } = stubCli(clean, 0)
    const run = await runMicro(microArgs({ origin, clean, cli }))
    assert.equal(run.code, 3, run.stderr)
    assert.equal(run.report.verdict, 'preflight_refused')
    assert.match(run.stderr, /cold origin \(ECONNREFUSED\)/)
    assert.equal(existsSync(join(log, encodeURIComponent(clean))), false, 'no scan before a clean preflight')
  })

  it('a dead seeded persona (401) fails the preflight closed without leaking its session', async () => {
    const [origin, clean] = [await twin(), await twin()]
    const { cli } = stubCli(clean, 0)
    const run = await runMicro(microArgs({ origin, clean, cli, sid: 'dead' }))
    assert.equal(run.code, 3, run.stderr)
    assert.match(run.stderr, /alice=401/)
    assert.doesNotMatch(run.stderr + JSON.stringify(run.report), /sid=dead/)
  })

  it('a confirmed finding on the clean twin is a false positive: exit 1', async () => {
    const [origin, clean] = [await twin(), await twin()]
    const { cli } = stubCli(clean, 1)
    const run = await runMicro(microArgs({ origin, clean, cli }))
    assert.equal(run.code, 1, run.stderr)
    assert.equal(run.report.verdict, 'clean_twin_fp')
  })

  it('a silent clean twin exits 0; each twin scan runs --focus-report --report on its own origin', async () => {
    const [origin, clean] = [await twin(), await twin()]
    const { cli, log } = stubCli(clean, 0)
    const run = await runMicro(microArgs({ origin, clean, cli }))
    assert.equal(run.code, 0, run.stderr)
    assert.equal(run.report.verdict, 'clean')
    for (const o of [origin, clean]) {
      const argv = JSON.parse(readFileSync(join(log, encodeURIComponent(o)), 'utf8')) as string[]
      assert.ok(argv.includes('--focus-report') && argv.includes('--report'), argv.join(' '))
      assert.equal(argv[argv.indexOf('--budget-usd') + 1], '0.05')
      assert.equal(argv[argv.indexOf('--timeout-sec') + 1], '75')
    }
  })
})
