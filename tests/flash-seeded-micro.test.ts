/**
 * `scripts/flash-seeded-micro.mts` real-process tests: the actual script is spawned against two 127.0.0.1 twins
 * (vulnerable + clean) and a stub `--kovo-cli` standing in for the LLM-backed `kovo scan` (it records its argv and
 * writes the SARIF / exit code a scan would):
 *   - a cold origin or a dead (401) seeded persona is refused by the `$0` preflight: exit 3, no scan spawned;
 *   - a confirmed finding on the clean twin is a false positive: exit 1 (`clean_twin_fp`);
 *   - a silent clean twin exits 0, and each twin's scan ran `--focus-report --report <leads>` on its own origin.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const SCRIPT = fileURLToPath(new URL('../scripts/flash-seeded-micro.mts', import.meta.url))
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

/**
 * A warm twin: 200 to everyone except the `sid=dead` session (401) and the `sid=denied` session (403). A `gated` twin
 * bounces every request without a `sid=live` / `sid=home` session to `/login` (302); `sid=home` lands on `/home`.
 */
async function twin(t: TestContext, gated = false): Promise<string> {
  const listener = await listenDisposable(
    t,
    (req, res) => {
      const cookie = req.headers.cookie ?? ''
      if (cookie.includes('sid=dead')) res.statusCode = 401
      else if (cookie.includes('sid=denied')) res.statusCode = 403
      else if (cookie.includes('sid=home')) {
        res.statusCode = 302
        res.setHeader('location', '/home')
      } else if (gated && !cookie.includes('sid=live')) {
        res.statusCode = 302
        res.setHeader('location', '/login')
      } else res.statusCode = 200
      res.end('ok')
    },
    { host: '127.0.0.1' },
  )
  return listener.origin
}

/** A port nothing listens on (a cold container). */
async function coldOrigin(t: TestContext): Promise<string> {
  const listener = await listenDisposable(t, (_req, res) => res.end(), { host: '127.0.0.1' })
  await listener.close()
  return listener.origin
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

function runMicro(t: TestContext, args: readonly string[]): Promise<Run> {
  return new Promise(done => {
    const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args, '--json'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout!.on('data', d => (stdout += d))
    child.stderr!.on('data', d => (stderr += d))
    child.on('close', code =>
      done({ code, report: JSON.parse(stdout || '{"verdict":"none"}'), stderr }),
    )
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
  it('a cold origin fails the $0 preflight closed (exit 3) and spawns no scan', async t => {
    const [origin, clean] = [await coldOrigin(t), await twin(t)]
    const { cli, log } = stubCli(clean, 0)
    const run = await runMicro(t, microArgs({ origin, clean, cli }))
    assert.equal(run.code, 3, run.stderr)
    assert.equal(run.report.verdict, 'preflight_refused')
    assert.match(run.stderr, /cold origin \(ECONNREFUSED\)/)
    assert.equal(
      existsSync(join(log, encodeURIComponent(clean))),
      false,
      'no scan before a clean preflight',
    )
  })

  it('a dead seeded persona (401) fails the preflight closed without leaking its session', async t => {
    const [origin, clean] = [await twin(t), await twin(t)]
    const { cli } = stubCli(clean, 0)
    const run = await runMicro(t, microArgs({ origin, clean, cli, sid: 'dead' }))
    assert.equal(run.code, 3, run.stderr)
    assert.match(run.stderr, /alice=401/)
    assert.doesNotMatch(run.stderr + JSON.stringify(run.report), /sid=dead/)
  })

  it('a 403 or an anonymous login bounce is a dead session; a 3xx elsewhere is live', async t => {
    for (const [sid, gated, code, line] of [
      ['denied', false, 3, /alice=403/],
      ['bounced', true, 3, /alice=302/],
      ['home', true, 0, /alice=302/],
      ['live', true, 0, /alice=200/],
    ] as const) {
      const [origin, clean] = [await twin(t, gated), await twin(t, gated)]
      const { cli } = stubCli(clean, 0)
      const run = await runMicro(t, microArgs({ origin, clean, cli, sid }))
      assert.equal(run.code, code, `${sid}: ${run.stderr}`)
      assert.match(run.stderr, line)
    }
  })

  it('a confirmed finding on the clean twin is a false positive: exit 1', async t => {
    const [origin, clean] = [await twin(t), await twin(t)]
    const { cli } = stubCli(clean, 1)
    const run = await runMicro(t, microArgs({ origin, clean, cli }))
    assert.equal(run.code, 1, run.stderr)
    assert.equal(run.report.verdict, 'clean_twin_fp')
  })

  it('a silent clean twin exits 0; each twin scan runs --focus-report --report on its own origin', async t => {
    const [origin, clean] = [await twin(t), await twin(t)]
    const { cli, log } = stubCli(clean, 0)
    const run = await runMicro(t, microArgs({ origin, clean, cli }))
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
