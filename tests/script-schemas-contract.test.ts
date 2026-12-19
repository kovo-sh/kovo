/**
 * script-schemas contract: the shared typed preflight wire (`scripts/lib/script-schemas.mts`) round-trips through
 * the REAL producer and its ONLY consumer, not paraphrases.
 *   a) the real `preflight-provider-canary.mjs --json` process dials through the production `runtime/llm/provider.ts`
 *      provider: without the operator loopback-model opt-in (`KOVO_ALLOW_LOCAL_MODEL` / `KOVO_OFFLINE`) a loopback
 *      profile is refused by the same egress gateway real scan workers use, so
 *      the canary reports a typed FAIL that `recall-canary-collect.parsePreflightReport`
 *      (backed by `parsePreflightResult`) carries, with zero requests reaching the provider;
 *   b) `parsePreflightResult` is fail-closed (stable error codes, never `verdict: null` without a `parseError`), and
 *      `recall-canary.runCanary` stops before the race on any non-PASS / unparseable preflight.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawn } from 'node:child_process'
import { createServer, type Server } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as sch from '../scripts/lib/script-schemas.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs')
const collect = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/recall-canary-collect.mjs')).href
)) as Rec
const rc = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/recall-canary.mjs')).href)) as Rec
const pf = (await import(pathToFileURL(CANARY).href)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

function runNode(args: string[], env: Rec, cwd = REPO_ROOT) {
  const started = Date.now()
  return new Promise<{ code: number | null; stdout: string; stderr: string; ms: number }>(res => {
    const child = spawn(process.execPath, args, {
      cwd,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => (stderr += c))
    child.on('close', code => res({ code, stdout, stderr, ms: Date.now() - started }))
  })
}

// ---------------------------------------------------------------------------------------------------------------
// a) preflight: real canary process -> production provider -> typed report -> the only consumer
// ---------------------------------------------------------------------------------------------------------------

describe('kovo.preflight-canary/v1: real preflight-provider-canary.mjs --json (production-port parity)', () => {
  const SECRET = 'sk-loopback-canary-SECRET-0123456789abcdef'
  let requests = 0
  let server: Server
  let dataDir = ''

  before(async () => {
    server = createServer((req, res) => {
      requests += 1
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const { port } = server.address() as { port: number }

    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    const { Store } = await import('../src/server/store.ts')
    const { saveModelProfile } = await import('../src/server/runtime/llm/model-settings.ts')
    dataDir = tmp('kovo-script-schemas-data-')
    const store = new Store(dataDir, { autoRecover: false })
    try {
      await saveModelProfile(
        {
          name: 'Loopback Canary',
          endpoint: `http://127.0.0.1:${port}/api/v1`,
          model: 'loopback/canary-model',
          protocol: 'chat-completions',
          key: SECRET,
          priority: 100,
        },
        store,
        { skipConnectionCheck: true },
      )
    } finally {
      store.close()
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    }
  })
  after(() => new Promise<void>(r => server.close(() => r())))

  it('a loopback profile FAILs exactly like a real scan worker (egress refuses it), as a typed report', async () => {
    // No operator loopback opt-in (also scrub any inherited one): the provider's egress must refuse the profile.
    const run = await runNode([CANARY, '--json', '--data-dir', dataDir], {
      KOVO_DATA_DIR: dataDir,
      KOVO_ALLOW_LOCAL_MODEL: '',
      KOVO_OFFLINE: '',
    })
    assert.equal(run.code, 1, run.stderr.slice(0, 400))
    checkPerfBudget({
      file: import.meta.filename,
      name: 'canary-refusal',
      ms: run.ms,
      budgetMs: 5_000,
    })
    assert.equal(requests, 0, 'the production provider never dials a loopback model endpoint')
    // Consumers capture stdout with surrounding log noise; the typed parser must tolerate it.
    const parsed = sch.parsePreflightResult(`[recall-canary] preflight\n${run.stdout}\ndone\n`)
    assert.ok(parsed.ok, JSON.stringify(parsed))
    assert.equal(parsed.value.schema, pf.REPORT_SCHEMA)
    assert.deepEqual([parsed.value.verdict, parsed.value.ok], ['FAIL', false])
    assert.equal(parsed.value.reason, 'required_profile_failed')
    // The one live consumer (recall-canary -> recall-canary-collect) carries the same typed verdict.
    const report = collect.parsePreflightReport({ code: run.code, stdout: run.stdout })
    assert.deepEqual([report.verdict, report.parseError], ['FAIL', null])
    assert.equal(report.providers.length, 1)
    assert.equal(report.providers[0].ok, false)
    assert.equal(report.providers[0].provider, '127.0.0.1')
    assert.deepEqual(
      [report.providers[0].status, report.providers[0].errorCode],
      [0, 'scheme_blocked'],
    )
    assert.ok(!run.stdout.includes(SECRET) && !run.stderr.includes(SECRET))
  })
})

describe('parsePreflightResult: fail-closed parsing', () => {
  const report = (o: Rec) => sch.formatPreflightResult({ reason: null, failing: [], ...o })

  it('round-trips formatPreflightResult and keeps the last report among log lines', () => {
    const fail = report({ pass: false, reason: 'required_profile_failed', rows: [{ ok: false }] })
    const pass = report({ pass: true, rows: [{ ok: true }] })
    const parsed = sch.parsePreflightResult(`log {not json}\n${fail}\nmid\n${pass}\ntrailing`)
    assert.ok(parsed.ok)
    assert.equal(parsed.value.verdict, 'PASS')
  })

  it('rejects the retired untyped kovo.preflight-provider-canary/v1 report (one schema, one parser)', () => {
    const legacy = JSON.stringify({
      schema: 'kovo.preflight-provider-canary/v1',
      pass: true,
      rows: [],
    })
    assert.deepEqual(sch.parsePreflightResult(legacy), { ok: false, error: 'schema_mismatch' })
  })

  it('returns stable error codes instead of verdict: null', () => {
    const cases: [string, string][] = [
      ['', 'no_json_object'],
      ['plain log line only', 'no_json_object'],
      ['{"schema": "kovo.preflight-canary/v1", "verdict": "PASS",', 'no_json_object'],
      ['{ broken json }', 'no_json_object'],
      ['{"schema":"other/v1","verdict":"PASS"}', 'schema_mismatch'],
      [
        '{"schema":"kovo.preflight-canary/v1","verdict":"MAYBE","ok":true,"providers":[]}',
        'invalid_verdict',
      ],
      [
        '{"schema":"kovo.preflight-canary/v1","verdict":"PASS","ok":false,"providers":[]}',
        'ok_verdict_mismatch',
      ],
      [
        '{"schema":"kovo.preflight-canary/v1","verdict":"PASS","ok":true,"providers":{}}',
        'invalid_providers',
      ],
    ]
    for (const [text, error] of cases)
      assert.deepEqual(sch.parsePreflightResult(text), { ok: false, error }, text)
  })

  it('formatPreflightResult fails closed on a malformed record', () => {
    assert.throws(() => sch.formatPreflightResult({ rows: [] }), /pass must be a boolean/)
    assert.throws(() => sch.formatPreflightResult({ pass: true, rows: [1] }), /rows must be/)
  })
})

describe('recall-canary: the only preflight consumer fails closed', () => {
  const plan = () =>
    rc.buildCanaryPlan(
      rc.parseCanaryArgs([
        '--target',
        'app-a',
        '--engines',
        'eng-a',
        '--run-id',
        'c-typed',
        '--foundry-dir',
        '/f',
      ]),
      { HOME: tmp('kovo-script-schemas-home-') },
    )

  for (const [label, stdout, parseError] of [
    ['untyped legacy JSON', '{"pass":true,"verdict":"PASS","rows":[]}', 'schema_mismatch'],
    ['no JSON at all', 'preflight ok', 'no_json_object'],
  ] as const) {
    it(`exit 0 with ${label} never reaches the race (parse=${parseError})`, async () => {
      let raced = false
      const report = await rc.runCanary(plan(), {
        syncRemote: async () => ({
          guardianSha: null,
          remoteSync: null,
          failures: [],
          warnings: [],
        }),
        preflight: async () => ({ code: 0, stdout }),
        race: async () => ((raced = true), { code: 0 }),
      })
      assert.equal(raced, false)
      assert.deepEqual(
        [report.providerPreflight.verdict, report.providerPreflight.parseError],
        [null, parseError],
      )
      assert.deepEqual(
        report.failures.map((f: Rec) => [f.reason, f.detail]),
        [['preflight_failed', `exit=0 parse=${parseError}`]],
      )
    })
  }
})
