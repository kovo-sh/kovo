import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
  parseArenaArgs,
  runExperimentStep,
  settleOrStrand,
  type ArenaOptions,
} from '../scripts/arena-race.ts'
import { loadArenaPersonas, type ArenaPersonaSources } from '../scripts/lib/arena-cell-runtime.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import type { ExperimentManifest, KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'

const roots: string[] = []
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

const VULN_ORIGIN = 'http://127.0.0.1:13007'
const TWIN_ORIGIN = 'http://127.0.0.1:13057'
const SECRET_A = 'tok-vuln-owner-a-0123456789'
const SECRET_TWIN = 'tok-twin-owner-a-9876543210'

function warmFarmDoc(origin: string, secret: string, headerName = 'api_access_token'): object {
  return {
    version: 1,
    target: 'helpdesk',
    origin,
    personas: {
      org_a_owner: {
        secret,
        authKind: 'header',
        headerName,
        tenantRef: 'org-a',
        roleLabel: 'Owner',
        privilege: 'owner',
        originAllowlist: [origin],
        canaryMarkers: [],
      },
      org_a_member: {
        secret: 'sess=member-cookie-value; theme=dark',
        authKind: 'cookie',
        tenantRef: 'org-a',
        roleLabel: 'Member',
        privilege: 'member',
        originAllowlist: [origin],
        canaryMarkers: [],
        headers: { Authorization: 'Basic ZXh0cmE6aGVhZGVy' },
      },
      org_b_bearer: {
        secret: 'bearer-b-secret-value',
        authKind: 'bearer',
        tenantRef: 'org-b',
        privilege: 'owner',
      },
      org_b_basic: {
        secret: 'bob:pw-basic',
        authKind: 'basic',
        tenantRef: 'org-b',
        privilege: 'member',
      },
    },
  }
}

function stateDir(): string {
  const dir = tmp('kovo-arena-state-')
  for (const [t, origin, secret] of [
    ['helpdesk', VULN_ORIGIN, SECRET_A],
    ['helpdesk-clean', TWIN_ORIGIN, SECRET_TWIN],
  ] as const) {
    mkdirSync(join(dir, t))
    writeFileSync(join(dir, t, 'personas.json'), JSON.stringify(warmFarmDoc(origin, secret)))
  }
  return dir
}

const src = (over: Partial<ArenaPersonaSources>): ArenaPersonaSources => ({
  personasJson: null,
  personasDir: null,
  isTwin: false,
  targetUrl: null,
  ...over,
})

describe('arena warm-farm personas', () => {
  it('frames authKind header / cookie(+extra headers) / bearer / basic into live wire auth', () => {
    const p = loadArenaPersonas(
      'helpdesk',
      src({ personasDir: stateDir(), targetUrl: `${VULN_ORIGIN}/` }),
    )
    assert.deepEqual(p.org_a_owner, {
      headers: { api_access_token: SECRET_A },
      tenant: 'org-a',
      role: 'owner',
    })
    assert.deepEqual(p.org_a_member!.cookies, { sess: 'member-cookie-value', theme: 'dark' })
    assert.deepEqual(p.org_a_member!.headers, { Authorization: 'Basic ZXh0cmE6aGVhZGVy' })
    assert.equal(p.org_b_bearer!.headers!.Authorization, 'Bearer bearer-b-secret-value')
    const basic = Buffer.from('bob:pw-basic').toString('base64')
    assert.equal(p.org_b_basic!.headers!.Authorization, `Basic ${basic}`)
  })

  it('a clean twin loads its OWN personas.json, never the vulnerable instance tokens', () => {
    const dir = stateDir()
    const twin = loadArenaPersonas(
      'helpdesk-clean',
      src({ personasDir: dir, isTwin: true, targetUrl: TWIN_ORIGIN }),
    )
    assert.equal(twin.org_a_owner!.headers!.api_access_token, SECRET_TWIN)
    assert.ok(!JSON.stringify(twin).includes(SECRET_A))
  })

  it('refuses a shared flat persona map for a twin and an origin-mismatched file — without echoing secrets', () => {
    const dir = stateDir()
    const shared = join(dir, 'helpdesk', 'personas.json')
    const errs: string[] = []
    for (const s of [
      src({ personasJson: shared, isTwin: true, targetUrl: TWIN_ORIGIN }),
      src({ personasJson: shared, isTwin: false, targetUrl: TWIN_ORIGIN }),
    ]) {
      assert.throws(
        () => loadArenaPersonas('helpdesk-clean', s),
        (e: Error) => (errs.push(e.message), true),
      )
    }
    assert.match(errs[0]!, /clean twin 'helpdesk-clean' must load its own personas/)
    assert.match(errs[1]!, /does not match cell target/)
    const bad = join(dir, 'bad.json')
    writeFileSync(bad, JSON.stringify({ personas: { x: { secret: SECRET_A, authKind: 'login' } } }))
    assert.throws(
      () => loadArenaPersonas('helpdesk', src({ personasJson: bad })),
      (e: Error) => {
        errs.push(e.message)
        return /unsupported authKind 'login'/.test(e.message)
      },
    )
    for (const m of errs)
      assert.ok(!m.includes(SECRET_A) && !m.includes(SECRET_TWIN), 'error leaks a secret')
  })

  it('parseArenaArgs accepts --personas-dir and --transcript-dir', () => {
    const o = parseArenaArgs([
      '--engines',
      'x',
      '--apps',
      'a',
      '--personas-dir',
      '/s',
      '--transcript-dir',
      '/t',
    ])
    assert.equal(o.personasDir, '/s')
    assert.equal(o.transcriptDir, '/t')
  })
})

describe('arena cell telemetry', () => {
  let server: Server
  let base = ''
  before(async () => {
    server = createServer((_req, res) =>
      res.writeHead(200, { 'content-type': 'application/json' }).end('{}'),
    )
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => new Promise<void>(done => server.close(() => done())))

  it('runtime counters record llm input / cached / output tokens from provider usage', async () => {
    const llmFetchImpl = (async () =>
      new Response(
        JSON.stringify({
          output: [{ type: 'message', content: [{ type: 'output_text', text: 'ok' }] }],
          usage: {
            input_tokens: 1200,
            output_tokens: 40,
            input_tokens_details: { cached_tokens: 900 },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )) as typeof fetch
    const rt = createKovoScanRuntime({
      target: base,
      llmConfig: {
        endpoint: 'https://llm.invalid/api/v1',
        model: 'm',
        protocol: 'responses',
        apiKey: 'k',
        inputCostPerMtok: 1,
        cachedInputCostPerMtok: 0.1,
        outputCostPerMtok: 2,
      },
      llmFetchImpl,
    })
    try {
      await rt.llm!.complete({ messages: [{ role: 'user', content: 'hi' }] })
      await rt.llm!.complete({ messages: [{ role: 'user', content: 'hi' }] })
      const c = rt.counters()
      assert.equal(c['llm.calls'], 2)
      assert.equal(c['llm.input_tokens'], 2400)
      assert.equal(c['llm.cached_input_tokens'], 1800)
      assert.equal(c['llm.output_tokens'], 80)
    } finally {
      rt.dispose()
    }
  })

  it('runExperimentStep wires a durable transcript: durableTranscriptTurns > 0, secrets redacted on disk', async () => {
    const id = 'transcript-probe-arena'
    const manifest: ExperimentManifest = {
      id,
      owner: 'arena-team',
      createdAt: '2026-11-07T00:00:00Z',
      hypothesis: 'h',
      winMetric: 'w',
      killCriterion: 'k',
      status: 'active',
    }
    const engine: KovoEngine = {
      id,
      experimental: true,
      async run(rt, cfg) {
        assert.ok(rt.transcript, 'arena cells must bind rt.transcript')
        await rt.transcript.recordTurn({
          sessionId: 'w1',
          turnIndex: 0,
          role: 'user',
          content: 'plan',
        })
        await rt.transcript.recordTurn({
          sessionId: 'w1',
          turnIndex: 1,
          role: 'assistant',
          content: `use ${SECRET_A}`,
        })
        await rt.transcript.recordTurn({
          sessionId: 'w2',
          turnIndex: 0,
          role: 'tool',
          toolName: 'http',
          content: '200',
        })
        await rt.transcript.flush()
        return {
          engineId: id,
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 3,
          spendUsd: 0,
          elapsedSec: 0,
        }
      },
    }
    registerExperimentEngine(manifest, engine)
    const dir = stateDir()
    const transcriptDir = tmp('kovo-arena-transcripts-')
    const portUrl = new URL(base)
    // Point the warm-farm file at the loopback test server so the origin guard passes.
    writeFileSync(
      join(dir, 'helpdesk', 'personas.json'),
      JSON.stringify(warmFarmDoc(portUrl.origin, SECRET_A, 'api-access-token')),
    )
    const opts: ArenaOptions = {
      ...parseArenaArgs(['--engines', id, '--apps', 'helpdesk', '--no-llm']),
      targetUrls: { helpdesk: base },
      personasDir: dir,
      transcriptDir,
    }
    const step = {
      engineId: id,
      target: 'helpdesk',
      role: 'app' as const,
      node: null,
      budgetUsd: 0.1,
      benchCmd: null,
    }
    const res = await runExperimentStep(step, opts)
    // The seam's ONE durable transcript commits one row per assistant turn (user / tool turns fold into it).
    assert.equal(res.telemetry.durableTranscriptTurns, 2)
    assert.equal(res.telemetry.transcriptInvariantOk, true)
    assert.equal(res.telemetry.transcriptErrors, 0)
    assert.equal(res.telemetry.cachedInputTokens, 0)
    assert.equal(res.telemetry.inputTokens, 0)
    const sessions = join(res.telemetry.transcriptDir!, 'agent-sessions')
    const files = readdirSync(sessions).filter(f => f.endsWith('.sqlite'))
    assert.equal(files.length, 1, 'one durable seam session per cell')
    const bytes = files.map(f => readFileSync(join(sessions, f)))
    for (const b of bytes) assert.ok(!b.includes(SECRET_A), 'persona secret on disk')
    assert.ok(
      bytes.some(b => b.includes('use ')),
      'turn content persisted',
    )
  })
})

/**
 * Child-process race driver: `node --test` keeps the test process's stdio pipes ref'd, so the event loop can never
 * drain in-process — the exit=13 shape (stranded top-level await) is only observable in a fresh process.
 */
const SETTLE_DRIVER = `
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const [race, registry, dir, mode, origin, personasDoc] = process.argv.slice(2)
const { main } = await import(race)
const { registerExperimentEngine } = await import(registry)
const id = 'settle-probe-' + mode
const manifest = { id, owner: 'arena-team', createdAt: '2026-12-08T00:00:00Z', hypothesis: 'h',
  winMetric: 'w', killCriterion: 'k', status: 'active' }
registerExperimentEngine(manifest, { id, experimental: true, run(rt) {
  if (mode === 'strand') {
    Object.assign(rt, { dispose: () => new Promise(() => {}) })
    return new Promise(() => {})
  }
  Object.assign(rt, { dispose: () => { throw new Error('dispose exploded') } })
  return Promise.reject(new Error('engine exploded'))
} })
mkdirSync(join(dir, 'helpdesk'))
writeFileSync(join(dir, 'helpdesk', 'personas.json'), personasDoc)
process.exitCode = await main(['--engines', id, '--apps', 'helpdesk', '--target-urls', 'helpdesk=' + origin,
  '--personas-dir', dir, '--no-llm', '--skip-smoke', '--local', '--out', join(dir, 'race.json')])
`

interface RaceDoc {
  complete: boolean
  results: { engineId: string; confirmedCount: number }[]
  errors: { engineId: string; error: string }[]
}

function runSettleDriver(mode: 'strand' | 'throw'): { status: number | null; doc: RaceDoc } {
  const dir = tmp('kovo-arena-settle-')
  const driver = join(dir, 'driver.mjs')
  writeFileSync(driver, SETTLE_DRIVER)
  // Unreachable loopback origin: no live server handle may keep the loop alive under the stranded cell.
  const origin = 'http://127.0.0.1:9'
  const repo = (rel: string): string => new URL(`../${rel}`, import.meta.url).href
  const run = spawnSync(
    process.execPath,
    [
      driver,
      ...[repo('scripts/arena-race.ts'), repo('src/server/experiments/registry.ts'), dir, mode],
      ...[origin, JSON.stringify(warmFarmDoc(origin, SECRET_A, 'api-access-token'))],
    ],
    { encoding: 'utf8', timeout: 60_000 },
  )
  return {
    status: run.status,
    doc: JSON.parse(readFileSync(join(dir, 'race.json'), 'utf8')) as RaceDoc,
  }
}

describe('arena cell settlement', () => {
  it('a stranded engine promise exits 1 (never 13), completes host teardown and writes the cell summary', () => {
    const { status, doc } = runSettleDriver('strand')
    // Never Node's exit 13; the failed cell makes the race INCONCLUSIVE (COHORT_ASYMMETRY) => exit 1.
    assert.equal(status, 1)
    assert.equal(doc.complete, true)
    assert.deepEqual(
      doc.results.map(r => [r.engineId, r.confirmedCount]),
      [['settle-probe-strand', 0]],
    )
    const errs = doc.errors.map(e => e.error)
    assert.ok(
      errs.some(e => /(engine run|run cell): stranded/.test(e)),
      'stranded engine recorded as a failed cell',
    )
    // The seam owns the cell lifecycle (`runCell`): an engine cannot hijack the host runtime's disposal.
    assert.ok(!errs.some(e => e.startsWith('teardown ')), 'host teardown completes')
    assert.ok(!errs.some(e => e.includes(SECRET_A)), 'no persona secret in cell errors')
  })

  it('a throwing engine is recorded, host teardown completes and the cell summary is written', () => {
    const { status, doc } = runSettleDriver('throw')
    assert.equal(status, 1, 'failed cell => INCONCLUSIVE (COHORT_ASYMMETRY) exit 1, never 13')
    assert.equal(doc.complete, true)
    assert.equal(doc.results.length, 1)
    const errs = doc.errors.map(e => e.error)
    assert.ok(errs.includes('engine exploded'))
    assert.ok(!errs.some(e => e.startsWith('teardown ')), 'host teardown completes')
  })

  it('settleOrStrand passes through settled values and rejections untouched', async () => {
    assert.equal(await settleOrStrand(Promise.resolve(7), 'ok'), 7)
    await assert.rejects(settleOrStrand(Promise.reject(new Error('boom')), 'err'), /boom/)
  })
})
