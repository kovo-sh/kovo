/**
 * script-schemas contract: the shared typed wire module (`scripts/lib/script-schemas.mjs`) round-trips through the
 * REAL producers / consumers, not paraphrases.
 *   a) the real `preflight-provider-canary.mjs --json` process, dialing a 127.0.0.1 loopback provider through the
 *      production LLM port, emits a `kovo.preflight-canary/v1` report that `parsePreflightResult` accepts;
 *   b) the real `run-babysitter.mjs` process wraps a child emitting typed `kovo.arena-event/v1` NDJSON and reacts
 *      (green run vs. clean-twin `fp: 1` surgical abort) in < 3s;
 *   c) `parseProveToolResult` normalizes all three engines' prove wire formats.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createServer, type Server } from 'node:http'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEMAS = join(REPO_ROOT, 'scripts/lib/script-schemas.mjs')
const CANARY = join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs')
const BABYSITTER = join(REPO_ROOT, 'scripts/run-babysitter.mjs')
const sch = (await import(pathToFileURL(SCHEMAS).href)) as Rec
const bs = (await import(pathToFileURL(BABYSITTER).href)) as Rec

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
// a) preflight: real canary process -> loopback provider -> typed report
// ---------------------------------------------------------------------------------------------------------------

describe('kovo.preflight-canary/v1: real preflight-provider-canary.mjs --json over a loopback provider', () => {
  const SECRET = 'sk-loopback-canary-SECRET-0123456789abcdef'
  const bodies: Rec[] = []
  let answerStatus = 200
  let server: Server
  let dataDir = ''

  before(async () => {
    server = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += c))
      req.on('end', () => {
        bodies.push({
          url: req.url,
          auth: req.headers.authorization,
          body: JSON.parse(raw || '{}'),
        })
        res.writeHead(answerStatus, { 'content-type': 'application/json' })
        if (answerStatus !== 200) return res.end(JSON.stringify({ error: { code: answerStatus } }))
        res.end(
          JSON.stringify({
            choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }],
            usage: { prompt_tokens: 10, completion_tokens: 1 },
          }),
        )
      })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const { port } = server.address() as { port: number }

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
    }
  })
  after(() => new Promise<void>(r => server.close(() => r())))

  it('emits a typed PASS report that parsePreflightResult accepts (legacy fields preserved)', async () => {
    const run = await runNode([CANARY, '--json', '--data-dir', dataDir], {
      KOVO_DATA_DIR: dataDir,
      KOVO_ALLOW_LOCAL_MODEL: '1',
    })
    assert.equal(run.code, 0, `canary failed: ${run.stderr.slice(0, 400)}`)
    assert.ok(run.ms < 5_000, `canary took ${run.ms}ms`)
    // Consumers capture stdout with surrounding log noise; the parser must tolerate it.
    const parsed = sch.parsePreflightResult(`[recall-canary] preflight\n${run.stdout}\ndone\n`)
    assert.equal(parsed.ok, true, parsed.error)
    const r = parsed.value
    assert.equal(r.schema, 'kovo.preflight-canary/v1')
    assert.equal(r.schema, sch.PREFLIGHT_SCHEMA)
    assert.equal(r.verdict, 'PASS')
    assert.equal(r.ok, true)
    assert.equal(r.providers.length, 1)
    assert.equal(r.providers[0].ok, true)
    assert.equal(r.providers[0].multiToolOk, true)
    assert.equal(r.providers[0].provider, '127.0.0.1')
    // Backward compatibility: every pre-schema field is still emitted.
    for (const k of ['pass', 'reason', 'failing', 'rows', 'requireAll']) assert.ok(k in r, k)
    assert.equal(r.pass, true)
    assert.deepEqual(r.rows, r.providers)
    // The loopback provider really received the multi-tool turn through the production wire.
    assert.equal(bodies.length, 1)
    assert.equal(bodies[0]!.url, '/api/v1/chat/completions')
    assert.equal(bodies[0]!.auth, `Bearer ${SECRET}`)
    const toolMsgs = bodies[0]!.body.messages.filter((m: Rec) => m.role === 'tool')
    assert.deepEqual(
      toolMsgs.map((m: Rec) => m.tool_call_id),
      ['call_canary_1', 'call_canary_2'],
    )
    assert.ok(!run.stdout.includes(SECRET) && !run.stderr.includes(SECRET))
  })

  it('a failing provider yields a typed FAIL report with a sanitized error code, never a null verdict', async () => {
    answerStatus = 402
    try {
      const run = await runNode([CANARY, '--json', '--data-dir', dataDir], {
        KOVO_DATA_DIR: dataDir,
        KOVO_ALLOW_LOCAL_MODEL: '1',
      })
      assert.equal(run.code, 1)
      const parsed = sch.parsePreflightResult(run.stdout)
      assert.equal(parsed.ok, true, parsed.error)
      assert.deepEqual([parsed.value.verdict, parsed.value.ok], ['FAIL', false])
      assert.deepEqual(
        [parsed.value.providers[0].ok, parsed.value.providers[0].status],
        [false, 402],
      )
      assert.equal(parsed.value.reason, 'required_profile_failed')
    } finally {
      answerStatus = 200
    }
  })
})

describe('parsePreflightResult: fail-closed parsing', () => {
  const report = (o: Rec) =>
    sch.formatPreflightResult({ requireAll: false, reason: null, failing: [], ...o })

  it('round-trips formatPreflightResult and keeps the last report among log lines', () => {
    const fail = report({ pass: false, reason: 'required_profile_failed', rows: [{ ok: false }] })
    const pass = report({ pass: true, rows: [{ ok: true }] })
    const parsed = sch.parsePreflightResult(`log {not json}\n${fail}\nmid\n${pass}\ntrailing`)
    assert.equal(parsed.ok, true)
    assert.equal(parsed.value.verdict, 'PASS')
  })

  it('accepts the legacy kovo.preflight-provider-canary/v1 report', () => {
    const legacy = JSON.stringify({ schema: sch.LEGACY_PREFLIGHT_SCHEMA, pass: false, rows: [] })
    const parsed = sch.parsePreflightResult(legacy)
    assert.deepEqual([parsed.ok, parsed.value.verdict, parsed.value.ok], [true, 'FAIL', false])
  })

  it('returns stable error codes instead of verdict: null', () => {
    const cases: [string, string][] = [
      ['', 'no_json_object'],
      ['plain log line only', 'no_json_object'],
      ['{"schema": "kovo.preflight-canary/v1", "verdict": "PASS",', 'no_json_object'],
      ['{ broken json }', 'invalid_json'],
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

// ---------------------------------------------------------------------------------------------------------------
// b) arena events: real run-babysitter.mjs process wrapping a typed-NDJSON child
// ---------------------------------------------------------------------------------------------------------------

/** Child arena run: typed tick + cell-done events via the REAL formatter; cell 2 only after a long sleep. */
const ARENA_CHILD = `
import { formatArenaEvent } from ${JSON.stringify(pathToFileURL(SCHEMAS).href)}
const mode = process.argv[2]
const cell = { engine: 'coding-swarm-minimal', target: 'app-clean' }
console.log(formatArenaEvent({ event: 'cell-tick', ...cell, confirmed: 0, fp: 0, elapsedSec: 5, turns: 3, proveCalls: 1 }))
console.log(formatArenaEvent({ event: 'cell-done', ...cell, status: 'pass', confirmed: 1, fp: mode === 'fp' ? 1 : 0,
  elapsedSec: 12, stopReason: 'budget' }))
const gap = mode === 'green' ? 100 : 20000
setTimeout(() => {
  console.log(formatArenaEvent({ event: 'cell-done', engine: 'coding-swarm-accelerated', target: 'app-clean',
    status: 'pass', confirmed: 0, fp: 0, elapsedSec: 30, stopReason: null }))
  console.log(formatArenaEvent({ event: 'race-done', status: 'pass', confirmed: 1, fp: 0, elapsedSec: 31 }))
  process.exit(0)
}, gap)
`

/** Babysitter stub: answers ABORT_TWIN_FP and records the trigger it was woken for. */
const STUB = `
const fs = require('node:fs')
fs.appendFileSync(process.argv[2] + '/babysit-calls.jsonl', JSON.stringify({ trigger: process.env.KOVO_BABYSIT_TRIGGER }) + '\\n')
const v = { verdict: 'ABORT_TWIN_FP', rootCause: 'clean twin confirmed', fileLine: 'src/server/x.ts:1',
  isKernelFile: false, recommendedFixLease: [], fixSummary: '' }
fs.writeFileSync(process.env.KOVO_BABYSIT_OUT, JSON.stringify(v))
`

async function babysitArena(mode: 'green' | 'fp') {
  const dir = tmp('kovo-script-schemas-bs-')
  writeFileSync(join(dir, 'child.mjs'), ARENA_CHILD)
  writeFileSync(join(dir, 'stub.cjs'), STUB)
  const out = join(dir, 'incident.json')
  const run = await runNode(
    [
      BABYSITTER,
      '--tag',
      `schemas-${mode}-${process.pid}`,
      '--out',
      out,
      '--grace-ms',
      '300',
      '--babysit-cmd',
      `node ${dir}/stub.cjs ${dir}`,
      '--',
      process.execPath,
      join(dir, 'child.mjs'),
      mode,
    ],
    { KOVO_TMPDIR: dir },
  )
  const calls = existsSync(join(dir, 'babysit-calls.jsonl'))
    ? readFileSync(join(dir, 'babysit-calls.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    : []
  return { ...run, report: JSON.parse(readFileSync(out, 'utf8')) as Rec, calls }
}

describe('kovo.arena-event/v1: real run-babysitter.mjs reacts to typed NDJSON events', () => {
  it('green typed run: zero anomalies, zero babysitter invocations, exit 0', async () => {
    const r = await babysitArena('green')
    assert.equal(r.code, 0, r.stderr.slice(0, 400))
    assert.equal(r.report.verdict, 'GREEN')
    assert.equal(r.report.babysitterInvocations, 0)
    assert.deepEqual(r.report.attempts[0].anomalies, [])
    assert.deepEqual(r.calls, [])
    assert.ok(r.ms < 3_000, `green run took ${r.ms}ms`)
  })

  it('typed cell-done fp: 1 triggers twin_fp -> ABORT_TWIN_FP surgical abort in < 3s', async () => {
    const r = await babysitArena('fp')
    assert.equal(r.code, bs.ABORT_EXIT_CODE)
    assert.ok(r.ms < 3_000, `abort took ${r.ms}ms (child sleeps 20s)`)
    assert.equal(r.report.verdict, 'ABORT_TWIN_FP')
    const [first] = r.report.attempts[0].anomalies
    assert.deepEqual(
      { kind: first.kind, code: first.code, cell: first.cell },
      { kind: 'twin_fp', code: 'fp=1', cell: 'coding-swarm-minimal@app-clean' },
    )
    assert.deepEqual(r.calls, [{ trigger: 'twin_fp' }])
    assert.ok(r.report.attempts[0].abort.groupSignals.includes('SIGTERM'))
  })
})

describe('classifyLine: typed events first, legacy text fallback, fail-closed envelopes', () => {
  const cell = { engine: 'coding-swarm-high-coord', target: 'app' }
  const ev = (o: Rec) => sch.formatArenaEvent({ confirmed: 0, fp: 0, elapsedSec: 1, ...cell, ...o })

  it('typed cell-done / cell-tick / race-done share the legacy rule set', () => {
    assert.equal(bs.classifyLine(ev({ event: 'cell-done', status: 'pass' })), null)
    assert.equal(
      bs.classifyLine(ev({ event: 'cell-done', status: 'premature' })).code,
      'status=premature',
    )
    assert.equal(bs.classifyLine(ev({ event: 'cell-done', status: 'fail' })).kind, 'cell_failed')
    assert.equal(bs.classifyLine(ev({ event: 'cell-tick', fp: 2 })).code, 'tick_fp=2')
    assert.equal(bs.classifyLine(ev({ event: 'cell-tick', exit127: 3 })).code, 'sandbox_exit127')
    const stall = ev({ event: 'cell-tick', elapsedSec: 200, turns: 25, proveCalls: 0 })
    assert.deepEqual(bs.classifyLine(stall), {
      kind: 'cell_stall',
      code: 'zero_prove_stall',
      line: stall,
      cell: 'coding-swarm-high-coord@app',
    })
    assert.equal(
      bs.classifyLine(ev({ event: 'cell-tick', rejected: 15 })).code,
      'dominant_reject_cliff',
    )
    assert.equal(
      bs.classifyLine(ev({ event: 'cell-tick', elapsedSec: 30, turns: 5, proveCalls: 2 })),
      null,
    )
    const race = sch.formatArenaEvent({
      event: 'race-done',
      status: 'pass',
      fp: 1,
      confirmed: 0,
      elapsedSec: 9,
    })
    assert.equal(bs.classifyLine(race).kind, 'twin_fp')
  })

  it('a line claiming the arena-event schema but invalid is a structural anomaly, never ignored', () => {
    const bad = JSON.stringify({
      schema: sch.ARENA_EVENT_SCHEMA,
      event: 'cell-done',
      ...cell,
      status: 'ok',
    })
    assert.deepEqual(bs.classifyLine(bad), {
      kind: 'structural_code',
      code: 'ARENA_EVENT_INVALID:invalid_status',
      line: bad,
    })
    const future = JSON.stringify({ schema: 'kovo.arena-event/v2', event: 'cell-done' })
    assert.equal(bs.classifyLine(future).code, 'ARENA_EVENT_INVALID:schema_mismatch')
    assert.equal(
      bs.classifyLine('{"schema":"kovo.arena-event/v1", "event": cell-done}').code,
      'ARENA_EVENT_INVALID:invalid_json',
    )
  })

  it('non-event JSON and legacy text still go through the legacy classifier', () => {
    assert.equal(sch.parseArenaEventLine('{"schema":"kovo.other/v1"}'), null)
    assert.equal(sch.parseArenaEventLine('[cell-done] cell=1 status=fail'), null)
    assert.equal(bs.classifyLine('{"pass":true}'), null)
    assert.equal(bs.classifyLine('[cell-done] cell=1 status=fail fp=0').kind, 'cell_failed')
    assert.equal(
      bs.classifyLine(
        '[arena-cluster] cell-done minimal@x (w): confirmed=0 fp=1 $0.07 (7s) status=premature',
      ).code,
      'fp=1',
    )
  })

  it('formatArenaEvent fails closed and parseArenaEventLine round-trips', () => {
    assert.throws(
      () => sch.formatArenaEvent({ event: 'cell-done', ...cell, status: 'pass' }),
      /invalid_confirmed/,
    )
    assert.throws(
      () => sch.formatArenaEvent({ event: 'cell-tick', confirmed: 0, fp: 0, elapsedSec: 1 }),
      /invalid_cell/,
    )
    assert.throws(() => sch.formatArenaEvent({ event: 'boom', ...cell }), /invalid_event/)
    assert.throws(
      () =>
        sch.formatArenaEvent({
          event: 'cell-done',
          ...cell,
          status: 'pass',
          confirmed: 0,
          fp: 0,
          elapsedSec: 1,
          turns: 2,
        }),
      /invalid_turns/,
    )
    const line = ev({ event: 'cell-done', status: 'pass', stopReason: 'budget' })
    assert.ok(!line.includes('\n'))
    assert.deepEqual(sch.parseArenaEventLine(`  ${line}  `), { ok: true, value: JSON.parse(line) })
  })
})

// ---------------------------------------------------------------------------------------------------------------
// c) prove tool results across every engine wire
// ---------------------------------------------------------------------------------------------------------------

describe('kovo.prove-tool-result/v1: parseProveToolResult across engine wires', () => {
  const verdict = (oracle: string, reasonCode: string, extra: Rec = {}) =>
    JSON.stringify({ confirmed: false, oracle, reasonCode, receiptId: null, ...extra })
  const value = (o: Rec) => ({
    schema: 'kovo.prove-tool-result/v1',
    tool: null,
    exitCode: null,
    ok: true,
    confirmed: false,
    oracle: null,
    reasonCode: null,
    stage: null,
    ...o,
  })

  it('minimal: bash `exit=<n>` + verdict JSON (with interleaved log lines)', () => {
    const raw = `exit=1\nkovo-run: proving\n${verdict('authz_diff', 'no_diff', { failedStage: 'round2' })}`
    assert.deepEqual(sch.parseProveToolResult(raw, { tool: 'bash' }), {
      ok: true,
      value: value({
        tool: 'bash',
        exitCode: 1,
        oracle: 'authz_diff',
        reasonCode: 'no_diff',
        stage: 'round2',
      }),
    })
    const confirmed = `exit=0\n${JSON.stringify({ ok: true, confirmed: true, oracle: 'authz_diff' })}`
    assert.deepEqual(
      sch.parseProveToolResult(confirmed).value,
      value({ exitCode: 0, confirmed: true, oracle: 'authz_diff' }),
    )
    assert.deepEqual(sch.parseProveToolResult('exit=127\nbash: not found'), {
      ok: false,
      error: 'no_verdict_json',
      exitCode: 127,
    })
  })

  it('high-coord: bare run_proof_script + prove JSON (prove defaults stage to "prove")', () => {
    const rps = verdict('tenant_read', 'control_matched', { failedStage: 'control' })
    assert.deepEqual(
      sch.parseProveToolResult(rps, { tool: 'run_proof_script' }).value,
      value({
        tool: 'run_proof_script',
        oracle: 'tenant_read',
        reasonCode: 'control_matched',
        stage: 'control',
      }),
    )
    const prove = verdict('tenant_read', 'script_oracle', { hint: 'use run_proof_script' })
    assert.deepEqual(
      sch.parseProveToolResult(prove, { tool: 'prove' }).value,
      value({ tool: 'prove', oracle: 'tenant_read', reasonCode: 'script_oracle', stage: 'prove' }),
    )
  })

  it('accelerated: bare / fenced run_proof_script JSON and ok:false tool errors', () => {
    const fenced = `result:\n\`\`\`json\n${verdict('idor_read', 'no_victim_canary', { errorClass: 'readback' })}\n\`\`\``
    assert.deepEqual(
      sch.parseProveToolResult(fenced).value,
      value({ oracle: 'idor_read', reasonCode: 'no_victim_canary', stage: 'readback' }),
    )
    const toolError = JSON.stringify({
      ok: false,
      oracle: 'idor_read',
      stage: 'script',
      error: 'timeout',
    })
    assert.deepEqual(
      sch.parseProveToolResult(toolError).value,
      value({ ok: false, oracle: 'idor_read', reasonCode: 'timeout', stage: 'script' }),
    )
  })

  it('fails closed on contradictory or missing verdicts and drops non-code-shaped strings', () => {
    assert.equal(
      sch.parseProveToolResult('{"ok":false,"confirmed":true}').error,
      'contradictory_verdict',
    )
    assert.equal(sch.parseProveToolResult('no json here').error, 'no_verdict_json')
    const prose = JSON.stringify({
      confirmed: false,
      reasonCode: 'free text with spaces',
      oracle: 'o',
    })
    assert.equal(sch.parseProveToolResult(prose).value.reasonCode, null)
  })
})
