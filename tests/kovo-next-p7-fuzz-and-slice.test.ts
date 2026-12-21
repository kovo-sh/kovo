import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import type { WireEnvelopeOutput } from '../src/server/protocol/slot-codec.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../src/server/target-load-policy.ts'
import { ddmin } from '../src/server/verify/fuzzer/ddmin-compactor.ts'
import {
  compileGrammar,
  exploreGrammar,
  fingerprint,
  type ExploreGrammarRequest,
  type FuzzObservation,
  type FuzzPorts,
} from '../src/server/verify/fuzzer/slot-grammar-fuzzer.ts'
import {
  backwardSlice,
  type BackwardSliceResult,
} from '../src/server/verify/fuzzer/backward-slice.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const run = promisify(execFile)
const scratchBase = join(process.env.KOVO_TMPDIR ?? join(homedir(), '.cache', 'kovo', 'tmp'))
mkdirSync(scratchBase, { recursive: true })
const scratch = mkdtempSync(join(scratchBase, 'p7-fuzz-slice-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const json = (
  status: number,
  value: unknown,
  headers: Record<string, string> = {},
): FuzzObservation => ({
  status,
  headers: new Headers({ 'content-type': 'application/json', ...headers }),
  body: JSON.stringify(value),
  serverLog: { kind: 'unobserved' },
})

const queryOf = (req: WireEnvelopeOutput, name: string): string =>
  new URL(req.path, 'http://fixture.invalid').searchParams.get(name) ?? ''

/** Virtual-clock ports: sleeps advance time instantly; every send is recorded with its virtual timestamp. */
function virtualPorts(respond: (req: WireEnvelopeOutput, index: number) => FuzzObservation) {
  let now = 0
  const sleeps: number[] = []
  const sends: { readonly at: number; readonly req: WireEnvelopeOutput }[] = []
  const ports: FuzzPorts = {
    send: async req => {
      sends.push({ at: now, req })
      return respond(req, sends.length - 1)
    },
    now: () => now,
    sleep: async ms => {
      sleeps.push(ms)
      now += ms
    },
  }
  return { ports, sleeps, sends }
}

/** Synthetic target: `~` in `q` fails server-side, more than 12 chars is a client error, the rest echoes `q`. */
function boundaryTarget(req: WireEnvelopeOutput): FuzzObservation {
  const q = queryOf(req, 'q')
  if (q.includes('~'))
    return {
      status: 500,
      headers: new Headers(),
      body: 'internal failure at stage 7\n',
      serverLog: { kind: 'unobserved' },
    }
  if (q.length > 12) return json(400, { error: 'value too long', max: 12 })
  return json(200, { items: [], q })
}

const LETTERS = ['a', 'b', 'c', 'd', 'e', 'f', 'g', '~']
const baseRequest = (overrides: Partial<ExploreGrammarRequest> = {}): ExploreGrammarRequest => ({
  envelope: { method: 'GET', path: '/items?q=a&n=3', headers: {} },
  slot: 'query.q',
  grammar: {
    start: '<s>',
    rules: { '<s>': ['<w>', '<w><w><w><w>'], '<w>': ['<c><c><c><c>'], '<c>': LETTERS },
  },
  seed: 7,
  origin: 'http://127.0.0.1:9',
  requestedRps: 100,
  budget: { exploreSends: 80, compactSends: 200, maxDerivationDepth: 6 },
  signal: new AbortController().signal,
  ...overrides,
})

describe('CFG expansion', () => {
  test('rejects undefined start, non-terminating rules and a depth below the minimal derivation', () => {
    assert.deepEqual(compileGrammar({ start: '<x>', rules: { '<s>': ['a'] } }, 4), {
      kind: 'rejected',
      reason: { kind: 'undefined_start', start: '<x>' },
    })
    assert.deepEqual(
      compileGrammar({ start: '<s>', rules: { '<s>': ['a<l>'], '<l>': ['<l>b'] } }, 4),
      {
        kind: 'rejected',
        reason: { kind: 'non_terminating', rules: ['<l>', '<s>'] },
      },
    )
    assert.deepEqual(
      compileGrammar({ start: '<s>', rules: { '<s>': ['<a>'], '<a>': ['<b>'], '<b>': ['x'] } }, 2),
      {
        kind: 'rejected',
        reason: { kind: 'depth_below_minimum', minimum: 3 },
      },
    )
    assert.equal(
      compileGrammar({ start: '<s>', rules: { '<s>': ['<undefined> stays literal'] } }, 1).kind,
      'ok',
    )
  })

  test('every sent input is a sentence of the caller grammar and the run is reproducible under one seed', async () => {
    const a = virtualPorts(boundaryTarget)
    const first = await exploreGrammar(baseRequest(), a.ports)
    const b = virtualPorts(boundaryTarget)
    const second = await exploreGrammar(baseRequest(), b.ports)
    assert.deepEqual(second, first)
    assert.deepEqual(
      b.sends.map(s => s.req.path),
      a.sends.map(s => s.req.path),
    )
    const exploreInputs = a.sends
      .slice(1, first.kind === 'explored' ? first.telemetry.sends : 0)
      .map(s => queryOf(s.req, 'q'))
    for (const q of exploreInputs.slice(0, 40)) {
      assert.ok(
        q.length === 4 || q.length === 16,
        `derived ${JSON.stringify(q)} outside the grammar`,
      )
      for (const ch of q) assert.ok(LETTERS.includes(ch))
    }
    const other = await exploreGrammar(baseRequest({ seed: 8 }), virtualPorts(boundaryTarget).ports)
    assert.notDeepEqual(other, first)
  })
})

describe('fingerprint()', () => {
  test('erases digit runs, reflected input and array lengths, but keys status, shape and error line', () => {
    const fp = (o: FuzzObservation, reflected = '') => fingerprint(o, reflected).key
    assert.equal(fp(json(200, { id: 1, items: [1, 2] })), fp(json(200, { id: 9, items: [3] })))
    assert.equal(fp(json(200, { q: 'abc' }), 'abc'), fp(json(200, { q: 'zzzz' }), 'zzzz'))
    assert.notEqual(fp(json(200, { q: 'a' })), fp(json(200, { q: 1 })))
    assert.notEqual(fp(json(200, { a: 1 })), fp(json(201, { a: 1 })))
    const text = (status: number, body: string): FuzzObservation => ({
      status,
      headers: new Headers(),
      body,
      serverLog: { kind: 'unobserved' },
    })
    assert.equal(fp(text(400, 'bad row 17\n')), fp(text(400, 'bad row 18\n')))
    assert.notEqual(fp(text(400, 'bad row 17\n')), fp(text(400, 'missing column 17\n')))
    const logged = (lines: string[]): FuzzObservation => ({
      ...text(200, ''),
      serverLog: { kind: 'observed', lines },
    })
    assert.equal(fp(logged(['req 1 ok', 'req 2 ok'])), fp(logged(['req 9 ok'])))
    assert.notEqual(fp(logged(['req 1 ok'])), fp(logged(['req 1 parse failure'])))
  })

  test('novelty discovery: frontier holds one witness per new fingerprint, ddmin-compacted to its boundary', async () => {
    const { ports } = virtualPorts(boundaryTarget)
    const result = await exploreGrammar(baseRequest(), ports)
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.equal(result.baseline.status, 200)
    const byStatus = new Map(result.frontier.map(w => [w.fingerprint.status, w]))
    assert.deepEqual([...byStatus.keys()].sort(), [400, 500])
    const failure = byStatus.get(500)!
    assert.deepEqual(failure.compaction.kind, 'minimal')
    assert.equal(failure.compaction.input, '~')
    assert.equal(queryOf(failure.request, 'q'), '~')
    assert.equal(queryOf(failure.request, 'n'), '3', 'sibling slots stay untouched')
    const tooLong = byStatus.get(400)!
    assert.equal(tooLong.compaction.kind, 'minimal')
    assert.equal(tooLong.compaction.input.length, 13)
    assert.equal(tooLong.derived.length, 16)
  })

  test('rejects a slot that is not a mutable scalar, listing the slots it can explore', async () => {
    const result = await exploreGrammar(
      baseRequest({ slot: 'query.nope' }),
      virtualPorts(boundaryTarget).ports,
    )
    assert.equal(result.kind, 'rejected')
    assert.match(JSON.stringify(result), /query\.q/)
  })
})

describe('ddmin', () => {
  test('compacts a 1000-item input over 10x to its 1-minimal core, deterministically', async () => {
    const items = Array.from({ length: 1000 }, (_, i) => (i === 333 ? 'Z' : i === 777 ? 'Q' : '.'))
    const req = {
      items,
      key: (c: readonly string[]) => c.join(''),
      test: async (c: readonly string[]) => {
        const s = c.join('')
        const z = s.indexOf('Z')
        return z !== -1 && s.indexOf('Q', z) !== -1
          ? { kind: 'reproduces' as const }
          : { kind: 'differs' as const }
      },
    }
    const first = await ddmin(req)
    assert.equal(first.kind, 'minimal')
    assert.deepEqual(first.items, ['Z', 'Q'])
    assert.ok(first.items.length * 10 <= items.length)
    assert.deepEqual(await ddmin(req), first)
  })

  test('halts with the smallest reproducing input so far', async () => {
    let calls = 0
    const result = await ddmin({
      items: [...'abcdefgh'],
      key: c => c.join(''),
      test: async c =>
        ++calls > 3
          ? { kind: 'halt', reason: 'budget_exhausted' }
          : c.includes('h')
            ? { kind: 'reproduces' }
            : { kind: 'differs' },
    })
    assert.equal(result.kind, 'halted')
    assert.deepEqual(result.items, [...'efgh'])
  })
})

describe('target-load policy', () => {
  test('429 halves the pacing rate and honours Retry-After before the next send', async () => {
    const v = virtualPorts((req, i) =>
      i === 1 || i === 2
        ? json(429, { error: 'slow down' }, { 'retry-after': '2' })
        : boundaryTarget(req),
    )
    const result = await exploreGrammar(
      baseRequest({ budget: { exploreSends: 12, compactSends: 0, maxDerivationDepth: 6 } }),
      v.ports,
    )
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.equal(result.telemetry.throttled, 2)
    assert.ok(result.telemetry.finalRps < 100, `rps ${result.telemetry.finalRps} never paced`)
    assert.ok(v.sends[2]!.at - v.sends[1]!.at >= 2000)
    assert.ok(v.sends[3]!.at - v.sends[2]!.at >= 2000)
    assert.equal(
      v.sends[2]!.req.path,
      v.sends[1]!.req.path,
      'a throttled input is retried, not dropped',
    )
    assert.ok(v.sends.length <= 12)
  })

  test('consecutive origin-down answers back off exponentially and open the circuit', async () => {
    const v = virtualPorts(() => json(503, { error: 'unavailable' }))
    const result = await exploreGrammar(baseRequest(), v.ports)
    assert.deepEqual(result, {
      kind: 'halted_before_baseline',
      reason: {
        kind: 'origin_circuit_open',
        consecutiveFailures: TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold,
        lastStatus: 503,
      },
    })
    assert.equal(v.sends.length, TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold)
    assert.deepEqual(v.sleeps, [1000, 2000, 4000, 8000])
  })

  test('an aborted signal halts exploration cleanly between sends', async () => {
    const controller = new AbortController()
    const v = virtualPorts((req, i) => {
      if (i === 5) controller.abort()
      return boundaryTarget(req)
    })
    const result = await exploreGrammar(baseRequest({ signal: controller.signal }), v.ports)
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.deepEqual(result.outcome, { kind: 'halted', reason: { kind: 'aborted' } })
    assert.equal(v.sends.length, 6)
  })

  test('a finite language spends the budget on repeats instead of spinning', async () => {
    const v = virtualPorts(boundaryTarget)
    const result = await exploreGrammar(
      baseRequest({
        grammar: { start: '<s>', rules: { '<s>': ['x', 'y'] } },
        budget: { exploreSends: 50, compactSends: 0, maxDerivationDepth: 2 },
      }),
      v.ports,
    )
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.equal(result.telemetry.sends, 3)
    assert.equal(result.telemetry.duplicateDerivations, 47)
  })
  test('an open circuit latches: ddmin compaction never sends to the halted origin', async () => {
    const healthy = 20
    const v = virtualPorts((req, i) =>
      i < healthy ? boundaryTarget(req) : json(503, { error: 'unavailable' }),
    )
    const result = await exploreGrammar(baseRequest(), v.ports)
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.equal(result.outcome.kind, 'halted')
    assert.ok(result.frontier.length > 0, 'the healthy prefix discovered witnesses to compact')
    assert.equal(v.sends.length, healthy + TARGET_LOAD_POLICY_DEFAULTS.circuit5xxThreshold)
    for (const w of result.frontier) {
      assert.equal(w.compaction.kind, 'halted')
      assert.equal(w.compaction.sends, 0)
    }
  })

  test('plain 500 answers are application evidence and never open the circuit', async () => {
    const v = virtualPorts(req => ({
      status: 500,
      headers: new Headers(),
      body: `failure for ${queryOf(req, 'q').length}\n`,
      serverLog: { kind: 'unobserved' },
    }))
    const exploreSends = 40
    const result = await exploreGrammar(
      baseRequest({ budget: { exploreSends, compactSends: 0, maxDerivationDepth: 6 } }),
      v.ports,
    )
    assert.equal(result.kind, 'explored')
    if (result.kind !== 'explored') return
    assert.deepEqual(result.outcome, { kind: 'budget_spent' })
    assert.equal(result.telemetry.retriedServerErrors, 0)
  })

  test('a non-idempotent request that reached the target is never replayed', async () => {
    for (const status of [429, 503, 502]) {
      const v = virtualPorts((req, i) =>
        i === 1 ? json(status, { error: 'x' }) : boundaryTarget(req),
      )
      const result = await exploreGrammar(
        baseRequest({ envelope: { method: 'POST', path: '/items?q=a&n=3', headers: {} } }),
        v.ports,
      )
      assert.equal(result.kind, 'explored')
      if (result.kind !== 'explored') return
      assert.deepEqual(result.outcome, {
        kind: 'halted',
        reason: { kind: 'non_idempotent_unreplayable', method: 'POST', status },
      })
      assert.equal(v.sends.length, 2, `HTTP ${status}: the POST was replayed`)
    }
  })
})

const FIXTURES: Record<string, string> = {
  'handler.ts': [
    "import { normalize } from './helpers.ts'",
    'export async function handler(req: Request, db: Db) {',
    '  const url = new URL(req.url)',
    '  const noise = url.hostname.length',
    "  let id = url.searchParams.get('id') ?? ''",
    '  const other = noise * 2',
    "  if (id !== '') {",
    '    id = normalize(id)',
    "    const sql = 'select ' + id",
    '    return db.query(sql)',
    '  }',
    '  return other',
    '}',
  ].join('\n'),
  'helpers.ts': 'export function normalize(s: string): string {\n  return s.trim()\n}\n',
  'view.py': [
    'def view(request, db):',
    '    noise = 3',
    '    tenant = request.args.get("tenant")',
    '    limit = noise + 1',
    '    for row in db.rows(tenant):',
    '        q = "select %s" % row',
    '        db.execute(q, limit)',
  ].join('\n'),
  'handle.go': [
    'package main',
    '',
    'func Handle(w http.ResponseWriter, r *http.Request) {',
    '\tnoise := 3',
    '\tid := r.URL.Query().Get("id")',
    '\tother := noise',
    '\tif id != "" {',
    '\t\tq := "select " + id',
    '\t\tdb.Exec(q)',
    '\t}',
    '\t_ = other',
    '}',
  ].join('\n'),
  'Handler.java': [
    'class Handler {',
    '  void handle(Request req, Db db) {',
    '    int noise = 3;',
    '    String id = req.param("id");',
    '    int other = noise;',
    '    String q = "select " + id;',
    '    db.exec(q);',
    '  }',
    '}',
  ].join('\n'),
}
for (const [name, text] of Object.entries(FIXTURES)) writeFileSync(join(scratch, name), text)

const sliced = (r: BackwardSliceResult) => {
  assert.equal(r.kind, 'sliced', JSON.stringify(r))
  return r as Extract<BackwardSliceResult, { kind: 'sliced' }>
}

describe('backward slice (multi-language)', () => {
  test('TypeScript: data + control dependences, noise excluded, one import hop resolved', async () => {
    const r = sliced(
      await backwardSlice({
        file: join(scratch, 'handler.ts'),
        line: 10,
        criterion: { kind: 'line_uses' },
      }),
    )
    assert.deepEqual(r.lines, [1, 2, 3, 5, 7, 8, 9, 10])
    assert.equal(r.imports.length, 1)
    assert.equal(r.imports[0]!.symbol, 'normalize')
    assert.equal(r.imports[0]!.resolvedFile, join(scratch, 'helpers.ts'))
    assert.deepEqual(
      r.imports[0]!.definitions.map(d => d.startLine),
      [1],
    )
    assert.match(r.text, /^1:import/)
    assert.ok(r.text.includes('\n--\n'))
  })

  test('Python: --symbol narrows the criterion; loop binding and condition are followed', async () => {
    const r = sliced(
      await backwardSlice({
        file: join(scratch, 'view.py'),
        line: 7,
        criterion: { kind: 'symbol', name: 'q' },
      }),
    )
    assert.deepEqual(r.lines, [1, 3, 5, 6, 7])
    const all = sliced(
      await backwardSlice({
        file: join(scratch, 'view.py'),
        line: 7,
        criterion: { kind: 'line_uses' },
      }),
    )
    assert.deepEqual(all.lines, [1, 2, 3, 4, 5, 6, 7])
  })

  test('Go: short var declarations and if-conditions', async () => {
    const r = sliced(
      await backwardSlice({
        file: join(scratch, 'handle.go'),
        line: 9,
        criterion: { kind: 'line_uses' },
      }),
    )
    assert.deepEqual(r.lines, [3, 5, 7, 8, 9])
    assert.ok(r.unresolvedSymbols.includes('db'))
  })

  test('Java: local variable declarators', async () => {
    const r = sliced(
      await backwardSlice({
        file: join(scratch, 'Handler.java'),
        line: 7,
        criterion: { kind: 'line_uses' },
      }),
    )
    assert.deepEqual(r.lines, [1, 2, 4, 6, 7])
  })

  test('fails closed on unsupported languages and out-of-range lines', async () => {
    writeFileSync(join(scratch, 'notes.txt'), 'plain\n')
    const unsupported = await backwardSlice({
      file: join(scratch, 'notes.txt'),
      line: 1,
      criterion: { kind: 'line_uses' },
    })
    assert.equal(unsupported.kind, 'unsupported_language')
    const outOfRange = await backwardSlice({
      file: join(scratch, 'view.py'),
      line: 99,
      criterion: { kind: 'line_uses' },
    })
    assert.deepEqual(outOfRange, {
      kind: 'line_out_of_range',
      file: join(scratch, 'view.py'),
      line: 99,
      lineCount: 7,
    })
  })
})

describe('real-process CLIs', () => {
  test('kovo-slice --help, a sample fixture run, and a fail-closed exit', async () => {
    const help = await run(process.execPath, [join(ROOT, 'scripts/kovo-slice.mts'), '--help'])
    assert.match(help.stdout, /--file <path>/)
    const out = await run(process.execPath, [
      join(ROOT, 'scripts/kovo-slice.mts'),
      '--file',
      join(scratch, 'handle.go'),
      '--line',
      '9',
    ])
    assert.match(out.stdout, /^3:func Handle/)
    assert.match(out.stdout, /8:\t\tq := /)
    assert.doesNotMatch(out.stdout, /noise/)
    const asJson = await run(process.execPath, [
      join(ROOT, 'scripts/kovo-slice.mts'),
      '--file',
      join(scratch, 'handle.go'),
      '--line',
      '9',
      '--json',
    ])
    assert.deepEqual(JSON.parse(asJson.stdout).lines, [3, 5, 7, 8, 9])
    await assert.rejects(
      run(process.execPath, [
        join(ROOT, 'scripts/kovo-slice.mts'),
        '--file',
        join(scratch, 'notes.txt'),
        '--line',
        '1',
      ]),
      (err: { code?: number; stderr?: string }) =>
        err.code === 1 && /unsupported extension/.test(err.stderr ?? ''),
    )
    await assert.rejects(
      run(process.execPath, [join(ROOT, 'scripts/kovo-slice.mts'), '--line', '1']),
      (err: { code?: number }) => err.code === 2,
    )
  })

  test('kovo-explore-grammar explores a loopback target over real HTTP', async () => {
    const server: Server = createServer((req, res) => {
      const q = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('q') ?? ''
      if (q.includes('~')) {
        res.writeHead(500, { 'content-type': 'text/plain' }).end('internal failure at stage 7\n')
        return
      }
      res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ items: [], q }))
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    try {
      const port = (server.address() as { port: number }).port
      const spec = join(scratch, 'spec.json')
      writeFileSync(
        spec,
        JSON.stringify({
          request: { method: 'GET', path: '/items?q=a' },
          slot: 'query.q',
          grammar: {
            start: '<s>',
            rules: { '<s>': ['<c><c><c><c>'], '<c>': ['a', 'b', 'c', '~'] },
          },
          seed: 3,
          rps: 200,
          budget: { exploreSends: 30, compactSends: 30, maxDerivationDepth: 3 },
        }),
      )
      const out = await run(process.execPath, [
        join(ROOT, 'scripts/kovo-explore-grammar.mts'),
        '--spec',
        spec,
        '--base-url',
        `http://127.0.0.1:${port}`,
      ])
      const result = JSON.parse(out.stdout)
      assert.equal(result.kind, 'explored')
      assert.equal(result.baseline.status, 200)
      assert.deepEqual(
        result.frontier.map((w: { fingerprint: { status: number } }) => w.fingerprint.status),
        [500],
      )
      assert.equal(result.frontier[0].compaction.input, '~')
      assert.ok(result.telemetry.sends <= 60)
    } finally {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  })
})
