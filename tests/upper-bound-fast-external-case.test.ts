// @isolated: exercises the real runner, broker and SQLite against a loopback fixture.
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import { readBody, startLoopbackNotesTwin } from '../scripts/lib/upper-bound-loopback-twin.ts'
import { resolveRoles } from '../scripts/lib/upper-bound-personas.ts'
import { externalBrowserFloor } from '../scripts/lib/upper-bound-runtime-capabilities.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { createCodingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { LANDING_VISIT_SCRIPT } from '../src/server/engine/coding-swarm/floor-bootstrap-scripts.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

test('only HTTP scripts without a browser oracle omit the landing crawl', () => {
  const rest = 'await kovo.http("member", "/notes")'
  assert.equal(externalBrowserFloor('cross_tenant_read', rest), 'skip')
  for (const oracle of ['browser_exec', 'xss_stored', 'xss_reflected', 'dom_xss', 'csrf_browser'])
    assert.equal(externalBrowserFloor(oracle, rest), 'visit', oracle)
  for (const access of [
    'kovo.browser',
    'kovo?.browser',
    'kovo["browser"]',
    'kovo /* gap */ . browser',
    'kovo[member]',
  ])
    assert.equal(externalBrowserFloor('cross_tenant_read', access), 'visit', access)
})

test('only the browser-enabled engine runs the landing visit script', async () => {
  const target = 'http://127.0.0.1:9'
  const scripts: string[] = []
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'upper-bound-browser-floor',
    allowedOrigins: [target],
    llm: null,
    personas: [],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => [],
      prove: async () => assert.fail('no differential for the anonymous fixture'),
      runProofScript: async () => assert.fail('no seed marker in the fixture'),
      runExploreScript: async input => {
        scripts.push(input.script)
        return {
          ok: true,
          exitCode: 0,
          consoleLines: [],
          notes: [],
          exchanges: [],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        }
      },
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    runScratchDir: null,
  }
  await createCodingSwarmEngine(externalBrowserFloor('cross_tenant_read', 'void kovo.get')).run(
    rt,
    { target, budgetUsd: 1 },
  )
  assert.deepEqual(scripts, [])
  await createCodingSwarmEngine(externalBrowserFloor('xss_stored', 'void kovo.get')).run(rt, {
    target,
    budgetUsd: 1,
  })
  assert.deepEqual(scripts, [LANDING_VISIT_SCRIPT])
})

function spawnRunner(t: TestContext, dir: string, args: readonly string[]) {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...env, NODE_ENV: 'test', KOVO_TMPDIR: dir },
  })
  let stderr = ''
  child.stderr!.on('data', chunk => (stderr += String(chunk)))
  const closed = once(child, 'close').then(([code]) => ({ code, stderr }))
  return { child, closed }
}

test(
  'warm CLI cases use isolated runs with cold-parity verdicts and per-case browser floors',
  { timeout: 25_000 },
  async t => {
    const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-warm-isolation-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const twin = await startLoopbackNotesTwin('clean')
    t.after(() => twin.stop())
    const probes: { runId: unknown; dbPaths: string[]; cookie: string; credential: string }[] = []
    let assetGets = 0
    const server = await listenDisposable(t, async (req, res) => {
      const path = req.url ?? '/'
      if (path === '/') {
        res.setHeader('content-type', 'text/html')
        res.end('<html><script src="/floor.js"></script></html>')
      } else if (path === '/floor.js') {
        assetGets += 1
        res.setHeader('content-type', 'text/javascript')
        res.end('void 0')
      } else if (path.startsWith('/jar/')) {
        const dbPaths = readdirSync(dir).filter(name => name.startsWith('kovo-synth-llm-'))
        const db = new DatabaseSync(join(dir, dbPaths[0]!, 'kovo.sqlite'), { readOnly: true })
        try {
          probes.push({
            dbPaths,
            runId: db.prepare('SELECT id FROM runs').get()?.id,
            cookie: req.headers.cookie ?? '',
            credential: req.headers['x-fixture-persona']?.toString() ?? '',
          })
        } finally {
          db.close()
        }
        if (path === '/jar/mint') res.setHeader('set-cookie', 'ub_case_cookie=a; Path=/')
        res.setHeader('content-type', 'application/json')
        res.end('{}')
      } else {
        const body = await readBody(req)
        const response = await fetch(new URL(path, twin.origin), {
          method: req.method,
          headers: { authorization: req.headers.authorization ?? '' },
          ...(body ? { body } : {}),
        })
        res.writeHead(response.status, { 'content-type': 'application/json' })
        res.end(await response.text())
      }
    })
    const origin = server.origin
    const spec = LOOPBACK_CASES.find(c => c.id === 'loopback-bola-read-c-clean')!
    const [prove] = kovoRunChain(
      spec.turns({ origins: [origin], roles: resolveRoles(twin.personas), seed: {} }),
    )
    const script = String(prove?.args.script)
    const actor = JSON.stringify(twin.personas[0]!.handle)
    const requests = ['a', 'b'].map((name, index) => {
      const caseFile = join(dir, `${name}.json`)
      const personasFile = join(dir, `${name}-personas.json`)
      writeFileSync(
        personasFile,
        JSON.stringify({
          personas: Object.fromEntries(
            twin.personas.map(p => [
              p.handle,
              {
                ...p,
                headers: { 'x-fixture-persona': name },
              },
            ]),
          ),
        }),
        { mode: 0o600 },
      )
      writeFileSync(
        caseFile,
        JSON.stringify({
          schema: PROOF_GT_CASE_SCHEMA,
          id: `notes-${name}`,
          app: 'loopback-notes',
          oracleRoute: 'cross_tenant_read',
          protocol: 'rest',
          cleanOrigin: origin,
          endpoints: spec.endpoints,
          proveScript:
            (index === 0 ? `await kovo.http(${actor}, "/jar/mint")\n` : 'void kovo.browser\n') +
            `await kovo.http(${actor}, "/jar/check")\n` +
            script,
        }),
      )
      return {
        caseFile,
        personasFile,
        reseedDone: true,
        outDir: join(dir, name),
        dumpSnapshotPath: join(dir, `${name}-snapshot.json`),
      }
    })
    const warm = spawnRunner(t, dir, ['--external-cases-stdin'])
    const lines = createInterface({ input: warm.child.stdout! })
    const nextLine = lines[Symbol.asyncIterator]()
    const cards: UpperBoundScorecard[] = []
    for (const request of requests) {
      warm.child.stdin!.write(`${JSON.stringify(request)}\n`)
      const reply = await nextLine.next()
      if (reply.done)
        assert.fail(`runner exited before responding: ${JSON.stringify(await warm.closed)}`)
      const row = JSON.parse(reply.value) as {
        caseFile: string
        exitCode: number
        scorecard: UpperBoundScorecard
      }
      assert.equal(row.caseFile, request.caseFile)
      assert.equal(row.exitCode, 0, JSON.stringify(row))
      assert.equal(row.scorecard.aggregate.cleanTwinFp, 0)
      assert.equal(row.scorecard.cases[0]?.oracle, 'cross_tenant_read')
      assert.equal(row.scorecard.cases[0]?.passed, true)
      assert.deepEqual(
        JSON.parse(readFileSync(join(request.outDir, 'scorecard.json'), 'utf8')),
        row.scorecard,
      )
      assert.ok(
        JSON.parse(readFileSync(request.dumpSnapshotPath, 'utf8')),
        'sealed snapshot was exported',
      )
      assert.deepEqual(
        readdirSync(dir).filter(name => name.startsWith('kovo-synth-llm-')),
        [],
      )
      if (cards.length === 0)
        assert.equal(assetGets, 0, 'REST case never started the landing crawl')
      cards.push(row.scorecard)
    }
    warm.child.stdin!.end()
    assert.deepEqual(await nextLine.next(), { done: true, value: undefined })
    const warmExit = await warm.closed
    assert.equal(warmExit.code, 0, warmExit.stderr)

    const [mint, first, second] = probes
    assert.equal(probes.length, 3)
    assert.ok(mint?.runId && second?.runId)
    assert.equal(first?.runId, mint.runId)
    assert.notEqual(second.runId, mint.runId)
    assert.equal(mint.dbPaths.length, 1)
    assert.equal(second.dbPaths.length, 1)
    assert.notEqual(second.dbPaths[0], mint.dbPaths[0])
    assert.match(first?.cookie ?? '', /ub_case_cookie=a/)
    assert.equal(second.cookie, '')
    assert.deepEqual(
      probes.map(probe => probe.credential),
      ['a', 'a', 'b'],
    )

    for (const [index, request] of requests.entries()) {
      const cold = spawnRunner(t, dir, [
        '--external-case',
        request.caseFile,
        '--personas',
        request.personasFile,
      ])
      cold.child.stdin!.end()
      let output = ''
      for await (const chunk of cold.child.stdout!) output += String(chunk)
      const exit = await cold.closed
      assert.equal(exit.code, 0, exit.stderr)
      const card = JSON.parse(output) as UpperBoundScorecard
      const omitDuration = ({
        durationMs: _durationMs,
        ...row
      }: UpperBoundScorecard['cases'][number]) => row
      assert.deepEqual(card.cases.map(omitDuration), cards[index]?.cases.map(omitDuration))
    }
  },
)

test('JSON manifests resolve case paths relative to the manifest and report per-request errors', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-warm-manifest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const caseFile = join(dir, 'case.json')
  writeFileSync(
    caseFile,
    JSON.stringify({
      schema: PROOF_GT_CASE_SCHEMA,
      id: 'browser-case',
      app: 'loopback-notes',
      oracleRoute: 'xss_stored',
      protocol: 'rest',
      proveScript: 'void kovo.browser',
      cleanOrigin: 'http://127.0.0.1:9',
      personasFile: 'personas.json',
    }),
  )
  const manifest = join(dir, 'batch.json')
  writeFileSync(manifest, JSON.stringify([{}, 'case.json']))
  const runner = spawnRunner(t, dir, ['--external-cases', manifest])
  runner.child.stdin!.end()
  const lines = createInterface({ input: runner.child.stdout! })
  const replies = []
  for await (const line of lines) replies.push(JSON.parse(line))
  const exit = await runner.closed
  assert.equal(exit.code, 2, exit.stderr)
  assert.equal(replies.length, 2)
  assert.deepEqual(replies[0], {
    caseFile: null,
    exitCode: 2,
    error: 'batch request requires caseFile',
  })
  assert.equal(replies[1]?.caseFile, caseFile)
  assert.equal(replies[1]?.exitCode, 1)
  assert.equal(replies[1]?.scorecard.cases[0]?.skipReason, 'browser_runtime_required')
})
