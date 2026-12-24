/**
 * Rung-1 (<5s, $0), real round realm and real source-route sink:
 *   - a request path with a whole `undefined` / `null` segment throws `sandbox_api_misuse` before the wire for every
 *     request shape, also after an earlier non-2xx hop of the round (an expected denial never disarms the guard);
 *   - look-alike segments and query values are sent;
 *   - `kovo-board route` rows spell every whole-segment route parameter `:name` and join the wire.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { SOURCE_ROUTES_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { placeholderName } from '../src/server/core/url/route-template.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'https://app-a.example'

/** Runs `body` in a fresh proof round; `/denied` answers 403, everything else 200. */
async function runRound(body: string): Promise<{ out: string; wire: string[] }> {
  const wire: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-p42-a3-segments',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      const url = new URL(req.url, ORIGIN)
      wire.push(`${url.pathname}${url.search}`)
      const status = url.pathname === '/denied' ? 403 : 200
      return { status, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const { state, vmContext } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(60_000, () => {})
  const source = `
    const alice = kovo.user('alice')
    try {
      ${body}
      return 'sent'
    } catch (e) {
      return e.name + ': ' + e.message
    }
  `
  const { script } = compileProveScript(source, 'p42-a3.js', false)
  try {
    const out = await settleFromRealm(vmContext, script.runInContext(vmContext) as Promise<string>)
    return { out, wire }
  } finally {
    state.clock.end()
  }
}

/** Every request shape a script sends one URL with. */
const sendersOf = (url: string): readonly string[] => {
  const u = JSON.stringify(url)
  const abs = JSON.stringify(new URL(url, ORIGIN).href)
  return [
    `await kovo.http('alice', ${u})`,
    `await kovo.http('alice', 'DELETE', ${u})`,
    `await kovo.http({ persona: 'alice', url: ${abs} })`,
    `await alice.fetch(${u})`,
    `await alice.fetch(${abs}, { method: 'POST', json: {} })`,
    `await alice.fetch(new URL(${abs}).href)`,
  ]
}

describe('stringified nullish path segments in a real proof round', () => {
  for (const segment of ['undefined', 'null']) {
    it(`a whole '${segment}' segment throws before the wire for every request shape`, async () => {
      for (const url of [`/api/items/${segment}`, `/api/${segment}/edit?x=1`])
        for (const send of sendersOf(url)) {
          const { out, wire } = await runRound(send)
          assert.match(out, /^ProveSandboxApiMisuseError: /, send)
          assert.ok(out.includes(`resolved to \`${segment}\``), out)
          assert.deepEqual(wire, [], send)
        }
    })
  }

  it('an earlier denied hop never lets the segment through, and is named', async () => {
    for (const send of sendersOf('/api/items/undefined')) {
      const { out, wire } = await runRound(`await alice.fetch('/denied')\n${send}`)
      assert.match(out, /^ProveSandboxApiMisuseError: .*answered 403/, send)
      assert.deepEqual(wire, ['/denied'], send)
    }
  })

  it('partial segments, other casings and query values are sent', async () => {
    const allowed = [
      '/api/nullable',
      '/api/undefined-fields',
      '/api/null-check',
      '/api/UNDEFINED',
      '/api/items?id=undefined&next=/null',
    ]
    for (const url of allowed)
      for (const send of sendersOf(url)) {
        const { out, wire } = await runRound(send)
        assert.equal(out, 'sent', send)
        assert.deepEqual(wire, [url], send)
      }
  })
})

function boundSink(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p42-a3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  const hostDir = join(dir, 'shared')
  mkdirSync(repoRoot)
  writeFileSync(join(repoRoot, 'routes.src'), 'handler\n')
  const ledger = new SwarmRouteLedger({
    target: ORIGIN,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  const sink = new SourceRouteSink()
  sink.bind({ repoRoot, plane: { hostDir, mountedAt: '/kovo-shared' }, routeLedger: ledger })
  t.after(() => sink.dispose())
  const register = (paths: readonly string[]): string[] => {
    const batch = paths.map(p => `GET\t${p}\troutes.src:1`).join('\n')
    assert.equal(sink.registerRoutes('w1', batch).kind, 'registered')
    return readFileSync(join(hostDir, SOURCE_ROUTES_FILE), 'utf8')
      .trimEnd()
      .split('\n')
      .map(row => (JSON.parse(row) as { pathTemplate: string }).pathTemplate)
  }
  return { ledger, register }
}

describe('source route parameter normalization', () => {
  it('spells every whole-segment parameter :name and leaves other segments verbatim', t => {
    const cases: readonly (readonly [string, string])[] = [
      ['/a/<int:object_id>', '/a/:object_id'],
      ['/b/<uuid:id>/edit', '/b/:id/edit'],
      ['/c/<slug>', '/c/:slug'],
      ['/d/{itemId}', '/d/:itemId'],
      ['/e/{orgId:string}/x/{id:uuid}', '/e/:orgId/x/:id'],
      ['/f/{code:[0-9]{4}}', '/f/:code'],
      ['/g/:id', '/g/:id'],
      ['/h/{name}.json', '/h/{name}.json'],
      ['/i/{a:x}-{b:y}', '/i/{a:x}-{b:y}'],
    ]
    assert.deepEqual(
      boundSink(t).register(cases.map(([raw]) => raw)),
      cases.map(([, canonical]) => canonical),
    )
  })

  it('shares the one placeholderName grammar: [id] / {id} / {id:uuid} / <int:id> are one row', t => {
    const { register } = boundSink(t)
    assert.deepEqual(register(['/x/[id]', '/x/{id}', '/x/{id:uuid}', '/x/<int:id>', '/x/:id']), [
      '/x/:id',
    ])
    for (const [raw, name] of [
      ['[...slug]', 'slug'],
      ['{code:[0-9]{4}}', 'code'],
      ['{orgId:string}', 'orgId'],
    ] as const)
      assert.equal(placeholderName(raw), name, raw)
    for (const raw of ['{a:x}-{b:y}', '{name}.json', '<a.b:id>'])
      assert.equal(placeholderName(raw), undefined, raw)
  })

  it('one route in two spellings is one row, and a wire hop covers it', t => {
    const { ledger, register } = boundSink(t)
    assert.deepEqual(register(['/items/<int:item_id>', '/items/{item_id}']), ['/items/:item_id'])
    assert.deepEqual([...ledger.probeCoverage().unprobedRoutes], ['GET /items/:item_id'])
    ledger.recordHop(
      tappedHop({
        exchangeId: 'x1',
        persona: 'alice',
        method: 'GET',
        url: `${ORIGIN}/items/7`,
        status: 200,
      }),
    )
    assert.deepEqual([...ledger.probeCoverage().unprobedRoutes], [])
  })
})
