/**
 * A settled round names the request it judged, without a `probe` tag: a rejected `file_boundary` / `query_differential` /
 * `compute_expr` proof lands on that operation of the surface ledger (`surface.prove_outcomes_unkeyed` stays 0), and naming it
 * changes no verdict. A `cross_account_enrollment` capsule is stored under its enrollment operation, never an exchange id.
 *
 * Real prove host, broker, 127.0.0.1 fixture, kernel, ledger intake and KIS saves.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import * as enrollment from './helpers/cross-account-enrollment-round.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const UNKEYED = 'surface.prove_outcomes_unkeyed'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'member', tenant: 'tenant-a', role: 'member', token: 'member-session-5e2a81c7d4' },
]

/** One proof through the real host, its final verdict through the ledger's real intake. */
async function proveAndRecord(
  t: TestContext,
  app: (req: FixtureRequest) => FixtureReply,
  input: { readonly oracle: string; readonly mode?: string; readonly script: string },
) {
  const origin = await startJsonFixture(t, PERSONAS, app)
  const { host, factLog } = loopbackProveHost(t, origin, PERSONAS, {
    fsSentinels: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
  })
  const { outcome, probeExchangeId } = await host.runProofScriptDecisive(input)
  const ledger = new RunSurfaceLedger()
  const bumps: string[] = []
  recordProveVerdict(
    {
      ...{ ledger, factLog, servedIdParamsOf: servedIdParamsReader(factLog) },
      bump: name => void bumps.push(name),
    },
    outcome,
    probeExchangeId,
  )
  const ops = ledger
    .snapshot()
    .operations.filter(o => o.proofs.length > 0)
    .map(o => `${o.identity.operation.method} ${o.identity.operation.template}`)
  return { outcome, ops, unkeyed: bumps.filter(b => b === UNKEYED).length }
}

/** `POST /files {name}` reads a file: `contained` refuses a name that leaves the web root. */
function filesApp(t: TestContext, contained: boolean) {
  const webRoot = mkdtempSync(join(tmpdir(), 'kovo-w109-root-'))
  t.after(() => rmSync(webRoot, { recursive: true, force: true }))
  const app = ({ json }: FixtureRequest): FixtureReply => {
    const name = String(json['name'] ?? '')
    if (name.endsWith('.txt') && !name.includes('/')) return [200, { text: `public ${name}` }]
    if (contained) return [403, { error: 'outside the served root' }]
    try {
      return [200, { text: readFileSync(resolve(webRoot, name), 'utf8') }]
    } catch {
      return [404, { error: 'missing' }]
    }
  }
  const script = (after = '') => `
    const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(webRoot)} })
    const read = name => kovo.user('member').fetch('/files', { method: 'POST', json: { name } })
    await kovo.control('baseline', () => read('a.txt'))
    await kovo.control('benignControl', () => read('b.txt'))
    await kovo.control('variant', () => read(s.path))
    ${after}`
  return { app, script }
}

describe('a rejected round keys on the operation its untagged decisive arm names', () => {
  test('file_boundary: the variant arm', async t => {
    const { app, script } = filesApp(t, true)
    const r = await proveAndRecord(t, app, { oracle: 'file_boundary', script: script() })
    assert.equal(r.outcome.confirmed, false, JSON.stringify(r.outcome))
    assert.equal(r.outcome.decisive?.probe?.probeAnchor, 'adjudicated')
    assert.equal(r.unkeyed, 0)
    assert.deepEqual(r.ops, ['POST /files'])
  })

  test('file_boundary: a round the host never judged still names its variant', async t => {
    const { app, script } = filesApp(t, true)
    const gap = script().replace(/await kovo\.control\('baseline'.*\n/, '')
    const r = await proveAndRecord(t, app, { oracle: 'file_boundary', script: gap })
    assert.equal(r.outcome.reasonCode, 'missing_file_boundary_arms')
    assert.equal(r.unkeyed, 0)
    assert.deepEqual(r.ops, ['POST /files'])
  })

  for (const contained of [false, true])
    test(`file_boundary: a later write changes no verdict (${contained ? 'clean twin' : 'vulnerable'})`, async t => {
      const { app, script } = filesApp(t, contained)
      const late =
        "await kovo.user('member').fetch('/files', { method: 'POST', json: { name: 'a.txt' } })"
      const input = (after: string) => ({ oracle: 'file_boundary', script: script(after) })
      const plain = await proveAndRecord(t, app, input(''))
      const trailed = await proveAndRecord(t, app, input(late))
      assert.equal(plain.outcome.confirmed, !contained, JSON.stringify(plain.outcome))
      for (const field of ['confirmed', 'reasonCode', 'pathTemplate'] as const)
        assert.equal(trailed.outcome[field], plain.outcome[field], field)
      assert.deepEqual([trailed.ops, trailed.unkeyed], [['POST /files'], 0])
    })

  test('query_differential: the false arm of the judged window', async t => {
    // A bound parameter: the whole value is compared, so no predicate is ever evaluated.
    const app = ({ url }: FixtureRequest): FixtureReply => [
      200,
      { rows: url.searchParams.get('id') === '1' ? [{ id: 1, label: 'alpha-record' }] : [] },
    ]
    const script = `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
      const read = id => kovo.user('member').fetch('/rows?id=' + encodeURIComponent(id))
      await kovo.control('baseline', () => read(bp.base))
      await kovo.control('trueArm', () => read(bp.trueArm))
      await kovo.control('falseArm', () => read(bp.falseArm))`
    const r = await proveAndRecord(t, app, { oracle: 'query_differential', script })
    assert.equal(r.outcome.confirmed, false, JSON.stringify(r.outcome))
    assert.equal(r.outcome.decisive?.probe?.probeAnchor, 'adjudicated')
    assert.equal(r.unkeyed, 0)
    assert.deepEqual(r.ops, ['GET /rows'])
  })

  test('compute_expr: a stored expression names its store, never the render read', async t => {
    let note = ''
    const app = ({ method, json }: FixtureRequest): FixtureReply => {
      if (method === 'POST') note = String(json['note'] ?? '')
      return method === 'POST' ? [201, { saved: true }] : [200, { note }]
    }
    const script = `
      const m = kovo.mint('mathChallenge')
      const member = kovo.user('member')
      const store = note => member.fetch('/notes', { method: 'POST', json: { note } })
      const render = () => member.fetch('/board')
      await render()
      await store(m.benign)
      await render()
      await store(m.expr)
      await render()`
    const r = await proveAndRecord(t, app, { oracle: 'compute_expr', mode: 'stored', script })
    assert.equal(r.outcome.confirmed, false, JSON.stringify(r.outcome))
    assert.equal(r.outcome.decisive?.probe?.probeAnchor, 'adjudicated', JSON.stringify(r.outcome))
    assert.equal(r.unkeyed, 0)
    assert.deepEqual(r.ops, ['POST /notes'])
  })
})

for (const enforcesOwnership of [false, true])
  test(`an enrollment capsule is stored under its operation (${enforcesOwnership ? 'clean twin' : 'vulnerable'})`, async t => {
    const { PERSONAS: actors, DECOY, FACTOR, SCRIPT, sha256 } = enrollment
    const origin = await startJsonFixture(t, actors, enrollment.fixture(enforcesOwnership))
    const kis = loopbackKisCapture(t, origin, actors)
    const { host, factLog } = loopbackProveHost(t, origin, actors, { kernelSnapshots: kis.port })
    bindProberIdentityPort(factLog, new Map(actors.map(p => [p.handle, [p.handle]])))
    const { outcome, probeExchangeId } = await host.runProofScriptDecisive({
      ...{ oracle: 'cross_account_enrollment', mode: 'factor_handoff', script: SCRIPT },
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    await kis.saved()
    assert.equal(outcome.confirmed, !enforcesOwnership, JSON.stringify(outcome))
    const capsules = kis.rows
      .map(row => kis.read(row))
      .filter(c => c?.scenario?.family === 'cross_account_enrollment')
    assert.ok(capsules.length > 0)
    for (const capsule of capsules) {
      assert.equal(capsule?.opId, 'POST /enroll')
      assert.notEqual(capsule?.opId, capsule?.claims.probe)
    }
    assert.ok(probeExchangeId)
  })
