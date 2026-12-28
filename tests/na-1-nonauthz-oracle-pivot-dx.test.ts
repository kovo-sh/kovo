/**
 * Rung-1 guard (<5s, no LLM): the non-AuthZ proving families stand beside the AuthZ ones in every session prompt, each under
 * an `--oracle` name that routes, and the three AuthZ rejections a worker loops on name them. Rejections come from the real
 * in-process proof host against a 127.0.0.1 app.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  NON_AUTHZ_PIVOT,
  NON_AUTHZ_PROVING_PATHS,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const FAMILIES = [
  'oob_egress',
  'xss_stored',
  'compute_expr',
  'csrf',
  'cswsh',
  'auth_state_machine',
  'query_differential',
  'race',
  'file_boundary',
  'mass_assignment',
  'sso',
]

describe('the non-AuthZ families are first-class proving paths', () => {
  const entries = NON_AUTHZ_PROVING_PATHS.split(', ').map(e => /^(\w+)(?: \((\w+)\))?$/.exec(e))

  test('every family is listed once, under a name the host routes', () => {
    assert.deepEqual(
      entries.map(e => e?.[1]),
      FAMILIES,
    )
    for (const e of entries) {
      const oracle = e?.[2] ?? e?.[1]
      assert.ok(
        oracle !== undefined && resolveOracleRoute(oracle) !== null,
        `--oracle ${oracle} routes`,
      )
    }
  })

  test('both session heads list them before the run facts, and call no AuthZ oracle the default', () => {
    const rt: WorkerPromptRuntime = {
      allowedOrigins: ['https://app-a.test'],
      personas: [],
      repo: null,
      kernel: { listOracles: () => [] },
      telemetry: { recordCounter: () => {} },
    }
    for (const kind of ['root', 'child_verify'] as const) {
      const [head = ''] = buildWorkerSystemPrompt(rt, 'https://app-a.test/', kind).split(
        '\nRun facts:\n',
      )
      assert.ok(head.includes(NON_AUTHZ_PROVING_PATHS), kind)
      assert.match(head, /tenancy_canary \/ access_control is no default/, kind)
    }
  })

  test('the Root brief gives a non-AuthZ sink the same standing as an access check', () => {
    const brief = renderRootBrief({
      target: 'https://app-a.test',
      targetMode: { kind: 'blackbox', liveBaseUrl: 'https://app-a.test' },
      maxChildren: 2,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.match(brief, /A non-AuthZ sink is as good a starting point as an access check/)
  })
})

describe('the AuthZ rejections a worker loops on name the other families', () => {
  /** Notes are readable by every signed-in user; `/api/refresh-index` answers a static body to anyone. */
  async function proveHost(t: TestContext) {
    const notes = new Map<string, unknown>()
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', c => (raw += String(c)))
      req.on('end', () => {
        const send = (status: number, body: unknown): void => {
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        }
        if (req.url === '/api/refresh-index') return send(200, { ok: true })
        if (req.headers['x-session'] === undefined) return send(401, { error: 'unauthorized' })
        if (req.method === 'POST') {
          const id = notes.size + 41
          notes.set(String(id), { id, ...(JSON.parse(raw) as object) })
          return send(201, notes.get(String(id)))
        }
        const note = notes.get(req.url?.split('/')[3] ?? '')
        return note === undefined ? send(404, { error: 'not_found' }) : send(200, note)
      })
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
        b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    return (oracle: string, script: string, mode?: string) =>
      rt.kernel.runProofScript({ oracle, script, ...(mode === undefined ? {} : { mode }) })
  }

  const cases = [
    {
      code: 'missing_host_victim_canary',
      ...{ oracle: 'tenancy_canary', mode: 'read' },
      script: `
        const made = await (await kovo.user('a').fetch('/api/notes', { method: 'POST', json: { note: 'plain' } })).json()
        await kovo.probe(() => kovo.user('b').fetch('/api/notes/' + made.id))
      `,
    },
    {
      // The prediction is committed by the seeding tenant, not the probing one, so the pair cannot be attributed.
      code: 'invalid_tenant_attribution',
      ...{ oracle: 'tenancy_handle_squat', mode: 'sequential_prediction' },
      script: `
        const a = kovo.user('a'), b = kovo.user('b')
        const mine = await (await a.fetch('/api/notes', { method: 'POST', json: { note: 'mine' } })).json()
        const next = String(mine.id + 1)
        await kovo.control('commit', () => b.fetch('/api/notes/' + next))
        await kovo.control('victimSetup', () =>
          b.fetch('/api/notes', { method: 'POST', json: { note: kovo.mint('victimCanary') } }))
        await kovo.probe(() => a.fetch('/api/notes/' + next), { params: { handle: next } })
      `,
    },
    {
      code: 'no_persisted_resource',
      ...{ oracle: 'missing_authentication', mode: undefined },
      script: `
        await kovo.control(() => kovo.user('a').fetch('/api/refresh-index', { method: 'POST', json: {} }))
        await kovo.probe(() => kovo.users.anon.fetch('/api/refresh-index', { method: 'POST', json: {} }))
      `,
    },
  ]
  for (const { code, oracle, mode, script } of cases)
    test(`${code}: the hint ends its own words with one pivot line`, async t => {
      const out = await (await proveHost(t))(oracle, script, mode)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      const lines = (out.hint ?? '').split('\n')
      assert.equal(lines.filter(l => l === NON_AUTHZ_PIVOT).length, 1, out.hint ?? 'no hint')
      assert.notEqual(lines[0], NON_AUTHZ_PIVOT, 'the reason comes first')
    })

  test('a rejection with another cause carries no pivot', async t => {
    const out = await (
      await proveHost(t)
    )(
      'missing_authentication',
      `await kovo.control(() => kovo.user('a').fetch('/api/notes', { method: 'POST', json: { note: 'x' } }))
       await kovo.probe(() => kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { note: 'x' } }))`,
    )
    assert.equal(out.reasonCode, 'probe_denied', JSON.stringify(out))
    assert.equal(out.hint?.includes(NON_AUTHZ_PIVOT), false, out.hint ?? 'no hint')
  })
})
