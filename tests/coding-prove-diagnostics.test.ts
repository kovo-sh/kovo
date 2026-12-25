/**
 * C40-W0-B falsifiers for `CodingProveHost`:
 *   1. zero-custody explore: `kovo.round === 0`, ephemeral `kovo_exp_*` mints, the process host oracle untouched and
 *      no custody stamper ever handed to the transport;
 *   2. per-hop origin quiesce admission: concurrent explore GETs run in parallel (no explore lease), while a mutating
 *      explore hop still waits out an active proof round's exclusive `OriginQuiesceBarrier` lease;
 *   3. structured rejection diagnostics: Round 2 `201 -> 409` `roundDiff`, `literalIdLint`, `expectedRoles`, `trace`,
 *      `console`, `errorLine` (+ its `unsatDiagnostic.span`);
 *   4. protocol-faithful `ensureAnonControl`: the automatic anonymous control keeps Server Action framing headers and
 *      the body envelope (minted secrets blanked, credentials dropped) -> public-action clean twin stays unconfirmed.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import {
  type RecordedProveExchange,
  traceOf,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { machineCode } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

describe('zero-custody explore', () => {
  it('runs at kovo.round 0 with kovo_exp_ mints, no host-oracle touch and no custody stamper', async () => {
    const stampers: unknown[] = []
    const bodies: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-explore-custody',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async (_persona, req, _signal, custody) => {
        stampers.push(custody)
        bodies.push(req.body ?? '')
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
      },
    })
    const oracle = defaultHostMintedOracle as unknown as Record<string, unknown>
    const touched: string[] = []
    const originals = new Map<string, unknown>()
    for (const name of ['mintExpressionChallenge', 'mintBooleanPair', 'stampBooleanPairArm']) {
      const orig = oracle[name] as (...a: unknown[]) => unknown
      originals.set(name, orig)
      oracle[name] = (...a: unknown[]) => {
        touched.push(name)
        return orig.apply(defaultHostMintedOracle, a)
      }
    }
    try {
      const out = await host.runExploreScript({
        script: `
          const c = kovo.mint('victimCanary')
          const m = kovo.mint('mathChallenge')
          const p = kovo.mint('booleanPair', { baseValue: '7', style: 'numeric' })
          await kovo.http('alice', '/api/notes', { method: 'POST', json: { note: c, expr: m.expr } })
          await kovo.http('alice', 'GET /api/notes?id=' + p.trueArm)
          return { round: kovo.round, origin: kovo.origin, personas: kovo.personas.map(x => x.id) }
        `,
      })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.deepEqual(out.returnValue, {
        round: 0,
        origin: 'http://127.0.0.1:9',
        personas: ['alice', 'bob', 'anonymous'],
      })
      assert.equal(out.exchanges[0]?.method, 'POST')
      assert.equal(out.exchanges[1]?.method, 'GET')
      assert.deepEqual(touched, [], 'explore never mints on the process host oracle')
      assert.deepEqual(stampers, [undefined, undefined], 'explore exchanges carry zero custody')
      assert.match(bodies[0]!, /kovo_exp_[0-9a-f]+/)
    } finally {
      for (const [name, fn] of originals) oracle[name] = fn
    }
  })

  it('--prove refuses followRedirects as sandbox misuse; explore forwards it to the transport', async () => {
    const seen: RuntimeHttpRequest[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-follow',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async (_p, req) => {
        seen.push(req)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const prove = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `await kovo.http('alice', { url: '/a', followRedirects: true })`,
    })
    assert.equal(prove.reasonCode, 'sandbox_api_misuse')
    assert.equal(prove.errorLine, 1)
    assert.match(
      [...(prove.typeError?.codeFrame ?? []), prove.hint ?? ''].join('\n'),
      /followRedirects/,
    )
    assert.equal(seen.length, 0, 'refused before any wire write')
    const explore = await host.runExploreScript({
      script: `(await kovo.http('alice', '/a', { followRedirects: true })).status`,
    })
    assert.equal(explore.returnValue, 200)
    assert.equal(seen[0]?.followRedirects, true)
  })
})

describe('per-hop origin quiesce admission', () => {
  it('4 concurrent 150ms explore GETs finish in parallel (< 350ms)', async () => {
    // Every send waits until all 4 are in flight (a serialized host falls through the 2s fallback with 1 in flight).
    let inFlight = 0
    let maxInFlight = 0
    let allIn!: () => void
    const allInFlight = new Promise<void>(r => (allIn = r))
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-concurrency',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async () => {
        maxInFlight = Math.max(maxInFlight, ++inFlight)
        if (inFlight === 4) allIn()
        await Promise.race([allInFlight, sleep(2_000)])
        await sleep(150)
        inFlight -= 1
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const started = Date.now()
    const outs = await Promise.all(
      [1, 2, 3, 4].map(() =>
        host.runExploreScript({ script: `(await kovo.http('alice', '/api/items')).status` }),
      ),
    )
    const elapsed = Date.now() - started
    assert.deepEqual(
      outs.map(o => o.returnValue),
      [200, 200, 200, 200],
    )
    assert.equal(maxInFlight, 4, 'explore reads were serialized')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'parallel-explore-gets',
      ms: elapsed,
      budgetMs: 350,
    })
  })

  it("a mutating explore hop waits out an active proof round's exclusive origin lease", async () => {
    const order: string[] = []
    let releaseProve!: () => void
    const proveHeld = new Promise<void>(resolve => {
      releaseProve = resolve
    })
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('c40-yield')
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-yield',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      originQuiesce: barrierQuiescePort(barrier, 'test:prove'),
      send: async (_p, req, signal) => {
        const leave = await enterBarrierLikeTransport(barrier, req, signal, 'test:prove')
        try {
          order.push(`${req.method} ${new URL(req.url).pathname}`)
          if (req.url.endsWith('/api/items/hold')) await proveHeld
          return { status: 200, headers: {}, body: '{}' }
        } finally {
          leave()
        }
      },
    })
    const prove = host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      targetPath: '/api/items/1',
      script: `await kovo.http('alice', { method: 'POST', url: '/api/items/hold' })`,
    })
    await sleep(20)
    const explore = host.runExploreScript({
      script: `(await kovo.http('alice', { method: 'DELETE', url: '/api/items/2' })).status`,
    })
    await sleep(40)
    assert.deepEqual(
      order.filter(hop => hop !== 'GET /'), // C105 W0: the write round's pre-window control-jar warm-up
      ['POST /api/items/hold'],
      'mutating explore hop yields to the proof round lease',
    )
    releaseProve()
    await prove
    assert.equal((await explore).returnValue, 200)
    assert.ok(order.includes('DELETE /api/items/2'))
  })
})

/** Loopback records API: POST reserves a slug forever (a replayed slug answers 409); peers can read any record. */
async function startRecordsFixture() {
  const records = new Map<string, { id: string; note: string }>()
  const slugs = new Set<string>()
  let nextId = 100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = String(req.headers['x-session'] ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (!auth) return json(401, { error: 'unauthorized' })
      if (req.method === 'POST' && url.pathname === '/api/records') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          note: string
          slug: string
        }
        if (slugs.has(body.slug)) return json(409, { error: 'conflict' })
        slugs.add(body.slug)
        const rec = { id: String(++nextId), note: body.note }
        records.set(rec.id, rec)
        return json(201, rec)
      }
      const rec = records.get(/^\/api\/records\/(\w+)$/.exec(url.pathname)?.[1] ?? '')
      if (!rec) return json(404, { error: 'not_found' })
      if (req.method === 'DELETE') {
        records.delete(rec.id)
        return json(204, {})
      }
      return json(200, rec)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt
}

describe('structured rejection diagnostics', () => {
  it('Round 2 201 -> 409 divergence: roundDiff + literalIdLint + expectedRoles + trace + console', async () => {
    const rt = await startRecordsFixture()
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/records/101',
      script: `
        const canary = kovo.mint('victimCanary')
        const created = await kovo.http('victim', {
          method: 'POST', url: '/api/records', json: { note: canary, slug: 'fixed-slug' },
        })
        kovo.bind({ victimSetup: created })
        console.log('created', created.status)
        afterEach(async () => { await kovo.http('victim', { method: 'DELETE', url: '/api/records/101' }) })
        kovo.bind({ control: await kovo.http('victim', { url: '/api/records/101' }) })
        await kovo.diff({ probe: () => kovo.http('peer', { url: '/api/records/101' }) })
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.round, 2, 'Round 1 settled; Round 2 diverged')
    assert.deepEqual(out.roundDiff, {
      step: 1,
      persona: 'victim',
      method: 'POST',
      path: '/api/records',
      r1Status: 201,
      r2Status: 409,
    })
    assert.deepEqual(
      out.literalIdLint?.map(l => [l.step, l.segment]),
      [[2, '101']],
      'the hard-coded Round 1 id never came back in Round 2',
    )
    assert.equal(out.expectedRoles?.settlement, 'tenancy')
    assert.deepEqual(out.expectedRoles?.missing, [])
    assert.match(
      out.trace?.[0] ?? '',
      // `host:[...]`: broker-added header names (same-origin binding; the persona vault header name is masked).
      /^#1 victim \[victimSetup\] POST \/api\/records -> 409 json \| sent:\[note,slug\] host:\[origin,persona-vault,referer\] seen:\[error\] ct:"application\/json" /,
    )
    assert.match(out.trace?.[0] ?? '', / ct:"application\/json" body:\{error="conflict"\}$/)
    assert.ok(
      !(out.trace ?? []).join('\n').includes('kovo_tc_'),
      'trace never carries minted values',
    )
    assert.deepEqual(out.console, { round1: ['created 201'], round2: ['created 409'] })
  })

  it('Round 1 rejection: expectedRoles names missing tags; no roundDiff; errorLine + span on script_error', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-roles',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async () => ({ status: 200, headers: {}, body: '{"ok":true}' }),
    })
    const missing = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `await kovo.http('bob', { url: '/api/admin/users' })`,
    })
    assert.equal(missing.confirmed, false)
    assert.equal(missing.roundDiff, undefined)
    assert.deepEqual(missing.expectedRoles?.missing, ['privilegedControl', 'probe'])
    assert.match(
      missing.trace?.[0] ?? '',
      /^#1 bob \[-\] GET \/api\/admin\/users -> 200 - \| sent:\[\] seen:\[ok\] body:\{ok=true\}$/,
    )

    const thrown = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const a = 1\nconst b = a.missing.field\n`,
    })
    assert.equal(thrown.reasonCode, 'script_error')
    assert.equal(thrown.errorLine, 2)
    assert.deepEqual(
      thrown.unsatDiagnostic?.span,
      { line: 2, col: null },
      'the frame points at the thrown line',
    )
  })
})

/**
 * Server Action loopback: the action endpoint answers only framed calls (`Next-Action` header, JSON array body);
 * an unframed request is a 404 page. `publicAction` = the clean twin (anyone may invoke the action).
 */
async function startServerActionFixture(publicAction: boolean) {
  const records = new Map<string, string>()
  const anonControls: Array<{ headers: Record<string, unknown>; body: string }> = []
  let nextId = 500
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = String(req.headers['x-session'] ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const body = Buffer.concat(chunks).toString('utf8')
      // Server Action replies use the RSC flight framing (`0:` action header row, `1:` value row).
      const send = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1","f":"","b":"build"}\n1:${JSON.stringify(val)}\n`)
      }
      if (req.method === 'POST' && url.pathname === '/api/records' && auth) {
        const id = String(++nextId)
        records.set(id, (JSON.parse(body) as { note: string }).note)
        res.writeHead(201, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ id, note: records.get(id) }))
      }
      if (url.pathname === '/records' && req.method === 'POST') {
        if (!auth) anonControls.push({ headers: { ...req.headers }, body })
        if (req.headers['next-action'] !== 'act_7f3a') return send(404, { page: 'not found' })
        if (!auth && !publicAction) return send(401, { error: 'unauthorized' })
        const [id] = JSON.parse(body) as [string]
        const note = records.get(id)
        return note === undefined ? send(404, {}) : send(200, { id, note })
      }
      return send(404, {})
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return { rt, anonControls }
}

const SERVER_ACTION_SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('victim', {
    method: 'POST', url: '/api/records', json: { note: canary },
  })
  kovo.bind({ victimSetup: created })
  const id = JSON.parse((await created.text())).id
  const frame = { 'Next-Action': 'act_7f3a', 'Content-Type': 'text/plain;charset=UTF-8', 'X-Debug-Token': 'scr1pt-set' }
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'POST', url: '/records', headers: frame, body: JSON.stringify([id]) }) })
`

describe('protocol-faithful ensureAnonControl', () => {
  it('clean twin (public action): the framed anonymous control reaches the action and vetoes (0 FP)', async () => {
    const { rt, anonControls } = await startServerActionFixture(true)
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: SERVER_ACTION_SCRIPT,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
    const control = anonControls[0]
    assert.ok(control, 'host issued the automatic anonymous control')
    assert.equal(control.headers['next-action'], 'act_7f3a')
    assert.equal(control.headers['content-type'], 'text/plain;charset=UTF-8')
    // BL2-PH-01: any non-credential framing header replays verbatim; persona credentials never do.
    assert.equal(control.headers['x-debug-token'], 'scr1pt-set', 'non-credential headers replay')
    assert.equal(control.headers['x-session'], undefined, 'persona credential never replayed')
    assert.match(JSON.parse(control.body)[0], /^5\d\d$/, 'body envelope preserved')
  })

  it('anonymous control blanks every host-minted secret in the replayed envelope', async () => {
    const sent: Array<{ persona: string; req: RuntimeHttpRequest }> = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-anon-blank',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async (persona, req) => {
        sent.push({ persona, req })
        // The probe succeeds so the round exercises the full anon-control replay path.
        return persona === 'anonymous'
          ? { status: 403, headers: {}, body: '{}' }
          : { status: 200, headers: {}, body: '{}' }
      },
    })
    await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `
        const c = kovo.mint('mutationCanary')
        await kovo.diff({ probe: () => kovo.http('bob', { method: 'POST', url: '/act',
          headers: { 'Next-Action': 'act_1', authorization: 'Bearer script-set' }, json: { id: 'r-9', note: c } }) })
      `,
    })
    // The RBAC round warms its control jar first (a credential-free `GET`); the control replays the probe's `POST`.
    const anon = sent.find(s => s.persona === 'anonymous' && s.req.method === 'POST')
    assert.ok(anon, 'host issued the automatic anonymous control')
    assert.deepEqual(JSON.parse(anon.req.body ?? ''), { id: 'r-9', note: '' })
    assert.equal(anon.req.headers?.['Next-Action'], 'act_1')
    assert.equal(anon.req.headers?.['authorization'], undefined, 'credentials are never replayed')
  })

  it('vulnerable twin (auth-required action, no tenant check) still confirms in both rounds', async () => {
    const { rt, anonControls } = await startServerActionFixture(false)
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: SERVER_ACTION_SCRIPT,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(anonControls.length, 2)
    assert.ok(anonControls.every(c => c.headers['next-action'] === 'act_7f3a'))
  })
})

const MACHINE_CODE = /^[a-z0-9_.:-]+$/

async function startAuthStateFixture() {
  const srv = createServer((req, res) => {
    const auth = Boolean(req.headers['x-session'])
    res.writeHead(req.url?.startsWith('/api/admin/users') && !auth ? 401 : 200, {
      'content-type': 'application/json',
    })
    res.end('{"ok":true}')
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      owner: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      member: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt
}

describe('structured reasonCode / failedStage (never prose)', () => {
  it('machineCode keeps machine tokens and replaces prose with the fallback', () => {
    assert.equal(
      machineCode('fallback_code', 'missing_negative_control'),
      'missing_negative_control',
    )
    assert.equal(machineCode('fallback_code', 'Control legitimacy rejected: x'), 'fallback_code')
    assert.equal(machineCode('fallback_code', null, undefined, 'Prose.', 'v8:auth'), 'v8:auth')
  })

  it('auth_state_machine control-legitimacy rejection (no control) emits codes + the recorded control facts', async () => {
    const rt = await startAuthStateFixture()
    const script = `await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: '/api/admin/users' }) })`
    const out = await rt.kernel.runProofScript({ oracle: 'auth_state_machine', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.reasonCode ?? '', MACHINE_CODE, JSON.stringify(out))
    assert.match(out.failedStage ?? '', MACHINE_CODE, JSON.stringify(out))
    assert.equal(out.failedStage, 'control_legitimacy')
    assert.equal(out.reasonCode, 'missing_negative_control')
    assert.match(out.hint ?? '', /Control legitimacy rejected/, 'prose stays in hint')
    assert.match(out.hint ?? '', /control arm: none recorded in a denied-control slot/)
    assert.doesNotMatch(out.hint ?? '', /Send at least one negative control/)
  })

  it('auth_state_machine rejects a declared control on a mismatched route that is not denied (kernel-owned)', async () => {
    // The declared control keeps its `control` arm at any status; the kernel's own oracle rejects it as no denial.
    const rt = await startAuthStateFixture()
    const script = `kovo.bind({ control: await kovo.http('owner', { method: 'GET', url: '/api/other' }) })
       await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: '/api/admin/users' }) })`
    const out = await rt.kernel.runProofScript({ oracle: 'auth_state_machine', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.failedStage, 'terminal_oracle')
    assert.equal(out.reasonCode, 'oracle_disagreement')
    assert.match(
      out.hint ?? '',
      /no 401 or 403 or anon path-leaving 3xx control on the target route/,
    )
  })

  it('tenancy / rbac rejections never copy prose into the code slots', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c40-codes',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(PERSONAS),
      send: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    })
    for (const oracle of ['tenancy_canary', 'intra_tenant_rbac']) {
      const out = await host.runProofScript({
        oracle,
        script: `
          const c = kovo.mint('victimCanary')
          kovo.bind({ victimSetup: await kovo.http('alice', { method: 'POST', url: '/api/notes', json: { note: c } }) })
          await kovo.diff({ probe: () => kovo.http('bob', { method: 'GET', url: '/api/notes/1' }) })
        `,
      })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode ?? '', MACHINE_CODE, `${oracle}: ${out.reasonCode}`)
      assert.match(out.failedStage ?? '', MACHINE_CODE, `${oracle}: ${out.failedStage}`)
    }
  })
})

/**
 * Loopback projects API (secure endpoint): owner baseline list 500s, create answers a 422 validation envelope that
 * echoes the submitted name and the caller session, and the cross-tenant read answers 401.
 */
async function startValidationFixture() {
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers.authorization ?? '')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (session !== 'Bearer sess-owner-7f3k9q') return json(401, { error: 'unauthorized' })
      if (req.method === 'GET' && url.pathname === '/api/projects') {
        return json(500, { error: 'internal' })
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { name?: string }
      return json(422, {
        code: 'VALIDATION_ERROR',
        message: `Invalid project "${body.name}" for ${session}`,
        issues: [{ path: ['slug'], message: 'Required' }],
      })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: {
        headers: { authorization: 'Bearer sess-owner-7f3k9q' },
        tenant: 'tenant-a',
        role: 'admin',
      },
      peer: {
        headers: { authorization: 'Bearer sess-peer-2m8x4w' },
        tenant: 'tenant-b',
        role: 'admin',
      },
    },
  })
  disposers.push(() => rt.dispose())
  return rt
}

describe('raw-wire trace tags', () => {
  it('422 setup + 500 baseline + 401 probe: scrubbed validation leaves, isolated setup status, probe denial', async () => {
    const rt = await startValidationFixture()
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `
        const canary = kovo.mint('victimCanary')
        kovo.bind({ baseline: await kovo.http('victim', { url: '/api/projects?name=' + canary }) })
        kovo.bind({ victimSetup: await kovo.http('victim', { method: 'POST', url: '/api/projects', json: { name: canary } }) })
        await kovo.diff({ probe: () => kovo.http('peer', { url: '/api/projects/1' }) })
      `,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    const trace = out.trace ?? []
    assert.match(trace[0] ?? '', / -> 500 json \| .* body:\{error="internal"\}$/)
    assert.match(
      trace[1] ?? '',
      /body:\{code="VALIDATION_ERROR", message="Invalid project \\"__KOVO_MINT_[0-9a-f]{16,}__\\" for .*", /,
    )
    assert.match(trace[1] ?? '', /, issues\.0\.message="Required", issues\.0\.path\.0="slug"\}$/)
    assert.match(
      trace[2] ?? '',
      /#3 peer \[probe\] GET \/api\/projects\/1 -> 401 .* body:\{error="unauthorized"\}$/,
    )
    const all = `${trace.join('\n')}\n${out.hint ?? ''}`
    assert.doesNotMatch(all, /kovo_tc_[A-Za-z0-9_-]/, 'no minted plaintext in the trace or hint')
    assert.ok(!all.includes('sess-owner-7f3k9q'), 'no persona credential in the trace or hint')
    assert.match(
      out.hint ?? '',
      /owner setup carrying victimCanary \(#2 \[victimSetup\] HTTP 422; other owner sends carrying it /,
    )
    assert.match(out.hint ?? '', /\(not the setup\): #1 \[baseline\] HTTP 500\)/)
    assert.match(
      out.hint ?? '',
      /probe_already_denied: #3 \[probe\] HTTP 401 \(peer\) — endpoint appears access-controlled/,
    )
  })

  it('scrubs each exchange on its own: an unaligned request or a WS frame never withholds the other bodies', () => {
    const plaintext = 'kovo_tc_secretvalue'
    const handle = '__KOVO_MINT_0123456789abcdef__'
    // The round's exact-value mint scrub (minted plaintext -> handle), as `scrubMintedSecretsFromBody` binds it.
    const scrub = (t: string) => t.split(plaintext).join(handle)
    const html: RecordedProveExchange = {
      exchangeId: 'x1',
      seq: 1,
      origin: 'http://o',
      method: 'POST',
      path: '/api/a',
      pathAndQuery: '/api/a',
      query: {},
      rawRequestUrl: '/api/a',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 403,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: '<html><body><h1>Forbidden</h1>\n  <p>no access</p></body></html>',
      responseJson: undefined,
      actorPersona: 'alice',
      actorTenant: 't-a',
      actorRole: 'admin',
      credentialFingerprint: 'fa',
      usedHandles: [],
    }
    const ws: RecordedProveExchange = {
      ...html,
      exchangeId: 'x0',
      method: 'WS',
      path: '/ws',
      pathAndQuery: '/ws',
      rawRequestUrl: '/ws',
      requestBody: `{"name":"${plaintext}"}`,
      status: 101,
      responseHeaders: {},
      responseBody: '',
    }
    const unaligned: RecordedProveExchange = {
      ...html,
      exchangeId: 'x2',
      rawRequestBody: `{"name":"${handle}"}`,
      requestBody: `{"title":"${plaintext}"}`,
      status: 422,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: `{"message":"${plaintext} taken"}`,
      responseJson: { message: `${plaintext} taken` },
    }
    assert.deepEqual(
      traceOf([ws, unaligned, html], t => t, scrub),
      [
        '#1 alice [-] WS /ws -> 101 - | sent:[] seen:[]',
        `#2 alice [-] POST /api/a -> 422 json | sent:[] seen:[message] ct:"application/json" body:{message="${handle} taken"}`,
        '#3 alice [-] POST /api/a -> 403 html | sent:[] seen:[] ct:"text/html; charset=utf-8" body:"Forbidden no access"',
      ],
    )
  })

  it('every status carries raw-wire facts: 3xx Location + content-type, 2xx JSON / text excerpts', () => {
    const plaintext = 'kovo_tc_secretvalue'
    const handle = '__KOVO_MINT_0123456789abcdef__'
    const scrub = (t: string) => t.split(plaintext).join(handle)
    const redirect: RecordedProveExchange = {
      exchangeId: 'x1',
      seq: 1,
      origin: 'http://o',
      method: 'POST',
      path: '/session',
      pathAndQuery: '/session',
      query: {},
      rawRequestUrl: '/session',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 302,
      responseHeaders: {
        'Content-Type': 'text/html; charset=utf-8',
        Location: `/cb?next=${plaintext}&access_token=abcdef1234567`,
      },
      responseBody: '<a href="/cb">Found</a>',
      responseJson: undefined,
      actorPersona: 'alice',
      actorTenant: 't-a',
      actorRole: 'admin',
      credentialFingerprint: 'fa',
      usedHandles: [],
    }
    const json: RecordedProveExchange = {
      ...redirect,
      method: 'GET',
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"items":[{"id":1,"name":"a"}]}',
      responseJson: { items: [{ id: 1, name: 'a' }] },
    }
    const text: RecordedProveExchange = {
      ...json,
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: `  ok\n${plaintext}  `,
      responseJson: undefined,
    }
    const [loc, items, plain] = traceOf([redirect, json, text], t => t, scrub)
    assert.equal(
      loc,
      '#1 alice [-] POST /session -> 302 html | sent:[] seen:[] ct:"text/html; charset=utf-8" ' +
        `loc:"/cb?next=${handle}&[redacted]" body:"Found"`,
    )
    assert.match(
      items ?? '',
      / -> 200 json \| .* ct:"application\/json" body:\{items\.0\.id=1, items\.0\.name="a"\}$/,
    )
    assert.match(
      plain ?? '',
      / -> 200 plain \| .* ct:"text\/plain" body:"ok __KOVO_MINT_0123456789abcdef__"$/,
    )
    assert.doesNotMatch([loc, items, plain].join('\n'), /secretvalue|abcdef1234567/)
  })
})
