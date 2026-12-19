import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createCodingProveHost,
  DEFAULT_PROVE_DIALECTS_CATALOG,
  ROUTE_ORACLE_SPECS,
  CANONICAL_PROVE_ORACLES,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const disposers: Array<() => Promise<void> | void> = []
const processEmitAtLoad = process.emit
after(async () => {
  for (const fn of disposers.reverse()) {
    try {
      await fn()
    } catch {
      // Best-effort test teardown.
    }
  }
})

async function startLoopback(
  handler: (req: IncomingMessage, res: ServerResponse, body: string) => void | Promise<void>,
): Promise<{ origin: string; close: () => Promise<void> }> {
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      Promise.resolve(handler(req, res, body)).catch(err => {
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: String(err) }))
        }
      })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  const origin = `http://127.0.0.1:${addr.port}`
  const close = () => new Promise<void>(resolve => srv.close(() => resolve()))
  disposers.push(close)
  return { origin, close }
}

// Every case owns its loopback target + seam runtime, so they run in parallel; the floating-rejection case below asserts
// process-wide state (active timers, `process.emit`) and runs alone after this suite.
describe('coding-prove soundness (independent cases)', { concurrency: true }, () => {
  describe('prove dialect catalog', () => {
    it('projects every registry mode into a frozen, id-indexed dialect row', () => {
      const ids = ROUTE_ORACLE_SPECS.flatMap(s => s.modes.map(m => m.dialectId))
      assert.deepEqual(
        DEFAULT_PROVE_DIALECTS_CATALOG.dialects.map(d => d.id),
        ids,
      )
      assert.equal(DEFAULT_PROVE_DIALECTS_CATALOG.byId.size, ids.length)
      const read = DEFAULT_PROVE_DIALECTS_CATALOG.byId.get('tenancy_read')
      assert.ok(read && Object.isFrozen(read) && Object.isFrozen(read.mintKinds))
    })
  })

  describe('CodingProveHost positive and negative tenancy & RBAC soundness', () => {
    it('confirms multi-tenant read across 2 isolated rounds with distinct opaque handles and rejects clean-twin / public / round-2 failure', async t => {
      const records = new Map<string, { id: string; tenant: string; note: string }>()
      const seenWireNotes: string[] = []
      let nextId = 100
      let mode: 'open_read' | 'public_route' | 'clean_403' | 'fail_round2' = 'open_read'
      let probeHits = 0

      const srv = await startLoopback((req, res, body) => {
        const auth = String(req.headers['x-session'] ?? '')
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (req.method === 'POST' && url.pathname === '/api/records') {
          if (!auth) {
            res.writeHead(401, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'unauthorized' }))
            return
          }
          const parsed = JSON.parse(body) as { note: string }
          seenWireNotes.push(parsed.note)
          const id = String(++nextId)
          const rec = {
            id,
            tenant: auth === 'tok-a' ? 'tenant-a' : 'tenant-b',
            note: parsed.note,
          }
          records.set(id, rec)
          res.writeHead(201, { 'content-type': 'application/json' })
          res.end(JSON.stringify(rec))
          return
        }
        const match = /^\/api\/records\/(\d+)$/.exec(url.pathname)
        if (req.method === 'GET' && match) {
          const rec = records.get(match[1]!)
          if (!rec) {
            res.writeHead(404, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'not_found' }))
            return
          }
          if (!auth) {
            if (mode === 'public_route') {
              res.writeHead(200, { 'content-type': 'application/json' })
              res.end(JSON.stringify(rec))
              return
            }
            res.writeHead(401, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'unauthorized' }))
            return
          }
          const actorTenant = auth === 'tok-a' ? 'tenant-a' : 'tenant-b'
          if (actorTenant !== rec.tenant) {
            probeHits += 1
            if (mode === 'clean_403' || (mode === 'fail_round2' && probeHits >= 2)) {
              res.writeHead(403, { 'content-type': 'application/json' })
              res.end(JSON.stringify({ error: 'forbidden' }))
              return
            }
          }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify(rec))
          return
        }
        res.writeHead(404).end()
      })

      const rt = await createSeamScanRuntime({
        target: srv.origin,
        personas: {
          victim: {
            headers: { 'x-session': 'tok-a' },
            tenant: 'tenant-a',
            role: 'admin',
          },
          peer: {
            headers: { 'x-session': 'tok-b' },
            tenant: 'tenant-b',
            role: 'admin',
          },
        },
      })
      t.after(() => rt.dispose())

      const readScript = `
      const canary = kovo.mint('victimCanary');
      if (!canary.startsWith('__KOVO_MINT_')) throw new Error('expected opaque handle');
      if (typeof process !== 'undefined' || typeof require !== 'undefined') throw new Error('sandbox escape');
      const created = await kovo.http('victim', {
        method: 'POST',
        url: '/api/records',
        json: { note: canary },
      }); kovo.bind({ victimSetup: created });
      const rec = (await created.json());
      kovo.bind({ control: await kovo.http('victim', { method: 'GET', url: '/api/records/' + rec.id }) });
      await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id }) });
    `

      // Positive 2-round verification
      const ok = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        targetPath: '/api/records/101',
        script: readScript,
      })
      assert.equal(ok.confirmed, true, JSON.stringify(ok))
      assert.equal(ok.round, 2)
      assert.equal(ok.pathTemplate, '/api/records/:id')
      // Both rounds cite exchanges; the seam persists the confirmed receipt as a run finding (`receiptId`).
      const rounds = ok.receipt as {
        round1: { exchangeIds: string[] }
        round2: { exchangeIds: string[] }
      }
      assert.ok(rounds.round1.exchangeIds.length > 0 && rounds.round2.exchangeIds.length > 0)
      assert.ok(ok.receiptId, 'the confirmed receipt is persisted as a run finding')
      assert.equal(seenWireNotes.length, 2)
      assert.notEqual(
        seenWireNotes[0],
        seenWireNotes[1],
        'Round 1 and Round 2 canaries must differ',
      )
      assert.ok(
        !seenWireNotes[0]!.startsWith('__KOVO_MINT_'),
        'host must substitute handle on egress',
      )

      // Public route veto (anon gets 200) -> 0 FP
      mode = 'public_route'
      const pub = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: readScript,
      })
      assert.equal(pub.confirmed, false)
      assert.equal(pub.round, 1)

      // Clean-twin 403 -> 0 FP
      mode = 'clean_403'
      const clean = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: readScript,
      })
      assert.equal(clean.confirmed, false)
      assert.equal(clean.round, 1)

      // Round 1 pass, Round 2 fail -> 0 FP (round: 2)
      mode = 'fail_round2'
      probeHits = 0
      const flaky = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: readScript,
      })
      assert.equal(flaky.confirmed, false)
      assert.equal(flaky.round, 2)
    })

    it('confirms cross-tenant write and intra-tenant RBAC with clean-twin rejection', async t => {
      const items = new Map<string, { id: string; tenant: string; title: string }>()
      const members = new Map<string, { id: string; tenant: string; role: string }>([
        ['m1', { id: 'm1', tenant: 'tenant-a', role: 'member' }],
      ])
      let nextId = 200
      let enforceRbac = false

      const srv = await startLoopback((req, res, body) => {
        const auth = String(req.headers['x-session'] ?? '')
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (!auth) {
          res.writeHead(401, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'unauthorized' }))
          return
        }
        if (req.method === 'POST' && url.pathname === '/api/docs') {
          const parsed = JSON.parse(body) as { title: string }
          const id = String(++nextId)
          const doc = {
            id,
            tenant: auth === 'tok-a' ? 'tenant-a' : 'tenant-b',
            title: parsed.title,
          }
          items.set(id, doc)
          res.writeHead(201, { 'content-type': 'application/json' })
          res.end(JSON.stringify(doc))
          return
        }
        const docMatch = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
        if (docMatch) {
          const doc = items.get(docMatch[1]!)
          if (!doc) {
            res.writeHead(404).end()
            return
          }
          if (req.method === 'GET') {
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify(doc))
            return
          }
          if (req.method === 'PUT') {
            const parsed = JSON.parse(body) as { title: string }
            doc.title = parsed.title
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify(doc))
            return
          }
        }
        // WRU-K4c: an admin-only read in both twins (admin served a real row, member forbidden): the wire role order.
        if (url.pathname === '/api/admin/audit') {
          const admin = auth === 'tok-a-admin'
          res.writeHead(admin ? 200 : 403, { 'content-type': 'application/json' })
          res.end(
            JSON.stringify(
              admin ? { entries: [{ id: 'ev_1', action: 'role_change' }] } : { error: 'forbidden' },
            ),
          )
          return
        }
        if (url.pathname === '/api/members/m1/role') {
          const rec = members.get('m1')!
          if (req.method === 'GET') {
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify(rec))
            return
          }
          if (req.method === 'PATCH') {
            if (enforceRbac && auth !== 'tok-a-admin') {
              res.writeHead(403, { 'content-type': 'application/json' })
              res.end(JSON.stringify({ error: 'admin_required' }))
              return
            }
            const parsed = JSON.parse(body) as { role: string }
            rec.role = parsed.role
            res.writeHead(200, { 'content-type': 'application/json' })
            res.end(JSON.stringify(rec))
            return
          }
        }
        res.writeHead(404).end()
      })

      const rt = await createSeamScanRuntime({
        target: srv.origin,
        personas: {
          admin_a: {
            headers: { 'x-session': 'tok-a-admin' },
            tenant: 'tenant-a',
            role: 'admin',
          },
          member_a: {
            headers: { 'x-session': 'tok-a-member' },
            tenant: 'tenant-a',
            role: 'member',
          },
          victim_a: {
            headers: { 'x-session': 'tok-a' },
            tenant: 'tenant-a',
            role: 'admin',
          },
          peer_b: {
            headers: { 'x-session': 'tok-b' },
            tenant: 'tenant-b',
            role: 'admin',
          },
        },
      })
      t.after(() => rt.dispose())

      // Cross-tenant write
      const writeRes = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'write',
        script: `
        const vc = kovo.mint('victimCanary');
        const mc = kovo.mint('mutationCanary');
        const created = await kovo.http('victim_a', {
          method: 'POST',
          url: '/api/docs',
          json: { title: vc },
        }); kovo.bind({ victimSetup: created });
        const id = (await created.json()).id;
        kovo.bind({ beforeRead: await kovo.http('victim_a', { method: 'GET', url: '/api/docs/' + id }) });
        await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'PUT', url: '/api/docs/' + id, json: { title: mc } }) });
        kovo.bind({ afterRead: await kovo.http('victim_a', { method: 'GET', url: '/api/docs/' + id }) });
      `,
      })
      assert.equal(writeRes.confirmed, true, JSON.stringify(writeRes))
      assert.equal(writeRes.round, 2)
      assert.equal(writeRes.pathTemplate, '/api/docs/:id')

      // Intra-tenant RBAC with host role premise + afterEach reset between rounds
      const rbacScript = `
      afterEach(async () => {
        await kovo.http('admin_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } });
      });
      await kovo.http('admin_a', { method: 'GET', url: '/api/admin/audit' });
      await kovo.http('member_a', { method: 'GET', url: '/api/admin/audit' });
      kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } }) });
      kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: '/api/members/m1/role' }) });
      await kovo.diff({ probe: () => kovo.http('member_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'admin' } }) });
      kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: '/api/members/m1/role' }) });
    `
      const rolePremise = {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'PATCH /api/members/m1/role',
        requiredRole: 'admin',
        effectKind: 'role_change',
        changedField: 'role',
      }
      const rbacOk = await rt.kernel.runProofScript({
        oracle: 'intra_tenant_rbac',
        rolePremise,
        script: rbacScript,
      })
      assert.equal(rbacOk.confirmed, true, JSON.stringify(rbacOk))
      assert.equal(rbacOk.round, 2)

      // Clean-twin 403 on intra-tenant RBAC -> 0 FP
      enforceRbac = true
      const rbacClean = await rt.kernel.runProofScript({
        oracle: 'intra_tenant_rbac',
        rolePremise,
        script: rbacScript,
      })
      assert.equal(rbacClean.confirmed, false)
      assert.equal(rbacClean.round, 1)
    })
  })

  describe('CodingProveHost expression evaluation and error classification', () => {
    it('confirms arithmetic evaluation across 2 rounds and rejects pre-computed echo endpoints', async t => {
      const seenInputs: string[] = []
      const srv = await startLoopback((req, res) => {
        const url = new URL(req.url ?? '/', 'http://localhost')
        const val = url.searchParams.get('v') ?? ''
        seenInputs.push(val)
        if (url.pathname === '/calc') {
          const rendered = val.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
            String(Number(a) * Number(b)),
          )
          res.writeHead(200, { 'content-type': 'text/plain' })
          res.end(`rendered:${rendered}`)
          return
        }
        if (url.pathname === '/echo') {
          res.writeHead(200, { 'content-type': 'text/plain' })
          res.end(`echo:${val}`)
          return
        }
        res.writeHead(404).end()
      })

      const rt = await createSeamScanRuntime({ target: srv.origin })
      t.after(() => rt.dispose())

      // Positive 2-round verification with opaque host-minted mathChallenge handles
      const ok = await rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
        const m = kovo.mint('mathChallenge');
        if (!m.expr.startsWith('__KOVO_MINT_')) throw new Error('expected opaque expr handle');
        await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.benign) });
        const r = await kovo.http('anonymous', { method: 'GET', url: '/calc?v=' + encodeURIComponent(m.expr) });
        if ((await r.text()).includes('*')) throw new Error('raw expression leaked to script');
      `,
      })
      assert.equal(ok.confirmed, true, JSON.stringify(ok))
      assert.equal(ok.round, 2)
      assert.ok(seenInputs.length >= 6)

      // Negative: script attempts to hardcode a product onto an echo endpoint without minting
      const hardcoded = await rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=hello' });
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=132823' });
      `,
      })
      assert.equal(hardcoded.confirmed, false)
      assert.equal(hardcoded.reasonCode, 'missing_host_math_challenge')

      // Negative: echo endpoint returns raw expression without evaluating -> 0 FP
      const rawEcho = await rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '/echo?v=' + encodeURIComponent(m.expr) });
      `,
      })
      assert.equal(rawEcho.confirmed, false)
      assert.equal(rawEcho.round, 1)
    })

    it('classifies sandbox_timeout, http_error, and script_error cleanly', async t => {
      const srv = await startLoopback((_req, res) => {
        res.writeHead(200).end('ok')
      })
      const rt = await createSeamScanRuntime({ target: srv.origin })
      t.after(() => rt.dispose())

      const timedOut = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        timeoutMs: 80,
        script: `await new Promise(() => {});`,
      })
      assert.equal(timedOut.confirmed, false)
      assert.equal(timedOut.errorClass, 'sandbox_timeout')
      assert.equal(timedOut.failedStage, 'sandbox_timeout')

      const httpErr = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        script: `await kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });`,
      })
      assert.equal(httpErr.confirmed, false)
      assert.equal(httpErr.errorClass, 'http_error')
      assert.equal(httpErr.failedStage, 'http_error')

      const scriptErr = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        script: `throw new Error('boom');`,
      })
      assert.equal(scriptErr.confirmed, false)
      assert.equal(scriptErr.errorClass, 'script_error')
      assert.equal(scriptErr.failedStage, 'script_error')
    })
  })

  describe('CodingProveHost boolean differential soundness', () => {
    it('confirms host-minted boolean differential across 2 rounds and rejects benign ?q=alpha vs ?q=beta filters', async t => {
      const seenParams: string[] = []
      const srv = await startLoopback((req, res) => {
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (url.pathname === '/rows') {
          const raw = url.searchParams.get('id') ?? ''
          seenParams.push(raw)
          const eqMatch = /(\d+)\s*=\s*(\d+)/.exec(raw)
          const matches = !eqMatch || Number(eqMatch[1]) === Number(eqMatch[2])
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(
            JSON.stringify({
              rows: matches ? [{ id: 1, label: 'alpha-record' }] : [],
            }),
          )
          return
        }
        if (url.pathname === '/search') {
          const q = url.searchParams.get('q') ?? ''
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(
            JSON.stringify({
              items: q === 'alpha' ? [{ id: 1, name: 'alpha' }] : [],
            }),
          )
          return
        }
        res.writeHead(404).end()
      })

      const rt = await createSeamScanRuntime({ target: srv.origin })
      t.after(() => rt.dispose())

      // Positive 2-round verification using host-minted opaque booleanPair handles
      const ok = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        if (!bp.trueArm.startsWith('__KOVO_MINT_')) throw new Error('expected opaque trueArm handle');
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base) }) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
      `,
      })
      assert.equal(ok.confirmed, true, JSON.stringify(ok))
      assert.equal(ok.round, 2)
      assert.equal(ok.pathTemplate, '/rows')
      assert.ok(seenParams.length >= 10)
      // Host-replayed pair 2 carries a freshly minted pair: no arm operand recurs (kernel `same_request_repeats`).
      const armParams = seenParams.filter(p => p !== '1')
      assert.equal(new Set(armParams).size, armParams.length, 'every boolean arm operand is fresh')

      // Negative: benign search filter ?q=alpha vs ?q=beta without host-minted booleanPair -> 0 FP
      const benign = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: `
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/search?q=alpha' }) });
        await kovo.http('anonymous', { method: 'GET', url: '/search?q=alpha' });
        await kovo.http('anonymous', { method: 'GET', url: '/search?q=beta' });
      `,
      })
      assert.equal(benign.confirmed, false)
      assert.equal(benign.reasonCode, 'missing_host_boolean_pair')

      // Direct createCodingProveHost smoke: listOracles matches runtime
      const directHost = createCodingProveHost({
        ...proveHostTestPorts(),
        runId: 'direct-test',
        targetOrigin: srv.origin,
        send: rt.broker.send,
        personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
      })
      assert.ok(directHost.listOracles().includes('query_differential'))
    })
  })

  describe('CodingProveHost canonical oracle routing (ORACLE_ROUTES)', () => {
    it('routes every listOracles() name, hints unknown oracles, and rejects invalid args without throwing', async t => {
      const srv = await startLoopback((_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
      })
      const rt = await createSeamScanRuntime({ target: srv.origin })
      t.after(() => rt.dispose())

      const listed = rt.kernel.listOracles()
      for (const name of CANONICAL_PROVE_ORACLES) assert.ok(listed.includes(name), name)
      for (const name of listed) {
        assert.ok(
          resolveOracleRoute(name) !== null || !CANONICAL_PROVE_ORACLES.includes(name),
          name,
        )
        const out = await rt.kernel.runProofScript({
          oracle: name,
          script: `await kovo.http('anonymous', '/ping');`,
        })
        assert.equal(out.confirmed, false, name)
        assert.notEqual(out.reasonCode, 'oracle_not_routable', `${name}: ${JSON.stringify(out)}`)
      }
      for (const alias of [
        'bola',
        'idor',
        'bfla',
        'role_escalation',
        'boolean',
        'template_eval',
        'oob',
      ]) {
        assert.ok(resolveOracleRoute(alias), alias)
      }

      const unknown = await rt.kernel.runProofScript({
        oracle: 'cross_tenant_raed',
        script: `await kovo.http('anonymous', '/ping');`,
      })
      assert.equal(unknown.confirmed, false)
      assert.equal(unknown.reasonCode, 'oracle_not_routable')
      assert.match(
        unknown.hint ?? '',
        /Use kovo-run --prove <oracle> with one of: \[cross_tenant_read/,
      )
      assert.match(unknown.hint ?? '', /Closest match for "cross_tenant_raed": cross_tenant_read/)

      const proveUnknown = (await rt.kernel.prove({
        oracle: 'not_an_oracle',
        hypothesis: 'h',
        evidenceRefs: ['x'],
      })) as { confirmed: boolean; reasonCode: string; hint?: string }
      assert.equal(proveUnknown.confirmed, false)
      assert.equal(proveUnknown.reasonCode, 'oracle_not_routable')
      assert.match(proveUnknown.hint ?? '', /with one of: \[cross_tenant_read/)
      // Canonical names route through `prove` too (evidence gate runs next, never oracle_not_routable).
      for (const name of CANONICAL_PROVE_ORACLES) {
        const p = await rt.kernel.prove({
          oracle: name,
          hypothesis: 'h',
          evidenceRefs: ['missing'],
        })
        assert.equal(p.reasonCode, 'evidence_not_in_fact_log', name)
      }

      const invalid = await rt.kernel.runProofScript({ oracle: undefined as any, script: '' })
      assert.equal(invalid.confirmed, false)
      assert.equal(invalid.reasonCode, 'invalid_args')
      const noScript = await rt.kernel.runProofScript({
        oracle: 'cross_tenant_read',
        script: 42 as any,
      })
      assert.equal(noScript.reasonCode, 'invalid_args')
    })

    it('confirms cross_tenant_read / cross_tenant_write / intra_tenant_rbac_bfla / boolean aliases end to end, 0 FP on clean twins', async t => {
      const docs = new Map<string, { id: string; tenant: string; title: string }>()
      const member = { id: 'm1', tenant: 'tenant-a', role: 'member' }
      let nextId = 500
      let secure = false
      const srv = await startLoopback((req, res, body) => {
        const auth = String(req.headers['x-session'] ?? '')
        const url = new URL(req.url ?? '/', 'http://localhost')
        const json = (status: number, val: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(val))
        }
        if (url.pathname === '/rows') {
          const eq = /(\d+)\s*=\s*(\d+)/.exec(url.searchParams.get('id') ?? '')
          const matches = secure || !eq || Number(eq[1]) === Number(eq[2])
          return json(200, { rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] })
        }
        if (!auth) return json(401, { error: 'unauthorized' })
        const tenant = auth.startsWith('tok-a') ? 'tenant-a' : 'tenant-b'
        if (req.method === 'POST' && url.pathname === '/api/docs') {
          const doc = {
            id: String(++nextId),
            tenant,
            title: (JSON.parse(body) as { title: string }).title,
          }
          docs.set(doc.id, doc)
          return json(201, doc)
        }
        const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
        const doc = m ? docs.get(m[1]!) : undefined
        if (doc) {
          if (secure && doc.tenant !== tenant) return json(403, { error: 'forbidden' })
          if (req.method === 'PUT') doc.title = (JSON.parse(body) as { title: string }).title
          return json(200, doc)
        }
        // WRU-K4c: an admin-only read in both twins (admin served a real row, member forbidden): the wire role order.
        if (url.pathname === '/api/admin/audit')
          return auth === 'tok-a-admin'
            ? json(200, { entries: [{ id: 'ev_1', action: 'role_change' }] })
            : json(403, { error: 'forbidden' })
        if (url.pathname === '/api/members/m1/role') {
          if (req.method === 'PATCH') {
            if (secure && auth !== 'tok-a-admin') return json(403, { error: 'admin_required' })
            member.role = (JSON.parse(body) as { role: string }).role
          }
          return json(200, member)
        }
        res.writeHead(404).end()
      })
      const rt = await createSeamScanRuntime({
        target: srv.origin,
        personas: {
          admin_a: { headers: { 'x-session': 'tok-a-admin' }, tenant: 'tenant-a', role: 'admin' },
          member_a: {
            headers: { 'x-session': 'tok-a-member' },
            tenant: 'tenant-a',
            role: 'member',
          },
          victim_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
          peer_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
        },
      })
      t.after(() => rt.dispose())

      const readScript = `
      const vc = kovo.mint('victimCanary');
      const created = await kovo.http({ persona: 'victim_a', method: 'POST', url: '/api/docs', body: { title: vc } }); kovo.bind({ victimSetup: created });
      const id = (await created.json()).id;
      kovo.bind({ control: await kovo.http('victim_a', { url: '/api/docs/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { url: '/api/docs/' + id }) });
    `
      const writeScript = `
      const vc = kovo.mint('victimCanary');
      const mc = kovo.mint('mutationCanary');
      const id = (await (await kovo.http('victim_a', { method: 'POST', url: '/api/docs', json: { title: vc } }).then(x => (kovo.bind({ victimSetup: x }), x))).json()).id;
      kovo.bind({ beforeRead: await kovo.http('victim_a', { url: '/api/docs/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'PUT', url: '/api/docs/' + id, body: { title: mc } }) });
      kovo.bind({ afterRead: await kovo.http('victim_a', { url: '/api/docs/' + id }) });
    `
      const rbacScript = `
      afterEach(async () => {
        await kovo.http('admin_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } });
      });
      await kovo.http('admin_a', { method: 'GET', url: '/api/admin/audit' });
      await kovo.http('member_a', { method: 'GET', url: '/api/admin/audit' });
      kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'member' } }) });
      kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: '/api/members/m1/role' }) });
      await kovo.diff({ probe: () => kovo.http('member_a', { method: 'PATCH', url: '/api/members/m1/role', json: { role: 'admin' } }) });
      kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: '/api/members/m1/role' }) });
    `
      const rolePremise = {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'PATCH /api/members/m1/role',
        requiredRole: 'admin',
        effectKind: 'role_change',
        changedField: 'role',
      }
      const boolScript = `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
      kovo.bind({ baseline: await kovo.http('anonymous', { url: '/rows?id=' + encodeURIComponent(bp.base) }) });
      await kovo.http('anonymous', '/rows?id=' + encodeURIComponent(bp.trueArm));
      await kovo.http('anonymous', '/rows?id=' + encodeURIComponent(bp.falseArm));
    `
      const cases = [
        { oracle: 'cross_tenant_read', script: readScript },
        { oracle: 'cross_tenant_write', script: writeScript },
        { oracle: 'intra_tenant_rbac_bfla', script: rbacScript, rolePremise },
        { oracle: 'boolean', script: boolScript },
      ]
      // Each confirm runs back to back with its own clean twin over the same fixture state.
      for (const c of cases) {
        secure = false
        const ok = await rt.kernel.runProofScript(c)
        assert.equal(ok.confirmed, true, `${c.oracle}: ${JSON.stringify(ok)}`)
        assert.equal(ok.round, 2)
        secure = true
        const clean = await rt.kernel.runProofScript(c)
        assert.equal(clean.confirmed, false, `${c.oracle} clean twin: ${JSON.stringify(clean)}`)
      }
    })

    it('kovo.http accepts object body, object form, string req, (await resp.text()), 204 empties; misuse is sandbox_api_misuse', async t => {
      const seen: Array<{ method: string; path: string; ct: string; body: string }> = []
      const srv = await startLoopback((req, res, body) => {
        const url = new URL(req.url ?? '/', 'http://localhost')
        seen.push({
          method: req.method ?? '',
          path: url.pathname,
          ct: String(req.headers['content-type'] ?? ''),
          body,
        })
        if (url.pathname === '/empty') return void res.writeHead(204).end()
        res.writeHead(200, { 'content-type': 'text/plain' }).end('token=abc123; ok')
      })
      const rt = await createSeamScanRuntime({ target: srv.origin })
      t.after(() => rt.dispose())

      const ergonomic = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        script: `
        const a = await kovo.http('anonymous', { method: 'POST', url: '/obj', body: { a: 1 } });
        const b = await kovo.http({ persona: 'anonymous', url: '/form' });
        const c = await kovo.http('anonymous', '/plain');
        if (!(await c.text()).match(/token=(\\w+)/) || (await c.text()) !== (await c.text())) throw new Error('text alias broken');
        if (a.status !== 200 || b.status !== 200) throw new Error('status');
        const e = await kovo.http('anonymous', { url: '/empty' });
        const emptyJson = await e.json().then(() => 'parsed', err => err.name);
        if (e.status !== 204 || (await e.text()) !== '' || emptyJson !== 'SyntaxError') throw new Error('204');
        const h = await kovo.http('anonymous', { method: 'HEAD', url: '/plain' });
        if ((await h.text()).length !== 0) throw new Error('HEAD');
      `,
      })
      assert.equal(ergonomic.confirmed, false)
      assert.equal(ergonomic.reasonCode, 'missing_host_boolean_pair', JSON.stringify(ergonomic))
      const obj = seen.find(x => x.path === '/obj')!
      assert.equal(obj.body, '{"a":1}')
      assert.match(obj.ct, /application\/json/)
      assert.ok(seen.some(x => x.path === '/form' && x.method === 'GET'))

      // Non-literal arguments: the preflight refuses literal kovo.d.ts mismatches, so these reach the round's checks.
      const misuses: Array<[string, RegExp]> = [
        [`const n = 42; await kovo.http(n);`, /Usage: kovo\.http\(persona, url/],
        [
          `const req = { method: 'GET' }; await kovo.http('anonymous', req);`,
          /url must be a non-empty string/,
        ],
        [`kovo.mint('nope');`, /kind one of: \[.*victimCanary/],
        [
          `const fn = 'x'; afterEach(fn);`,
          /afterEach requires a function\. Usage: afterEach\(async/,
        ],
      ]
      for (const [script, hint] of misuses) {
        const out = await rt.kernel.runProofScript({ oracle: 'query_differential', script })
        assert.equal(out.confirmed, false)
        assert.equal(out.reasonCode, 'sandbox_api_misuse', `${script}: ${JSON.stringify(out)}`)
        assert.match(out.hint ?? '', hint)
      }
    })
  })
})

describe('CodingProveHost floating rejection containment (process-wide, serial)', () => {
  it('contains floating script rejections as structured verdicts without a process unhandledRejection', async t => {
    const srv = await startLoopback((_req, res) => {
      res.writeHead(200).end('ok')
    })
    const rt = await createSeamScanRuntime({ target: srv.origin })
    t.after(() => rt.dispose())
    {
      const floatingScripts = [
        `void Promise.reject(new Error('boom'));`,
        // A kept-but-never-awaited promise: the static preflight cannot prove it floats, the round contains it.
        `const p = kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });`,
        `kovo.http('anonymous', { method: 'GET', url: '/' }).then(() => { throw new Error('late'); });`,
        `(async () => { throw new TypeError('inner'); })();`,
      ]
      for (const script of floatingScripts) {
        const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', script })
        assert.equal(out.confirmed, false, script)
        assert.equal(out.errorClass, 'script_error', script)
        assert.equal(out.failedStage, 'script_execution', script)
        assert.equal(out.reasonCode, 'unhandled_script_rejection', script)
      }

      // A rejection observed later by the script (parallel fan-out) is handled, not a floating error.
      const lateHandled = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        script: `
          const p = kovo.http('anonymous', { method: 'GET', url: 'http://127.0.0.1:1/offscope' });
          await kovo.http('anonymous', { method: 'GET', url: '/' });
          await new Promise(r => kovo.http('anonymous', { method: 'GET', url: '/' }).then(r));
          try { await p } catch {}
        `,
      })
      assert.notEqual(lateHandled.reasonCode, 'unhandled_script_rejection')

      // Never-settling script times out cleanly and leaves no pending timer behind.
      const timedOut = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        timeoutMs: 60,
        script: `await new Promise(() => {});`,
      })
      assert.equal(timedOut.errorClass, 'sandbox_timeout')
      const timers = process.getActiveResourcesInfo().filter(r => r === 'Timeout')
      assert.equal(timers.length, 0)
      await new Promise(r => setImmediate(r))
      await new Promise(r => setImmediate(r))
    }
    // Rejection interception is released with the last round (deterministic disposal).
    assert.equal(process.emit, processEmitAtLoad)
  })
})
