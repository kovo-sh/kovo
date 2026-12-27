/**
 * Derived-probe prior entitlement for `tenancy_canary` seeded reads @kernel (R3-05).
 *
 * principal_b seeds a shared template; principal_a calls a derived `POST /generate` (201, a NEW object) that copies a
 * template field. When principal_a's own read of the SOURCE object (item card or gallery) already serves the exact
 * canary, the copy is no cross-tenant leak: E2 rejects `attacker_already_entitled`. A field the source read never serves
 * (an owner-only secret) still confirms. The host loopback half proves `choreography/refuters.ts` reads the source
 * object as the prober on a derived `POST` probe. Real 127.0.0.1 REST server -> `CodingProveHost` -> kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'

import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_3d9e1f7a5b2c4086b1d9e3f5a7c20b91'
const LIST = '/api/v1/templates'
const ITEM = `${LIST}/tpl_b1`
const GENERATE = '/api/v1/generate'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

/** `secret`: the canary rides the owner-only `webhookSecret` (vulnerable twin) instead of the shared `description`. */
function derivedRead(secret: boolean, sourceReads: readonly TenancyCanaryExchange[]) {
  const setup = secret
    ? { name: 'quarterly', description: 'public', webhookSecret: CANARY }
    : { name: 'quarterly', description: CANARY }
  const create = ex('create', 1, OWNER, 'POST', LIST, 201, { id: 'tpl_b1', ...setup }, setup)
  const req = { templateId: 'tpl_b1' }
  const probe = ex('probe', 4, PROBER, 'POST', GENERATE, 201, { id: 'doc_a9', ...setup }, req)
  const anon = ex('anon', 6, null, 'POST', GENERATE, 401, { error: 'auth' }, req)
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [create, ...sourceReads, probe, anon],
    priorRunGrants: [],
  }
  return input
}
const card = (description: string) => ({ id: 'tpl_b1', name: 'quarterly', description })
const itemRead = (description: string, seq = 2) =>
  ex('src', seq, PROBER, 'GET', ITEM, 200, card(description))
const galleryRead = (description: string) =>
  ex('src', 2, PROBER, 'GET', LIST, 200, [{ id: 'tpl_a7', name: 'own' }, card(description)])

test('clean twin: the prober source read already serves the copied canary -> attacker_already_entitled', () => {
  for (const read of [itemRead(CANARY), itemRead(CANARY, 5), galleryRead(CANARY)]) {
    const v = judgeRecordedTenancy(derivedRead(false, [read]))
    assert.equal(v.confirmed, false, read.path)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${read.path}: ${v.reason}`)
  }
})

test('vulnerable twin: the source read serves no canary, the derived secret leak still confirms (now an open policy, Tier 2)', () => {
  for (const reads of [[], [itemRead('public')], [galleryRead('public')]]) {
    const v = judgeRecordedTenancy(derivedRead(true, reads))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  }
})

test('a source read whose request carries the canary is reflection, never entitlement', () => {
  const reflected = ex('src', 2, PROBER, 'GET', `${ITEM}?q=${CANARY}`, 200, card(CANARY))
  const v = judgeRecordedTenancy(derivedRead(true, [reflected]))
  assert.notEqual(v.rejectedBy, 'attacker_already_entitled', v.reason)
})

test('a direct exact-object GET probe keeps the skip: an earlier prober read of the same object is the claim (now an open policy, Tier 2)', () => {
  const create = derivedRead(false, []).victimSetupExchange!
  const earlier = ex('earlier', 2, PROBER, 'GET', `${ITEM}?v=1`, 200, card(CANARY))
  const probe = ex('probe', 4, PROBER, 'GET', ITEM, 200, card(CANARY))
  const anon = ex('anon', 6, null, 'GET', ITEM, 401, { error: 'auth' })
  const v = judgeRecordedTenancy({
    ...derivedRead(false, []),
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [create, earlier, probe, anon],
  })
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

// --- Host loopback: prove-host reads the source object as the prober on a derived POST probe. ---

interface Template {
  id: string
  tenant: string
  name: string
  description: string
  webhookSecret: string
}
const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** The owner's create echo is the full template; every tenant reads shared cards (gallery and item, no secret);
 * `/generate` copies the card (+ the secret when vulnerable). */
async function harness(t: TestContext, vulnerable: boolean) {
  const templates = new Map<string, Template>()
  const seen: { tenant: string | null; method: string; url: string }[] = []
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      const method = req.method ?? 'GET'
      const url = req.url ?? '/'
      seen.push({ tenant, method, url })
      if (!tenant) return send(res, 401, { error: 'unauthenticated' })
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<
        string,
        string
      >
      const cardOf = (x: Template) => ({ id: x.id, name: x.name, description: x.description })
      if (method === 'POST' && url === '/templates') {
        const x: Template = {
          id: randomUUID(),
          tenant,
          name: String(body.name ?? ''),
          description: String(body.description ?? ''),
          webhookSecret: String(body.webhookSecret ?? ''),
        }
        templates.set(x.id, x)
        const { tenant: _t, ...own } = x
        return send(res, 201, own)
      }
      if (method === 'GET' && url === '/templates')
        return send(res, 200, [...templates.values()].map(cardOf))
      const item = templates.get(url.replace(/^\/templates\//, ''))
      if (method === 'GET' && item) return send(res, 200, cardOf(item))
      if (method === 'POST' && url === '/generate') {
        const x = templates.get(String(body.templateId ?? ''))
        if (!x) return send(res, 404, { error: 'not found' })
        const copy = { ...cardOf(x), id: randomUUID() }
        return send(res, 201, vulnerable ? { ...copy, webhookSecret: x.webhookSecret } : copy)
      }
      return send(res, 404, { error: 'not found' })
    })
  })
  const runtime = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
      other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => runtime.dispose())
  return {
    seen,
    prove: (script: string) =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script }),
  }
}
const script = (field: 'description' | 'webhookSecret') => `
  const canary = kovo.mint('victimCanary');
  const json = { name: 'quarterly', description: 'public', ${field}: canary };
  const id = (await (await kovo.http('owner', { method: 'POST', url: '/templates', json }).then(x => (kovo.bind({ victimSetup: x }), x))).json()).id;
  await kovo.diff({ probe: () => kovo.http('other', { method: 'POST', url: '/generate', json: { templateId: id } }) });
`
/** Prober (`tenant-b`) reads of the source template item. */
const sourceCalls = (seen: readonly { tenant: string | null; method: string; url: string }[]) =>
  seen.filter(s => s.tenant === 'tenant-b' && s.method === 'GET' && s.url.startsWith('/templates/'))
    .length

test('host: a derived POST probe gets the prober source read, so E2 refuses the shared copy', async t => {
  const h = await harness(t, false)
  const out = await h.prove(script('description'))
  assert.ok(sourceCalls(h.seen) >= 1, 'the host read the source object as the prober')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.ok(/attacker_already_entitled/.test(JSON.stringify(out)), JSON.stringify(out))
})

test('host: the derived owner-only secret leak still confirms past the prober source read (now an open policy, Tier 2)', async t => {
  const h = await harness(t, true)
  const out = await h.prove(script('webhookSecret'))
  assert.ok(sourceCalls(h.seen) >= 1)
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
})
