/**
 * What the prover is told of a round that proves nothing yet: the missing wire fact, the write that polluted it, the
 * misuse it made and the oracle that can settle the claim. No hint moves a verdict.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { test } from 'node:test'

import { type HeaderBag, headerCI } from '../src/server/core/http/header-read.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { noHitCallbackBaseDiagnostic } from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import {
  liveIntakeHintOf,
  liveIntakeOf,
} from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { withProvenFlip } from './helpers/earlier-grants.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

test('Fetch omits an undefined header and refuses unsupported options before dispatch', async () => {
  const sent: HeaderBag[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'w0h-fetch-diagnostics',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'member', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      sent.push(req.headers)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  const prove = (init: string) =>
    host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.user('member').fetch('/health', ${init})`,
    })

  const valid = await prove("{ headers: { 'X-Extra': undefined, 'X-Present': 'kept' } }")
  assert.equal(sent.length, 1)
  assert.equal(headerCI(sent[0], 'X-Present'), 'kept')
  assert.ok(!Object.keys(sent[0] ?? {}).some(key => key.toLowerCase() === 'x-extra'))
  assert.equal(valid.confirmed, false)

  // Supply malformed options dynamically so the sandbox receives them after TypeScript preflight.
  for (const [init, code, hint] of [
    [
      '{"role":"probe"}',
      'misuse_legacy_role_option',
      'no role option: send the request inside kovo.probe(fn)',
    ],
    ['{"methd":"GET"}', 'misuse_unknown_fetch_option', 'unknown option key(s): methd'],
  ] as const) {
    const result = await prove(`JSON.parse(${JSON.stringify(init)})`)
    assert.equal(result.confirmed, false)
    assert.equal(result.failedStage, 'sandbox_api_misuse')
    assert.equal(result.errorClass, 'script_error')
    assert.equal(result.reasonCode, code)
    assert.ok(result.hint?.includes(hint))
  }
  const record = `Object(kovo.mint('booleanPair', { baseValue: '42' }))`
  for (const headers of [`{ 'X-Extra': ${record} }`, `[['X-Extra', ${record}]]`]) {
    const coerced = await prove(`Object.assign(JSON.parse('{}'), { headers: ${headers} })`)
    assert.equal(coerced.reasonCode, 'misuse_mint_coercion', JSON.stringify(coerced))
    assert.equal(coerced.failedStage, 'sandbox_api_misuse')
    assert.equal(coerced.errorClass, 'script_error')
    assert.match(
      coerced.hint ?? '',
      /"headers\.X-Extra" is a kovo\.mint record, .* string properties/,
    )
  }
  assert.equal(sent.length, 1)
})

test('a multi-write probe is no Fetch misuse: it keeps its own refusal', async () => {
  const { out } = await settleFile(
    `await kovo.probe(async () => {
      await kovo.user('anonymous').fetch('/links', { method: 'POST', json: { url: 'a' } })
      throw new Error('malformed')
    })`,
    false,
  )
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'script_error')
})

const WIRE_ONLY = { kind: 'wire_only' } as const
const FORK = { kind: 'fork', forkId: 'fork-b' } as const
const DOC = '/api/docs/7'
const hop = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  over: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: 'http://app.test',
  method,
  path,
  requestHeaders: {},
  status,
  actorPersona: who,
  actorTenant: 'tenant-a',
  isAnonymous: false,
  stateUniverse: FORK,
  responseBody: JSON.stringify(body),
  responseJson: body,
  ...over,
})
const PROBE = hop('p', 'member_a', 'GET', DOC, 200, { id: 7, title: 'Plan' })
const DENIED = hop('peer', 'admin', 'GET', DOC, 403, {})
const SHARE = hop(
  'g',
  'owner_a',
  'POST',
  `${DOC}/shares`,
  201,
  { id: 's41', to: 'member_a' },
  {
    requestBody: { to: 'member_a' },
  },
)
const capsule = (facts: readonly KisFact[], oracle = 'access_control'): KernelInputSnapshotV1 =>
  ({
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [
      ...facts,
      hop('rank-served', 'admin', 'GET', '/api/admin/keys', 200, { keys: 3 }),
      hop('rank-refused', 'member_a', 'GET', '/api/admin/keys', 403, {}),
    ],
    personas: [],
    claims: {
      probe: 'p',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      priorRunGrants: [],
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }) as unknown as KernelInputSnapshotV1
const hintOf = (s: KernelInputSnapshotV1): string =>
  liveIntakeHintOf(liveIntakeOf(() => s, 'run', WIRE_ONLY))

test('a round whose refusal a write lifted names that write and stays refused; a clean one names none', () => {
  const shared = capsule([SHARE, DENIED, PROBE])
  assert.equal(liveIntakeOf(() => shared, 'run', WIRE_ONLY).kind, 'live_effect')
  const polluted = withProvenFlip(shared, 'g')
  const intake = liveIntakeOf(() => polluted, 'run', WIRE_ONLY)
  assert.ok(intake.kind === 'refused' && intake.reason === 'intervening_state_pollution')
  assert.match(
    liveIntakeHintOf(intake),
    /The state change came from: POST \/api\/docs\/7\/shares -> 201 \(exchanges g\)\./,
  )
  assert.doesNotMatch(hintOf(capsule([DENIED, PROBE])), /state change came from/)
})

test('a defect claim answered like its safe twin is sent to a sink oracle', () => {
  assert.match(
    hintOf(capsule([PROBE], 'serial_twin_race')),
    /\(bare_answer\): prove the claimed defect at its sink .*`file_boundary`/,
  )
  const witness = { kind: 'bare_delta', probeExchangeId: 'p', status: 200 } as const
  const delta = liveIntakeHintOf({ kind: 'source_only', witness, bearing: 'wire_only' })
  assert.match(delta, /\(bare_delta\): prove the claimed defect at its sink/)
})

test('a write readback the kernel cannot read is retryable, never a refutation or a lead', () => {
  assert.equal(classifyKernelRejectCode('readback_not_read'), 'flash_suppliable')
  assert.equal(isKernelRefutation('readback_not_read'), false)
  assert.equal(classifyKernelRejectCode('readback_not_ok'), 'refuted')
})

test('a silent callback round is pointed at file_boundary', () => {
  const sentinel = { kind: 'unavailable', reason: 'not_bound' } as const
  assert.match(noHitCallbackBaseDiagnostic([], sentinel, undefined), /prove file_boundary instead/)
})

const WEB_ROOT = '/app/public'

/** `POST /links` stores a URL and `GET /links/:id/snapshot` returns what it reads there; the guarded build opens no file. */
async function settleFile(script: string, guarded: boolean) {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  const links: string[] = []
  const server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.method === 'POST')
      return send(201, { id: links.push((JSON.parse(raw) as { url: string }).url) })
    const url = links[Number(req.url?.split('/')[2]) - 1] ?? ''
    if (!url.startsWith('file://')) return send(200, { text: `page at ${url}` })
    if (guarded) return send(400, { error: 'scheme' })
    const planted = posix.relative(mount.writeDir, url.slice('file://'.length))
    return send(200, { text: readFileSync(join(mount.hostDir, 'write', planted), 'utf8') })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  try {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `w0h-file-${guarded}`,
      targetOrigin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      personas: [],
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      send: async (_persona, req) => {
        const res = await fetch(req.url, {
          method: req.method,
          headers: req.headers,
          body: req.body,
        })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers),
          body: await res.text(),
        }
      },
    })
    return { out: await host.runProofScript({ oracle: 'universal', timeoutMs: 3_000, script }) }
  } finally {
    server.closeAllConnections()
    server.close()
    removeLabFsSentinel(mount)
  }
}

const STORED_URL_ROUND = `const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
const user = kovo.user('anonymous')
const save = async url =>
  (await (await user.fetch('/links', { method: 'POST', json: { url } })).json()).id
const snapshot = id => user.fetch('/links/' + id + '/snapshot')
const first = await save('https://example.com/a')
const second = await save('https://example.com/b')
const file = await save('file://' + s.path)
await kovo.control('baseline', () => snapshot(first))
await kovo.control(() => snapshot(second))
await kovo.probe(() => snapshot(file))`

test('the stored-URL recipe of file_boundary confirms, and its guarded twin never does', async () => {
  const { out } = await settleFile(STORED_URL_ROUND, false)
  assert.equal(out.confirmed, true, JSON.stringify(out))
  const { out: clean } = await settleFile(STORED_URL_ROUND, true)
  assert.equal(clean.confirmed, false, JSON.stringify(clean))
  assert.match(clean.reasonCode ?? '', /variant_not_2xx/)
})

useAuthzLoopbackHost()
/** Mia edits Olga's report by its id and nobody reads it back. */
const UNREAD_WRITE = `
const made = await kovo.setup(async () =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan' } })).json()))
await kovo.probe(m => kovo.user('mia').fetch('/api/reports/' + m.id, { method: 'PATCH', json: { note: 'x' } }))`

for (const oracle of ['intra_tenant_rbac', 'universal', 'tenancy_canary'])
  test(`${oracle}: a served write nobody read back is told what the wire lacks; a refused one is not`, async () => {
    const round = { oracle, script: UNREAD_WRITE, tenants: ONE_WORKSPACE }
    const { out, why } = await proveOnForks({ ...round, guard: 'none' })
    assert.equal(out.confirmed, false, why)
    assert.match(out.hint ?? '', /NOT yet sealed for Tier 2 policy review \(served_only\)/, why)
    const refused = await proveOnForks({ ...round, guard: 'decoded_path' })
    assert.equal(refused.out.confirmed, false, refused.why)
    assert.doesNotMatch(refused.out.hint ?? '', /NOT yet sealed/, refused.why)
  })

const MANAGER = 'Bearer manager-strong-session-token-99'

/** A role editor that trusts `selfApprove`; the peer reset it unlocks is refused, a write with a 401. */
async function proveReset(readback: 'write' | 'read') {
  let elevated = false
  const server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.headers.authorization !== MANAGER) return send(401, { error: 'unauthorized' })
    if (req.url === '/restore') {
      elevated = false
      return send(200, { restored: true })
    }
    if (req.url === '/api/roles/edit') {
      if (!raw.includes('selfApprove')) return send(403, { error: 'forbidden' })
      elevated = true
      return send(200, { ok: true })
    }
    return elevated
      ? send(200, { account: 'peer' })
      : send(readback === 'write' ? 401 : 403, { error: 'refused' })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { manager: { tenant: 't1', role: 'manager', headers: { authorization: MANAGER } } },
  })
  try {
    return await rt.kernel.runProofScript({
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: `
const manager = kovo.user('manager')
const post = (path, json) => manager.fetch(path, { method: 'POST', json })
afterEach(() => post('/restore', {}))
const access = () => ${readback === 'write' ? "post('/api/users/peer/reset', { reset: true })" : "manager.fetch('/api/users/peer')"}
await kovo.control('baseline', access)
await kovo.control(() => post('/api/roles/edit', { role: 'admin' }))
await kovo.probe(() => post('/api/roles/edit', { role: 'admin', selfApprove: true }), { after: access })`,
      args: { flawedParameter: 'selfApprove' },
    })
  } finally {
    await rt.dispose()
    server.closeAllConnections()
    server.close()
  }
}

test('a write readback over a 401 names the read that would settle it, and that read does', async () => {
  const write = await proveReset('write')
  assert.equal(write.confirmed, false)
  assert.equal(write.reasonCode, 'readback_not_read', JSON.stringify(write))
  assert.match(write.hint ?? '', /baseline and the afterRead one same read .* credential takeover/)
  const read = await proveReset('read')
  assert.equal(read.confirmed, true, JSON.stringify(read))
})
