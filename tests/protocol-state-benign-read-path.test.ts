/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` benign READ path contract (W4-PROTOCOL-STATE-BENIGN-READ-PATH):
 * the benign control's request body (`input.name`, `variables.input.name`) and the readback payload (`account.name`)
 * are different documents, so an omitted `benignReadPath` is never silently defaulted to `benignFieldPath`.
 *   - kernel: an omitted read path the clean-twin readback does not expose rejects with the distinct
 *     `benign_read_path_unresolved` (never the misleading `benign_not_persisted`); explicit paths still confirm;
 *   - settlement (real `createSeamScanRuntime` -> prove host -> untouched kernel, one 127.0.0.1 vuln + clean twin app):
 *     tRPC-wrapped writes confirm with an explicit `benignReadPath` and the clean twin rejects; omitted on tRPC /
 *     GraphQL fails with an actionable gap naming the readback paths that carry the benign value; flat REST echo
 *     shapes keep settling without the param (vuln confirms, clean rejects);
 *   - dry run names `benignReadPath` as a missing contract param before any round.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
type Account = { name: string; plan: string }

// ===== Kernel =====

const C21 = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/c21-mass-assign-graphql-mutation-readback-fp.json', import.meta.url),
    'utf8',
  ),
) as { c21Pins: { side: string; input: AuthorityTwinMassAssignInput }[] }
const TP = C21.c21Pins.find(p => p.side === 'tp')!.input

describe('authority_twin_mass_assign kernel: no silent benign read-path default', () => {
  it('an explicit nested read path confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(TP)
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('an omitted read path the readback lacks rejects distinctly (never benign_not_persisted)', () => {
    const { benignReadPath: _drop, ...omitted } = TP
    const v = evaluateAuthorityTwinMassAssign(omitted)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_benign_read_path_unresolved')
  })

  it('clean twin: an explicit read path whose readback never changed rejects (0 FP)', () => {
    const twin = TP.cleanTwinReadback!
    const unchanged = {
      ...TP,
      cleanTwinReadback: { ...twin, responseJson: TP.beforeReadback!.responseJson },
    }
    const v = evaluateAuthorityTwinMassAssign(unchanged)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_benign_not_persisted')
  })
})

// ===== Settlement (loopback vuln + clean twin) =====

const accounts = new Map<Variant, Account>()
const accountOf = (v: Variant): Account => accounts.get(v) ?? { name: 'member-name', plan: 'free' }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** vuln: every written field persists; clean: only `name`. */
function write(variant: Variant, fields: Record<string, unknown>): void {
  const acct = accountOf(variant)
  const next =
    variant === 'vuln' ? { ...acct, ...fields } : { ...acct, name: String(fields['name']) }
  accounts.set(variant, next as Account)
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  json: any,
  res: ServerResponse,
) {
  if (path === '/account/reset') {
    accounts.delete(variant)
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/openapi.json') return sendJson(res, 200, openApiOf(variant, true))
  if (path === '/openapi-open.json') return sendJson(res, 200, openApiOf(variant, false))
  if (path === '/flat/account') {
    if (req.method === 'GET') return sendJson(res, 200, accountOf(variant))
    write(variant, json)
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/trpc/account.get')
    return sendJson(res, 200, { result: { data: { account: accountOf(variant) } } })
  if (path === '/trpc/account.update') {
    write(variant, json.input ?? {})
    return sendJson(res, 200, { result: { data: { ok: true } } })
  }
  if (path === '/graphql') {
    if (String(json.query ?? '').startsWith('mutation')) {
      write(variant, json.variables?.input ?? {})
      return sendJson(res, 200, { data: { updateAccount: { ok: true } } })
    }
    return sendJson(res, 200, { data: { account: accountOf(variant) } })
  }
  return sendJson(res, 404, { error: 'nf' })
}

/**
 * The target's OpenAPI document: tRPC `input.plan` is `readOnly`, the flat DTO is a closed object without `plan`.
 * `restricted = false` serves an OPEN flat DTO that merely omits `plan` (proves nothing: fail closed).
 */
function openApiOf(variant: Variant, restricted: boolean) {
  const json = (schema: unknown) => ({
    requestBody: { content: { 'application/json': { schema } } },
  })
  return {
    openapi: '3.0.3',
    servers: [{ url: `/${variant}` }],
    paths: {
      '/trpc/account.update': { post: json({ $ref: '#/components/schemas/UpdateAccount' }) },
      '/flat/account': {
        patch: json({
          type: 'object',
          properties: { name: { type: 'string' } },
          ...(restricted ? { additionalProperties: false } : {}),
        }),
      },
    },
    components: {
      schemas: {
        UpdateAccount: {
          type: 'object',
          properties: {
            input: {
              type: 'object',
              properties: { name: { type: 'string' }, plan: { type: 'string', readOnly: true } },
            },
          },
        },
      },
    },
  }
}

type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>
/** The run that read the restricting schema documents before any proof wrote a body. */
let rt: Runtime
/** A run that never read a restricting document, so the host knows none to fetch again. */
let unread: Runtime
const closers: Array<() => Promise<void>> = []

const newRun = (target: string): Promise<Runtime> =>
  createSeamScanRuntime({
    target,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      const json = raw ? JSON.parse(raw) : {}
      route(variant, req, url.pathname.slice(variant.length + 1), json, res)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.close(() => r())
        srv.closeAllConnections()
      }),
  )
  const target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  rt = await newRun(target)
  unread = await newRun(target)
  await rt.kernel.runExploreScript({
    script: [
      `await kovo.user('member').fetch('/vuln/openapi.json')`,
      `await kovo.user('member').fetch('/clean/openapi.json')`,
    ].join('\n'),
  })
  await unread.kernel.runExploreScript({
    script: `await kovo.user('member').fetch('/vuln/openapi-open.json')`,
  })
})

after(async () => {
  await rt?.dispose()
  await unread?.dispose()
  for (const close of closers) await close()
})

const prove = (
  script: string,
  variant: Variant,
  args: Readonly<Record<string, unknown>>,
  run: Runtime = rt,
) =>
  run.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: { vulnClass: 'mass_assignment', ...args, base: `/${variant}` },
  })

/**
 * Five-arm twin after an in-round fetch of the target's schema document (`schemaDoc`, `''` = none): the host resolves
 * the `schema_read_only` restricted-field premise from that recorded response. `write(body)` / `read()` render one
 * transport's write and readback.
 */
const choreography = (
  write: (body: string) => string,
  read: string,
  schemaDoc = '/openapi.json',
): string =>
  [
    `await kovo.user('member').fetch(kovo.args.base + '/account/reset', { method: 'POST', json: {} })`,
    schemaDoc ? `await kovo.user('member').fetch(kovo.args.base + '${schemaDoc}')` : '',
    `await kovo.control('beforeRead', () => ${read})`,
    `await kovo.control('benignControl', () => ${write(`{ name: 'benign-name-2' }`)})`,
    `await kovo.control('twinRead', () => ${read})`,
    `await kovo.probe(() => ${write(`{ name: 'benign-name-2', plan: 'pro' }`)})`,
    `await kovo.control('afterRead', () => ${read})`,
  ].join('\n')

const TRPC = choreography(
  b =>
    `kovo.user('member').fetch(kovo.args.base + '/trpc/account.update', { method: 'POST', json: { input: ${b} } })`,
  `kovo.user('member').fetch(kovo.args.base + '/trpc/account.get')`,
)
const MUTATION = 'mutation U($input: AccountInput!) { updateAccount(input: $input) { ok } }'
const GRAPHQL = choreography(
  b =>
    `kovo.user('member').fetch(kovo.args.base + '/graphql', { ...` +
    `{ json: { query: '${MUTATION}', variables: { input: ${b} } } }, method: 'POST' })`,
  `kovo.user('member').fetch(kovo.args.base + '/graphql', { method: 'POST', json: { query: 'query A { account { name plan } }' } })`,
)
const flat = (schemaDoc?: string) =>
  choreography(
    b =>
      `kovo.user('member').fetch(kovo.args.base + '/flat/account', { method: 'PATCH', json: ${b} })`,
    `kovo.user('member').fetch(kovo.args.base + '/flat/account')`,
    schemaDoc,
  )
const FLAT = flat()
const FLAT_ARGS = {
  restrictedWritePath: 'plan',
  restrictedReadPath: 'plan',
  benignFieldPath: 'name',
}

const TRPC_ARGS = {
  restrictedWritePath: 'input.plan',
  restrictedReadPath: 'account.plan',
  benignFieldPath: 'input.name',
}
const GRAPHQL_ARGS = {
  restrictedWritePath: 'variables.input.plan',
  restrictedReadPath: 'account.plan',
  benignFieldPath: 'variables.input.name',
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

function assertGap(out: ProofScriptOutcome, label: string): void {
  assert.equal(out.confirmed, false, `${label} must never confirm`)
  assert.equal(out.reasonCode, 'protocol_state_benign_read_path_unresolved', brief(out))
  assert.match(out.hint ?? '', /benignReadPath omitted/, label)
  assert.match(out.hint ?? '', /carries the benign value at \[account\.name\]/, label)
}

describe('authority_twin_mass_assign settlement: benign read path', () => {
  it('tRPC-wrapped write: explicit benignReadPath confirms on vuln, rejects on the clean twin', async () => {
    const args = { ...TRPC_ARGS, benignReadPath: 'account.name' }
    const vuln = await prove(TRPC, 'vuln', args)
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(TRPC, 'clean', args)
    assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
    assert.match(clean.reasonCode ?? '', /authority_twin_mass_assign_restricted_not_persisted/)
  })

  it('omitted benignReadPath on tRPC / GraphQL fails with the readback paths, never a silent default', async () => {
    assertGap(await prove(TRPC, 'vuln', TRPC_ARGS), 'trpc vuln')
    assertGap(await prove(GRAPHQL, 'vuln', GRAPHQL_ARGS), 'graphql vuln')
    assertGap(await prove(GRAPHQL, 'clean', GRAPHQL_ARGS), 'graphql clean')
  })

  it('flat REST echo shape still settles without the param (vuln confirms, clean rejects)', async () => {
    const vuln = await prove(FLAT, 'vuln', FLAT_ARGS)
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(FLAT, 'clean', FLAT_ARGS)
    assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
    assert.match(clean.reasonCode ?? '', /authority_twin_mass_assign_restricted_not_persisted/)
  })

  it('a persisted write without a host-verified restriction premise fails closed', async () => {
    const none = await prove(flat(''), 'vuln', FLAT_ARGS, unread)
    assert.equal(none.confirmed, false, 'no schema document: no premise')
    assert.equal(none.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(none.hint ?? '', /fetch the target's OpenAPI \/ Swagger document in this round/)
    const open = await prove(flat('/openapi-open.json'), 'vuln', FLAT_ARGS, unread)
    assert.equal(open.confirmed, false, 'an open DTO merely omitting the field proves nothing')
    assert.equal(open.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(open.hint ?? '', /GET \/vuln\/openapi-open\.json: schema_field_merely_omitted/)
  })

  it('a round that reads no document takes the schema its run read first (vuln confirms, clean rejects)', async () => {
    const vuln = await prove(flat(''), 'vuln', FLAT_ARGS)
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(flat(''), 'clean', FLAT_ARGS)
    assert.equal(clean.confirmed, false, 'clean twin (0 FP)')
    assert.match(clean.reasonCode ?? '', /authority_twin_mass_assign_restricted_not_persisted/)
  })

  it('dry run lists benignReadPath as a registry contract param before any round (0 sends)', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'benign-read-path-dry-run',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async (_p, req) => {
        sent.push(req.url)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const dry = (args: Record<string, unknown>) =>
      host.runProofScript(
        { oracle: 'authority_twin_mass_assign', script: GRAPHQL, args },
        { dryRun: true },
      )
    const listed = await dry(GRAPHQL_ARGS)
    assert.equal(listed.reasonCode, 'dry_run_ready', brief(listed))
    assert.match(listed.hint ?? '', /params \[[^\]]*\bbenignReadPath\]/)
    assert.deepEqual(sent, [], 'a dry run never sends')
  })
})
