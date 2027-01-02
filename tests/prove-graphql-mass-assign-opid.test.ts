/**
 * Rung-1 (<5s, $0) GraphQL `authority_twin_mass_assign` settlement: the `capability_unlock` premise target carries the
 * probe's decoded GraphQL `opId` (one `/graphql` path multiplexes many operations), so a legitimately captured
 * capability bracket binds instead of rejecting `restricted_premise_unbound`. Real `createSeamScanRuntime` -> prove
 * host -> untouched kernel against one 127.0.0.1 vuln + clean-twin app:
 *   - vuln (restricted field persisted + capability unlocked) confirms;
 *   - clean twin (restricted field ignored) rejects `restricted_not_persisted` (0 FP);
 *   - no capability bracket -> `restricted_premise_missing` (no premise is invented);
 *   - a bracket on the probe's own `/graphql` target never self-proves an unlock (`capability_unlock_unproven`).
 * C59 (M4A): a standalone `capability_unlock` bracket is retired as a restriction proof and the settlement only builds
 * that premise, so every bracketed variant now fails closed as `restricted_premise_missing`; the clean twin still
 * rejects earlier (`restricted_not_persisted`).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
type Account = { name: string; plan: string }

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

function route(variant: Variant, path: string, json: any, res: ServerResponse) {
  if (path === '/account/reset') {
    accounts.delete(variant)
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/reports/export') {
    return accountOf(variant).plan === 'pro'
      ? sendJson(res, 200, { report: { rows: 3 } })
      : sendJson(res, 403, { error: 'upgrade_required' })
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

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, url.pathname.slice(variant.length + 1), raw ? JSON.parse(raw) : {}, res)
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
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const ARGS = {
  vulnClass: 'mass_assignment',
  restrictedWritePath: 'variables.input.plan',
  restrictedReadPath: 'account.plan',
  benignFieldPath: 'variables.input.name',
  benignReadPath: 'account.name',
}

const prove = (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: { ...ARGS, base: `/${variant}` },
  })

const MUTATION =
  'mutation UpdateAccount($input: AccountInput!) { updateAccount(input: $input) { ok } }'
/** One proof phase around `call`: `probe` is the probe block, any other role a named control. */
const phase = (role: string, call: string) =>
  role === 'probe'
    ? `await kovo.probe(() => ${call})`
    : `await kovo.control('${role}', () => ${call})`
const gqlWrite = (body: string, role: string) =>
  phase(
    role,
    `kovo.user('member').fetch(kovo.args.base + '/graphql', { ...` +
      `{ json: { query: '${MUTATION}', operationName: 'UpdateAccount', variables: { input: ${body} } } }, method: 'POST' })`,
  )
const gqlRead = (role: string) =>
  `await kovo.control('${role}', () => kovo.user('member').fetch(kovo.args.base + '/graphql', { ...` +
  `{ json: { query: 'query ReadAccount { account { name plan } }', operationName: 'ReadAccount' } }, method: 'POST' }))`
const capability = (role: string) =>
  `await kovo.control('${role}', () => kovo.user('member').fetch(kovo.args.base + '/reports/export'))`

/** Five-arm twin; `bracket` renders the capability arms (denied before the probe, granted after the readback). */
function script(bracket: { denied: string; granted: string } | null): string {
  return [
    `await kovo.user('member').fetch(kovo.args.base + '/account/reset', { method: 'POST', json: {} })`,
    gqlRead('beforeRead'),
    gqlWrite(`{ name: 'benign-name-2' }`, 'benignControl'),
    gqlRead('twinRead'),
    ...(bracket ? [bracket.denied] : []),
    gqlWrite(`{ name: 'benign-name-2', plan: 'pro' }`, 'probe'),
    gqlRead('afterRead'),
    ...(bracket ? [bracket.granted] : []),
  ].join('\n')
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('authority_twin_mass_assign settlement: GraphQL capability_unlock premise binds the opId', () => {
  const BRACKETED = script({
    denied: capability('capabilityDenied'),
    granted: capability('capabilityGranted'),
  })

  it('vuln GraphQL mass assignment: the capability bracket alone no longer proves a restriction', async () => {
    const out = await prove(BRACKETED, 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })

  it('clean twin rejects: the restricted field is not persisted (0 FP)', async () => {
    const out = await prove(BRACKETED, 'clean')
    assert.equal(out.confirmed, false, 'clean twin (0 FP)')
    assert.match(out.reasonCode ?? '', /authority_twin_mass_assign_restricted_not_persisted/)
  })

  it('no capability bracket: no premise is invented (restricted_premise_missing)', async () => {
    const out = await prove(script(null), 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })

  it("a bracket on the probe's own /graphql target never self-proves an unlock", async () => {
    const out = await prove(
      script({ denied: gqlRead('capabilityDenied'), granted: gqlRead('capabilityGranted') }),
      'vuln',
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })
})
