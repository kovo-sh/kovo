/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` missing-premise facts: a round the kernel refuses as
 * `restricted_premise_missing` names the unfilled `restrictedFieldPremise` slot (the write, the field, and what the host
 * recorded for each source that can fill it) in its hint and its typed `protocol_custody_gap`. Real
 * `createSeamScanRuntime` -> prove host -> untouched kernel over one 127.0.0.1 app:
 *   - no source, an unparsable citation, a citation of another line, a schema document without custody and one that does not
 *     restrict the field each name their own state, and none confirms;
 *   - filling the named slot on the next attempt confirms, while the clean twin (the server ignores the field) does not;
 *   - a round refused for another reason carries no premise fact, and `--dry-run` lists the params before any request.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, afterEach, before, beforeEach, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { rejectFactsWithLeaves } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import type { RestrictedPremiseSubGap } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const repoDir = mkdtempSync(join(tmpdir(), 'mass-assign-facts-'))
mkdirSync(join(repoDir, 'src'))
writeFileSync(
  join(repoDir, 'src', 'account.ts'),
  'export interface AccountPatch {\n  name: string\n  plan: string // only the billing service assigns it\n}\n',
)
const PLAN_LINE = 'src/account.ts:3'
const NAME_LINE = 'src/account.ts:2'
const MISSING = 'authority_twin_mass_assign_restricted_premise_missing'

const openapi = (readOnly: boolean) => {
  const properties = { name: { type: 'string' }, plan: { type: 'string', readOnly } }
  const content = { 'application/json': { schema: { type: 'object', properties } } }
  return { openapi: '3.0.3', paths: { '/account': { patch: { requestBody: { content } } } } }
}

const account = { name: 'member-name', plan: 'free' }
const srv = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const json = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
    const send = (body: unknown, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (path === '/reset')
      return send(Object.assign(account, { name: 'member-name', plan: 'free' }))
    if (path === '/echo') return send(json)
    if (path === '/restricting.json') return send(openapi(true))
    if (path === '/writable.json') return send(openapi(false))
    if (path !== '/account' && path !== '/managed') return send({ error: 'nf' }, 404)
    if (req.method !== 'PATCH') return send(account)
    // `/account` binds every body field; its clean twin `/managed` never binds `plan`.
    if (path === '/account') Object.assign(account, json)
    else if (typeof json['name'] === 'string') account.name = json['name']
    return send({ ok: true })
  })
})

let target = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>

before(async () => {
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
})
// One run per proof: an earlier proof's writes would otherwise precede a later schema read of the run.
beforeEach(async () => {
  rt = await createSeamScanRuntime({
    target,
    repoDir,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})
afterEach(async () => await rt?.dispose())
after(async () => {
  await new Promise<void>(r => {
    srv.close(() => r())
    srv.closeAllConnections()
  })
  rmSync(repoDir, { recursive: true, force: true })
})

const fetchOf = (path: string, init = '') => `kovo.user('member').fetch('${path}'${init})`
const patch = (path: string, json: string) => fetchOf(path, `, { method: 'PATCH', json: ${json} }`)

interface Attempt {
  readonly path?: string
  /** Statement run before the twin's arms. */
  readonly first?: string
  readonly params?: Readonly<Record<string, string>>
}

const prove = ({ path = '/account', first = '', params = {} }: Attempt) =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: [
      first,
      `await ${fetchOf('/reset', `, { method: 'POST', json: {} }`)}`,
      `await kovo.control('beforeRead', () => ${fetchOf(path)})`,
      `await kovo.control('benignControl', () => ${patch(path, `{ name: 'benign-name-2' }`)})`,
      `await kovo.control('twinRead', () => ${fetchOf(path)})`,
      `await kovo.probe(() => ${patch(path, `{ name: 'benign-name-2', plan: 'pro' }`)})`,
      `await kovo.control('afterRead', () => ${fetchOf(path)})`,
    ].join('\n'),
    args: {
      restrictedWritePath: 'plan',
      restrictedReadPath: 'plan',
      benignFieldPath: 'name',
      ...params,
    },
  })

const cite = (restrictionAnchor: string) => ({ restrictionAnchor, restriction: 'billing only' })
const brief = (o: ProofScriptOutcome) => JSON.stringify(o)

const typedFactOf = (o: ProofScriptOutcome) => {
  const witness = (o.rejectionFacts as ProveRejectionFacts | undefined)?.witness ?? null
  return witness === null || witness.kind === 'contract_slot' ? null : witness.fact
}

/** The refused round names the slot with exactly these source states, in its typed facts and its hint. */
function assertMissingSlot(
  o: ProofScriptOutcome,
  sources: Pick<RestrictedPremiseSubGap, 'schemaDocument' | 'sourceCitation'>,
): void {
  assert.equal(o.confirmed, false, brief(o))
  assert.equal(o.reasonCode, MISSING, brief(o))
  const subGap: RestrictedPremiseSubGap = {
    gap: 'restricted_premise_missing',
    operation: 'PATCH /account',
    fieldPath: ['plan'],
    ...sources,
  }
  assert.deepEqual(typedFactOf(o), {
    kind: 'protocol_custody_gap',
    subOracle: 'authority_twin_mass_assign',
    subGap,
  })
  const line =
    'missing premise slot restrictedFieldPremise (field ["plan"] of PATCH /account): ' +
    `schemaDocument ${sources.schemaDocument}, restrictionAnchor ${sources.sourceCitation}; no kovo.control slot fills it`
  assert.ok(o.hint?.includes(line), brief(o))
}

describe('a missing restricted-field premise names its slot', () => {
  it('no source recorded', async () => {
    assertMissingSlot(await prove({}), { schemaDocument: 'not_recorded', sourceCitation: 'absent' })
  })

  it('an unparsable citation, and a citation of a line that names another field', async () => {
    const malformed = await prove({ params: cite('src/account.ts') })
    assertMissingSlot(malformed, { schemaDocument: 'not_recorded', sourceCitation: 'malformed' })
    const other = await prove({ params: cite(NAME_LINE) })
    assertMissingSlot(other, { schemaDocument: 'not_recorded', sourceCitation: 'not_restricting' })
  })

  it('a schema document the script echoed has no custody', async () => {
    const init = `, { method: 'POST', json: ${JSON.stringify(openapi(true))} }`
    const echoed = await prove({ first: `await ${fetchOf('/echo', init)}` })
    assertMissingSlot(echoed, { schemaDocument: 'custody_broken', sourceCitation: 'absent' })
  })

  it('a genuine schema document that leaves the field writable', async () => {
    const writable = await prove({ first: `await ${fetchOf('/writable.json')}` })
    assertMissingSlot(writable, { schemaDocument: 'not_restricting', sourceCitation: 'absent' })
  })
})

describe('the named slot is the one the kernel reads', () => {
  it('TP twin (source line): filling it from the cited source line confirms', async () => {
    const cited = await prove({ params: cite(PLAN_LINE) })
    assert.equal(cited.confirmed, true, brief(cited))
  })

  it('TP twin (schema document): filling it from the schema document confirms', async () => {
    const schema = await prove({ first: `await ${fetchOf('/restricting.json')}` })
    assert.equal(schema.confirmed, true, brief(schema))
  })

  it('clean twin: a server that ignores the field never confirms, and is not told of a premise', async () => {
    for (const params of [{}, cite(PLAN_LINE)]) {
      const managed = await prove({ path: '/managed', params })
      assert.equal(managed.confirmed, false, brief(managed))
      assert.equal(managed.reasonCode, 'authority_twin_mass_assign_restricted_not_persisted')
      assert.doesNotMatch(brief(managed), /missing premise slot|restricted_premise_missing/)
    }
  })
})

it('--dry-run lists the premise params without sending a request', async () => {
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'mass-assign-premise-dry-run',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [
      { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => assert.fail('a dry run sends nothing'),
  })
  const call = { oracle: 'authority_twin_mass_assign', script: '' }
  const dry = await host.runProofScript(call, { dryRun: true })
  assert.equal(dry.reasonCode, 'dry_run_ready', brief(dry))
  assert.match(dry.hint ?? '', /params \[[^\]]*\brestrictionAnchor, restriction, [^\]]*\]/)
})

it('the target-derived leaves of the fact pass through the rejection scrub', () => {
  const subGap: RestrictedPremiseSubGap = {
    gap: 'restricted_premise_missing',
    operation: 'PATCH /account',
    fieldPath: ['plan'],
    schemaDocument: 'not_recorded',
    sourceCitation: 'absent',
  }
  const facts = {
    kind: 'protocol_custody_gap',
    subOracle: 'authority_twin_mass_assign',
    subGap,
  } as const
  assert.deepEqual(
    rejectFactsWithLeaves(facts, s => `<${s}>`),
    {
      ...facts,
      subGap: { ...subGap, operation: '<PATCH /account>', fieldPath: ['<plan>'] },
    },
  )
})
