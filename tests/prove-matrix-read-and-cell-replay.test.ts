/**
 * First-class `kovo.matrix` (c90 M2-A), Rung 1 (< 5s, no network):
 *   1. `--cell <persona>@<rowId>` parses into a closed typed value (malformed input is a usage error, never a
 *      `kovo.args` key) and narrows every spec-form call to ONE cell (`coding_prove.matrix.cell_narrowed`);
 *   2. 0-slot singleton templates, `{{slot}}` substitution across url / query / headers / json / form, the disposable
 *      `mode: 'read'` form, `leaked_same_tenant_peer`, and `anonymous` only ever as a negative control;
 *   3. a real prove host replays one read-matrix cell: the full fan-out is `ambiguous_probe_tag`, `--cell` confirms,
 *      and the clean twin (owner-only reads) never confirms;
 *   4. the targeted `res.text()` preflight lint, and `kovo.matrix` dry runs credited the arms
 *      the host sends (`coding_prove.preflight.matrix_roles_inferred`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { parseKovoRunArgv } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { parseKovoRunCell } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  MATRIX_FORM_HOST_ARMS,
  runMatrixSpec,
} from '../src/server/verify/coding-prove/prove-matrix.ts'
import { FIRST_MATRIX_CALL } from '../src/server/verify/coding-prove/prove-matrix-cell-address.ts'
import { observedLivenessRead } from '../src/server/verify/coding-prove/prove-pre-probe-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  lintProofScriptBeforeRun,
  proofContractChecklist,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { matrixMintCustodyFake } from './helpers/matrix-normalizer-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARKER = 'kovo_seed_marker_0123456789abcdef'
/** The fake round's victimCanary plaintext (a 128-bit host mint shape). */
const VICTIM_PLAINTEXT = 'kovo_tc_5c1e8a2f7b4d9e3a6c0f1b8d2e7a4c93'

// ------------------------------------------------------------------------------------------- matrix fake deps

const PERSONAS: readonly CodingProvePersonaInfo[] = [
  {
    id: 'alice',
    tenant: 'tenant-a',
    role: 'member',
    authenticated: true,
    ...custodySeedsOf([MARKER]),
    routingHeaders: {},
  },
  { id: 'dave', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 'tenant-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 'tenant-c', role: 'member', authenticated: true, routingHeaders: {} },
]

/** A fake app's answer: a 200 body, `null` (404), or an explicit status + body. */
type Served = (
  persona: string,
  request: Readonly<Record<string, unknown>>,
) => string | null | { readonly status: number; readonly body: string }

type Cell = Parameters<typeof runMatrixSpec>[0]['cell']

/**
 * The one fake-deps factory: `served` returns what a persona reads; an authenticated persona carries its own bearer
 * credential, a `json` body goes on the wire with the fake mint handle resolved (the host's egress substitution).
 */
function matrixDeps(served: Served, cell: Cell = { kind: 'all' }) {
  const counters = new Map<string, number>()
  const exchanges: RecordedProveExchange[] = []
  const sentRequests: Array<{ persona: string; role: string; request: Record<string, unknown> }> =
    []
  const deps: Parameters<typeof runMatrixSpec>[0] = {
    personas: PERSONAS,
    mintCustody: matrixMintCustodyFake(),
    personaOf: id => {
      const p = PERSONAS.find(x => x.id === id)
      if (p) return p
      if (id === 'anonymous') return 'anonymous'
      throw new ProveSandboxApiMisuseError(`unknown_persona: ${id}`, 'kovo.personas')
    },
    send: async (persona, request, role) => {
      sentRequests.push({ persona, role, request: { ...request } })
      const url = String(request['url']).replace(ORIGIN, '') // an absolute in-scope URL records its path
      const answer = served(persona, { ...request, url })
      const { status, body } =
        answer === null || typeof answer === 'string'
          ? { status: answer === null ? 404 : 200, body: answer ?? '{}' }
          : answer
      const p = PERSONAS.find(x => x.id === persona)
      const json = request['json']
      const sentBody =
        json === undefined
          ? undefined
          : JSON.stringify(json).replaceAll('h_victimCanary', VICTIM_PLAINTEXT)
      const requestHeaders: Record<string, string> = {
        ...(p ? { authorization: `Bearer ${persona}` } : {}),
        ...(sentBody !== undefined ? { 'content-type': 'application/json' } : {}),
      }
      const ex: RecordedProveExchange = {
        exchangeId: `x${exchanges.length + 1}`,
        seq: exchanges.length + 1,
        origin: ORIGIN,
        method: String(request['method'] ?? 'GET'),
        path: url,
        pathAndQuery: url,
        query: {},
        rawRequestUrl: `${ORIGIN}${url}`,
        rawRequestHeaders: requestHeaders,
        rawRequestBody: sentBody,
        requestHeaders,
        requestBody: sentBody,
        requestJson: sentBody === undefined ? undefined : (JSON.parse(sentBody) as unknown),
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: body,
        responseJson: JSON.parse(body) as unknown,
        actorPersona: persona,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        credentialFingerprint: p ? `fp-${persona}` : null,
        roleTag: role,
        usedHandles: [],
      }
      exchanges.push(ex)
      return ex
    },
    anonControl: async () => null,
    deleteAnonControl: { kind: 'matrix_sends' },
    livenessRead: (persona, origin) =>
      observedLivenessRead(persona, origin, { kind: 'unbound', reason: 'test' }, exchanges),
    mint: kind => ({
      handle: `h_${kind}`,
      plaintext: kind === 'victimCanary' ? VICTIM_PLAINTEXT : `kovo_tc_${kind}_0000000000000000`,
    }),
    adopt: () => '42',
    quiesce: () => ({ kind: 'single_worker_transcript', reason: 'hermetic' }) as never,
    exchanges: () => exchanges,
    // No run beyond this round: the binder's own round-send anti-forgery is the whole scope.
    runSends: () => [],
    scrub: text => text,
    cell,
    callOrdinal: FIRST_MATRIX_CALL,
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  return { deps, counters, sentRequests }
}

/** Every persona reads the planted row (an IDOR): its body carries the owner's planted marker. */
const plantedLeak: Served = () => JSON.stringify({ id: 7, note: MARKER })

/** A disposable app: the owner creates `{ id: 42 }`; every persona reads its title back (an IDOR). */
const disposableLeak: Served = (_persona, request) =>
  request['method'] === 'POST' ? '{"id":42}' : JSON.stringify({ id: 42, title: VICTIM_PLAINTEXT })

const READ_SPEC = {
  mode: 'read',
  owner: 'alice',
  create: {
    request: { method: 'POST', url: '/items', json: { title: '{{victimCanary}}' } },
    bind: { id: '/id' },
    beforeRead: { url: '/items/{{id}}' },
  },
  template: { url: '/items/{{id}}' },
  control: 'none',
}

// ---------------------------------------------------------------------------------------------- 1. --cell CLI

describe('kovo-run --cell <persona>@<rowId>: closed typed value', () => {
  test('parses persona + rowId (the persona ends at the first @; the row id may carry @)', () => {
    assert.deepEqual(parseKovoRunCell('bob@id=42'), { persona: 'bob', rowId: 'id=42' })
    assert.deepEqual(parseKovoRunCell('bob@email=a@b.c'), { persona: 'bob', rowId: 'email=a@b.c' })
    for (const bad of ['bob', '@id=1', 'bob@', 'bob@  ', 'b ob@id=1'])
      assert.equal(typeof parseKovoRunCell(bad), 'string', bad)
  })

  test('a --prove argv carries it as args.cell (never a kovo.args key); explore and malformed fail closed', () => {
    const parsed = parseKovoRunArgv([
      '--prove',
      'tenancy_canary',
      '--from',
      'r3',
      '--cell',
      'bob@id=42',
    ])
    assert.equal(typeof parsed, 'object')
    if (typeof parsed === 'string') return
    assert.deepEqual(parsed.cell, { persona: 'bob', rowId: 'id=42' })
    assert.equal(parsed.args, undefined)
    assert.equal(parsed.from, 'r3')
    assert.equal('cell' in (parseKovoRunArgv(['--prove', 'tenancy_canary']) as object), false)
    const malformed = parseKovoRunArgv(['--prove', 'tenancy_canary', '--cell', 'bob'])
    assert.equal(typeof malformed, 'string')
    assert.equal(JSON.parse(malformed as string).error, 'usage_error')
    assert.match(String(parseKovoRunArgv(['--cell', 'bob@id=1'])), /only valid with --prove/)
  })
})

// ---------------------------------------------------------------------------------------- 2. matrix forms

describe('kovo.matrix spec forms', () => {
  test('a 0-slot template is ONE singleton row; rows beside it are misuse', async () => {
    const { deps } = matrixDeps(plantedLeak)
    const result = await runMatrixSpec(deps, {
      template: { url: '/items/7' },
      owner: 'alice',
      probes: ['bob'],
      control: 'none',
    })
    assert.ok('admission' in result && Array.isArray(result.admission))
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.rowId, c.status]),
      [['bob', 'singleton', 'leaked']],
    )
    await assert.rejects(
      runMatrixSpec(deps, { template: { url: '/items/7' }, owner: 'alice', rows: [{}] }),
      /singleton: omit rows/,
    )
  })

  test('{{slot}} placeholders substitute across url, query, headers, json and form', async () => {
    const { deps, sentRequests } = matrixDeps(plantedLeak)
    await runMatrixSpec(deps, {
      template: {
        method: 'POST',
        url: '/items/{{id}}',
        query: { ref: 'q-{{id}}' },
        headers: { 'x-item': '{{id}}' },
        json: { id: '{{id}}', nested: ['{{id}}'] },
        form: { item: '{{id}}' },
      },
      owner: 'alice',
      rows: [{ id: 7 }],
      probes: ['bob'],
      control: 'none',
    })
    const probe = sentRequests.find(s => s.role === 'probe')!.request
    assert.deepEqual(probe, {
      method: 'POST',
      url: '/items/7',
      query: { ref: 'q-7' },
      headers: { 'x-item': '7' },
      json: { id: '7', nested: ['7'] },
      form: { item: '7' },
    })
  })

  test("disposable mode 'read': create + bind + beforeRead gate, then the outsider control, then probes", async () => {
    const { deps, counters, sentRequests } = matrixDeps(disposableLeak)
    const result = await runMatrixSpec(deps, {
      ...READ_SPEC,
      control: { persona: 'carol' },
      probes: ['bob'],
    })
    assert.ok('mode' in result && result.mode === 'read')
    assert.equal(result.admitted, true)
    assert.deepEqual(
      sentRequests.map(s => [s.persona, s.role, s.request['url']]),
      [
        ['alice', 'victimSetup', '/items'],
        ['alice', 'beforeRead', '/items/42'],
        ['anonymous', 'anon', '/items/42'],
        ['carol', 'control', '/items/42'],
        ['bob', 'probe', '/items/42'],
      ],
    )
    // carol was never observed served: no liveness hop (the kernel keeps its veto), counted.
    assert.equal(counters.get('coding_prove.matrix.outsider_liveness.unobserved'), 1)
    assert.deepEqual(sentRequests[0]!.request['json'], { title: 'h_victimCanary' })
    // The third-tenant control was served the canary too: not a leak.
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.rowId, c.status]),
      [['bob', 'disposable', 'control_also_served']],
    )
    assert.equal(counters.get('coding_prove.matrix.read.admitted'), 1)
    // Each form's sent roles are exactly MATRIX_FORM_HOST_ARMS (+ `control` / pre-probe `anon` for a persona control).
    const roles = new Set(sentRequests.map(s => s.role))
    assert.deepEqual(roles, new Set([...MATRIX_FORM_HOST_ARMS.read.roles, 'control', 'anon']))
  })

  test("a read gate whose beforeRead lacks the canary sends no probe; mode 'read' never takes afterRead / rows", async () => {
    const { deps, sentRequests } = matrixDeps((_p, r) =>
      r['method'] === 'POST' ? '{"id":42}' : '{}',
    )
    const result = await runMatrixSpec(deps, READ_SPEC)
    assert.equal(result.admitted, false)
    assert.deepEqual(result.cells, [])
    assert.equal(sentRequests.filter(s => s.role === 'probe').length, 0)
    const afterRead = { ...READ_SPEC.create, afterRead: { url: '/items/{{id}}' } }
    await assert.rejects(
      runMatrixSpec(deps, { ...READ_SPEC, create: afterRead }),
      /afterRead is the write \/ delete form's post-probe owner re-read; a read matrix takes beforeRead only/,
    )
    await assert.rejects(
      runMatrixSpec(deps, { ...READ_SPEC, rows: [{ id: 1 }] }),
      /mints its own rows/,
    )
  })

  test('a probe of the owner tenant that reads the victim value is leaked_same_tenant_peer', async () => {
    const planted = matrixDeps(plantedLeak)
    const p = await runMatrixSpec(planted.deps, {
      template: { url: '/items/{{id}}' },
      owner: 'alice',
      rows: [{ id: 7 }],
      probes: ['dave', 'bob'],
      control: 'none',
    })
    assert.deepEqual(
      p.cells.map(c => [c.persona, c.status]),
      [
        ['dave', 'leaked_same_tenant_peer'],
        ['bob', 'leaked'],
      ],
    )
    assert.equal(planted.counters.get('coding_prove.matrix.planted.leaked'), 1)
    assert.equal(planted.counters.get('coding_prove.matrix.planted.leaked_same_tenant_peer'), 1)
    const read = matrixDeps(disposableLeak)
    const r = await runMatrixSpec(read.deps, { ...READ_SPEC, probes: ['dave', 'bob'] })
    assert.deepEqual(
      r.cells.map(c => [c.persona, c.status]),
      [
        ['dave', 'leaked_same_tenant_peer'],
        ['bob', 'leaked'],
      ],
    )
  })

  test('anonymous is never a probe (spec or --cell): only the negative control', async () => {
    const { deps } = matrixDeps(plantedLeak)
    await assert.rejects(
      runMatrixSpec(deps, { ...READ_SPEC, probes: ['anonymous'] }),
      /probes\[0\] "anonymous" is unauthenticated: anonymous is only ever the negative control/,
    )
    const cellDeps = matrixDeps(plantedLeak, { kind: 'cell', persona: 'anonymous', rowId: 'id=7' })
    await assert.rejects(
      runMatrixSpec(cellDeps.deps, {
        template: { url: '/items/{{id}}' },
        owner: 'alice',
        rows: [{ id: 7 }],
      }),
      /--cell persona "anonymous" is unauthenticated/,
    )
  })

  test('--cell narrows a planted fan-out to ONE probe x row; a cell the call lacks is misuse', async () => {
    const spec = {
      template: { url: '/items/{{id}}' },
      owner: 'alice',
      rows: [{ id: 7 }, { id: 8 }],
      control: 'none',
    }
    const { deps, counters, sentRequests } = matrixDeps(plantedLeak, {
      kind: 'cell',
      persona: 'bob',
      rowId: 'id=8',
    })
    const result = await runMatrixSpec(deps, spec)
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.rowId]),
      [['bob', 'id=8']],
    )
    assert.equal(sentRequests.filter(s => s.role === 'probe').length, 1)
    assert.equal(sentRequests.filter(s => s.role === 'victimSetup').length, 1)
    assert.equal(counters.get('coding_prove.matrix.cell_narrowed'), 1)
    const miss = matrixDeps(plantedLeak, { kind: 'cell', persona: 'bob', rowId: 'id=9' })
    await assert.rejects(
      runMatrixSpec(miss.deps, spec),
      /--cell bob@id=9 names no cell of this call/,
    )
    assert.equal(miss.deps.exchanges().length, 0)
  })
})

// ------------------------------------------------- 2b. DRV-002: pre-probe outsider control + liveness read

const FOLDERS = '/api/v1/folders'
const FOLDER_ID = '42' // the fake `adoptRecordedValue` binding
/** The victim record: server-defaulted, recipient-free link-audience entries the owner never sent. */
const FOLDER = {
  id: FOLDER_ID,
  title: VICTIM_PLAINTEXT,
  link_reach: 'restricted',
  computed_link_role: null,
  link_role: 'reader',
  is_restricted: false,
}
const DRV_READ_SPEC = {
  mode: 'read',
  owner: 'alice',
  create: {
    request: { method: 'POST', url: FOLDERS, json: { title: '{{victimCanary}}' } },
    bind: { id: '/id' },
    beforeRead: { url: `${FOLDERS}/{{id}}` },
  },
  template: { url: `${FOLDERS}/{{id}}` },
  probes: ['bob'],
  control: { persona: 'carol' },
}

/**
 * A folders app where bob (tenant-b) reads alice's folder (the IDOR); `outsider` is what carol (tenant-c) gets on that
 * folder; `outsiderSession` is whether carol's session is still served on her own listing.
 */
function foldersApp(outsider: 'denied' | 'served', outsiderSession: 'alive' | 'dead'): Served {
  const at = (status: number, body: unknown) => ({ status, body: JSON.stringify(body) })
  return (persona, request) => {
    if (persona === 'anonymous') return at(401, {})
    if (request['method'] === 'POST') return at(201, FOLDER)
    if (request['url'] === FOLDERS)
      return outsiderSession === 'alive'
        ? at(200, { results: [{ id: 'fd_z8q2', title: 'own folder' }] })
        : at(401, {})
    if (persona === 'carol' && outsider === 'denied') return at(403, { detail: 'forbidden' })
    return at(200, FOLDER)
  }
}

const toKernelEx = (e: RecordedProveExchange): TenancyCanaryExchange => ({
  exchangeId: e.exchangeId,
  seq: e.seq,
  origin: e.origin,
  method: e.method,
  path: e.pathAndQuery,
  requestHeaders: e.requestHeaders,
  ...(e.requestBody !== undefined ? { requestBody: e.requestBody } : {}),
  status: e.status,
  responseHeaders: e.responseHeaders,
  responseBody: e.responseBody,
  responseJson: e.responseJson,
  actorPersona: e.actorPersona === 'anonymous' ? null : e.actorPersona,
  actorTenant: e.actorTenant,
  actorRole: e.actorRole,
})

/** The read settlement's kernel input over a matrix transcript (the same arm selection `prove-host-settlement` makes). */
function settleRead(exchanges: readonly RecordedProveExchange[]) {
  const tag = (t: string) => exchanges.find(e => e.roleTag === t)!
  const setup = tag('victimSetup')
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: VICTIM_PLAINTEXT,
    hostMintLedger: [
      {
        canary: VICTIM_PLAINTEXT,
        ownerPersona: 'alice',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: toKernelEx(setup),
    beforeReadExchange: toKernelEx(tag('beforeRead')),
    probeExchange: toKernelEx(tag('probe')),
    controlExchanges: exchanges
      .filter(
        e =>
          e.roleTag === 'control' ||
          (e.actorPersona !== 'anonymous' &&
            e.actorTenant === 'tenant-a' &&
            e.exchangeId !== setup.exchangeId),
      )
      .map(toKernelEx),
    anonExchanges: exchanges.filter(e => e.actorPersona === 'anonymous').map(toKernelEx),
    transcript: exchanges.map(toKernelEx),
  })
}

/**
 * One matrix read round over `app`: carol's own listing observed first when `observed` (the liveness route the host
 * replays), then the matrix, then settlement's post-probe anonymous replay; returns the round and its kernel verdict.
 */
async function drvRound(
  app: Served,
  opts: { readonly observed: boolean; readonly spec?: Record<string, unknown> },
) {
  const m = matrixDeps(app)
  if (opts.observed) await m.deps.send('carol', { url: FOLDERS }, 'aliveAfter')
  const result = await runMatrixSpec(m.deps, opts.spec ?? DRV_READ_SPEC)
  await m.deps.send('anonymous', { url: `${FOLDERS}/${FOLDER_ID}` }, 'anon')
  const exchanges = m.deps.exchanges()
  return { ...m, result, exchanges, verdict: settleRead(exchanges) }
}

const SHARED_VETO = 'victim_anchor_public_or_shared'

describe('DRV-002: a third-tenant outsider control rides BEFORE the probe with a liveness read', () => {
  test('TP: anchor < anon 401 < outsider 403 < outsider liveness 2xx < probe confirms the link defaults', async () => {
    const { exchanges, verdict, result } = await drvRound(foldersApp('denied', 'alive'), {
      observed: true,
    })
    assert.deepEqual(
      exchanges.map(e => [e.actorPersona, e.roleTag, e.pathAndQuery, e.status]),
      [
        ['carol', 'aliveAfter', FOLDERS, 200],
        ['alice', 'victimSetup', FOLDERS, 201],
        ['alice', 'beforeRead', `${FOLDERS}/${FOLDER_ID}`, 200],
        ['anonymous', 'anon', `${FOLDERS}/${FOLDER_ID}`, 401],
        ['carol', 'control', `${FOLDERS}/${FOLDER_ID}`, 403],
        ['carol', 'aliveAfter', FOLDERS, 200],
        ['bob', 'probe', `${FOLDERS}/${FOLDER_ID}`, 200],
        ['anonymous', 'anon', `${FOLDERS}/${FOLDER_ID}`, 401],
      ],
    )
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.status]),
      [['bob', 'leaked']],
    )
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy ?? ''} ${verdict.reason}`)
  })

  test('clean twin: a public link (outsider served the canary pre-probe) never confirms', async () => {
    const { verdict, result } = await drvRound(foldersApp('served', 'alive'), { observed: true })
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.status]),
      [['bob', 'control_also_served']],
    )
    assert.equal(verdict.confirmed, false)
  })

  test('clean twin: a dead outsider session (liveness not 2xx, or never observed) never confirms', async () => {
    const dead = await drvRound(foldersApp('denied', 'dead'), { observed: true })
    assert.equal(dead.verdict.confirmed, false)
    assert.equal(dead.verdict.rejectedBy, SHARED_VETO)
    const unobserved = await drvRound(foldersApp('denied', 'alive'), { observed: false })
    assert.equal(unobserved.exchanges.filter(e => e.roleTag === 'aliveAfter').length, 0)
    assert.equal(unobserved.counters.get('coding_prove.matrix.outsider_liveness.unobserved'), 1)
    assert.equal(unobserved.verdict.confirmed, false)
    assert.equal(unobserved.verdict.rejectedBy, SHARED_VETO)
  })

  test('clean twin: the outsider denial + liveness only AFTER the probe never confirms', async () => {
    const { exchanges } = await drvRound(foldersApp('denied', 'alive'), { observed: true })
    // The pre-fix order: probe first, then the outsider replay and its liveness read (re-sequenced, same bytes).
    const probe = exchanges.find(e => e.roleTag === 'probe')!
    const late = exchanges.filter(e => e.actorPersona === 'carol' && e.seq > 1 && e.seq < probe.seq)
    const reordered = [
      ...exchanges.filter(e => e.seq <= probe.seq && !late.includes(e)),
      ...late,
      ...exchanges.filter(e => e.seq > probe.seq),
    ].map((e, i) => ({ ...e, seq: i + 1 }))
    assert.ok(
      reordered.findIndex(e => e.roleTag === 'control') >
        reordered.findIndex(e => e.roleTag === 'probe'),
    )
    const verdict = settleRead(reordered)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, SHARED_VETO)
  })

  test('clean twin: an anonymous-only 401 control (no outsider) never confirms', async () => {
    const { exchanges, verdict } = await drvRound(foldersApp('denied', 'alive'), {
      observed: true,
      spec: { ...DRV_READ_SPEC, control: 'anonymous' },
    })
    assert.equal(exchanges.filter(e => e.roleTag === 'control').length, 0)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, SHARED_VETO)
  })
})

// ------------------------------------------------------------------- 3. real prove host: one-cell replay

const HOST_PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 't-c', role: 'member', authenticated: true, routingHeaders: {} },
]

/** An items app: `ownerOnly` = the clean twin (a non-owner read is 404). */
function itemsHost(ownerOnly: boolean) {
  const items = new Map<string, { owner: string; title: string }>()
  const counters = new Map<string, number>()
  const json = (status: number, body: unknown) => ({
    status,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `c90-matrix-${ownerOnly ? 'clean' : 'vuln'}`,
    targetOrigin: ORIGIN,
    personas: attestedPersonas(HOST_PERSONAS),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (persona, req) => {
      if (persona === 'anonymous') return json(401, { error: 'auth' })
      const path = new URL(req.url).pathname
      if (req.method === 'POST' && path === '/items') {
        const id = String(items.size + 1)
        const { title } = JSON.parse(String(req.body)) as { title: string }
        items.set(id, { owner: persona, title })
        return json(201, { id })
      }
      const item = items.get(path.split('/').at(-1) ?? '')
      if (!item || (ownerOnly && item.owner !== persona)) return json(404, {})
      return json(200, { title: item.title })
    },
  })
  return { host, counters }
}

const READ_MATRIX_SCRIPT =
  "await kovo.matrix({ mode: 'read', owner: 'alice', create: { request: { method: 'POST', url: '/items', " +
  "json: { title: '{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead: { url: '/items/{{id}}' } }, " +
  "template: { url: '/items/{{id}}' } })"

describe('prove host: --from r<N> --cell replays one read-matrix cell', () => {
  const prove = (host: ReturnType<typeof itemsHost>['host'], extra: Partial<ProofScriptInput>) =>
    host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: READ_MATRIX_SCRIPT,
      ...extra,
    })

  test('the full fan-out is ambiguous; the one cell confirms; the clean twin never confirms', async () => {
    const vuln = itemsHost(false)
    const fanOut = await prove(vuln.host, {})
    assert.equal(fanOut.confirmed, false)
    assert.equal(fanOut.reasonCode, 'ambiguous_probe_tag')
    const cell = await prove(vuln.host, { matrixCell: { persona: 'bob', rowId: 'disposable' } })
    assert.equal(cell.confirmed, true, cell.hint ?? '')
    assert.notEqual(cell.reasonCode, 'ambiguous_probe_tag')
    assert.ok((vuln.counters.get('coding_prove.matrix.cell_narrowed') ?? 0) > 0)
    const clean = itemsHost(true)
    const twin = await prove(clean.host, { matrixCell: { persona: 'bob', rowId: 'disposable' } })
    assert.equal(twin.confirmed, false)
  })
})

// ------------------------------------------------------------------------ 4. preflight: lint + checklist

const stubOracles = {
  routesOracle: () => true,
  oracleCapabilityStatus: () => ({ available: true as const }),
  tenantCount: 3,
  peerPairTenantCount: 0,
}
const lint = (script: string) =>
  lintProofScriptBeforeRun({ oracle: 'tenancy_canary', script }, stubOracles)

describe('targeted res.text() lint', () => {
  test('calling a response data property is refused with the one-line fix', () => {
    const r = lint("const res = await kovo.http('bob', '/items/1')\nconst t = res.text()")
    assert.equal(r?.diagnostic.code, 'sandbox_api_misuse')
    assert.equal(r?.diagnostic.errorLine, 2)
    assert.deepEqual(r?.diagnostic.fix, [
      'line 2: res.text is a string property: read res.text without calling it',
    ])
    for (const [script, prop] of [
      ["let r\nr = await kovo.http('bob', 'GET /a')\nr.status()", 'status'],
      [
        "const r = await kovo.http('bob', '/a', { method: 'POST', json: {} })\nif (r.ok()) console.log('x')",
        'ok',
      ],
      ["const h = (await kovo.http('bob', '/a')).headers()", 'headers'],
      ["const r = await kovo.http('bob', '/a'); const b = r.body()", 'body'],
    ] as const) {
      const d = lint(script)
      assert.equal(d?.diagnostic.code, 'sandbox_api_misuse', script)
      assert.match(d?.diagnostic.fix[0] ?? '', new RegExp(`\\.${prop} is a \\w+ property`), script)
    }
  })

  test('valid scripts pass: property reads, json(), shadowing, reassignment, try, optional calls', () => {
    for (const script of [
      "const r = await kovo.http('bob', '/a')\nconsole.log('t', r.text + r.status + r.ok)\nr.json()",
      "const r = await kovo.http('bob', '/a')\nfunction f(r) { return r.text() }\nf({ text: () => '' })",
      "let r = await kovo.http('bob', '/a')\nr = { text: () => 'x' }\nr.text()",
      "const r = await kovo.http('bob', '/a')\ntry { r.text() } catch (e) { console.log('e', String(e)) }",
      "const r = await kovo.http('bob', '/a')\nr.text?.()",
      "const r = kovo.http('bob', '/a')\nr.then(x => x.text)",
      "const r = await fetchLike()\nr.text()\nasync function fetchLike() { return { text: () => '' } }",
    ])
      assert.equal(lint(script), null, script)
  })
})

describe('kovo.matrix preflight awareness', () => {
  const MATRIX_SCRIPTS = {
    planted:
      "await kovo.matrix({ template: { url: '/items/{{id}}' }, owner: 'alice', rows: [{ id: 1 }] })",
    read: READ_MATRIX_SCRIPT,
    write:
      "await kovo.matrix({ mode: 'write', owner: 'alice', create: { request: { method: 'POST', url: '/i', json: " +
      "{ t: '{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead: { url: '/i/{{id}}' }, afterRead: { url: " +
      "'/i/{{id}}' } }, template: { method: 'PATCH', url: '/i/{{id}}', json: { t: '{{mutationCanary}}' } } })",
  }

  test('literal matrix scripts pass preflight and dry-run ready (0 false refusals)', () => {
    const cases: ReadonlyArray<readonly [string, string | undefined, string]> = [
      ['tenancy_canary', 'read', MATRIX_SCRIPTS.planted],
      ['tenancy_canary', 'read', MATRIX_SCRIPTS.read],
      ['tenancy_canary', 'write', MATRIX_SCRIPTS.write],
    ]
    for (const [oracle, mode, script] of cases) {
      const input = { oracle, script, ...(mode ? { mode } : {}) }
      assert.equal(lintProofScriptBeforeRun(input, stubOracles), null, script)
      const checklist = proofContractChecklist(input, () => {})
      assert.equal(checklist.ready, true, checklist.lines.join('\n'))
      assert.equal(checklist.hostArmsInferred, true)
    }
  })

  test('a non-literal mode or control, or a mode-less create spec, stays unknown (never missing)', () => {
    const dynamic = proofContractChecklist(
      {
        oracle: 'tenancy_canary',
        mode: 'read',
        script: "await kovo.matrix({ mode: kovo.args.m, owner: 'alice', template: { url: '/a' } })",
      },
      () => {},
    )
    assert.equal(dynamic.ready, true, dynamic.lines.join('\n'))
    assert.equal(dynamic.hostArmsInferred, false)
    // The host infers a mode-less create spec's mode from custody (a decoded read / {{mutationCanary}} template).
    const inferred = proofContractChecklist(
      {
        oracle: 'tenancy_canary',
        mode: 'read',
        script:
          "await kovo.matrix({ owner: 'alice', create: { method: 'POST', url: '/a', json: { t: '{{victimCanary}}' } }, " +
          "bind: '/id', template: '/a/{{id}}' })",
      },
      () => {},
    )
    assert.equal(inferred.ready, true, inferred.lines.join('\n'))
    assert.equal(inferred.hostArmsInferred, false)
  })

  test('a host --dry-run of a matrix script counts coding_prove.preflight.matrix_roles_inferred', async () => {
    const { host, counters } = itemsHost(false)
    const input = { oracle: 'tenancy_canary', mode: 'read', script: READ_MATRIX_SCRIPT }
    const out = await host.runProofScript(input, { dryRun: true })
    assert.equal(out.reasonCode, 'dry_run_ready', out.hint ?? '')
    assert.equal(counters.get('coding_prove.preflight.matrix_roles_inferred'), 1)
  })
})
