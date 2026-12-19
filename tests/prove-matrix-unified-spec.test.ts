/**
 * C93 W0-E: ONE custody-safe `kovo.matrix` schema (`normalizeMatrixSpec`), Rung 1 (< 5s, no network):
 *   1. flat `bind` / `beforeRead` / `afterRead` beside `create` normalize to the nested form (never `spec_misuse`);
 *      setting one both ways is a typed `MatrixSpecProblem` on that key;
 *   2. a mode-less create spec's mode comes from custody only: `{{mutationCanary}}` -> write, a template the protocol
 *      decoder reads as a read (GraphQL query POST included) -> read; a DELETE / unmarked write is a `mode` problem
 *      (never guessed from the HTTP verb), counted `coding_prove.matrix.spec_problem.mode` with nothing sent;
 *   3. `bind` sources are the closed `MatrixBindSource` ADT (`adoptRecordedValue` options derive from it; ill-typed -> `bind`);
 *   4. a live `kovo.mint` canary handle is normalized by kind: re-minted fresh per row, the original retired from the
 *      round ledger (its plaintext never sent); a handle already sent is a `mint` problem;
 *   5. a real prove host: the inferred read matrix leaks on the vulnerable app and never on the clean twin (0 FP);
 *      `coding_prove.matrix.mode_inferred > 0` (seam-edge SE-C93-05).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { FIRST_MATRIX_CALL } from '../src/server/verify/coding-prove/prove-matrix-cell-address.ts'
import {
  adoptOptionsOfBindSource,
  MatrixSpecProblem,
  normalizeMatrixSpec,
  type MatrixCanaryMint,
  type MatrixSpecKey,
  type MatrixSpecPorts,
  type NormalizedMatrixSpec,
} from '../src/server/verify/coding-prove/prove-matrix-spec.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { matrixMintCustodyFake } from './helpers/matrix-normalizer-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

const PERSONAS: readonly CodingProvePersonaInfo[] = [
  { id: 'alice', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 'tenant-b', role: 'member', authenticated: true, routingHeaders: {} },
]

function ports(mints: readonly MatrixCanaryMint[] = []): MatrixSpecPorts {
  return {
    personas: PERSONAS,
    personaOf: id => PERSONAS.find(p => p.id === id) ?? 'anonymous',
    callOrdinal: FIRST_MATRIX_CALL,
    mintCustody: matrixMintCustodyFake(mints),
  }
}

const CREATE = { method: 'POST', url: '/items', json: { title: '{{victimCanary}}' } }

function problemKey(raw: unknown, mints: readonly MatrixCanaryMint[] = []): MatrixSpecKey {
  try {
    normalizeMatrixSpec(ports(mints), raw)
  } catch (err) {
    assert.ok(err instanceof MatrixSpecProblem, String(err))
    return err.key
  }
  assert.fail(`no problem for ${JSON.stringify(raw)}`)
}

const disposable = (n: NormalizedMatrixSpec) => {
  assert.notEqual(n.spec.kind, 'planted_read')
  if (n.spec.kind === 'planted_read') throw new Error('unreachable')
  return n.spec
}

describe('one schema: flat and nested create members', () => {
  test('flat bind / beforeRead normalize to exactly the nested form', () => {
    const nested = normalizeMatrixSpec(ports(), {
      mode: 'read',
      owner: 'alice',
      create: { request: CREATE, bind: { id: '/id' }, beforeRead: '/items/{{id}}' },
      template: '/items/{{id}}',
    })
    const flat = normalizeMatrixSpec(ports(), {
      mode: 'read',
      owner: 'alice',
      create: CREATE,
      bind: '/id',
      beforeRead: '/items/{{id}}',
      template: '/items/{{id}}',
    })
    assert.deepEqual(flat, nested)
    assert.equal(nested.spec.kind, 'disposable_read')
  })

  test('a member set both inside and beside create, or beside a planted read, is a problem on that key', () => {
    const both = { owner: 'alice', create: { request: CREATE, bind: '/id' }, bind: '/id' }
    assert.equal(problemKey({ ...both, template: '/items/{{id}}' }), 'bind')
    assert.equal(problemKey({ owner: 'alice', template: '/items/7', afterRead: '/x' }), 'afterRead')
    assert.equal(problemKey({ owner: 'alice', template: '/items/7', personas: [] }), 'spec')
    assert.equal(
      problemKey({ owner: 'alice', create: { bind: '/id' }, template: '/i/{{id}}' }),
      'create',
    )
  })
})

describe('custody-based mode inference (never the HTTP verb)', () => {
  const spec = (template: unknown, extra: Record<string, unknown> = {}) => ({
    owner: 'alice',
    create: CREATE,
    bind: '/id',
    beforeRead: '/items/{{id}}',
    template,
    ...extra,
  })

  test('a decoded read template infers read; a {{mutationCanary}} template infers write', () => {
    const read = normalizeMatrixSpec(ports(), spec('/items/{{id}}'))
    assert.deepEqual(read.modeSource, { kind: 'inferred', mode: 'read' })
    const gql = normalizeMatrixSpec(
      ports(),
      spec({
        method: 'POST',
        url: '/graphql',
        headers: { 'content-type': 'application/json' },
        json: {
          query: 'query Item($id: ID!) { item(id: $id) { title } }',
          variables: { id: '{{id}}' },
        },
      }),
    )
    assert.deepEqual(gql.modeSource, { kind: 'inferred', mode: 'read' })
    const write = normalizeMatrixSpec(
      ports(),
      spec({ method: 'PATCH', url: '/items/{{id}}', json: { title: '{{mutationCanary}}' } }),
    )
    assert.deepEqual(write.modeSource, { kind: 'inferred', mode: 'write' })
    assert.equal(disposable(write).kind, 'disposable_mutation')
  })

  test('a DELETE or an unmarked write is a typed mode problem; declaring delete admits it', () => {
    assert.equal(problemKey(spec({ method: 'DELETE', url: '/items/{{id}}' })), 'mode')
    assert.equal(
      problemKey(spec({ method: 'PATCH', url: '/items/{{id}}', json: { t: 'x' } })),
      'mode',
    )
    const declared = normalizeMatrixSpec(
      ports(),
      spec({ method: 'DELETE', url: '/items/{{id}}' }, { mode: 'delete' }),
    )
    assert.deepEqual(declared.modeSource, { kind: 'declared' })
    assert.equal(problemKey(spec('/items/{{id}}', { mode: 'erase' })), 'mode')
  })
})

describe('MatrixBindSource: closed adoptRecordedValue read sources', () => {
  const bound = (bind: unknown) =>
    disposable(
      normalizeMatrixSpec(ports(), {
        owner: 'alice',
        create: CREATE,
        bind: { id: bind },
        template: '/items/{{id}}',
      }),
    ).spec.bind[0]!

  test('each bind shape maps to exactly one source and its adopt options', () => {
    assert.deepEqual(bound('/id').source, { kind: 'response' })
    assert.equal(adoptOptionsOfBindSource(bound('/id').source), undefined)
    assert.deepEqual(adoptOptionsOfBindSource(bound({ pointer: '/id', from: 'location' }).source), {
      from: 'location',
    })
    const text = bound({ pointer: 'id=', from: 'text', until: '&', near: 'row' })
    assert.deepEqual(text.source, { kind: 'text', until: '&', near: 'row' })
    assert.deepEqual(adoptOptionsOfBindSource(text.source), {
      from: 'text',
      until: '&',
      near: 'row',
    })
  })

  test('an ill-typed source is a bind problem (never passed through to adoptRecordedValue)', () => {
    const base = { owner: 'alice', create: CREATE, template: '/items/{{id}}' }
    for (const bad of [
      { pointer: 'id=', from: 'text' },
      { pointer: '/id', until: '&' },
      { pointer: '/id', from: 'header' },
      { pointer: '/id', extra: 1 },
    ])
      assert.equal(problemKey({ ...base, bind: { id: bad } }), 'bind', JSON.stringify(bad))
  })
})

describe('kovo.mint handles normalize by kind only', () => {
  const victim: MatrixCanaryMint = { handle: '__KOVO_MINT_aa__', kind: 'victimCanary', sent: false }
  const mutation: MatrixCanaryMint = {
    handle: '__KOVO_MINT_bb__',
    kind: 'mutationCanary',
    sent: false,
  }

  test('live handles become their host-filled slots and are listed for retirement', () => {
    const n = normalizeMatrixSpec(ports([victim, mutation]), {
      owner: 'alice',
      create: { method: 'POST', url: '/items', json: { title: `t-${victim.handle}` } },
      bind: '/id',
      beforeRead: '/items/{{id}}',
      template: { method: 'PATCH', url: '/items/{{id}}', json: { title: mutation.handle } },
    })
    assert.deepEqual(n.modeSource, { kind: 'inferred', mode: 'write' })
    const spec = disposable(n).spec
    assert.deepEqual(spec.create['json'], { title: 't-{{victimCanary}}' })
    assert.deepEqual(spec.template['json'], { title: '{{mutationCanary}}' })
    assert.deepEqual([...n.retiredMints].sort(), [victim.handle, mutation.handle].sort())
  })

  test('a handle an earlier request already sent is a mint problem', () => {
    const sent = { ...victim, sent: true }
    const raw = {
      owner: 'alice',
      create: { method: 'POST', url: '/items', json: { title: sent.handle } },
      bind: '/id',
      template: '/items/{{id}}',
    }
    assert.equal(problemKey(raw, [sent]), 'mint')
  })
})

// --------------------------------------------------------------------------------- real prove host rounds

const HOST_PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 't-c', role: 'member', authenticated: true, routingHeaders: {} },
]

/** An items app: `ownerOnly` = the clean twin (a non-owner read / write is 404). */
function itemsHost(ownerOnly: boolean) {
  const items = new Map<string, { owner: string; title: string }>()
  const created: string[] = []
  const counters = new Map<string, number>()
  const json = (status: number, body: unknown) => ({
    status,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `c93-matrix-unified-${ownerOnly ? 'clean' : 'vuln'}`,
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
        created.push(title)
        return json(201, { id })
      }
      const item = items.get(path.split('/').at(-1) ?? '')
      if (!item || (ownerOnly && item.owner !== persona)) return json(404, {})
      if (req.method === 'PATCH')
        item.title = (JSON.parse(String(req.body)) as { title: string }).title
      return json(200, { title: item.title })
    },
  })
  return { host, counters, created }
}

const INFERRED_READ =
  "return await kovo.matrix({ owner: 'alice', probes: ['bob'], create: { method: 'POST', url: '/items', " +
  "json: { title: '{{victimCanary}}' } }, bind: '/id', template: '/items/{{id}}' })"

type CellView = { readonly status: string }

describe('real prove host: the unified schema end to end', () => {
  test('an inferred read matrix leaks on the vulnerable app and never on the clean twin (0 FP)', async () => {
    const vuln = itemsHost(false)
    const out = await vuln.host.runExploreScript({ script: INFERRED_READ })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const result = out.returnValue as { mode: string; cells: readonly CellView[] }
    assert.equal(result.mode, 'read')
    assert.deepEqual(
      result.cells.map(c => c.status),
      ['leaked'],
    )
    assert.equal(vuln.counters.get('coding_prove.matrix.mode_inferred'), 1)
    assert.equal(vuln.counters.get('coding_prove.matrix.mode_inferred.read'), 1)
    const clean = itemsHost(true)
    const twin = await clean.host.runExploreScript({ script: INFERRED_READ })
    assert.equal(twin.ok, true, JSON.stringify(twin.error))
    const twinCells = (twin.returnValue as { cells: readonly CellView[] }).cells
    assert.deepEqual(
      twinCells.map(c => c.status),
      ['denied'],
    )
  })

  test('script kovo.mint handles re-mint per row; the retired plaintext is never sent', async () => {
    const vuln = itemsHost(false)
    const out = await vuln.host.runExploreScript({
      script:
        "const v = kovo.mint('victimCanary')\n" +
        "const m = kovo.mint('mutationCanary')\n" +
        "return await kovo.matrix({ owner: 'alice', probes: ['bob', 'carol'], create: { method: 'POST', " +
        "url: '/items', json: { title: v } }, bind: '/id', beforeRead: '/items/{{id}}', template: { method: " +
        "'PATCH', url: '/items/{{id}}', json: { title: m } } })",
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const result = out.returnValue as { mode: string; cells: readonly CellView[] }
    assert.equal(result.mode, 'write')
    assert.deepEqual(
      result.cells.map(c => c.status),
      ['mutated', 'mutated'],
    )
    assert.equal(vuln.created.length, 2)
    assert.notEqual(vuln.created[0], vuln.created[1], 'each row carries a fresh victim mint')
    assert.ok(
      vuln.created.every(t => !t.startsWith('__KOVO_MINT_')),
      'every handle substituted on egress',
    )
    assert.equal(vuln.counters.get('coding_prove.matrix.mint_normalized'), 2)
    assert.equal(vuln.counters.get('coding_prove.matrix.mode_inferred.write'), 1)
  })

  test('a sent handle, and a mode-less DELETE, fail closed with typed key telemetry and send nothing', async () => {
    const vuln = itemsHost(false)
    const sent = await vuln.host.runExploreScript({
      script:
        "const v = kovo.mint('victimCanary')\n" +
        "await kovo.http('alice', '/items', { method: 'POST', json: { title: v } })\n" +
        "await kovo.matrix({ owner: 'alice', create: { method: 'POST', url: '/items', json: { title: v } }, " +
        "bind: '/id', template: '/items/{{id}}' })",
    })
    assert.equal(sent.ok, false)
    assert.equal(sent.error?.reasonCode, 'sandbox_api_misuse')
    assert.equal(vuln.counters.get('coding_prove.matrix.spec_problem.mint'), 1)
    assert.equal(vuln.created.length, 1, 'only the script post was sent')
    const del = await vuln.host.runExploreScript({
      script:
        "await kovo.matrix({ owner: 'alice', create: { method: 'POST', url: '/items', json: { title: " +
        "'{{victimCanary}}' } }, bind: '/id', beforeRead: '/items/{{id}}', template: { method: 'DELETE', " +
        "url: '/items/{{id}}' } })",
    })
    assert.equal(del.ok, false)
    assert.match(del.error?.message ?? '', /cannot infer mode/)
    assert.equal(vuln.counters.get('coding_prove.matrix.spec_problem.mode'), 1)
    assert.equal(del.exchanges.length, 0)
  })
})
