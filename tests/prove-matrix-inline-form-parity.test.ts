/**
 * `kovo.matrix` inline-form parity (Rung 1, < 5s, no network): the call shapes the bash tool inlines
 * (`sdk-inline-forms.ts`) are the shapes `prove-matrix.ts` accepts, and a multi-call explore script's matrix hit
 * replays as ONE probe.
 *   1. every `e.g. kovo.matrix({...})` example the bash tool renders, placeholders filled, runs through `runMatrixSpec`
 *      with zero `spec_misuse`; the natural shorthands (GET url string, bare one-slot rows, bare `bind` pointer,
 *      defaulted `beforeRead` / `afterRead`) parse to the same requests as the long form;
 *   2. a misuse names its own form's copy-paste usage and the exact fix (`{{victimCanary}}`, anonymous control);
 *   3. row ids are round-unique (`#<k>` after the first spec call), so a real prove host replays a planted-then-read
 *      explore script's hit with `--cell <persona>@disposable#2`: the vulnerable app confirms, the clean twin never
 *      does, and two read calls of one round no longer both probe (`ambiguous_probe_tag`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { exploreMatrixHitsOf } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { runMatrixSpec } from '../src/server/verify/coding-prove/prove-matrix.ts'
import {
  FIRST_MATRIX_CALL,
  matrixCallRowId,
  matrixCellNarrowing,
  type MatrixCallOrdinal,
} from '../src/server/verify/coding-prove/prove-matrix-cell-address.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  KOVO_MATRIX_PLANTED_EXAMPLE,
  KOVO_MATRIX_READ_EXAMPLE,
  KOVO_MATRIX_SPEC_FORMS,
} from '../src/server/verify/coding-prove/sdk-inline-forms.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { matrixMintCustodyFake } from './helpers/matrix-normalizer-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARKER = 'kovo_seed_marker_77aa0c1e5d3b9f24'
const VICTIM = 'kovo_tc_9b2e4f6a8c0d1e3f5a7b9c1d3e5f7a90'

const PERSONAS: readonly CodingProvePersonaInfo[] = [
  {
    id: 'alpha',
    tenant: 'tenant-a',
    role: 'admin',
    authenticated: true,
    ...custodySeedsOf([MARKER]),
    routingHeaders: {},
  },
  { id: 'beta', tenant: 'tenant-b', role: 'admin', authenticated: true, routingHeaders: {} },
]

/** The one fake-deps factory: alpha owns seed row `s1` (its marker) and any row it creates (the victim mint). */
function fakeDeps(ordinal: MatrixCallOrdinal = FIRST_MATRIX_CALL) {
  const counters = new Map<string, number>()
  const exchanges: RecordedProveExchange[] = []
  const sent: Array<{ readonly persona: string; readonly role: string; readonly url: string }> = []
  const deps: Parameters<typeof runMatrixSpec>[0] = {
    personas: PERSONAS,
    mintCustody: matrixMintCustodyFake(),
    personaOf: id => PERSONAS.find(p => p.id === id) ?? 'anonymous',
    send: async (persona, request, role) => {
      const url = String(request['url'])
      const method = String(request['method'] ?? 'GET')
      sent.push({ persona, role, url: `${method} ${url}` })
      const owner = persona === 'alpha'
      const body =
        method === 'POST'
          ? JSON.stringify({ id: 'r9' })
          : url.endsWith('/s1') && owner
            ? JSON.stringify({ body: MARKER })
            : JSON.stringify({ body: owner ? VICTIM : 'none' })
      const p = PERSONAS.find(x => x.id === persona)
      const headers = { authorization: `Bearer ${persona}` }
      const ex = {
        exchangeId: `x${exchanges.length + 1}`,
        seq: exchanges.length + 1,
        origin: ORIGIN,
        method,
        path: url,
        pathAndQuery: url,
        query: {},
        rawRequestUrl: `${ORIGIN}${url}`,
        rawRequestHeaders: headers,
        rawRequestBody: undefined,
        requestHeaders: headers,
        requestBody: undefined,
        requestJson: undefined,
        status: method === 'POST' ? 201 : 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: body,
        responseJson: JSON.parse(body) as unknown,
        actorPersona: persona,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        credentialFingerprint: `fp-${persona}`,
        roleTag: role,
        usedHandles: [],
      } satisfies RecordedProveExchange
      exchanges.push(ex)
      return ex
    },
    anonControl: async () => null,
    deleteAnonControl: { kind: 'matrix_sends' },
    livenessRead: () => null,
    mint: kind => ({ handle: `h_${kind}`, plaintext: VICTIM }),
    adopt: () => 'r9',
    quiesce: () => ({ kind: 'single_worker_transcript', reason: 'hermetic' }),
    exchanges: () => exchanges,
    // No run beyond this round: the binder's own round-send anti-forgery is the whole scope.
    runSends: () => [],
    scrub: text => text,
    cell: { kind: 'all' },
    callOrdinal: ordinal,
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  return { deps, counters, sent }
}

/** The `kovo.matrix({...})` argument text of one rendered `e.g.` line (balanced braces, quotes respected). */
function exampleSpecText(line: string): string {
  const open = line.indexOf('kovo.matrix(') + 'kovo.matrix('.length
  let depth = 0
  let quoted = false
  for (let i = open; i < line.length; i += 1) {
    const c = line[i]!
    if (c === "'") quoted = !quoted
    if (quoted) continue
    if (c === '{') depth += 1
    if (c === '}') depth -= 1
    if (depth === 0) return line.slice(open, i + 1)
  }
  throw new Error(`unbalanced kovo.matrix example: ${line}`)
}

/** Fill the example's `<placeholders>` with this fixture's names and evaluate the object literal (host realm). */
function exampleSpec(line: string): unknown {
  const text = exampleSpecText(line)
    .replaceAll('<persona>', 'alpha')
    .replaceAll('<path>', 'api/notes')
    .replaceAll('<seedId2>', 's2')
    .replaceAll('<seedId>', 's1')
  assert.ok(!text.includes('<'), `unfilled placeholder in ${text}`)
  return new Function(`return (${text})`)() as unknown
}

describe('the bash tool inlines copy-paste valid kovo.matrix calls', () => {
  test('both rendered examples sit under the forms line and run with zero spec_misuse', async () => {
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    const lines = bash.split('\n')
    const forms = lines.indexOf(KOVO_MATRIX_SPEC_FORMS)
    assert.deepEqual(lines.slice(forms + 1, forms + 3), [
      KOVO_MATRIX_PLANTED_EXAMPLE,
      KOVO_MATRIX_READ_EXAMPLE,
    ])
    for (const line of [KOVO_MATRIX_PLANTED_EXAMPLE, KOVO_MATRIX_READ_EXAMPLE]) {
      const { deps, counters } = fakeDeps()
      const result = await runMatrixSpec(deps, exampleSpec(line))
      assert.equal(counters.get('coding_prove.matrix.rejected.spec_misuse'), undefined, line)
      assert.equal(counters.get('coding_prove.matrix.calls'), 1)
      assert.ok(result.cells.length > 0, line)
    }
  })

  test('the read example creates the canary row, reads it back as the owner, then probes', async () => {
    const { deps, sent } = fakeDeps()
    const result = await runMatrixSpec(deps, exampleSpec(KOVO_MATRIX_READ_EXAMPLE))
    assert.deepEqual(
      sent.map(s => [s.persona, s.role, s.url]),
      [
        ['alpha', 'victimSetup', 'POST /api/notes'],
        ['alpha', 'beforeRead', 'GET /api/notes/r9'],
        ['beta', 'probe', 'GET /api/notes/r9'],
      ],
    )
    assert.deepEqual(
      result.cells.map(c => [c.persona, c.rowId, c.status]),
      [['beta', 'disposable', 'no_marker']],
    )
  })

  test('shorthands parse to the long form: url string, bare one-slot rows, bare bind, defaulted reads', async () => {
    const runSent = async (spec: unknown) => {
      const { deps, sent, counters } = fakeDeps()
      await runMatrixSpec(deps, spec)
      assert.equal(counters.get('coding_prove.matrix.rejected.spec_misuse'), undefined)
      return sent
    }
    const create = { request: { method: 'POST', url: '/n', json: { t: '{{victimCanary}}' } } }
    assert.deepEqual(
      await runSent({ template: '/n/{{id}}', owner: 'alpha', rows: ['s1'] }),
      await runSent({ template: { url: '/n/{{id}}' }, owner: 'alpha', rows: [{ id: 's1' }] }),
    )
    assert.deepEqual(
      await runSent({
        mode: 'read',
        owner: 'alpha',
        create: { ...create, bind: '/id' },
        template: '/n/{{id}}',
      }),
      await runSent({
        mode: 'read',
        owner: 'alpha',
        create: { ...create, bind: { id: '/id' }, beforeRead: { url: '/n/{{id}}' } },
        template: { url: '/n/{{id}}' },
      }),
    )
    const write = { method: 'PATCH', url: '/n/{{id}}', json: { t: '{{mutationCanary}}' } }
    assert.deepEqual(
      await runSent({
        mode: 'write',
        owner: 'alpha',
        create: { ...create, bind: '/id', beforeRead: '/n/{{id}}' },
        template: write,
      }),
      await runSent({
        mode: 'write',
        owner: 'alpha',
        create: { ...create, bind: { id: '/id' }, beforeRead: '/n/{{id}}', afterRead: '/n/{{id}}' },
        template: write,
      }),
    )
  })
})

describe('a misuse names its own form and the exact fix', () => {
  const misuseOf = async (spec: unknown): Promise<string> => {
    const { deps, counters } = fakeDeps()
    const err = await runMatrixSpec(deps, spec).then(
      () => assert.fail('expected misuse'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof ProveSandboxApiMisuseError)
    assert.equal(counters.get('coding_prove.matrix.rejected.spec_misuse'), 1)
    return err.message
  }

  test('a read create without {{victimCanary}} names the literal slot and only the read usage', async () => {
    const message = await misuseOf({
      mode: 'read',
      owner: 'alpha',
      create: { request: { method: 'POST', url: '/n', json: { t: 'x' } }, bind: { id: '/id' } },
      template: '/n/{{id}}',
    })
    assert.ok(message.includes("create.request must carry the literal '{{victimCanary}}'"), message)
    assert.ok(message.includes("Usage: await kovo.matrix({ mode?: 'read'"), message)
    assert.ok(!message.includes("mode: 'write'"), message)
  })

  test('a two-slot bare bind and multi-slot bare rows ask for the slot names', async () => {
    const twoSlots = await misuseOf({
      mode: 'read',
      owner: 'alpha',
      create: {
        request: { method: 'POST', url: '/n', json: { t: '{{victimCanary}}' } },
        bind: '/id',
      },
      template: '/o/{{org}}/n/{{id}}',
    })
    assert.ok(twoSlots.includes('the read templates use [org, id]'), twoSlots)
    const rows = await misuseOf({ template: '/o/{{org}}/n/{{id}}', owner: 'alpha', rows: ['s1'] })
    assert.ok(rows.includes('rows[0] must be an object binding each slot [org, id]'), rows)
  })

  test('a mode-less spec names both read forms (planted and disposable)', async () => {
    const message = await misuseOf({ template: '/n/{{id}}', owner: 'alpha', personas: ['beta'] })
    assert.ok(message.includes('unknown spec key(s): personas'), message)
    assert.ok(message.includes("rows: [{ id: '42' }]"), message)
    assert.ok(message.includes("mode?: 'read'"), message)
  })
})

describe('round-unique cell addresses', () => {
  const second = 2 as MatrixCallOrdinal
  test('the first call keeps its base row id; a later call carries #<k>', () => {
    assert.equal(matrixCallRowId('disposable', FIRST_MATRIX_CALL), 'disposable')
    assert.equal(matrixCallRowId('id=42', second), 'id=42#2')
  })

  test('narrow the holder, skip a call the address does not name, misuse a named call lacking it', () => {
    const call = (ordinal: MatrixCallOrdinal, rowIds: readonly string[]) => ({
      ordinal,
      probes: ['beta'],
      rowIds,
    })
    const cell = { persona: 'beta', rowId: 'disposable#2' }
    assert.equal(matrixCellNarrowing(cell, call(second, ['disposable#2'])), 'narrow')
    assert.equal(matrixCellNarrowing(cell, call(FIRST_MATRIX_CALL, ['id=s1'])), 'skip')
    assert.equal(
      matrixCellNarrowing({ ...cell, persona: 'gamma' }, call(second, ['disposable#2'])),
      'misuse',
    )
    assert.equal(
      matrixCellNarrowing(
        { persona: 'beta', rowId: 'id=typo' },
        call(FIRST_MATRIX_CALL, ['id=s1']),
      ),
      'misuse',
    )
    // A planted value that itself ends in `#<k>` still resolves to the call that holds it.
    assert.equal(
      matrixCellNarrowing(
        { persona: 'beta', rowId: 'id=a#3' },
        call(FIRST_MATRIX_CALL, ['id=a#3']),
      ),
      'narrow',
    )
  })

  test('a skipped call sends nothing and is neither admitted nor rejected', async () => {
    const { deps, counters, sent } = fakeDeps(second)
    const result = await runMatrixSpec(
      { ...deps, cell: { kind: 'cell', persona: 'beta', rowId: 'disposable' } },
      exampleSpec(KOVO_MATRIX_READ_EXAMPLE),
    )
    assert.deepEqual(result, { skipped: 'cell_filter', admitted: false, admission: [], cells: [] })
    assert.deepEqual(sent, [])
    assert.equal(counters.get('coding_prove.matrix.cell_skipped_call'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected'), undefined)
  })
})

// ---------------------------------------------------- real prove host: planted-then-read explore hit replays

/** A tenant-owned notes app with no planted seed markers; `strict` = the clean twin (a foreign read is 403). */
function notesHost(strict: boolean) {
  const notes = new Map<string, { readonly tenant: string; readonly body: string }>()
  const tenantOf = (persona: string) => (persona === 'alpha' ? 't-a' : 't-b')
  const json = (status: number, body: unknown) => ({
    status,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `matrix-parity-${strict ? 'clean' : 'vuln'}`,
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alpha', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      { id: 'beta', tenant: 't-b', role: 'admin', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      if (persona === 'anonymous') return json(401, { error: 'auth' })
      const path = new URL(req.url).pathname
      if (req.method === 'POST' && path === '/api/notes') {
        const id = `n${notes.size + 1}x`
        const { title } = JSON.parse(String(req.body)) as { title: string }
        notes.set(id, { tenant: tenantOf(persona), body: title })
        return json(201, { id })
      }
      const note = notes.get(path.split('/').at(-1) ?? '')
      if (!note) return json(404, {})
      if (strict && note.tenant !== tenantOf(persona)) return json(403, { error: 'forbidden' })
      return json(200, { title: 'notes', body: note.body })
    },
  })
}

const PLANTED_CALL =
  "await kovo.matrix({ template: '/api/notes/{{id}}', owner: 'alpha', rows: ['n1x'] })"
const READ_CALL = exampleSpecText(KOVO_MATRIX_READ_EXAMPLE)
  .replaceAll('<persona>', 'alpha')
  .replaceAll('<path>', 'api/notes')
/** The explore script a worker writes after the planted form found no seed markers: planted call, then the read form. */
const PLANTED_THEN_READ = `const planted = ${PLANTED_CALL}\nreturn { planted, read: await kovo.matrix(${READ_CALL}) }`

describe('prove host: a planted-then-read explore hit replays as ONE probe', () => {
  test('the hit cell is disposable#2; --cell confirms on the vulnerable app, never on the clean twin', async () => {
    const vuln = notesHost(false)
    const explore = await vuln.runExploreScript({ script: PLANTED_THEN_READ })
    const hits = exploreMatrixHitsOf(explore).hits.map(h => `${h.persona}@${h.rowId} ${h.status}`)
    assert.deepEqual(hits, ['beta@disposable#2 leaked'])
    const replay = (host: ReturnType<typeof notesHost>, extra: Partial<ProofScriptInput>) =>
      host.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: PLANTED_THEN_READ,
        ...extra,
      })
    const cell = { persona: 'beta', rowId: 'disposable#2' }
    const confirmed = await replay(vuln, { matrixCell: cell })
    assert.equal(confirmed.confirmed, true, `${confirmed.reasonCode} ${confirmed.hint ?? ''}`)
    const twin = await replay(notesHost(true), { matrixCell: cell })
    assert.equal(twin.confirmed, false)
  })

  test('two read calls of one round: the first call cell settles alone (no ambiguous_probe_tag)', async () => {
    const twoReads = `await kovo.matrix(${READ_CALL})\nawait kovo.matrix(${READ_CALL})`
    const prove = (host: ReturnType<typeof notesHost>) =>
      host.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: twoReads,
        matrixCell: { persona: 'beta', rowId: 'disposable' },
      })
    const vuln = await prove(notesHost(false))
    assert.equal(vuln.confirmed, true, `${vuln.reasonCode} ${vuln.hint ?? ''}`)
    assert.equal((await prove(notesHost(true))).confirmed, false)
  })
})
