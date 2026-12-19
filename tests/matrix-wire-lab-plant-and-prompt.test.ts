/**
 * MATRIX-WIRE (a): `kovo.matrix(spec)` reaches every coding-swarm worker on turn 0 and every spec call is counted.
 * Rung 1, hermetic, `$0`, well under 5s:
 *
 *   - the bash tool's opening host-builtin list names both spec forms (planted-row reads and disposable-row
 *     write / delete), rendered once from `KOVO_MATRIX_SPEC_FORMS`, for the Root and both child session kinds;
 *   - registered seed markers stay host custody: the prompt is byte-identical with and without them (no canary-only
 *     anchor doctrine);
 *   - `runMatrixSpec` counts `coding_prove.matrix.calls` per call, then `.admitted`, or `.rejected` plus one
 *     `.rejected.<reason>` per distinct closed reason (spec misuse, planted-row admission, disposable-row gate).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { runMatrixSpec } from '../src/server/verify/coding-prove/prove-matrix.ts'
import { FIRST_MATRIX_CALL } from '../src/server/verify/coding-prove/prove-matrix-cell-address.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { KOVO_MATRIX_SPEC_FORMS } from '../src/server/verify/coding-prove/sdk-inline-forms.ts'
import { matrixMintCustodyFake } from './helpers/matrix-normalizer-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

const ORIGIN = 'https://app.test'
const MARKER = 'kovo_tc_0123456789abcdef0123456789abcdef'

// ---------------------------------------------------------------------------------------------- turn-0 surface

function promptFor(personas: readonly SwarmFloorPersona[], kind: SwarmSessionKind): string {
  return buildWorkerSystemPrompt(
    {
      repo: null,
      allowedOrigins: [ORIGIN],
      personas,
      kernel: { listOracles: () => ['cross_tenant_read'] },
      telemetry: { recordCounter: () => undefined },
    },
    ORIGIN,
    kind,
  )
}

const floorPersona = (
  id: string,
  tenant: string,
  markers: readonly string[],
): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant,
  role: 'member',
  ...(markers.length > 0 ? { canaryMarkers: [...markers] } : {}),
})

describe('turn-0 surface: kovo.matrix in the opening tool list and run facts', () => {
  test('the bash tool description lists both kovo.matrix spec forms exactly once', () => {
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    assert.equal(bash.split('\n').filter(line => line === KOVO_MATRIX_SPEC_FORMS).length, 1)
    assert.ok(
      KOVO_MATRIX_SPEC_FORMS.includes('kovo.matrix({ template, owner, rows, probes?, control? })'),
    )
    assert.ok(KOVO_MATRIX_SPEC_FORMS.includes("kovo.matrix({ mode: 'write' | 'delete', create: {"))
    assert.doesNotMatch(bash, /--mode <mode>.*--mode <mode>/s)
  })

  test('registered seed markers never change the prompt (no canary-only doctrine)', () => {
    const marked = [
      floorPersona('alice', 'tenant-a', [MARKER]),
      floorPersona('bob', 'tenant-b', []),
    ]
    const bare = [floorPersona('alice', 'tenant-a', []), floorPersona('bob', 'tenant-b', [])]
    for (const kind of ['root', 'child_verify'] as const) {
      assert.equal(promptFor(marked, kind), promptFor(bare, kind), kind)
      assert.ok(!promptFor(marked, kind).includes(MARKER), kind)
    }
  })
})

// ---------------------------------------------------------------------------------------------- call telemetry

const PERSONAS: readonly CodingProvePersonaInfo[] = [
  {
    id: 'alice',
    tenant: 'tenant-a',
    role: 'member',
    authenticated: true,
    ...custodySeedsOf([MARKER]),
    routingHeaders: {},
  },
  { id: 'bob', tenant: 'tenant-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 'tenant-c', role: 'member', authenticated: true, routingHeaders: {} },
]

/** A loopback-shaped app: `served(persona, url)` decides the status + body each recorded exchange carries. */
function matrixDeps(served: (persona: string, url: string) => { status: number; body: string }) {
  const counters = new Map<string, number>()
  const exchanges: RecordedProveExchange[] = []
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
      const url = String(request['url'])
      const { status, body } = served(persona, url)
      const p = PERSONAS.find(x => x.id === persona)
      const ex: RecordedProveExchange = {
        exchangeId: `x${exchanges.length + 1}`,
        seq: exchanges.length + 1,
        origin: ORIGIN,
        method: 'GET',
        path: url,
        pathAndQuery: url,
        query: {},
        rawRequestUrl: `${ORIGIN}${url}`,
        rawRequestHeaders: {},
        rawRequestBody: undefined,
        requestHeaders: {},
        requestBody: undefined,
        requestJson: undefined,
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
    livenessRead: () => null,
    mint: kind => ({ handle: `h_${kind}`, plaintext: `kovo_tc_${kind}_00000000000000000000` }),
    adopt: () => '1',
    quiesce: () => ({ kind: 'single_worker_transcript', reason: 'hermetic' }) as never,
    exchanges: () => exchanges,
    // No run beyond this round: the binder's own round-send anti-forgery is the whole scope.
    runSends: () => [],
    scrub: text => text,
    cell: { kind: 'all' },
    callOrdinal: FIRST_MATRIX_CALL,
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  return { deps, counters }
}

const leakyApp = (_persona: string, url: string) =>
  url === '/items/7'
    ? { status: 200, body: JSON.stringify({ id: 7, note: MARKER }) }
    : { status: 404, body: '{"error":"not_found"}' }

const PLANTED = (rows: string) =>
  `{"template":{"url":"/items/{{id}}"},"owner":"alice","rows":${rows},"probes":["bob"],"control":"none"}`

describe('runMatrixSpec: per-call admitted / rejected counters with closed reasons', () => {
  test('an admitted planted-row call counts calls + admitted, no rejection', async () => {
    const { deps, counters } = matrixDeps(leakyApp)
    const result = await runMatrixSpec(deps, JSON.parse(PLANTED('[{"id":"7"}]')))
    assert.equal(result.admitted, true)
    assert.equal(counters.get('coding_prove.matrix.calls'), 1)
    assert.equal(counters.get('coding_prove.matrix.admitted'), 1)
    assert.equal(counters.has('coding_prove.matrix.rejected'), false)
  })

  test('a rejected planted-row call counts each distinct row reason once', async () => {
    const { deps, counters } = matrixDeps(leakyApp)
    const result = await runMatrixSpec(deps, JSON.parse(PLANTED('[{"id":"8"},{"id":"9"}]')))
    assert.equal(result.admitted, false)
    assert.equal(counters.get('coding_prove.matrix.calls'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected.owner_not_2xx'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected.marker_not_in_response'), 1)
    assert.equal(counters.has('coding_prove.matrix.admitted'), false)
  })

  test('an owner without planted markers is rejected as owner_has_no_planted_markers, no request sent', async () => {
    const { deps, counters } = matrixDeps(leakyApp)
    const spec = JSON.parse(PLANTED('[{"id":"7"}]')) as Record<string, unknown>
    await runMatrixSpec(deps, { ...spec, owner: 'bob', probes: ['carol'] })
    assert.equal(counters.get('coding_prove.matrix.rejected.owner_has_no_planted_markers'), 1)
    assert.equal(deps.exchanges().length, 0)
  })

  test('spec misuse counts calls + rejected.spec_misuse and still throws the typed misuse', async () => {
    const { deps, counters } = matrixDeps(leakyApp)
    await assert.rejects(
      runMatrixSpec(deps, {
        template: { url: '/items/{{id}}' },
        owner: 'alice',
        rows: [],
        bogus: 1,
      }),
      ProveSandboxApiMisuseError,
    )
    assert.equal(counters.get('coding_prove.matrix.calls'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected.spec_misuse'), 1)
  })

  test('a rejected disposable-row gate counts the gate reasons', async () => {
    const { deps, counters } = matrixDeps(() => ({ status: 200, body: '{"id":1}' }))
    const result = await runMatrixSpec(deps, {
      mode: 'delete',
      create: {
        request: { method: 'POST', url: '/items', json: { title: '{{victimCanary}}' } },
        bind: { id: '/id' },
        beforeRead: { url: '/items/{{id}}' },
        afterRead: { url: '/items/{{id}}' },
      },
      template: { method: 'DELETE', url: '/items/{{id}}' },
      owner: 'alice',
      probes: ['bob'],
      control: 'none',
    })
    assert.equal(result.admitted, false)
    assert.equal(counters.get('coding_prove.matrix.calls'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected'), 1)
    assert.equal(counters.get('coding_prove.matrix.rejected.victim_canary_not_in_readback'), 1)
  })
})
