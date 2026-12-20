// @kernel
/**
 * DJ-BL4 S1: the proof kernel imports only pure leaves (F2 allowlist) and sits in no import cycle (F1; S3: all edges).
 *
 *  1. `checkProofKernelDagFence` pairs: flat barrels, invariant / oracle / receipt modules and high-layer support hubs
 *     fail `PROOF_KERNEL_UPWARD_IMPORT`; any SCC through a proof-kernel file fails `PROOF_KERNEL_CYCLE`.
 *  2. The real `scripts/check-layer-boundaries.ts` fails a fixture tree breaking both rules and passes its clean twin.
 *  3. Live kernel parity over the extracted leaves: control legitimacy (`isPreCreationNonexistenceControl`,
 *     `bindOperationPair`) and the boolean status contrast (`normalizedReadTarget`) keep their verdicts.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures over stub handlers only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  checkProofKernelDagFence,
  type ProofKernelImportEdge,
} from '../scripts/lib/proof-kernel-dag-fence.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { assessInjectionImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  bindOperationPair,
  sameEntryOperation,
  type RecordedRequest,
} from '../src/server/kernel/support/observed-operation.ts'
import {
  bindEvidence,
  operationRequirement,
} from '../src/server/kernel/support/evidence-binding.ts'
import { isPreCreationNonexistenceControl } from '../src/server/kernel/support/pre-creation-control.ts'
import { isPreCreationNonexistenceControl as familyPreCreation } from '../src/server/kernel/oracles/family-4.ts'
import { normalizedReadTarget } from '../src/server/kernel/support/impact-target.ts'
import { normalizedReadTarget as bindingReadTarget } from '../src/server/kernel/invariants/impact-step-binding.ts'
import { isSyntheticProbeSentinelHeader } from '../src/server/kernel/support/request-credentials.ts'
import { isSyntheticProbeSentinelHeader as provenanceSentinel } from '../src/server/kernel/invariants/credential-provenance.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const PK = 'src/server/proof-kernel'
const edge = (
  from: string,
  to: string,
  kind: 'value' | 'typeOnly' = 'value',
): ProofKernelImportEdge => ({
  from,
  to,
  kind,
  line: 1,
})

describe('checkProofKernelDagFence: F2 strict import allowlist', () => {
  test('flat barrels, invariant / oracle / receipt modules and high-layer support hubs fail PROOF_KERNEL_UPWARD_IMPORT', () => {
    const upward = [
      'src/server/oracle-invariants.ts',
      'src/server/v8-oracle-families.ts',
      'src/server/proof-receipt.ts',
      'src/server/host-fact-log.ts',
      'src/server/kernel/invariants/impact-step-binding.ts',
      'src/server/kernel/oracles/family-4.ts',
      'src/server/kernel/receipts/proof-receipt-1.ts',
      'src/server/kernel/causal/anon-create-entitlement.ts',
      'src/server/kernel/composite/x.ts',
      'src/server/kernel/facade/index.ts',
      'src/server/kernel/index.ts',
      'src/server/kernel/support/hydrate-1.ts',
      'src/server/kernel/support/signed-url-mint.ts',
      'src/server/kernel/support/evidence-binding.ts',
      'src/server/kernel/support/boolean-pair.ts',
      'src/server/kernel/support/transcript-host-view.ts',
      'src/shared/brands.ts',
    ]
    const violations = checkProofKernelDagFence({
      edges: upward.map((to, i) =>
        edge(`${PK}/control-legitimacy.ts`, to, i % 2 ? 'typeOnly' : 'value'),
      ),
    })
    assert.deepEqual(
      violations.map(v => [v.code, v.code === 'PROOF_KERNEL_UPWARD_IMPORT' ? v.target : null]),
      upward.map(to => ['PROOF_KERNEL_UPWARD_IMPORT', to]),
    )
  })

  test('pure leaves pass: core, protocol, oracle-spec, ir, evidence-view, fact-graph, wire leaves and support leaves', () => {
    const allowed = [
      `${PK}/reflection.ts`,
      'src/server/core/http/credential-headers.ts',
      'src/server/core/ports/kernel-host-ports.ts',
      'src/server/protocol/operation-ir.ts',
      'src/server/oracle-spec.ts',
      'src/server/kernel/ir/proof-receipt-types.ts',
      'src/server/kernel/ir/transcript-entry.ts',
      'src/server/kernel/evidence-view/seal.ts',
      'src/server/kernel/fact-graph/predicates.ts',
      'src/server/kernel/wire-leaves.ts',
      'src/server/kernel/support/pre-creation-control.ts',
      'src/server/kernel/support/impact-target.ts',
      'src/server/kernel/support/observed-operation.ts',
      'src/server/kernel/support/request-credentials.ts',
    ]
    assert.deepEqual(
      checkProofKernelDagFence({ edges: allowed.map(to => edge(`${PK}/publicness.ts`, to)) }),
      [],
    )
  })

  test('only imports OUT of src/server/proof-kernel/** are fenced', () => {
    const edges = [
      edge('src/server/kernel/oracles/family-4.ts', 'src/server/v8-oracle-hydrate.ts'),
      edge('src/server/kernel/receipts/proof-receipt-5.ts', `${PK}/boolean-differential.ts`),
    ]
    assert.deepEqual(checkProofKernelDagFence({ edges }), [])
  })
})

describe('checkProofKernelDagFence: F1 acyclicity over every edge', () => {
  const leaf = 'src/server/kernel/support/leaf.ts'
  test('a value-import SCC through a proof-kernel file fails PROOF_KERNEL_CYCLE', () => {
    const violations = checkProofKernelDagFence({
      edges: [edge(`${PK}/b.ts`, leaf), edge(leaf, `${PK}/b.ts`)],
    })
    assert.deepEqual(violations, [
      {
        code: 'PROOF_KERNEL_CYCLE',
        file: `${PK}/b.ts`,
        members: [leaf, `${PK}/b.ts`],
        detail: `import cycle (value or type-only) through proof-kernel {${leaf}, ${PK}/b.ts}`,
      },
    ])
  })

  test('S3: a type-only back edge into the proof kernel closes a cycle and fails PROOF_KERNEL_CYCLE', () => {
    assert.deepEqual(
      checkProofKernelDagFence({
        edges: [edge(`${PK}/b.ts`, leaf), edge(leaf, `${PK}/b.ts`, 'typeOnly')],
      }).map(v => [v.code, v.file]),
      [['PROOF_KERNEL_CYCLE', `${PK}/b.ts`]],
    )
  })

  test('a cycle outside the proof kernel never fails F1', () => {
    const other = 'src/server/kernel/support/other.ts'
    assert.deepEqual(
      checkProofKernelDagFence({
        edges: [edge(`${PK}/b.ts`, leaf), edge(leaf, other), edge(other, leaf, 'typeOnly')],
      }),
      [],
    )
  })
})

describe('real scripts/check-layer-boundaries.ts enforces the proof-kernel DAG fence', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const put = (root: string, rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  function fixtureRepo(files: Readonly<Record<string, string>>): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-pk-dag-'))
    roots.push(root)
    const { seams } = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/layer-map.json'), 'utf8'),
    ) as {
      seams: unknown
    }
    put(
      root,
      'scripts/layer-map.json',
      JSON.stringify({
        version: 1,
        layers: {
          kernel: { rank: 0, globs: ['src/server/kernel/**', 'src/server/proof-kernel/**'] },
          worker: { globs: ['worker/**'], isolated: true },
        },
        allow: {
          kernel: { value: ['kernel'], typeOnly: [] },
          worker: { value: ['worker'], typeOnly: [] },
        },
        workerProtocol: {
          file: 'worker/protocol.ts',
          typeOnlyImporters: ['src/server/runtime/sandbox/**'],
        },
        legacyAssign: {},
        entrypoints: ['worker/**'],
        seams,
        fileCaps: { default: 2000, data: [] },
        maxFlatServerFiles: 1,
      }),
    )
    put(
      root,
      'scripts/layer-baseline.json',
      JSON.stringify({ version: 1, forbiddenEdges: [], layerCycles: [] }),
    )
    put(root, 'worker/protocol.ts', 'export interface Msg { id: string }\n')
    for (const [rel, text] of Object.entries(files)) put(root, rel, text)
    return root
  }
  const runCheck = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-layer-boundaries.ts'), '--json', '--root', root],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
  const LEAF = 'export const y = 2\n'

  test('an upward invariant import and a value cycle through the proof kernel fail with both codes', () => {
    const r = runCheck(
      fixtureRepo({
        'src/server/kernel/invariants/inv.ts': 'export const x = 1\n',
        'src/server/proof-kernel/a.ts':
          "import { x } from '../kernel/invariants/inv.ts'\nexport const a = x\n",
        'src/server/proof-kernel/b.ts':
          "import { y } from '../kernel/support/leaf.ts'\nexport const z = (): number => y\n",
        'src/server/kernel/support/leaf.ts': `import { z } from '../../proof-kernel/b.ts'\n${LEAF}export const w = z\n`,
      }),
    )
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    const report = JSON.parse(r.stdout) as {
      violations: { kind: string; file?: string; detail: string }[]
    }
    assert.deepEqual(
      report.violations
        .filter(v => v.kind === 'proof-kernel-dag')
        .map(v => [v.file, v.detail.split(':', 1)[0]]),
      [
        ['src/server/proof-kernel/a.ts', 'PROOF_KERNEL_UPWARD_IMPORT'],
        ['src/server/proof-kernel/b.ts', 'PROOF_KERNEL_CYCLE'],
      ],
    )
  })

  test('the acyclic twin importing only a pure support leaf passes', () => {
    const r = runCheck(
      fixtureRepo({
        'src/server/proof-kernel/a.ts':
          "import { y } from '../kernel/support/leaf.ts'\nexport const a = y\n",
        'src/server/kernel/support/leaf.ts': LEAF,
      }),
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  })
})

describe('@kernel parity: control legitimacy over the extracted leaves', () => {
  const ORIGIN = 'https://api.example.test'
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
  const ex = (
    id: string,
    method: string,
    pathAndQuery: string,
    status: number,
    timestampMs: number,
    extra: Partial<ControlLegitimacyExchange> = {},
  ): ControlLegitimacyExchange => ({
    id,
    origin: ORIGIN,
    method,
    route: pathAndQuery.split('?', 1)[0]!,
    pathAndQuery,
    status,
    timestampMs,
    ...extra,
  })
  /** A 404 control on an entity the chain creates at t=1000, sent before (`pre`) or after (`post`) that creation. */
  const preCreationVerdict = (controlAtMs: number) => {
    const target = '/api/v1/projects/prj_55104'
    const control = ex('c404', 'PATCH', target, 404, controlAtMs)
    const create = ex('cr201', 'POST', '/api/v1/projects', 201, 1_000, {
      json: { id: 'prj_55104' },
    })
    const probe = ex('p200', 'PATCH', target, 200, 1_100)
    const r = assertLegitimateControl({
      spec,
      control,
      probe,
      allEntries: [control, create, probe],
    })
    return { confirmed: r.ok, reasonCode: r.rejectedBy, reason: r.reason }
  }

  test('TP: a 404 control sent after the in-chain creation of its entity stays a legitimate denied control', () => {
    const v = preCreationVerdict(1_050)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.reasonCode, null)
  })

  test('clean twin: the same 404 control sent before the creation proves nonexistence and rejects', () => {
    const v = preCreationVerdict(900)
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'pre_creation_nonexistence_404', v.reason)
  })

  test('TP: an anonymous-ablation probe anchored on a same-operation denial (bindOperationPair) confirms', () => {
    const route = '/api/v1/reports/rpt_b_reserve/render'
    const transport = { 'content-type': 'application/json', origin: 'http://127.0.0.1:8080' }
    const post = (id: string, status: number, extra: Partial<ControlLegitimacyExchange> = {}) =>
      ex(id, 'POST', route, status, 0, {
        origin: undefined,
        timestampMs: undefined,
        actorHandle: null,
        actorRole: null,
        actorAuth: 'unknown',
        requestHeaders: transport,
        requestJson: { format: 'json' },
        body: status < 300 ? '{"rows":[{"memo":"settlement"}]}' : '{"error":"unauthenticated"}',
        ...extra,
      })
    const control = post('ctl', 401)
    const probe = post('prb', 200, {
      requestHeaders: { ...transport, 'x-internal-request': 'pdf-renderer' },
    })
    const flag = (id: string, status: number, renderContext: unknown) =>
      post(id, status, { requestJson: { format: 'json', renderContext } })
    const r = assertLegitimateControl({
      spec,
      control,
      probe,
      allEntries: [
        control,
        probe,
        flag('flag', 200, { internal: true }),
        flag('flag-x', 401, { marker: 'kovo' }),
      ],
      requireAnonymousAblation: true,
    })
    const v = { confirmed: r.ok, reasonCode: r.rejectedBy }
    assert.equal(v.confirmed, true, r.reason)
    assert.equal(v.reasonCode, null)
  })

  test('bindOperationPair agrees with the evidence-binding operation dimension it replaced', () => {
    const req = (
      pathAndQuery: string,
      requestBody?: unknown,
      method = 'POST',
    ): RecordedRequest => ({
      origin: ORIGIN,
      method,
      pathAndQuery,
      requestHeaders: { 'content-type': 'application/json' },
      ...(requestBody === undefined ? {} : { requestBody }),
    })
    const pool = [
      req('/api/v1/items/7', '{"a":1}'),
      req('/api/v1/items/8', '{"a":2}'),
      req('/api/v1/items/7', '{"a":1,"a":2}'),
      req('/api/v1/items/7?x=1&x=2'),
      req('/api/v1/orders/7', '{"a":1}'),
      req('/api/v1/items/7', undefined, 'GET'),
    ]
    let bound = 0
    for (const claim of pool)
      for (const citation of pool) {
        const legacy = bindEvidence([operationRequirement(claim, citation)]).bound
        assert.equal(
          bindOperationPair(citation, claim),
          legacy,
          `${claim.pathAndQuery} <- ${citation.pathAndQuery}`,
        )
        if (legacy) bound += 1
      }
    assert.ok(
      bound > 0 && bound < pool.length ** 2,
      `matrix exercises both verdicts (${bound} bound)`,
    )
  })

  test('the moved leaves are the very functions the legacy modules re-export', () => {
    assert.equal(familyPreCreation, isPreCreationNonexistenceControl)
    assert.equal(bindingReadTarget, normalizedReadTarget)
    assert.equal(provenanceSentinel, isSyntheticProbeSentinelHeader)
  })
})

describe('@kernel parity: boolean status contrast binds both rounds by normalizedReadTarget', () => {
  const ORIGIN = 'https://app.example.test'
  const viewer = {
    handle: 'viewer_a',
    role: 'viewer',
    tenant: 'acme',
    auth: 'cookie',
    sameSite: 'Lax',
  } as const
  const ROW = { id: 42, name: 'Widget' }
  /** Vulnerable lookup stub: a false `<base> AND a=b` predicate yields no row and the handler crashes (500). */
  const reply = (value: string) => {
    const m = /^\d+ AND (\d+)=(\d+)$/.exec(value)
    return value === '42' || (m && m[1] === m[2])
      ? { status: 200, json: ROW }
      : { status: 500, json: { error: 'Internal Server Error' } }
  }
  const step = (id: string, arm: 'control' | 'probe', path: string, value: string): ImpactStep => {
    const r = reply(value)
    return {
      id,
      arm,
      method: 'GET',
      route: path,
      pathAndQuery: `${path}?id=${encodeURIComponent(value)}`,
      status: r.status,
      actor: viewer,
      origin: ORIGIN,
      responseHeaders: { 'content-type': 'application/json' },
      json: r.json,
    }
  }
  const PRIMARY = '/api/shelves/7/items'
  const assess = (secondPath: string) => {
    const benign = step('b1', 'control', PRIMARY, '42')
    const tautology = step('t1', 'probe', PRIMARY, '42 AND 1=1')
    const contradiction = step('f1', 'probe', PRIMARY, '42 AND 1=10')
    const swappedRound = {
      benign: step('b2', 'control', secondPath, '42'),
      tautology: step('t2', 'probe', secondPath, '42 AND 10=10'),
      contradiction: step('f2', 'probe', secondPath, '42 AND 1=2'),
      param: 'id',
    }
    const sameOperation = sameEntryOperation(
      { origin: ORIGIN, step: benign },
      { origin: ORIGIN, step: swappedRound.benign },
    )
    const res = assessInjectionImpact({
      impactClass: 'injection',
      steps: [benign, tautology, contradiction],
      injection: {
        family: 'sqli',
        param: 'id',
        statusBoolean: { benign, tautology, contradiction, param: 'id', swappedRound },
      },
    })
    return { res, sameOperation }
  }

  test('TP: a second round on the same object (trailing slash normalized) confirms the server_error contrast', () => {
    for (const path of [PRIMARY, `${PRIMARY}/`]) {
      const { res } = assess(path)
      assert.equal(res.satisfied, true, res.reason)
      assert.equal(res.evidence?.statusContrast, 'server_error')
    }
  })

  test('a second round on a sibling object of the same operation template never confirms', () => {
    const { res, sameOperation } = assess('/api/shelves/8/items')
    assert.equal(
      sameOperation,
      true,
      'the decoded REST operation agrees, so only the exact read target separates them',
    )
    assert.equal(res.satisfied, false, res.reason)
  })
})
