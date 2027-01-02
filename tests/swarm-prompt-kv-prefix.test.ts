/**
 * Static-first session KV prefix (BL-R5-HARNESS-SIGNOFF-2 -> a; C47-MWPI W1-S4 Universal Root Agent). Rung 1,
 * hermetic, `$0`, well under 5s: renders the real prompt builders.
 *
 *   - two runs on different targets / origins / personas / oracles share a byte-identical >= 4 KB worker prefix that
 *     ends before the first per-run fact (cross-run KV-cache reuse);
 *   - a worker runtime missing any required fact fails closed (no silent script-less or origin-less prompt);
 *   - the Root shares the Script API with verification workers, adds Root progress and runway guidance,
 *     and is byte-identical across runs before its per-run facts;
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  buildWorkerSystemPrompt,
  NON_DESTRUCTIVE_SAFETY_RULES,
  ROOT_RUNWAY_FRAMING,
  SESSION_OPENING_TAIL,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { V8_PERSONAS } from '../src/server/verify/coding-prove/oracle-spec-v8-rows.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const KB4 = 4096
const oracleNames = ORACLE_SPEC_REGISTRY.map(spec => spec.canonicalName)

function runtime(origin: string, persona: string, oracles: readonly string[], repo: boolean) {
  return {
    repo: repo ? { root: '/repo', readFile: async () => '' } : null,
    allowedOrigins: [origin],
    personas: [
      {
        id: persona,
        authenticated: true,
        tenant: `${persona}-tenant`,
        role: `${persona}-role`,
        originAllowlist: [origin],
      },
    ],
    kernel: { listOracles: () => oracles, runProofScript: async () => ({ confirmed: false }) },
    telemetry: { recordCounter: () => {} },
  } as unknown as WorkerPromptRuntime
}

/** Everything before the per-run facts block. */
const staticHead = (prompt: string): string => {
  const end = prompt.indexOf('\nRun facts:\n')
  assert.ok(end > 0, 'per-run facts block present')
  return prompt.slice(0, end)
}

describe('worker system prompt: run-invariant static head first, per-run facts last', () => {
  const runA = { target: 'http://alpha-one.test:3000/app', origin: 'http://alpha-one.test:3000' }
  const runB = { target: 'https://beta-two.example/', origin: 'https://beta-two.example' }
  const a = buildWorkerSystemPrompt(
    runtime(runA.origin, 'owner-a', oracleNames, true),
    runA.target,
    'child_prover',
  )
  const b = buildWorkerSystemPrompt(
    runtime(
      runB.origin,
      'member-b',
      oracleNames.filter(name => name !== 'cross_tenant_read'),
      false,
    ),
    runB.target,
    'child_prover',
  )

  test('two runs share a byte-identical >= 4 KB prefix before the first target / origin string', () => {
    const shared = staticHead(a)
    assert.equal(staticHead(b), shared, 'byte-identical static head across runs and targets')
    assert.ok(Buffer.byteLength(shared) >= KB4, `shared prefix ${Buffer.byteLength(shared)} B`)
    for (const [prompt, run] of [
      [a, runA],
      [b, runB],
    ] as const) {
      const firstFact = Math.min(prompt.indexOf(run.target), prompt.indexOf(run.origin))
      assert.ok(
        firstFact > shared.length,
        'the first target / origin string follows the static head',
      )
    }
    assert.ok(
      shared.includes(CODING_SWARM_PROOF_API_PREAMBLE),
      'Script API sits in the static head',
    )
    assert.ok(a.indexOf('owner-a (tenant=owner-a-tenant, role=owner-a-role)') > shared.length)
    for (const fact of [
      'owner-a',
      'member-b',
      'Unavailable this run',
      'Unwitnessed',
      'tenant=',
      'role=',
    ])
      assert.equal(shared.includes(fact), false, fact)
  })

  test('per-run facts close the prompt, after the Script API core (no brief fallback)', () => {
    assert.ok(a.indexOf('Target: ') > a.indexOf(CODING_SWARM_PROOF_API_PREAMBLE))
    assert.match(
      a,
      new RegExp(
        String.raw`\nUnwitnessed capability \(distinct_tenants\): cross_tenant_read, cross_tenant_write, [^\n]+` +
          String.raw`\nUnwitnessed capability \(ranked_same_tenant_pair\): intra_tenant_rbac, sensitive_disclosure` +
          String.raw`\nUnwitnessed capability \(same_tenant_principal_pair\): cross_account_enrollment` +
          String.raw`\nAn unwitnessed pairing needs another principal: [^\n]+\.loginAs\([^\n]+$`,
      ),
    )
    assert.doesNotMatch(a, /Unavailable this run \(kernel\)/)
    assert.match(b, /\nUnavailable this run \(kernel\): cross_tenant_read\n/)
    assert.doesNotMatch(a, /Briefing channel|see the script API below/)
  })

  test('a runtime missing any required worker fact fails closed', () => {
    const full = runtime(runA.origin, 'p', ['bola'], false) as unknown as Record<string, unknown>
    const drops: readonly [string, () => unknown][] = [
      ['allowedOrigins', () => ({ ...full, allowedOrigins: undefined })],
      ['personas', () => ({ ...full, personas: undefined })],
    ]
    for (const [field, make] of drops) {
      assert.throws(
        () => buildWorkerSystemPrompt(make() as WorkerPromptRuntime, runA.target, 'child_prover'),
        new RegExp(`missing required worker facts: ${field.replace('.', '\\.')}$`),
        field,
      )
    }
  })
})

describe('Root system prompt: shared Script API, progress fields and runway guidance', () => {
  const rootA = buildWorkerSystemPrompt(
    runtime('http://a.test', 'pa', ['bola'], true),
    'http://a.test/',
    'root',
  )
  const rootB = buildWorkerSystemPrompt(
    runtime('https://b.test', 'pb', ['x'], false),
    'https://b.test',
    'root',
  )
  const child = buildWorkerSystemPrompt(
    runtime('http://a.test', 'pa', ['bola'], true),
    'http://a.test/',
    'child_prover',
  )

  test('the byte-identical static head has the Root progress fields, and the Script API only for a solo Root', () => {
    const head = staticHead(rootA)
    assert.equal(staticHead(rootB), head)
    const solo = staticHead(
      buildWorkerSystemPrompt(
        runtime('http://a.test', 'pa', ['bola'], true),
        'http://a.test/',
        'root_solo',
      ),
    )
    assert.ok(solo.includes(CODING_SWARM_PROOF_API_PREAMBLE), 'a solo Root probes and proves')
    assert.ok(solo.includes(renderRootProgressLegend()) && solo.includes(ROOT_RUNWAY_FRAMING))
    assert.equal(head.includes(CODING_SWARM_PROOF_API_PREAMBLE), false, 'its workers prove')
    assert.ok(
      head.includes(renderRootProgressLegend()),
      'the typed Root footer legend sits in the Root head',
    )
    assert.match(
      head,
      /left: \$<usd> \(<pct>%\) \/ <sec>s.*confirmed: .*anchored_dirs: .*unsent_operations: /s,
    )
    assert.ok(head.includes(ROOT_RUNWAY_FRAMING), 'static runway framing sits in the Root head')
    assert.equal(staticHead(child).includes(ROOT_RUNWAY_FRAMING), false, 'children get no framing')
    assert.match(head, /route_ledger: .*live_routes: .*route_coverage: /s)
  })

  test('opening tails are one-line kickers: every doctrine line rides the KV-shared static head', () => {
    const strata = 'A 403/404 for one persona settles only its (tenant, role) stratum'
    const unproved = 'Settle every non-owner or lower-privilege live 2xx via kovo-run --prove'
    for (const kind of ['root', 'root_solo', 'child_prover'] as const) {
      const tail = SESSION_OPENING_TAIL[kind]
      assert.equal(tail.split('\n').length, 1, kind)
      for (const gone of [
        strata,
        unproved,
        'kovo-board fact',
        'blind empty-body',
        '[host progress]',
      ])
        assert.equal(tail.includes(gone), false, `${kind}: ${gone}`)
    }
    for (const prompt of [rootA, rootB, child]) {
      assert.equal(staticHead(prompt).includes(strata), false, 'hunting hint deleted')
      assert.equal(staticHead(prompt).includes(unproved), false, 'hunting hint deleted')
      assert.ok(
        staticHead(prompt).includes(NON_DESTRUCTIVE_SAFETY_RULES),
        'the two operational safety lines ride every head',
      )
    }
    assert.ok(
      staticHead(child).includes('kovo-board fact'),
      'board visibility rides the child head',
    )
  })
})

test('session heads stay byte-identical across rebuilds and targets; no post-confirm escalation prose rides any', () => {
  const build = (kind: 'root' | 'root_solo' | 'child_prover', origin: string) =>
    buildWorkerSystemPrompt(runtime(origin, 'p', oracleNames, true), `${origin}/`, kind)
  for (const kind of ['root', 'root_solo', 'child_prover'] as const) {
    const first = staticHead(build(kind, 'http://a.test'))
    // A later turn / checkpoint reset re-renders the prompt; the head never drifts across rebuilds or targets.
    assert.equal(staticHead(build(kind, 'http://a.test')), first, kind)
    assert.equal(staticHead(build(kind, 'https://b.example')), first, kind)
    // The leaked-token recipe stays reachable through the preamble Recipes lines of a session that proves; the escalation
    // paragraph is gone.
    assert.equal(first.includes('foothold, not an endpoint'), false, kind)
    assert.equal(first.includes("kovo.delivery('smtp', { to: inbox })"), kind !== 'root', kind)
    assert.doesNotMatch(first, /kovo\.(?:chain|hop|bindFromHop)\b/, kind)
  }
})

describe('capability manifest run facts: Tier-1 head byte-identical across run topologies', () => {
  type Persona = { id: string; tenant: string; role: string }
  const variant = (personas: readonly Persona[], oracles: readonly string[]) =>
    ({
      repo: sourceRepoPort(),
      allowedOrigins: ['http://a.test'],
      personas: personas.map(p => ({ ...p, authenticated: true })),
      kernel: { listOracles: () => oracles },
      telemetry: { recordCounter: () => {} },
    }) as unknown as WorkerPromptRuntime
  const t1 = { id: 'p1', tenant: 't1', role: 'admin' }
  const t1b = { id: 'p2', tenant: 't1', role: 'member' }
  const t2 = { id: 'p3', tenant: 't2', role: 'member' }
  // Host capability toggles reach the prompt only as the kernel's advertised oracle list (a run without an FS
  // sentinel mount, OOB broker or bound browser advertises fewer oracles); persona topology varies 0 / 1 / 2 tenants.
  const fsOff = oracleNames.filter(name => name !== 'file_boundary')
  const variants = {
    zeroTenants: variant([], oracleNames),
    oneTenant: variant([t1, t1b], oracleNames),
    twoTenants: variant([t1, t1b, t2], oracleNames),
    oneTenantFsOff: variant([t1], fsOff),
    twoTenantsHostOff: variant(
      [t1, t2],
      fsOff.filter(name => name !== 'oob_custody'),
    ),
  }
  // Every oracle whose registry pairing (route or v8 family) needs two tenants.
  const crossTenant = ORACLE_SPEC_REGISTRY.filter(s =>
    s.kind === 'route'
      ? s.personas === 'cross_tenant'
      : V8_PERSONAS[s.canonicalName as keyof typeof V8_PERSONAS] === 'cross_tenant',
  ).map(s => s.canonicalName)
  const facts = (prompt: string) => prompt.slice(prompt.indexOf('\nRun facts:\n'))
  const factLine = (prompt: string, lead: string) =>
    facts(prompt)
      .split('\n')
      .find(line => line.startsWith(lead))
  const missingLine = (prompt: string, key: string) =>
    factLine(prompt, `Unwitnessed capability (${key}): `)

  for (const kind of ['root', 'root_solo', 'child_prover'] as const) {
    test(`${kind}: kvPrefixDriftCount === 0 across 0/1/2-tenant and FS/OOB on/off runs`, () => {
      const heads = Object.values(variants).map(rt =>
        staticHead(buildWorkerSystemPrompt(rt, 'http://a.test/', kind)),
      )
      const kvPrefixDriftCount = heads.filter(head => head !== heads[0]).length
      assert.equal(kvPrefixDriftCount, 0)
      for (const fact of [
        'distinct_tenants',
        'ranked_same_tenant_pair',
        'typedDenial=false',
        'peer_pivot=',
      ])
        assert.equal(heads[0]!.includes(fact), false, fact)
    })
  }

  test('1-tenant runs name every cross-tenant oracle as unwitnessed distinct_tenants; 2-tenant runs name none', () => {
    assert.ok(crossTenant.length >= 4, crossTenant.join(','))
    for (const rt of [variants.zeroTenants, variants.oneTenant, variants.oneTenantFsOff]) {
      const line = missingLine(
        buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_prover'),
        'distinct_tenants',
      )
      assert.ok(line, 'distinct_tenants line present')
      for (const name of crossTenant) assert.ok(line.includes(name), name)
    }
    for (const rt of [variants.twoTenants, variants.twoTenantsHostOff]) {
      const prompt = buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_prover')
      assert.equal(missingLine(prompt, 'distinct_tenants'), undefined)
    }
    // Declared ranks in one tenant witness the ranked pair; a host-withheld oracle stays a kernel fact.
    const two = buildWorkerSystemPrompt(variants.twoTenants, 'http://a.test/', 'child_prover')
    assert.equal(missingLine(two, 'ranked_same_tenant_pair'), undefined)
    const hostOff = buildWorkerSystemPrompt(
      variants.twoTenantsHostOff,
      'http://a.test/',
      'child_prover',
    )
    assert.equal(
      factLine(hostOff, 'Unavailable this run (kernel): '),
      'Unavailable this run (kernel): oob_custody, file_boundary',
    )
  })
})
