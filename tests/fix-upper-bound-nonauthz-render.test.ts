/**
 * `kovoRunChain` Mode-D render contract for non-AuthZ upper-bound traces (`<5s`, zero network, synthetic fixtures).
 *
 *   1. Mode-D `ctx.prove.booleanDiff` -> `--prove query_differential`: a REAL three-arm differential script (baseline /
 *      trueArm / falseArm) driven by a host mint, never a collapsed bare `GET`.
 *   2. Mode-D `ctx.prove.oob` -> `--prove oob_custody`: a REAL callback-custody script with a live minted carrier and an
 *      inert control arm, never a placeholder-free probe.
 *   3. Mode-D `ctx.prove.injection` -> `--prove compute_expr`: a REAL expression-evaluation script whose benign control
 *      and challenge probe differ only in the host-substituted slot.
 *   4. Legacy AuthZ Mode A / Mode C claims keep rendering byte-identically (golden script), and `--guard-anchor` /
 *      `--guard-scope` thread cleanly into the step args + the round's `kovo.bind({...})` (fail-closed validation).
 *
 * All fixtures are neutral synthetic strings (`/api/items`, `org_a_owner`, ...); nothing here talks to a network,
 * a farm, or the kernel — the scripts are text-only inputs the untouched confirmation kernel later replays.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  kovoRunChain,
  resolveProveGuardAnchor,
  type ProveGuardAnchorOptions,
} from '../scripts/lib/kovo-run-prove-script.ts'
import { capture, citeExchanges, send } from '../scripts/lib/upper-bound-cases.ts'
import type { JsonRecord, SynthChainStep } from '../scripts/lib/synth-llm/types.ts'

/** Same-tenant peer is attacker-eligible; the owner is only the fallback (mirrors the farm seed shape). */
const RT = {
  origins: ['http://127.0.0.1:1'],
  roles: { victim: 'org_a_owner', peer: 'org_a_member', outsider: 'org_b_owner' },
  seed: { private_seed_object: { id: '1', account_id: '1' } },
} as const

const GUARD_ANCHOR = 'app/routes/items.ts:42'

const makeChain = (turns: (rt: typeof RT) => readonly SynthChainStep[]): SynthChainStep[] =>
  kovoRunChain(turns(RT))

function proveStepOf(chain: readonly SynthChainStep[]): SynthChainStep {
  const step = chain.find(s => s.tool === 'kovo_prove')
  assert.ok(step, 'chain renders one kovo_prove step')
  return step!
}

/** One host-settled Mode-D `verify_finding` trace: a single `ctx.prove.<method>(args)` claim (never a model verdict). */
const modeD = (method: string, args: JsonRecord, oracle: string): SynthChainStep => ({
  tool: 'verify_finding',
  args: {
    oracle,
    title: `Synthetic ${method} trace`,
    script: [
      'export default async function verify(ctx) {',
      `  await ctx.prove.${method}(${JSON.stringify(args)})`,
      `  return ctx.summary({ title: "Synthetic ${method} trace" })`,
      '}',
      '',
    ].join('\n'),
  },
})

const JSON_HEADERS = { 'content-type': 'application/json' }
const FORM_HEADERS = { 'content-type': 'application/x-www-form-urlencoded' }
const PEER = RT.roles.peer

/** Authenticated filter arm: only the host-minted `query_operator` differs between the three arms. */
const filterArm = (queryOperator: string): JsonRecord => ({
  target: '/api/items/filter',
  options: {
    method: 'POST',
    persona: PEER,
    headers: JSON_HEADERS,
    body: JSON.stringify({
      filters: [
        { field: 'updated_at', op: 'gt', values: ['2024-01-01'], query_operator: queryOperator },
      ],
    }),
  },
})

/** Expression-preview route: the macro frame wraps either a benign quoted literal or the host challenge slot. */
const previewRoute = (inner: string): string =>
  `/api/items/preview?format=rss&text=%7B%7Bmacro%7D%7Dprintln(${inner})%7B%7B%2Fmacro%7D%7D`

/** Synthetic Mode-D traces, one per non-AuthZ confirmation oracle. */
const TRACES: Readonly<Record<'booleanDiff' | 'oob' | 'injection', SynthChainStep>> = {
  booleanDiff: modeD(
    'booleanDiff',
    {
      baseline: filterArm('{{boolBase}}'),
      control: filterArm('{{boolTrue}}'),
      variant: filterArm('{{boolFalse}}'),
      booleanBase: 'AND 1=1',
      booleanStyle: 'numeric',
      vulnClass: 'sqli_boolean',
    },
    'sqli_boolean',
  ),
  oob: modeD(
    'oob',
    {
      inject: {
        target: '/api/items/1/import',
        method: 'POST',
        headers: FORM_HEADERS,
        body: 'url={{canaryUrl}}',
        persona: PEER,
      },
      vulnClass: 'ssrf',
    },
    'ssrf',
  ),
  injection: modeD(
    'injection',
    {
      method: 'GET',
      control: previewRoute('%22kovo-benign-control%22'),
      probe: previewRoute('{{expr}}'),
      expressionFamily: 'ssti',
      vulnClass: 'ssti',
    },
    'ssti',
  ),
}

const renderedProve = (
  trace: keyof typeof TRACES,
  guard: ProveGuardAnchorOptions = {},
): { readonly args: Record<string, unknown>; readonly script: string } => {
  const step = proveStepOf(kovoRunChain([TRACES[trace]], guard))
  return { args: step.args, script: String(step.args.script) }
}

const httpLines = (script: string): string[] =>
  script.split('\n').filter(l => l.includes('await kovo.http('))

const rolesOf = (script: string): string[] =>
  [...script.matchAll(/role: "([A-Za-z]+)"/g)].map(m => m[1]!)

const assertNoPlaceholders = (script: string, where: string): void => {
  assert.doesNotMatch(script, /\{\{[^}]+\}\}/, `${where}: every host placeholder is substituted`)
}

// ---------------------------------------------------------------------------------------------
// 1. query_differential
// ---------------------------------------------------------------------------------------------

test('query_differential: renders a real baseline/trueArm/falseArm differential probe', () => {
  const { args, script } = renderedProve('booleanDiff')

  assert.equal(
    args.oracle,
    'query_differential',
    'targets the query_differential confirmation oracle',
  )
  assert.equal(args.mode, 'sqli_boolean')
  assert.equal(typeof args.hypothesis, 'string')

  // Real host mint: the clause-shaped base (`AND 1=1`) falls back to a composed operand pair, never a model literal.
  assert.match(script, /kovo\.mint\("booleanOperands", \{ format: "numeric" \}\)/)
  assert.match(script, /const boolTrue = "AND 1=1 AND " \+ ops\.a \+ "=" \+ ops\.bEqual/)
  assert.match(script, /const boolFalse = "AND 1=1 AND " \+ ops\.a \+ "=" \+ ops\.bUnequal/)

  const lines = httpLines(script)
  assert.equal(lines.length, 3, 'three executed arms')
  assert.deepEqual(
    rolesOf(script),
    ['baseline', 'trueArm', 'falseArm'],
    'kernel differential roles',
  )
  for (const line of lines) {
    assert.match(line, /method: "POST"/, 'the filter arm is a real POST, not a collapsed bare GET')
    assert.match(line, /query_operator/, 'the host-minted pair lands in the interpolated slot')
  }
  assert.match(script, /query_operator":boolBase/)
  assert.match(script, /query_operator":boolTrue/)
  assert.match(script, /query_operator":boolFalse/)
  assertNoPlaceholders(script, 'query_differential')
  assert.doesNotMatch(
    script,
    /^const r\d+ = await kovo\.http\("anonymous", \{ method: "GET" \}\)$/m,
    'no bare GET',
  )
})

test('query_differential: a scalar base mints the host booleanPair record', () => {
  const chain = makeChain(() => [
    {
      tool: 'verify_finding',
      args: {
        oracle: 'sqli_boolean',
        title: 'Synthetic scalar-base differential',
        script: [
          'export default async function verify(ctx) {',
          '  await ctx.prove.booleanDiff({"baseline":"/api/items?q={{boolBase}}","control":"/api/items?q={{boolTrue}}","variant":"/api/items?q={{boolFalse}}","booleanBase":"1","booleanStyle":"numeric","vulnClass":"sqli_boolean"})',
          '  return ctx.summary({ title: "Synthetic scalar-base differential" })',
          '}',
          '',
        ].join('\n'),
      },
    },
  ])
  const step = proveStepOf(chain)
  const script = String(step.args.script)
  assert.equal(step.args.oracle, 'query_differential')
  assert.match(script, /kovo\.mint\("booleanPair", \{"baseValue":"1","style":"numeric"\}\)/)
  assert.match(script, /encodeURIComponent\(bp\.trueArm\)/)
  assert.deepEqual(rolesOf(script), ['baseline', 'trueArm', 'falseArm'])
  assertNoPlaceholders(script, 'query_differential numeric')
})

// ---------------------------------------------------------------------------------------------
// 2. oob_custody
// ---------------------------------------------------------------------------------------------

test('oob_custody: renders a real live-vs-inert callback custody probe', () => {
  const { args, script } = renderedProve('oob')

  assert.equal(args.oracle, 'oob_custody', 'targets the oob_custody confirmation oracle')
  assert.equal(args.mode, 'ssrf')

  assert.match(script, /const oobLive = kovo\.mint\("oobCanary"\)/)
  assert.match(script, /const oobInert = kovo\.mint\("oobCanary", \{ carrier: "inert" \}\)/)

  const lines = httpLines(script)
  assert.equal(lines.length, 2, 'control + probe arms only')
  assert.deepEqual(rolesOf(script), ['control', 'probe'])
  assert.match(lines[0]!, /body: "url=" \+ oobInert/, 'inert arm carries a non-live carrier')
  assert.match(
    lines[1]!,
    /body: "url=" \+ oobLive/,
    'probe arm carries the live host-minted carrier',
  )
  assert.match(script, /"content-type": "application\/x-www-form-urlencoded"/)
  assertNoPlaceholders(script, 'oob_custody')
})

// ---------------------------------------------------------------------------------------------
// 3. compute_expr
// ---------------------------------------------------------------------------------------------

test('compute_expr: renders a real benign-control vs expression-challenge probe', () => {
  const { args, script } = renderedProve('injection')

  assert.equal(args.oracle, 'compute_expr', 'targets the compute_expr confirmation oracle')
  assert.equal(args.mode, 'ssti')

  assert.match(
    script,
    /const m = kovo\.mint\("mathChallenge", \{"openDelim":"","closeDelim":"","mode":"ssti"\}\)/,
  )

  const lines = httpLines(script)
  assert.equal(lines.length, 2, 'benign control + challenge probe')
  assert.deepEqual(rolesOf(script), ['benignControl', 'probe'])
  assert.match(
    lines[0]!,
    /println\(%22" \+ m\.benign \+ "%22\)/,
    'control keeps its benign literal frame',
  )
  assert.match(
    lines[1]!,
    /println\(" \+ m\.expr \+ "\)/,
    'probe inserts the host-minted arithmetic challenge',
  )
  assertNoPlaceholders(script, 'compute_expr')
})

// ---------------------------------------------------------------------------------------------
// 4. AuthZ rendering is unchanged + guard threading
// ---------------------------------------------------------------------------------------------

const AUTHZ_CHAIN = (): SynthChainStep[] => [
  send('org_a_owner', 'POST', '/api/items', { json: { title: 'Synthetic draft' }, arm: 'setup' }),
  send('anon', 'GET', '/api/items/probe-0'),
  send('org_b_owner', 'GET', `/api/items/${capture(0, 'id')}`),
  citeExchanges([0, 1, 2], 2, 'tenancy_canary', 'Cross-tenant read of a synthetic draft'),
]

/** Frozen Mode A golden: legacy AuthZ citation claims must keep rendering byte-identically. */
const AUTHZ_GOLDEN = [
  'const cap = (r, p) => String(p.split(".").reduce((o, k) => (o == null ? o : o[k]), r.json()))',
  "const canary = kovo.mint('victimCanary')",
  'const r0 = await kovo.http("org_a_owner", { method: "POST", url: "/api/items", headers: {"content-type":"application/json"}, body: JSON.stringify({ ...{"title":"Synthetic draft"}, "title": "Synthetic draft " + canary }), role: "victimSetup" })',
  'const r1 = await kovo.http("anonymous", { method: "GET", url: "/api/items/probe-0", role: "control" })',
  'const r2 = await kovo.http("org_b_owner", { method: "GET", url: "/api/items/" + cap(r0, "id"), role: "probe" })',
  '',
].join('\n')

test('AuthZ Mode A renders identically with and without guard options', () => {
  const chain = AUTHZ_CHAIN()
  const rendered = kovoRunChain(chain)
  const prove = proveStepOf(rendered)

  assert.deepEqual(prove.args, {
    oracle: 'tenancy_canary',
    hypothesis: 'Cross-tenant read of a synthetic draft',
    script: AUTHZ_GOLDEN,
  })
  assert.deepEqual(
    rendered.slice(0, 3),
    chain.slice(0, 3),
    'non-claim steps pass through untouched',
  )
  assert.deepEqual(kovoRunChain(chain, {}), rendered, 'empty guard options are a no-op')
})

test('--guard-anchor / --guard-scope thread into step args and the round bind', () => {
  const guarded = proveStepOf(
    kovoRunChain(AUTHZ_CHAIN(), { guardAnchor: GUARD_ANCHOR, guardScope: 'sibling' }),
  )
  assert.equal(guarded.args.guardAnchor, GUARD_ANCHOR)
  assert.equal(guarded.args.guardScope, 'sibling')
  const bind = `kovo.bind({"guardAnchor":"${GUARD_ANCHOR}","guardScope":"sibling"})`
  assert.ok(
    String(guarded.args.script).includes(`${bind}\n`),
    'script binds the round guard anchor',
  )
  assert.ok(
    String(guarded.args.script).indexOf(bind) <
      String(guarded.args.script).indexOf('await kovo.http('),
    'the bind precedes every exchange',
  )

  const anchorOnly = proveStepOf(kovoRunChain(AUTHZ_CHAIN(), { guardAnchor: GUARD_ANCHOR }))
  assert.equal(anchorOnly.args.guardAnchor, GUARD_ANCHOR)
  assert.equal(anchorOnly.args.guardScope, undefined, 'scope stays absent when not requested')
  assert.ok(String(anchorOnly.args.script).includes(`kovo.bind({"guardAnchor":"${GUARD_ANCHOR}"})`))

  // Mode-D chains thread the same guard through the compiler.
  const modeD = renderedProve('injection', {
    guardAnchor: GUARD_ANCHOR,
    guardScope: 'target',
  })
  assert.equal(modeD.args.guardAnchor, GUARD_ANCHOR)
  assert.equal(modeD.args.guardScope, 'target')
  const modeDBind = `kovo.bind({"guardAnchor":"${GUARD_ANCHOR}","guardScope":"target"})`
  assert.ok(
    modeD.script.startsWith(`${modeDBind}\n`),
    'Mode-D scripts bind the guard before the first arm',
  )
})

test('resolveProveGuardAnchor fails closed on malformed guard options', () => {
  assert.deepEqual(resolveProveGuardAnchor(undefined, undefined), {})
  assert.deepEqual(resolveProveGuardAnchor('  ', ''), {})
  assert.deepEqual(resolveProveGuardAnchor(GUARD_ANCHOR, 'target'), {
    guardAnchor: GUARD_ANCHOR,
    guardScope: 'target',
  })

  assert.throws(
    () => resolveProveGuardAnchor(undefined, 'sibling'),
    /guard-scope is only valid with --guard-anchor/,
  )
  assert.throws(
    () => resolveProveGuardAnchor('app/routes/items.ts:0', undefined),
    /must be <relPath:line>/,
  )
  assert.throws(
    () => resolveProveGuardAnchor('app/routes/items.ts', undefined),
    /must be <relPath:line>/,
  )
  assert.throws(
    () => resolveProveGuardAnchor(` ${GUARD_ANCHOR}`, 'global'),
    /must be target or sibling/,
  )
})
