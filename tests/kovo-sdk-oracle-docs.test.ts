/**
 * Rung-1 (<1s, `$0`, no network) guard for the pure SDK v2 doc surface:
 *   - one `/kovo-sdk/oracles/<canonical>.md` per `ORACLE_SPEC_REGISTRY` entry (every route oracle + every kernel v8
 *     family), each carrying every mode's one-line recipe and example script, in the ONE mounted `KOVO_SDK_DOCS` table;
 *   - the monolithic `recipes.md` and the scoped `kovo-run --oracle <o> --help` stay retired: no generated SDK doc,
 *     topic doc, README, tool description, preamble or help text names either;
 *   - pure SDK v2 teaching: no live render (SDK docs, topic docs, plane README, every session's system prompt, Root /
 *     coordinator / worker tool schemas, briefs, focus lines, preamble, CLI help, `kovo.d.ts`) names the retired
 *     `kovo.matrix` / `--cell`, a shorthand `{ role }` tag or the `role:'<slot>'` prose spelling (slots are
 *     `kovo.diff` arms / `kovo.bind`);
 *   - the rendered `kovo.d.ts` stays a pure-signature declaration file: concise JSDoc (no code fences, headings or
 *     multi-paragraph tutorials; prose guides live in `/kovo-sdk/*.md`) and no inlined per-oracle contract. Its member
 *     surface is held by `scripts/check-sdk-surface-allowlist.ts`, not a byte ceiling.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  KOVO_SDK_DOCS,
  kovoRunHelpOf,
  renderKovoRunDiscoveryLine,
  renderKovoRunHelp,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  SWARM_LENSES,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  renderRootBrief,
  renderRootWorkerBrief,
  renderWorkerFocusLines,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { ROOT_SESSION_TOOLS } from '../src/server/engine/coding-swarm/root-session.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { codingSwarmProofApiPreamble } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderOracleRecipe } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'

/** Every LLM-facing text the run renders: SDK docs, topic docs, plane README, tool schemas, preamble, help. */
function llmFacingTexts(): ReadonlyArray<readonly [string, string]> {
  return [
    ...Object.entries(KOVO_SDK_DOCS).map(([f, render]) => [`/kovo-sdk/${f}`, render()] as const),
    ...renderProveSdkDocs().map(d => [`/kovo-shared/docs/${d.file}`, d.markdown] as const),
    ['/kovo-shared/README.md', renderSharedPlaneReadme()],
    ...CODING_SWARM_TOOLS.map(
      t =>
        [
          `tool:${t.function.name}`,
          `${t.function.description}\n${JSON.stringify(t.function.parameters)}`,
        ] as const,
    ),
    ['preamble', codingSwarmProofApiPreamble('bash')],
    ['kovo-run --help', renderKovoRunHelp()],
    ['discovery line', renderKovoRunDiscoveryLine()],
  ]
}

const TARGET = 'http://app.test'
const SESSION_KINDS: readonly SwarmSessionKind[] = ['root', 'child_audit', 'child_verify']

/** A minimal prompt runtime (white-box when `repo`): enough for `buildWorkerSystemPrompt` to render every section. */
const promptRuntime = (repo: boolean) => ({
  repo: repo ? { root: '/repo', readFile: async () => '', listFiles: async () => [] } : null,
  allowedOrigins: [TARGET],
  personas: [
    { id: 'owner', authenticated: true, tenant: 't1', role: null },
    { id: 'outsider', authenticated: true, tenant: 't2', role: null },
  ],
  telemetry: { recordCounter: () => {} },
  kernel: { listOracles: () => ['bola', 'tenancy_canary', 'query_differential'] },
})

/** {@link llmFacingTexts} plus every session prompt surface: system prompts, Root / coordinator tools, briefs, lenses. */
function liveRenders(): ReadonlyArray<readonly [string, string]> {
  const out: Array<readonly [string, string]> = [...llmFacingTexts()]
  for (const repo of [true, false])
    for (const kind of SESSION_KINDS)
      out.push([
        `system:${kind}:repo=${repo}`,
        buildWorkerSystemPrompt(promptRuntime(repo) as never, TARGET, kind),
      ])
  for (const t of ROOT_SESSION_TOOLS)
    out.push([
      `root tool:${t.function.name}`,
      `${t.function.description}\n${JSON.stringify(t.function.parameters)}`,
    ])
  for (const t of COORDINATOR_SWARM_TOOLS)
    out.push([`coordinator tool:${t.name}`, JSON.stringify(t)])
  for (const targetMode of [
    { kind: 'blackbox', liveBaseUrl: TARGET } as const,
    { kind: 'whitebox', repoRoot: '/repo', liveBaseUrl: TARGET } as const,
  ])
    out.push([
      `root brief:${targetMode.kind}`,
      renderRootBrief({
        target: TARGET,
        targetMode,
        orientationCard: 'Host deterministic floor (already ran): floor: 0 confirmed',
        maxChildren: 4,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      }),
    ])
  for (const mode of ['audit', 'verify'] as const)
    out.push([
      `worker brief:${mode}`,
      renderRootWorkerBrief('w1', { mode, area: 'src', brief: 'b' }),
    ])
  for (const lens of SWARM_LENSES)
    out.push([
      `focus:${lens}`,
      renderWorkerFocusLines({ lens, attempt: { group: 'g', slot: 1, k: 2 }, leadLine: null }).join(
        '\n',
      ),
    ])
  return out
}

/**
 * Retired SDK v1 teaching. `role?:` property signatures (`KovoHttpOptions`, `kovo.ws`, browser visits) never match:
 * they stay declared until `fcj-s1b3` deletes them.
 */
const LEGACY_V1_TEACHING: ReadonlyArray<readonly [string, RegExp]> = [
  ['kovo.matrix', /kovo\.matrix/],
  ['--cell', /--cell\b/],
  ['shorthand { role } tag', /[{,]\s*role\s*[},]/],
  ["role:'<slot>' prose", /role:['"]/],
]

describe('pure SDK v2 live renders', () => {
  it("no live render teaches kovo.matrix, --cell, a shorthand { role } tag or role:'<slot>' prose", () => {
    const renders = liveRenders()
    for (const kind of [
      'system:',
      'root tool:',
      'coordinator tool:',
      'root brief:',
      'worker brief:',
      'focus:',
    ])
      assert.ok(
        renders.some(([where]) => where.startsWith(kind)),
        kind,
      )
    assert.ok(renders.some(([where]) => where === '/kovo-sdk/kovo.d.ts'))
    const hits = renders.flatMap(([where, text]) =>
      LEGACY_V1_TEACHING.filter(([, re]) => re.test(text)).map(([name]) => `${where}: ${name}`),
    )
    assert.deepEqual(hits, [])
  })

  it('the guard is not vacuous: every legacy spelling is caught, v2 slots and role?: signatures are not', () => {
    const caught = (text: string) =>
      LEGACY_V1_TEACHING.filter(([, re]) => re.test(text)).map(([n]) => n)
    const v1: ReadonlyArray<readonly [string, string]> = [
      ["await kovo.matrix({ template: '/n/1' })", 'kovo.matrix'],
      ['kovo-run --prove bola --cell 1', '--cell'],
      [
        "for (const role of ['probe']) await kovo.http(a.id, url, { role })",
        'shorthand { role } tag',
      ],
      ['await kovo.http(a.id, url, { json: {}, role })', 'shorthand { role } tag'],
      ["a role:'probe' read", "role:'<slot>' prose"],
    ]
    for (const [text, name] of v1) assert.deepEqual(caught(text), [name], text)
    assert.deepEqual(
      caught("kovo.bind({ probe: await owner.fetch(url) })\n  role?: 'probe' | 'control'"),
      [],
    )
  })
})

describe('/kovo-sdk/oracles/<oracle>.md per-oracle contracts', () => {
  it('one doc per registry oracle (every route + v8 family), all in the mounted KOVO_SDK_DOCS table', () => {
    const routes = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'route')
    assert.equal(routes.length, ROUTE_ORACLE_SPECS.length)
    assert.ok(routes.length >= 26, `only ${routes.length} route oracles`)
    const files = Object.keys(KOVO_SDK_DOCS).filter(f => f.startsWith('oracles/'))
    assert.deepEqual(
      files.sort(),
      ORACLE_SPEC_REGISTRY.map(s => oracleDocPathOf(s.canonicalName)).sort(),
    )
    assert.deepEqual(Object.keys(KOVO_SDK_ORACLE_DOCS).sort(), files.sort())
  })

  it('each doc carries its summary, every mode recipe and example script, and the docs of its role tags', () => {
    for (const spec of ORACLE_SPEC_REGISTRY) {
      const doc = KOVO_SDK_DOCS[oracleDocPathOf(spec.canonicalName)]!()
      assert.ok(
        doc.startsWith(`# Oracle \`${spec.canonicalName}\`\n\n${spec.summary}\n`),
        spec.canonicalName,
      )
      assert.ok(
        doc.includes(`kovo-run --prove ${spec.canonicalName} [--mode <mode>]`),
        spec.canonicalName,
      )
      for (const m of spec.modes) {
        assert.ok(
          doc.includes(renderOracleRecipe(spec.canonicalName, m)),
          `${spec.canonicalName}/${m.mode}`,
        )
        assert.ok(
          doc.includes(`\`\`\`ts\n${m.exampleScript}\n\`\`\``),
          `${spec.canonicalName}/${m.mode} example`,
        )
        for (const role of m.requiredRoles)
          assert.ok(doc.includes(`- \`${role}\`: `), `${spec.canonicalName}: ${role}`)
      }
      if (spec.kind === 'route')
        for (const alias of spec.aliases)
          assert.ok(doc.includes(`\`${alias}\``), `${spec.canonicalName}: ${alias}`)
    }
  })

  it('no LLM-facing text names the retired recipes.md or a scoped --oracle <o> --help', () => {
    const retired = [
      /recipes\.md/,
      /--oracle \S+ (?:\[--mode \S+\] )?--help/,
      /--oracle <\w+> --help/,
    ]
    const hits = llmFacingTexts().flatMap(([where, text]) =>
      retired.filter(re => re.test(text)).map(re => `${where}: ${re}`),
    )
    assert.deepEqual(hits, [])
  })

  it('any --help (scoped or not) answers the one global help that points at the per-oracle docs', () => {
    const global = kovoRunHelpOf(['--help'])
    assert.ok(global !== null && global.exitCode === 0)
    assert.match(global.text, /\/kovo-sdk\/oracles\/<oracle>\.md/)
    assert.deepEqual(
      kovoRunHelpOf(['--oracle', 'cross_tenant_read', '--mode', 'read', '--help']),
      global,
    )
    assert.equal(kovoRunHelpOf(['--prove', 'cross_tenant_read']), null)
  })
})

/** Every JSDoc block of a rendered declaration file, as its de-starred body lines. */
function jsdocBlocksOf(dts: string): ReadonlyArray<readonly string[]> {
  return [...dts.matchAll(/\/\*\*([\s\S]*?)\*\//g)].map(m =>
    m[1]!.split('\n').map(line => line.replace(/^\s*\*/, '').trim()),
  )
}

/** Paragraph count of a de-starred JSDoc body (blank lines separate paragraphs). */
function paragraphsOf(lines: readonly string[]): number {
  return lines
    .join('\n')
    .split(/\n\s*\n/)
    .filter(p => p.trim() !== '').length
}

describe('kovo.d.ts structure', () => {
  it('the rendered kovo.d.ts inlines no per-oracle contract', () => {
    const dts = renderKovoSdkDts()
    assert.match(dts, /\/kovo-sdk\/oracles\/<oracle>\.md/)
    const sample = ROUTE_ORACLE_SPECS[0]!
    assert.equal(dts.includes(renderOracleRecipe(sample.canonicalName, sample.modes[0]!)), false)
  })

  it('JSDoc stays pure-signature: no code fences, headings or multi-paragraph tutorials', () => {
    const dts = renderKovoSdkDts()
    const blocks = jsdocBlocksOf(dts)
    assert.ok(blocks.length > 0)
    assert.equal(
      dts.includes('```'),
      false,
      'markdown code fence in kovo.d.ts (examples belong in /kovo-sdk/*.md)',
    )
    const [header, ...members] = blocks
    assert.ok(dts.trimStart().startsWith('/**'), 'kovo.d.ts opens with its file-header JSDoc')
    assert.ok(
      paragraphsOf(header!) <= 2,
      'file-header JSDoc is a summary line + one overview paragraph',
    )
    const offenders = blocks.flatMap((lines, i) => [
      ...(lines.some(l => /^#{1,6}\s/.test(l)) ? [`block ${i}: markdown heading`] : []),
      ...(i > 0 && paragraphsOf(lines) > 1
        ? [`block ${i}: ${paragraphsOf(lines)} paragraphs`]
        : []),
    ])
    assert.deepEqual(
      offenders,
      [],
      'member JSDoc is one concise paragraph; prose guides live in /kovo-sdk/*.md',
    )
    assert.ok(members.length > 0)
  })

  it('declares generic kovo.mint signatures and flat oracle / role unions (no per-kind overloads or catalogs)', () => {
    const dts = renderKovoSdkDts()
    assert.equal(dts.match(/^\s*\(kind: "/gm), null, 'per-kind kovo.mint overloads are back')
    // One generic signature per opts arity: a required-opts kind called without opts stays a TS2769 overload miss.
    assert.equal(
      dts.match(/^ {2}<K extends [^>]*KovoMintOptsRequired>*\(kind: K, opts/gm)?.length,
      2,
    )
    for (const retired of ['KovoOracleCatalog', 'KovoExchangeRoleCatalog'])
      assert.equal(dts.includes(retired), false, retired)
    assert.match(dts, /^type KovoCanonicalOracle = "/m)
    assert.match(dts, /^type KovoExchangeRole = "/m)
    const bindKeys =
      /^interface KovoBindSlots extends KovoBindParamKeys, [^{\n]+\{\n([\s\S]*?)^\}/m.exec(dts)?.[1]
    assert.ok(bindKeys !== undefined, 'KovoBindSlots extends the one KovoBindParamKeys list')
    const paramKeys = /^interface KovoBindParamKeys \{\n([\s\S]*?)^\}/m.exec(dts)?.[1] ?? ''
    const keysOf = (body: string) => [...body.matchAll(/^ {2}(\w+)\?:/gm)].map(m => m[1]!)
    assert.ok(keysOf(paramKeys).length > 0)
    assert.deepEqual(
      keysOf(bindKeys).filter(k => keysOf(paramKeys).includes(k)),
      [],
      'KovoBindSlots restates KovoBindParamKeys keys',
    )
  })
})
