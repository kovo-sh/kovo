/**
 * Rung-1 (<1s, `$0`, no network) guard for the pure SDK v2 doc surface:
 *   - one `/kovo-sdk/oracles/<canonical>.md` per `ORACLE_SPEC_REGISTRY` entry (every route oracle + every kernel v8
 *     family), each carrying every mode's one-line recipe and example script, in the ONE mounted `KOVO_SDK_DOCS` table;
 *   - the monolithic `recipes.md` and the scoped `kovo-run --oracle <o> --help` stay retired: no generated SDK doc,
 *     topic doc, README, tool description, preamble or help text names either;
 *   - the rendered `kovo.d.ts` stays under its byte ceiling (per-oracle contracts live in `oracles/*.md`, never inline).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  KOVO_SDK_DOCS,
  kovoRunHelpOf,
  renderKovoRunDiscoveryLine,
  renderKovoRunHelp,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { codingSwarmProofApiPreamble } from '../src/server/engine/coding-swarm/swarm-floor.ts'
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

/**
 * Ratchet ceiling of the rendered `kovo.d.ts` (bytes). The per-oracle contracts moved out (154 KB -> 64 KB), then the
 * per-kind `kovo.mint` overloads, the oracle / role catalog interfaces and the duplicated bind param keys collapsed
 * (-> 59.7 KB); the rest is the still-live SDK member declarations (`sdk-surface-spec.ts`), so lower this as those
 * members retire.
 */
const KOVO_DTS_MAX_BYTES = 61_440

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

describe('kovo.d.ts size', () => {
  it(`the rendered kovo.d.ts stays <= ${KOVO_DTS_MAX_BYTES} bytes and inlines no per-oracle contract`, () => {
    const dts = renderKovoSdkDts()
    const bytes = Buffer.byteLength(dts)
    assert.ok(bytes <= KOVO_DTS_MAX_BYTES, `kovo.d.ts is ${bytes} bytes (> ${KOVO_DTS_MAX_BYTES})`)
    assert.match(dts, /\/kovo-sdk\/oracles\/<oracle>\.md/)
    const sample = ROUTE_ORACLE_SPECS[0]!
    assert.equal(dts.includes(renderOracleRecipe(sample.canonicalName, sample.modes[0]!)), false)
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
