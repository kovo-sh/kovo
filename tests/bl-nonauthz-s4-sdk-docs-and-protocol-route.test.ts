/**
 * Rung-1 (<5s, `$0`, no network) contract of the non-AuthZ topic docs: the stored `compute_expr` order, the
 * zero-prior-request race rule, the boolean mints, `kovo.jar()` with the 7-arm `session_elevation`, and the `browser_sso`
 * `xs` rules. Each rule is checked against the spec or host code that enforces it, and every example type-checks over
 * the rendered `kovo.d.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { runTwinForks } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { contractOf } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { STEP_UP_SESSION_ELEVATION_CONTRACT } from '../src/server/verify/coding-prove/prove-protocol-step-up-settlement.ts'
import {
  renderProveSdkDocs,
  type ProveSdkDocFile,
} from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

const docOf = (file: ProveSdkDocFile): string => {
  const doc = renderProveSdkDocs().find(d => d.file === file)
  assert.ok(doc, file)
  return doc.markdown
}

/** The text of one `heading` section, up to the next heading of the same level. */
const sectionOf = (file: ProveSdkDocFile, heading: string): string => {
  const [, rest] = docOf(file).split(`\n${heading}`)
  assert.ok(rest !== undefined, `${file} has ${heading}`)
  return rest.split('\n## ')[0]!
}

const fencesOf = (md: string): string[] =>
  [...md.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map(m => m[1]!)

const assertInOrder = (text: string, parts: readonly string[]): void => {
  let from = 0
  for (const part of parts) {
    const at = text.indexOf(part, from)
    assert.ok(at >= 0, `"${part}" in order in:\n${text}`)
    from = at + part.length
  }
}

const boolean = sectionOf('03-mint-and-handles.md', '## Boolean arms')
const stored = sectionOf('03-mint-and-handles.md', '## Stored `compute_expr` order')
const jar = sectionOf('02-users-and-fetch.md', '## Login transitions on one jar')
const crossSite = sectionOf('07-browser-playwright.md', '## Cross-site pages')

describe('03-mint-and-handles.md: stored compute_expr and boolean arms', () => {
  it('states the handle-free baseline and the five steps in host order', () => {
    assertInOrder(stored, [
      '1. Baseline: read the render route before any store. This read is handle-free',
      '2. Benign store',
      '3. Control render',
      '4. Challenge store',
      '5. Challenge render',
      'missing_stored_baseline',
      'missing_stored_readback',
    ])
  })

  it('embeds the registry stored recipe, which follows the same order', () => {
    const mode = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'compute_expr')?.modes.find(
      m => m.mode === 'stored',
    )
    assert.ok(mode)
    assert.ok(stored.includes(mode.exampleScript))
    assertInOrder(mode.exampleScript, [
      'await kovo.setup(render)',
      'await kovo.control(() => store(m.benign))',
      'await kovo.probe(() => store(m.expr)',
      'observe: render',
    ])
  })

  it('shows booleanPair and booleanOperands with every handle the mint returns', () => {
    assertInOrder(boolean, [
      "kovo.mint('booleanPair', { baseValue:",
      'pair.base',
      'pair.trueArm',
      'pair.falseArm',
      "kovo.mint('booleanOperands')",
      '${ops.a}=${ops.bEqual}',
      '${ops.a}=${ops.bUnequal}',
    ])
    assert.ok(boolean.includes('missing_host_boolean_pair'))
  })
})

describe('05-sync-and-concurrency.md: zero prior requests before a twins race', () => {
  const md = docOf('05-sync-and-concurrency.md')

  it('states the rule and its rejection', () => {
    assertInOrder(md, [
      "Call `kovo.prove({ twins: 'race' })` before the round sends any HTTP request",
      'zero prior requests',
      'fork_scope_unsupported',
      'in place, serial twin first',
      'fork_unavailable',
    ])
  })

  it('the host refuses the twins after one request, before any twin runs', async () => {
    let ran = 0
    const state = {
      fork: newSharedRoundForkLedger(),
      exchanges: [{ exchangeId: 'ex-1' }],
      explore: false,
    }
    await assert.rejects(
      runTwinForks(
        {} as never,
        state as never,
        'usage',
        i => (['race_parallel', 'race_serial'] as const)[i] ?? null,
        async () => {
          ran += 1
        },
      ),
      /fork_scope_unsupported/,
    )
    assert.equal(ran, 0)
  })
})

describe('02-users-and-fetch.md: kovo.jar and the 7-arm session_elevation', () => {
  it('renders the jar member from the spec with every custody rule', () => {
    const { type, doc } = SDK_SURFACE_SPEC.members['jar']!
    for (const text of [
      ...doc,
      `Type: \`${type}\``,
      'No manual cookies',
      "No `redirect: 'follow'`",
      'No manual credential headers',
      '`beforeRead` -> `probe` -> `afterRead` run on the same jar',
    ])
      assert.ok(jar.includes(text), text)
  })

  it('the route spec lists the 7 arms in contract order, and the page renders that same text', () => {
    const { arms, identityParam, jarTransition } = STEP_UP_SESSION_ELEVATION_CONTRACT
    assert.equal(arms.length, 7)
    const effect = contractOf('step_up_bypass').requiredParams.find(p => p.name === 'effect')
    assert.ok(effect)
    for (const text of [
      `binds ${arms.length} arms: ${arms.join(', ')};`,
      `params.${identityParam}`,
      `${jarTransition.join(' > ')} back to back on ONE kovo.jar()`,
      'no manual cookies or credential headers',
      "no redirect: 'follow'",
    ])
      assert.ok(effect.summary.includes(text), text)
    assert.ok(jar.includes(effect.summary))
  })

  it('the example binds every arm once and keeps the transition on one jar', () => {
    const [example = ''] = fencesOf(jar)
    for (const arm of STEP_UP_SESSION_ELEVATION_CONTRACT.arms)
      assert.equal(example.split(`${arm}: `).length, 2, arm)
    assertInOrder(example, [
      'const jar = kovo.jar()',
      'beforeRead: await jar.fetch(',
      'probe: () => jar.fetch(',
      'afterRead: await jar.fetch(',
    ])
  })
})

describe('07-browser-playwright.md: browser_sso xs rules', () => {
  it('states the route key and page persona rules', () => {
    for (const text of [
      'A route key is a pathname starting with `/`, without query or hash',
      'omitted or `anon` opens an anonymous page',
      'unknown persona id throws',
      'its own isolated browser context',
    ])
      assert.ok(crossSite.includes(text), text)
  })

  it('renders the browser_sso modes and note from the registry', () => {
    const sso = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'browser_sso')
    assert.ok(sso?.note)
    assert.ok(crossSite.includes(sso.note))
    for (const m of sso.modes)
      assert.ok(crossSite.includes(`\`${m.dialectId}\` = \`--mode ${m.mode}\``), m.dialectId)
  })
})

it('the hand-written examples type-check over kovo.d.ts', () => {
  const dts = '/kovo-sdk/kovo.d.ts'
  const scripts = [...fencesOf(jar), ...fencesOf(boolean)].map(
    (code, i) =>
      [
        `/work/example-${i}.ts`,
        `export {}\nconst { owner } = kovo.users\nif (!owner) throw new Error('owner')\n${code}`,
      ] as const,
  )
  assert.equal(scripts.length, 3)
  const files = new Map<string, string>([[dts, renderKovoSdkDts()], ...scripts])
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const base = ts.createCompilerHost(options)
  const host: ts.CompilerHost = {
    ...base,
    getSourceFile: (name, lang) => {
      const text = files.get(name)
      return text === undefined
        ? base.getSourceFile(name, lang)
        : ts.createSourceFile(name, text, lang)
    },
    fileExists: name => files.has(name) || base.fileExists(name),
    readFile: name => files.get(name) ?? base.readFile(name),
  }
  const errors = ts
    .getPreEmitDiagnostics(ts.createProgram([...files.keys()], options, host))
    .map(d => `${d.file?.fileName ?? ''}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`)
  assert.deepEqual(errors, [])
})
