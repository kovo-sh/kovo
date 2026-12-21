/**
 * Rung-1 (<1s, `$0`, no network) guard for the pure SDK v2 doc surface:
 *   - one `/kovo-sdk/oracles/<canonical>.md` per `ORACLE_SPEC_REGISTRY` entry (every route oracle + every kernel v8
 *     family), each carrying every mode's one-line recipe and example script, in the ONE mounted `KOVO_SDK_DOCS` table;
 *   - the monolithic `recipes.md` and the scoped `kovo-run --oracle <o> --help` stay retired: no generated SDK doc,
 *     topic doc, README, tool description, preamble or help text names either;
 *   - pure SDK v2 teaching: no live render (SDK docs, topic docs, plane README, every session's system prompt, Root /
 *     coordinator / worker tool schemas, briefs, focus lines, preamble, CLI help, `kovo.d.ts`) names the retired
 *     `kovo.matrix` / `--cell`, a shorthand `{ role }` tag, a `role:'<slot>'` / `role: '<slot>'` spelling or a
 *     longhand `role: '<slot>'` option on a `kovo.http` / `kovo.ws` / `.fetch` request (slots are `kovo.diff` arms /
 *     `kovo.bind`; a JSON body field named `role` and the browser_exec visit slot are not request tags), and
 *     `KovoWsRequest` declares no `role`;
 *   - every non-kernel `src/server/verify/coding-prove/` string literal (rejection / diagnostic hints, recipes) holds
 *     the same pure v2 spelling: `prove-sandbox-api.ts` refuses a `role` option at runtime, so a hint teaching one is a
 *     dead end (`src/server/kernel/**` lives outside that tree and is never scanned);
 *   - the rendered `kovo.d.ts` stays a pure-signature declaration file: concise JSDoc (no code fences, headings or
 *     multi-paragraph tutorials; prose guides live in `/kovo-sdk/*.md`) and no inlined per-oracle contract. Its
 *     `kovo.*` / `kovo.users` member surface is pinned by Check 32 of `tests/sys-contract-canary.test.ts`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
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

/** End index of the bracket closing the one opened just before `from` (quotes skipped), or -1. */
function closingBracket(text: string, from: number): number {
  let depth = 1
  for (let i = from; i < text.length; i++) {
    const c = text[i]!
    if (c === '\\') i++
    else if (c === "'" || c === '"' || c === '`') {
      const end = text.indexOf(c, i + 1)
      if (end < 0) return -1
      i = end
    } else if ('([{'.includes(c)) depth++
    else if (')]}'.includes(c) && --depth === 0) return i
  }
  return -1
}

/** Top-level keys of every object-literal argument of `args` (a call's argument text). */
function topLevelArgKeys(args: string): string[] {
  const keys: string[] = []
  for (let i = 0; i < args.length; i++) {
    const c = args[i]!
    if (c === "'" || c === '"' || c === '`') {
      i = Math.max(i, args.indexOf(c, i + 1))
    } else if (c === '(' || c === '[') {
      i = Math.max(i, closingBracket(args, i + 1))
    } else if (c === '{') {
      const end = closingBracket(args, i + 1)
      if (end < 0) break
      let depth = 0
      for (let j = i + 1; j < end; j++) {
        const d = args[j]!
        if (d === "'" || d === '"' || d === '`') j = Math.max(j, args.indexOf(d, j + 1))
        else if ('([{'.includes(d)) depth++
        else if (')]}'.includes(d)) depth--
        else if (depth === 0 && /[\s{,]/.test(args[j - 1] ?? '{')) {
          const key = /^([A-Za-z_$][\w$]*)\s*[:,}]/.exec(args.slice(j, end + 1))?.[1]
          if (key) keys.push(key)
        }
      }
      i = end
    }
  }
  return keys
}

/** A `role` option on any `kovo.http(` / `kovo.ws(` / `.fetch(` request in `text` (shorthand or longhand). */
function requestRoleOption(text: string): boolean {
  for (const m of text.matchAll(/(?:kovo\.(?:http|ws)|\.fetch)\(/g)) {
    const open = m.index + m[0].length
    const close = closingBracket(text, open)
    if (close >= 0 && topLevelArgKeys(text.slice(open, close)).includes('role')) return true
  }
  return false
}

/**
 * `text` with every `kovo.browser.visit(` argument list and every `{ attestationNonce, ... }` visit-options literal
 * blanked: their `role` is the browser_exec visit slot, not a request tag.
 */
function withoutVisitArgs(text: string): string {
  let out = text.replace(/\{[^{}]*\battestationNonce\b[^{}]*\}/g, '{}')
  for (const m of [...out.matchAll(/kovo\.browser\.visit\(/g)].reverse()) {
    const open = m.index + m[0].length
    const close = closingBracket(out, open)
    if (close >= 0) out = out.slice(0, open) + out.slice(close)
  }
  return out
}

/** The closed `KovoExchangeRole` union of the rendered `kovo.d.ts` (registry-derived slot names). */
const EXCHANGE_ROLES: ReadonlySet<string> = new Set(
  [.../^type KovoExchangeRole = (.*)$/m.exec(renderKovoSdkDts())?.[1]!.matchAll(/"(\w+)"/g)!].map(
    m => m[1]!,
  ),
)

/** Placeholder a scanned source literal carries for each `${…}` interpolation (an unknown, maybe a slot name). */
const INTERPOLATION = '\u2026'

/**
 * A `role:'<slot>'` / `role: '<slot>'` spelling: any prose `role:` quote, or an object-key `role: '<v>'` whose value
 * is a `KovoExchangeRole` slot (or an interpolation). A JSON body `role: 'member'` and visit-slot args never match.
 */
function roleSlotSpelling(text: string): boolean {
  for (const m of withoutVisitArgs(text).matchAll(/([{,]\s*)?\brole:\s*(['"])([^'"\n]*)\2/g)) {
    const value = m[3]!
    if (m[1] === undefined || value.includes(INTERPOLATION) || EXCHANGE_ROLES.has(value))
      return true
  }
  return false
}

/** Retired SDK v1 teaching. A `role?:` property signature (browser visits) never matches. */
const LEGACY_V1_TEACHING: ReadonlyArray<readonly [string, (text: string) => boolean]> = [
  ['kovo.matrix', t => /kovo\.matrix/.test(t)],
  ['--cell', t => /--cell\b/.test(t)],
  ['shorthand { role } tag', t => /[{,]\s*role\s*[},]/.test(t)],
  ["role: '<slot>' spelling", roleSlotSpelling],
  ["request role: '<slot>' option", requestRoleOption],
]

/** Keywords after which a `/` opens a regex literal (else it divides). */
const REGEX_AFTER_WORD = new Set([
  'return',
  'typeof',
  'case',
  'in',
  'of',
  'void',
  'yield',
  'await',
  'throw',
])

/**
 * Every string-literal body of TS source `src` (comments and regex literals skipped). A template's `${…}`
 * interpolation becomes {@link INTERPOLATION}; literals nested inside it are returned on their own.
 */
function stringLiteralsOf(src: string): string[] {
  const out: string[] = []
  let i = 0
  const regexMayStart = (prev: string, word: string): boolean =>
    prev === '' || '(,=:[!&|?{};+-*%<>~^'.includes(prev) || REGEX_AFTER_WORD.has(word)
  const code = (untilBrace: boolean): void => {
    let depth = 0
    let prev = ''
    let word = ''
    while (i < src.length) {
      const c = src[i]!
      const next = src[i + 1]
      if (c === '/' && next === '/') i = src.includes('\n', i) ? src.indexOf('\n', i) : src.length
      else if (c === '/' && next === '*')
        i = src.includes('*/', i + 2) ? src.indexOf('*/', i + 2) + 2 : src.length
      else if (c === "'" || c === '"') {
        let j = i + 1
        while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1
        out.push(src.slice(i + 1, j))
        ;[i, prev, word] = [j + 1, 'x', '']
      } else if (c === '`') {
        i++
        template()
        ;[prev, word] = ['x', '']
      } else if (c === '/' && regexMayStart(prev, word)) {
        let [j, inClass] = [i + 1, false]
        for (; j < src.length && src[j] !== '\n' && (inClass || src[j] !== '/'); j++)
          if (src[j] === '\\') j++
          else if (src[j] === '[') inClass = true
          else if (src[j] === ']') inClass = false
        ;[i, prev, word] = [j + 1, 'x', '']
      } else {
        if (c === '{') depth++
        else if (c === '}' && untilBrace && depth-- === 0) {
          i++
          return
        }
        if (/[\w$]/.test(c)) word = /[\w$]/.test(src[i - 1] ?? '') ? word + c : c
        if (!/\s/.test(c)) prev = c
        i++
      }
    }
  }
  const template = (): void => {
    let text = ''
    while (i < src.length && src[i] !== '`') {
      if (src[i] === '\\') {
        text += src.slice(i, i + 2)
        i += 2
      } else if (src[i] === '$' && src[i + 1] === '{') {
        i += 2
        code(true)
        text += INTERPOLATION
      } else text += src[i++]
    }
    i++
    out.push(text)
  }
  code(false)
  return out
}

const CODING_PROVE_ROOT = 'src/server/verify/coding-prove'

/** Every non-kernel `coding-prove/` TypeScript source (the kernel lives in `src/server/kernel/**`, outside it). */
function codingProveSources(): string[] {
  return readdirSync(CODING_PROVE_ROOT, { recursive: true, encoding: 'utf8' })
    .filter(f => f.endsWith('.ts'))
    .map(f => join(CODING_PROVE_ROOT, f))
    .sort()
}

describe('pure SDK v2 live renders', () => {
  it("no live render teaches kovo.matrix, --cell, a { role } tag, a role: '<slot>' spelling or a request role option", () => {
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
      LEGACY_V1_TEACHING.filter(([, hit]) => hit(text)).map(([name]) => `${where}: ${name}`),
    )
    assert.deepEqual(hits, [])
  })

  it('KovoWsRequest declares no role property (a conversation slots through kovo.bind)', () => {
    const ws = /^interface KovoWsRequest \{\n[\s\S]*?^\}/m.exec(renderKovoSdkDts())?.[0]
    assert.ok(ws !== undefined, 'kovo.d.ts declares interface KovoWsRequest')
    assert.match(ws, /\buntilFirstNext\?:/)
    assert.doesNotMatch(ws, /\brole\??\s*:/)
  })

  it('KovoResponse extends DOM Response (helpers may type (res: Response)) and declares body / bodyUsed / formData', () => {
    const dts = renderKovoSdkDts()
    const block =
      /^\/\*\*\n((?: \*.*\n)+?) \*\/\ninterface KovoResponse extends Response \{\n([\s\S]*?)^\}/m.exec(
        dts,
      )
    assert.ok(
      block !== null,
      'kovo.d.ts declares a documented interface KovoResponse extends Response',
    )
    const [, doc, body] = block
    assert.match(doc!, /\(res: Response\)/)
    assert.match(doc!, /\(res: KovoResponse\)/)
    assert.match(doc!, /trailers/)
    assert.match(body!, /readonly trailers: KovoResponseHeaders/)
    assert.match(body!, /readonly body: ReadableStream<Uint8Array<ArrayBuffer>> \| null/)
    assert.match(body!, /readonly bodyUsed: boolean/)
    assert.match(body!, /formData\(\)/)
  })

  it('no non-kernel coding-prove string literal (rejection / diagnostic hint) teaches a legacy role spelling', () => {
    const files = codingProveSources()
    assert.ok(files.length > 100, `only ${files.length} coding-prove sources`)
    assert.ok(files.includes(join(CODING_PROVE_ROOT, 'prove-terminal-evidence.ts')))
    assert.deepEqual(
      files.filter(f => f.split('/').includes('kernel')),
      [],
    )
    const hits = files.flatMap(f =>
      stringLiteralsOf(readFileSync(f, 'utf8')).flatMap(lit =>
        LEGACY_V1_TEACHING.filter(([, hit]) => hit(lit)).map(
          ([name]) => `${f}: ${name}: ${lit.slice(0, 120)}`,
        ),
      ),
    )
    assert.deepEqual(hits, [])
  })

  it('the source literal lexer is not vacuous: hint strings, templates and nested literals, never comments', () => {
    const src = [
      "// role:'probe' in a comment",
      '/* { role: "probe" } */',
      'const re = /role:[\'"]/',
      "const a = 'tag it role: \\'probe\\''",
      'const b = `slot ${r.map(x => `role:\'${x}\'`).join(", ")} done`',
      "if (n / 2 > 1) x = { json: { role: 'member' } }",
    ].join('\n')
    const lits = stringLiteralsOf(src)
    assert.ok(lits.includes("tag it role: \\'probe\\'"), JSON.stringify(lits))
    assert.ok(lits.includes(`role:'${INTERPOLATION}'`), JSON.stringify(lits))
    assert.ok(lits.includes(`slot ${INTERPOLATION} done`), JSON.stringify(lits))
    assert.ok(lits.includes('member'), JSON.stringify(lits))
    assert.ok(!lits.some(l => l.includes('comment') || l === "role:['"), JSON.stringify(lits))
    assert.deepEqual(lits.filter(roleSlotSpelling), [`role:'${INTERPOLATION}'`])
  })

  it('the guard is not vacuous: every legacy spelling is caught, v2 slots and role?: signatures are not', () => {
    const caught = (text: string) =>
      LEGACY_V1_TEACHING.filter(([, hit]) => hit(text)).map(([n]) => n)
    const shorthand = ['shorthand { role } tag', "request role: '<slot>' option"]
    const longhand = ["role: '<slot>' spelling", "request role: '<slot>' option"]
    const spelling = ["role: '<slot>' spelling"]
    const v1: ReadonlyArray<readonly [string, readonly string[]]> = [
      ["await kovo.matrix({ template: '/n/1' })", ['kovo.matrix']],
      ['kovo-run --prove bola --cell 1', ['--cell']],
      ["for (const role of ['probe']) await kovo.http(a.id, url, { role })", shorthand],
      ['await kovo.http(a.id, url, { json: {}, role })', shorthand],
      ["a role:'probe' read", spelling],
      ["tag the attack request role: 'probe'.", spelling],
      ["the owner creates its object (role: 'victimSetup')", spelling],
      ['send a role:"variant" carrying it', spelling],
      ["Tag it as the probe: { role: 'probe' }.", spelling],
      ["Send exactly ONE role:'\u2026' arm", spelling],
      ["await kovo.http(a.id, url, { role: 'probe' })", longhand],
      [
        'await kovo.http(a.id, { url, method: \'POST\', json: { n: 1 }, role:  "control" })',
        longhand,
      ],
      ["await kovo.http({ persona: a.id, url,\n  role: 'afterRead' })", longhand],
      ["const out = await kovo.ws(a.id, { url: '/ws', messages: [m], role: 'probe' })", longhand],
      ["await jar.fetch('/login', { method: 'POST', role: 'probe' })", longhand],
    ]
    for (const [text, names] of v1) assert.deepEqual(caught(text), names, text)
    for (const v2 of [
      "kovo.bind({ probe: await owner.fetch(url) })\n  role?: 'probe' | 'control'",
      "await kovo.diff({ probe: () => kovo.http(b.id, 'PATCH ' + me, { json: { role: 'admin' } }) })",
      "kovo.bind({ twinProbe: await kovo.http(t.id, url, { json: { role: 'admin' }, headers: { 'x-role': 'a' } }) })",
      "await kovo.browser.visit(b.id, '/comments', { attestationNonce: n, role: 'probe' })",
      "kovo.bind({ probe: await kovo.ws(a.id, { url: '/ws', untilFirstNext: true }) })",
      'Send the attack request as the kovo.diff probe arm (or kovo.bind({ probe: res })).',
      "await owner.fetch('/fixture-a/members/' + p.id, { method: 'PATCH', json: { role: 'member' } })",
    ])
      assert.deepEqual(caught(v2), [], v2)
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
        doc.includes(`kovo-run --oracle ${spec.canonicalName} [--mode <mode>]`),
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
