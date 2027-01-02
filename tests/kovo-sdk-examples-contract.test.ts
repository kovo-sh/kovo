/**
 * Rung-1 contract for the `/kovo-sdk/examples/` proof scripts (`KOVO_SDK_EXAMPLE_DOCS` inside `KOVO_SDK_DOCS`):
 *   - every `examples/*.ts` header names ONE `kovo-run --prove <oracle> --mode <mode>` call the CLI grammar parses;
 *   - its body passes the host's static `--prove` preflight (realm compile, realm scope, request options, SDK call
 *     shapes) with zero findings and the `--dry-run` contract checklist reports it ready with every role / mint / param
 *     statically present (never `missing`, never `unknown`);
 *   - every body type-checks under `--strict` against `renderKovoSdkDts()`, wrapped like the round's async IIFE;
 *   - every body runs through a real prove round (loopback stub target) to a settlement, never a script error;
 *   - `examples/index.md` lists every example with its exact submit line;
 *   - the read-only fallback (no workspace container) serves `/kovo-sdk/examples/*` from the same table.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { v8FamilySpecOf } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  lintProofScriptBeforeRun,
  type ProvePreflightOracles,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { dryRunContract } from './helpers/example-contract-check.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'

const INDEX = 'examples/index.md'
const examples = Object.keys(KOVO_SDK_DOCS)
  .filter(name => name.startsWith('examples/') && name.endsWith('.ts'))
  .sort()
  .map(name => {
    const script = KOVO_SDK_DOCS[name]!()
    const submit = /^\/\/ (kovo-run --oracle \S+ --mode \S+)$/m.exec(script)?.[1]
    assert.ok(submit, `${name}: no '// kovo-run --oracle <o> --mode <mode>' header line`)
    const { oracle, mode } = kovoRunCommandOf('prove', submit.split(' ').slice(1))
    assert.ok(mode !== null, `${name}: ${submit}`)
    return { name, script, submit, oracle, mode }
  })

/** A two-tenant run that can settle every oracle (topology / capability never refuse the call). */
const ORACLES: ProvePreflightOracles = {
  // As `CodingProveHost.routesOracle`: the route table, or a kernel family the host settles.
  routesOracle: oracle => resolveOracleRoute(oracle) !== null || v8FamilySpecOf(oracle) !== null,
  oracleCapabilityStatus: () => ({ available: true }),
  tenantCount: 2,
  personas: UNBOUND_PERSONAS,
  peerPairTenantCount: 1,
}

function strictDiagnostics(files: Readonly<Record<string, string>>): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const base = {
    getSourceFile: host.getSourceFile,
    fileExists: host.fileExists,
    readFile: host.readFile,
  }
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : base.getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || base.fileExists(name)
  host.readFile = name => files[name] ?? base.readFile(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts.getPreEmitDiagnostics(program).map(d => {
    const where = d.file
      ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
      : ''
    return `${where} ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
  })
}

/** The round's async IIFE wrapper: a script body may `await` / `return` at its top level. */
const asRound = (script: string): string => `void (async () => {\n${script}\n})()\n`

describe('/kovo-sdk/examples proof scripts', () => {
  it('ships an index plus >= 10 examples spanning the OWASP A01 / A03 / A04 / A07 / A10 classes', () => {
    assert.ok(Object.hasOwn(KOVO_SDK_DOCS, INDEX))
    assert.ok(examples.length >= 10, `only ${examples.length} examples`)
    const classes = new Set(examples.map(e => /^examples\/(a\d\d)-/.exec(e.name)?.[1]))
    assert.deepEqual([...classes].sort(), ['a01', 'a03', 'a04', 'a07', 'a10'])
  })

  it('every example passes the --prove preflight and is dry-run ready with its contract fully literal', async () => {
    for (const e of examples) {
      const input = { oracle: e.oracle, mode: e.mode, script: e.script }
      const refused = await lintProofScriptBeforeRun(input, ORACLES, undefined)
      assert.equal(refused, null, `${e.name}: ${JSON.stringify(refused?.diagnostic)}`)
      const dry = await dryRunContract(input)
      assert.equal(dry.ready, true, `${e.name}: ${dry.lines.join(' | ')}`)
      const row = dry.lines.find(l => l.startsWith(`mode ${e.mode} (`))
      assert.ok(row, `${e.name}: no contract row for mode ${e.mode}: ${dry.lines.join(' | ')}`)
      assert.doesNotMatch(row, /missing \[|unknown \[/, `${e.name}: ${row}`)
    }
  })

  it('every example type-checks under --strict against the generated kovo.d.ts', async () => {
    const files: Record<string, string> = { '/kovo-sdk/kovo.d.ts': renderKovoSdkDts() }
    for (const e of examples) files[`/work/${e.name}`] = asRound(e.script)
    assert.deepEqual(strictDiagnostics(files), [])
    // Never vacuous: a misspelled member is caught; a TypeScript annotation is erased in place (never a script error).
    const typo = strictDiagnostics({
      '/kovo-sdk/kovo.d.ts': files['/kovo-sdk/kovo.d.ts']!,
      '/work/typo.ts': asRound("await kovo.gett('anonymous', '/x')"),
    })
    assert.ok(
      typo.some(d => d.includes("'gett' does not exist")),
      typo.join('\n'),
    )
    const annotated = await lintProofScriptBeforeRun(
      {
        oracle: 'auth_bypass',
        script: "const route: string = '/x'\nawait kovo.users.anon.fetch(route)",
      },
      ORACLES,
      undefined,
    )
    assert.equal(annotated, null)
  })

  it('every example runs a real proof round to a settlement on a stub target (never a script error)', async () => {
    let created = 6
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'kovo-sdk-examples-contract',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
        { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
        { id: 'carol', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      // Every create names a new record: the two twins of a race must not share one.
      send: async (_persona, req) => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: String(req.method === 'POST' ? ++created : created), count: 1 }),
      }),
    })
    for (const e of examples) {
      const out = await host.runProofScript({ oracle: e.oracle, mode: e.mode, script: e.script })
      const detail = `${e.name}: ${out.reasonCode} ${out.hint}`
      assert.equal(out.confirmed, false, detail) // the stub is no vulnerable app
      // No cross-site origin either: these two reach that exact refusal (`cross-site-transport-helpers.test.ts` runs them for real).
      if (e.oracle === 'browser_csrf' || e.oracle === 'browser_cswsh') {
        assert.equal(out.reasonCode, 'browser_unavailable', detail)
        assert.match(out.hint ?? '', /cross_site_unavailable: test_no_rendered_browser/, detail)
        continue
      }
      // This host binds no rendered browser: kovo.browser fails closed before any visit.
      if (out.reasonCode === 'browser_unavailable') continue
      assert.equal(out.errorClass, undefined, detail)
    }
  })

  it('index.md lists every example with its exact submit line, and nothing else', () => {
    const index = KOVO_SDK_DOCS[INDEX]!()
    for (const e of examples) {
      assert.ok(index.includes(`| ${e.name} | \`${e.submit}\` |`), `${INDEX} misses ${e.name}`)
    }
    const listed = [...index.matchAll(/\| (examples\/[\w-]+\.ts) \|/g)].map(m => m[1])
    assert.deepEqual(
      listed.sort(),
      examples.map(e => e.name),
    )
  })

  const roots: string[] = []
  after(() => {
    for (const root of roots) rmSync(root, { recursive: true, force: true })
  })

  it('the read-only fallback serves /kovo-sdk/examples from the same table', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-examples-'))
    roots.push(root)
    const scratch = new WorkerScratch(root, undefined)
    assert.equal(scratch.servesHostSide('/kovo-sdk/examples/index.md'), true)
    const cat = await scratch.readOnly(['cat', `/kovo-sdk/${INDEX}`], null)
    assert.deepEqual(cat, { exitCode: 0, text: KOVO_SDK_DOCS[INDEX]!() })
    const first = examples[0]!
    const body = await scratch.readOnly(['cat', `/kovo-sdk/${first.name}`], null)
    assert.deepEqual(body, { exitCode: 0, text: first.script })
    const ls = await scratch.readOnly(['ls', '/kovo-sdk/examples'], null)
    const expected = ['index.md', ...examples.map(e => e.name.slice('examples/'.length))].sort()
    assert.deepEqual(ls, { exitCode: 0, text: expected.join('\n') })
    const top = await scratch.readOnly(['ls', '/kovo-sdk'], null)
    assert.deepEqual(top, { exitCode: 0, text: 'examples\nkovo.d.ts\noracles' })
    const missing = await scratch.readOnly(['cat', '/kovo-sdk/examples/nope.ts'], null)
    assert.equal(missing?.exitCode, 1)
  })
})
