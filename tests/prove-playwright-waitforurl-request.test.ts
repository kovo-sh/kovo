/**
 * BFP-B3 rung-1 (<5s, `$0`, no Chromium, no network) contract for `/kovo-shared/docs/07-browser-playwright.md`:
 *   1. every `ts` fence of the page type-checks under `--strict` against the generated `kovo.d.ts` (the
 *      `response.request()` / `response.json()` / `page.waitForURL(predicate)` patterns and the phase page
 *      phase are the declared Playwright surface, never an alias the round rejects);
 *   2. the checker is not vacuous: Playwright misuse (`request().method` read as a property, a `waitForURL` predicate
 *      reading a member `URL` lacks) fails to type-check against the same declaration;
 *   3. every fence passes the host's static `--prove` preflight (no v1 alias, no undefined global).
 * The runtime semantics of these members are pinned by `tests/prove-playwright-page.test.ts`.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'

const DOC = renderProveSdkDocs().find(d => d.file === '07-browser-playwright.md')?.markdown ?? ''
const FENCES = [...DOC.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map(m => m[1]!)
/** The fences are page fragments: the topic docs bind the users once (`01-quickstart.md`), guarded like the cards. */
const USERS =
  "const { owner, outsider } = kovo.users\nif (!owner || !outsider) throw new Error('needs two tenants')\n"

const asRound = (script: string): string => `void (async () => {\n${USERS}${script}\n})()\n`

function strictDiagnostics(scripts: readonly string[]): string[] {
  const files: Record<string, string> = { '/kovo-shared/kovo.d.ts': renderKovoSdkDts() }
  scripts.forEach((s, i) => (files[`/work/fence-${i}.ts`] = asRound(s)))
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
    const at = d.file
      ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
      : ''
    return `${at} ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
  })
}

describe('07-browser-playwright.md: standard Playwright response.request() / json() / waitForURL(predicate) / waitForRequest', () => {
  it('shows request(), json(), a waitForURL predicate and a page phase in its examples', () => {
    assert.equal(FENCES.length, 6, DOC)
    const [page, diff, replay, crossSiteForm, crossSite, minimal] = FENCES as [
      ...[string, string, string, string, string],
      string,
    ]
    for (const member of [
      '.request().method()',
      'await res.json()',
      'page.waitForURL(url => url.pathname',
    ])
      assert.ok(page.includes(member), `the page example shows ${member}`)
    assert.match(diff, /await kovo\.(?:diff|control|probe)\(/, 'the phase example runs a phase')
    for (const member of ['await user.newPage()', 'return res'])
      assert.ok(diff.includes(member), `the phase example shows ${member}`)
    for (const member of [
      'page.waitForRequest(',
      'click({ noWaitAfter: true })',
      'outsider.fetch(req)',
    ])
      assert.ok(replay.includes(member), `the replay example shows ${member}`)
    for (const member of [
      'kovo.crossSite.submitForm(user, {',
      'await kovo.control(submit(anon), { observe })',
      'await kovo.probe(submit(owner), { observe })',
    ])
      assert.ok(crossSiteForm.includes(member), `the cross-site form example shows ${member}`)
    for (const member of ['await kovo.crossSite({', 'xs.newPage(owner)', 'page.goto(xs.origin)'])
      assert.ok(crossSite.includes(member), `the cross-site example shows ${member}`)
    for (const member of ['await viewer.newPage()', 'await kovo.control(', 'await kovo.probe('])
      assert.ok(minimal.includes(member), `the minimal proof script shows ${member}`)
  })

  it('every example type-checks under --strict against the generated kovo.d.ts', () => {
    assert.deepEqual(strictDiagnostics(FENCES), [])
  })

  it('Playwright misuse fails to type-check (the check is not vacuous)', () => {
    const misuse = [
      "const p = await owner.newPage()\nconst r = await p.goto('/')\nconst m: string = r!.request().method",
      "const p = await owner.newPage()\nawait p.waitForURL(url => url.route === '/x')",
    ]
    const diags = strictDiagnostics(misuse)
    assert.ok(
      diags.some(d => d.includes('fence-0')),
      diags.join('\n'),
    )
    assert.ok(
      diags.some(d => d.includes('fence-1') && d.includes("'route'")),
      diags.join('\n'),
    )
  })

  it('every example passes the static --prove preflight', async () => {
    for (const script of FENCES) {
      const refused = await lintProofScriptBeforeRun(
        { oracle: 'cross_tenant_read', mode: 'read', script: USERS + script },
        {
          routesOracle: o => resolveOracleRoute(o) !== null,
          oracleCapabilityStatus: () => ({ available: true }),
          tenantCount: 2,
          personas: UNBOUND_PERSONAS,
          peerPairTenantCount: 1,
        },
        undefined,
      )
      assert.equal(refused, null, `${script}\n${JSON.stringify(refused)}`)
    }
  })
})
