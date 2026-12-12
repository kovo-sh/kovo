/**
 * `--prove` pre-flight linter + structured `ProveDiagnostic` (Rung 1, loopback-free stubs):
 *   1. unambiguous static typos (unknown `kovo.<member>` call, literal `kovo.mint('<kind>')`, unknown oracle,
 *      syntax error) are rejected BEFORE Round 1 with a closest-match fix, and the target is never touched;
 *   2. valid dynamic scripts (real verbs, computed members, optional chains, shadowed `kovo`, non-literal kinds)
 *      pass the lint untouched;
 *   3. drift guards: every member of a live round's `kovo` object and every mint kind the host accepts lint clean;
 *   4. a settled rejection carries `diagnostic <code>` with host-count `observed` and fact-derived `fix` lines.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true },
]

const ORACLES = ['cross_tenant_read', 'browser_exec', 'tenancy_canary']
const stubOracles = {
  routesOracle: (o: string) => ORACLES.includes(o),
  oracleCapabilityStatus: () => ({ available: true as const }),
  tenantCount: 2,
  peerPairTenantCount: 0,
}
const lint = (script: string, extra: Partial<ProofScriptInput> = {}) =>
  lintProofScriptBeforeRun({ oracle: 'tenancy_canary', script, ...extra }, stubOracles)

function countingHost(runId: string) {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(PERSONAS),
    send: async (_persona, req) => {
      sent.push(`${req.method} ${req.url}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  return { host, sent }
}

describe('pre-flight typo catches', () => {
  it('unknown kovo.<member> calls fail with the HTTP signature or the closest member', () => {
    const fetchLike = lint(
      `const r = await kovo.fetch('alice', '/api/a')\nawait kovo.request('bob', '/b')`,
    )
    assert.equal(fetchLike?.diagnostic.code, 'sandbox_api_misuse')
    assert.equal(fetchLike?.scriptError, true)
    assert.equal(fetchLike?.diagnostic.errorLine, 1)
    assert.match(
      fetchLike?.diagnostic.observed ?? '',
      /kovo\.fetch is not a kovo member \(line 1:22\)/,
    )
    assert.match(
      fetchLike?.diagnostic.observed ?? '',
      /kovo\.request is not a kovo member \(line 2:12\)/,
    )
    assert.match(
      fetchLike?.diagnostic.fix[0] ?? '',
      /kovo\.http\(persona, 'METHOD \/path', opts\?\)/,
    )
    assert.match(
      fetchLike?.diagnostic.fix[0] ?? '',
      /kovo\.get\/post\/put\/patch\/delete\(persona, url/,
    )

    // No typo-distance guess: the fix lists the real SDK_SURFACE_SPEC members for the agent to reason over.
    const typo = lint(`kovo.mnit('victimCanary')`)
    assert.match(typo?.diagnostic.fix[0] ?? '', /members: .*\bmint\b/)
    const deref = lint(`const x = kovo.stat.get('k')`)
    assert.match(deref?.diagnostic.fix[0] ?? '', /members: .*\bstate\b/)
  })

  it('a literal unknown mint kind fails listing every SDK_MINT_SPECS kind', () => {
    const out = lint(`const c = kovo.mint('mutCanary')`)
    assert.equal(out?.diagnostic.code, 'sandbox_api_misuse')
    assert.match(
      out?.diagnostic.fix[0] ?? '',
      /kind one of: \[.*mutationCanary.*booleanOperands.*\]/,
    )
    const tpl = lint('const c = kovo.mint(`victimcanary`)')
    assert.match(tpl?.diagnostic.fix[0] ?? '', /kind one of: \[.*victimCanary.*\]/)
  })

  it('syntax errors report line:column and the offending source', () => {
    const out = lint(`const a = 1\nconst b = kovo.get('alice', '/x'\n`)
    assert.equal(out?.diagnostic.code, 'script_error')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(
      out?.diagnostic.observed ?? '',
      /SyntaxError at line 2:\d+: missing \) after argument list/,
    )
    assert.equal(out?.diagnostic.fix[0], `line 2: const b = kovo.get('alice', '/x'`)
  })

  it('non-object args fail as invalid_args', () => {
    const out = lint(`return kovo.args.id`, { args: ['x'] as unknown as Record<string, unknown> })
    assert.equal(out?.diagnostic.code, 'invalid_args')
    assert.equal(out?.scriptError, false)
  })

  it('the host rejects lint failures before any round: no send, crisp hint, structured codes', async () => {
    const { host, sent } = countingHost('lint-host')
    const oracle = await host.runProofScript({
      oracle: 'tenancy_canray',
      script: `await kovo.get('alice', '/api/a')`,
    })
    assert.equal(oracle.reasonCode, 'oracle_not_routable')
    assert.equal(oracle.failedStage, 'oracle_not_routable')
    assert.equal(oracle.errorClass, undefined)
    assert.match(
      oracle.hint ?? '',
      /^diagnostic oracle_not_routable\n {2}recorded: preflight: --prove "tenancy_canray"/,
    )
    assert.match(oracle.hint ?? '', /Closest match for "tenancy_canray"/)

    const member = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const c = kovo.mint('victimCanary')\nawait kovo.fetch('alice', '/api/a')`,
    })
    assert.equal(member.reasonCode, 'sandbox_api_misuse')
    assert.equal(member.errorClass, 'script_error')
    assert.equal(member.errorLine, 2)
    assert.deepEqual(sent, [], 'the target is never touched by a pre-flight rejection')
  })
})

describe('valid dynamic scripts pass the lint', () => {
  it('real verbs, computed members, optional chains, shadowed kovo and non-literal kinds', () => {
    const valid = [
      `const r = await kovo.post('alice', '/api/notes', { json: { a: 1 } })\nkovo.note('s', r.status)`,
      `const m = 'get'\nawait kovo[m]('alice', '/x')`,
      `if (kovo.future?.()) return\nconst v = kovo.experimental?.value`,
      `const kind = kovo.args.kind\nkovo.mint(kind)\nkovo.mint(\`\${kind}\`)`,
      `const kovo = { fetch: async () => 1 }\nawait kovo.fetch()`,
      `async function run(kovo) { return kovo.request() }`,
      `const ok = typeof kovo.unknownMember === 'function'`,
      `kovo.defer(async () => kovo.delete('alice', '/x'))\nreturn kovo.personas.map(p => p.id)`,
    ]
    for (const script of valid) assert.equal(lint(script), null, script)
  })

  it('drift guard: every member of a live round kovo object lints clean', async () => {
    const { host } = countingHost('lint-drift-members')
    const out = await host.runExploreScript({ script: `return Object.keys(kovo)` })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const members = out.returnValue as string[]
    assert.ok(members.includes('http') && members.includes('mint'), JSON.stringify(members))
    for (const m of members) assert.equal(lint(`await kovo.${m}(1)\nkovo.${m}.x`), null, m)
  })

  it('drift guard: every mint kind the host accepts lints clean', async () => {
    const { host } = countingHost('lint-drift-mints')
    const out = await host.runExploreScript({ script: `kovo.mint('noSuchKind')` })
    assert.equal(out.ok, false)
    const listed = /kind one of: \[([^\]]+)\]/.exec(JSON.stringify(out.error))?.[1]
    assert.ok(listed, JSON.stringify(out.error))
    for (const kind of listed.split(', ')) assert.equal(lint(`kovo.mint('${kind}')`), null, kind)
  })
})

describe('structured ProveDiagnostic on settled rejections', () => {
  it('missing role tags: observed host counts + tag fix lines + re-run line', async () => {
    const { host } = countingHost('diag-roles')
    const out = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `await kovo.http('bob', { url: '/api/admin/users' })\nawait kovo.get('bob', '/api/admin/users')`,
    })
    assert.equal(out.confirmed, false)
    const hint = out.hint ?? ''
    assert.match(hint, new RegExp(`diagnostic ${out.reasonCode}\\n`))
    assert.match(
      hint,
      /recorded: round 1: exchanges=\d+, personas=\[bob:2[^\]]*\], roleTags=\[untagged:\d+[^\]]*\], statuses=\[200:\d+\], mints=\[\]/,
    )
    assert.match(
      hint,
      /expected: intra_tenant_rbac settlement; role tags \[privilegedControl, probe\]/,
    )
    assert.match(
      hint,
      /tag the step that plays probe: kovo\.http\(persona, 'METHOD \/path', \{ role: 'probe' \}\)/,
    )
    assert.match(
      hint,
      /fix: tag the step that plays privilegedControl: .*\{ role: 'privilegedControl' \}/,
    )
    assert.match(hint, /re-run: kovo-run --prove intra_tenant_rbac/)
  })

  it('a minted canary with no matching batch / control reports its mint kinds, never values', async () => {
    const { host } = countingHost('diag-mints')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script:
        `const c = kovo.mint('victimCanary')\n` +
        `await kovo.post('alice', '/api/notes', { json: { note: c }, role: 'victimSetup' })`,
    })
    assert.equal(out.confirmed, false)
    const hint = out.hint ?? ''
    assert.match(hint, /mints=\[victimCanary\]/)
    assert.match(hint, /tag the step that plays probe/)
    assert.ok(!hint.includes('kovo_tc_'), 'minted plaintext never reaches the diagnostic')
  })

  it('a runtime script error points the fix at the failing line', async () => {
    const { host } = countingHost('diag-script-error')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const a = 1\nconst b = a.missing.field\n`,
    })
    assert.equal(out.reasonCode, 'script_error')
    assert.match(out.hint ?? '', /diagnostic script_error \(line 2\)/)
    assert.match(out.hint ?? '', /fix script line 2 \(errorSource\), then re-run/)
  })
})
