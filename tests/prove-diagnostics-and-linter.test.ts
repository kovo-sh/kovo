/**
 * `--prove` pre-flight linter + structured `ProveDiagnostic` (Rung 1, loopback-free stubs):
 *   1. call-shape and compile facts (unknown oracle, non-object args, syntax error) are rejected BEFORE Round 1 with a
 *      closest-match fix, and the target is never touched;
 *   2. valid dynamic scripts (real verbs, computed members, optional chains, shadowed `kovo`, non-literal kinds)
 *      pass the preflight untouched;
 *   3. drift guards: every member of a live round's `kovo` object is declared in `kovo.d.ts` (an unguarded undeclared
 *      member is a preflight refusal) and every mint kind the host accepts lints clean;
 *   4. a settled rejection carries `diagnostic <code>` with host-count `observed` and fact-derived `fix` lines.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
]

const ORACLES = ['cross_tenant_read', 'browser_exec', 'tenancy_canary']
const stubOracles = {
  routesOracle: (o: string) => ORACLES.includes(o),
  oracleCapabilityStatus: () => ({ available: true as const }),
  tenantCount: 2,
  personas: UNBOUND_PERSONAS,
  peerPairTenantCount: 0,
}
const lint = (script: string, extra: Partial<ProofScriptInput> = {}) =>
  lintProofScriptBeforeRun({ oracle: 'tenancy_canary', script, ...extra }, stubOracles, undefined)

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

describe('pre-flight call-shape and compile catches', () => {
  it('syntax errors report line:column and the offending source', async () => {
    const out = await lint(`const a = 1\nconst b = kovo.user('alice').fetch('/x'\n`)
    assert.equal(out?.diagnostic.code, 'script_error')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(
      out?.diagnostic.observed ?? '',
      /SyntaxError at line 2:\d+: missing \) after argument list/,
    )
    assert.equal(out?.diagnostic.fix[0], `line 2: const b = kovo.user('alice').fetch('/x'`)
  })

  it('non-object args fail as invalid_args', async () => {
    const out = await lint(`return kovo.args.id`, {
      args: ['x'] as unknown as Record<string, unknown>,
    })
    assert.equal(out?.diagnostic.code, 'invalid_args')
    assert.equal(out?.kind, 'call_shape')
  })

  it('the host rejects lint failures before any round: no send, crisp hint, structured codes', async () => {
    const { host, sent } = countingHost('lint-host')
    const oracle = await host.runProofScript({
      oracle: 'tenancy_canray',
      script: `await kovo.user('alice').fetch('/api/a')`,
    })
    assert.equal(oracle.reasonCode, 'oracle_not_routable')
    assert.equal(oracle.failedStage, 'oracle_not_routable')
    assert.equal(oracle.errorClass, undefined)
    assert.match(
      oracle.hint ?? '',
      /^diagnostic oracle_not_routable\n {2}recorded: preflight: --prove "tenancy_canray"/,
    )
    assert.match(oracle.hint ?? '', /"tenancy_canray" is not a routable oracle/)
    assert.deepEqual(sent, [], 'the target is never touched by a pre-flight rejection')
  })
})

describe('valid dynamic scripts pass the lint', () => {
  it('real verbs, computed members, optional chains, shadowed kovo and non-literal kinds', async () => {
    const valid = [
      `const r = await kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { a: 1 } })\nconsole.log('s', r.status)`,
      `const m = 'get'\nawait kovo[m]('alice', '/x')`,
      `if (kovo.future?.()) return\nconst v = kovo.experimental?.value`,
      `const kind = kovo.args.kind\nkovo.mint(kind)\nkovo.mint(\`\${kind}\`)`,
      `const kovo = { fetch: async () => 1 }\nawait kovo.fetch()`,
      `async function run(kovo) { return kovo.request() }`,
      `const ok = typeof kovo.unknownMember === 'function'`,
      `afterEach(async () => kovo.user('alice').fetch('/x', { method: 'DELETE' }))\nreturn kovo.personas.map(p => p.id)`,
    ]
    for (const script of valid) assert.equal(await lint(script), null, script)
  })

  it('drift guard: every member of a live round kovo object lints clean', async () => {
    const { host } = countingHost('lint-drift-members')
    const out = await host.runExploreScript({
      script: `return Object.keys(kovo).map(k => [k, typeof kovo[k]])`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const members = out.returnValue as Array<[string, string]>
    const names = members.map(([m]) => m)
    assert.ok(names.includes('probe') && names.includes('mint'), JSON.stringify(names))
    // The SDK-surface preflight refuses an unguarded member kovo.d.ts lacks: every live member must be declared.
    for (const [m] of members) assert.equal(await lint(`const v = kovo.${m}\nvoid v`), null, m)
    assert.equal(
      (await lint(`const v = kovo.noSuchMember\nvoid v`))?.diagnostic.code,
      'sandbox_api_misuse',
    )
  })

  it('drift guard: every mint kind the host accepts lints clean', async () => {
    const { host } = countingHost('lint-drift-mints')
    const out = await host.runExploreScript({
      script: `const kind = 'noSuch' + 'Kind'; kovo.mint(kind)`,
    })
    assert.equal(out.ok, false)
    const listed = /kind one of: \[([^\]]+)\]/.exec(JSON.stringify(out.error))?.[1]
    assert.ok(listed, JSON.stringify(out.error))
    for (const kind of listed.split(', '))
      assert.equal(await lint(`kovo.mint('${kind}', kovo.args.opts)`), null, kind)
  })
})

describe('structured rejection facts on settled rejections', () => {
  it('missing role tags: the registry role slots are open contract gaps (no prose essay in the hint)', async () => {
    const { host } = countingHost('diag-roles')
    const out = await host.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `await kovo.user('bob').fetch('/api/admin/users')\nawait kovo.user('bob').fetch('/api/admin/users')`,
    })
    assert.equal(out.confirmed, false)
    assert.deepEqual(out.expectedRoles?.required, ['privilegedControl', 'probe'])
    assert.deepEqual(out.expectedRoles?.missing, ['privilegedControl', 'probe'])
    const roles = (
      (out.rejectionFacts?.contractGaps ?? []) as readonly { slot: string; role?: string }[]
    ).flatMap(g => (g.slot === 'role' ? [g.role] : []))
    assert.deepEqual(roles, ['privilegedControl', 'probe'])
    assert.doesNotMatch(out.hint ?? '', /^(diagnostic |\s+(recorded|expected|contract|fix): )/m)
  })

  it('a minted canary with no probe leaves only the probe slot open, never a mint gap or a value', async () => {
    const { host } = countingHost('diag-mints')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script:
        `const c = kovo.mint('victimCanary')\n` +
        `await kovo.setup(() => kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { note: c } }))`,
    })
    assert.equal(out.confirmed, false)
    const gaps = (out.rejectionFacts?.contractGaps ?? []) as readonly {
      slot: string
      role?: string
    }[]
    assert.ok(
      gaps.some(g => g.slot === 'role' && g.role === 'probe'),
      JSON.stringify(gaps),
    )
    assert.equal(
      gaps.some(g => g.slot === 'mint'),
      false,
      'the victimCanary mint is recorded',
    )
    assert.ok(
      !JSON.stringify(out).includes('kovo_tc_'),
      'minted plaintext never reaches the outcome',
    )
  })

  it('a runtime script error points the verdict at the failing line', async () => {
    const { host } = countingHost('diag-script-error')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const a = 1\nconst b = a.missing.field\n`,
    })
    assert.equal(out.reasonCode, 'script_error')
    assert.equal(out.errorLine, 2)
    assert.deepEqual(out.unsatDiagnostic?.span, { line: 2, col: null })
    assert.deepEqual(out.rejectionFacts?.witness, { kind: 'round_fault', line: 2 })
    assert.deepEqual(out.rejectionFacts?.contractGaps, [])
  })
})
