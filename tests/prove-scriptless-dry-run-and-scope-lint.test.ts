/**
 * Rung-1 (<5s, $0, no network) CLI parity + script preflight through the real `CodingProveHost`:
 *   - `kovo-run --prove <o> --dry-run` with no stdin script and the `--oracle <o>` alias parse as a zero-egress dry
 *     run; the host answers a script-less dry run with the whole (oracle, mode) contract checklist, 0 sends, while a
 *     real proof with an empty script still fails closed;
 *   - one preflight across explore AND prove scripts: a name the round realm does not define (`setTimeout`, `ko`)
 *     and an unknown literal `kovo.http` / verb option key are refused before any send with the line and the fix;
 *     declared, guarded (`typeof`, `try`), sloppy-assigned and realm-defined names never are (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  isZeroEgressKovoRun,
  type KovoRunArgs,
  parseKovoRunArgv,
  proveScriptSourceOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  lintExploreScriptBeforeRun,
  lintProofScriptBeforeRun,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

function countingHost() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'scriptless-dry-run',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async (_p, req) => {
      sent.push(req.url)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, sent }
}

const lint = (script: string) =>
  lintProofScriptBeforeRun(
    { oracle: 'csrf_bypass', script },
    {
      routesOracle: () => true,
      oracleCapabilityStatus: () => ({ available: true }),
      tenantCount: 2,
      peerPairTenantCount: 0,
    },
  )

describe('kovo-run --dry-run without a script and the --oracle alias', () => {
  it('--oracle <o> is the --prove <o> alias; a second oracle still fails closed', () => {
    for (const argv of [
      ['--oracle', 'bola', '--dry-run'],
      ['--oracle=bola', '--dry-run'],
      ['--prove', '--oracle', 'bola', '--dry-run'],
      ['--prove', 'bola', '--dry-run'],
    ]) {
      const parsed = parseKovoRunArgv(argv) as KovoRunArgs
      assert.equal(parsed.prove, 'bola', argv.join(' '))
      assert.equal(parsed.dryRun, true)
      assert.equal(isZeroEgressKovoRun(argv), true, argv.join(' '))
    }
    assert.equal(isZeroEgressKovoRun(['--oracle', 'bola']), false, 'a real proof needs egress')
    const twice = JSON.parse(parseKovoRunArgv(['--prove', 'a', '--oracle', 'b']) as string)
    assert.match(twice.usageError, /--prove given twice/)
  })

  it('a script-less --dry-run resolves to an empty script; a real proof keeps empty_proof_script', () => {
    const dry = parseKovoRunArgv(['--prove', 'bola', '--dry-run']) as KovoRunArgs
    assert.deepEqual(proveScriptSourceOf(dry, undefined, new Map()), { script: '' })
    const real = parseKovoRunArgv(['--prove', 'bola']) as KovoRunArgs
    const refused = proveScriptSourceOf(real, undefined, new Map())
    assert.ok('usage' in refused)
    assert.equal(JSON.parse(refused.usage).error, 'empty_proof_script')
  })

  it('the host lists the whole contract for a script-less dry run (0 sends); a real empty proof is refused', async () => {
    const { host, sent } = countingHost()
    const out = await host.runProofScript(
      { oracle: 'serial_twin_race', script: '' },
      { dryRun: true },
    )
    assert.equal(out.failedStage, 'dry_run')
    assert.equal(out.reasonCode, 'dry_run_contract_gaps')
    assert.match(out.hint ?? '', /^dry run \(no script\)/)
    assert.match(
      out.hint ?? '',
      /roles missing \[freshState, beforeRead, parallel, serial, afterRead\]/,
    )
    const real = await host.runProofScript({ oracle: 'serial_twin_race', script: '' })
    assert.equal(real.reasonCode, 'invalid_args')
    assert.equal(real.preflightRefused, true)
    assert.deepEqual(sent, [])
  })
})

describe('script preflight: undefined globals + unknown request option keys', () => {
  it('names an undefined global with its line and the realm globals to use instead', () => {
    const out = lint(
      `const r = await kovo.http('alice', '/a')\nsetTimeout(() => r, 10)\nawait ko.http('alice', 'GET /b')`,
    )
    assert.equal(out?.diagnostic.code, 'preflight_undefined_global')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(out!.diagnostic.observed, /Cannot find name 'setTimeout'.*\(line 2:1\)/)
    assert.match(out!.diagnostic.observed, /Cannot find name 'ko'.*\(line 3:7\)/)
    assert.match(out!.diagnostic.fix.join('\n'), /ECMAScript built-ins plus kovo, afterEach, URL/)
  })

  it('names an unknown option key of kovo.http in every call shape', () => {
    for (const script of [
      `await kovo.http('alice', '/x', { method: 'POST', data: { a: 1 } })`,
      `await kovo.http('alice', { url: '/x', data: 1 })`,
      `await kovo.http({ persona: 'alice', url: '/x', data: 1 })`,
    ]) {
      const out = lint(script)
      assert.equal(out?.diagnostic.code, 'sandbox_api_misuse', script)
      assert.match(out!.diagnostic.observed, /kovo\.http\(\.\.\.\).*'data' does not exist/)
      assert.match(out!.diagnostic.fix.join('\n'), /options take only: url, method, headers/)
    }
  })

  it('never flags declared, guarded, sloppy-assigned or realm-defined names, nor dynamic option keys (0 FP)', () => {
    for (const script of [
      `const { a, b: [c] } = { a: 1, b: [2] }; function f() { return arguments[0] + a + c }; return f(1)`,
      `if (typeof setTimeout === 'function') {}; try { setTimeout(() => 1, 1) } catch {}`,
      `tmp = 1; return tmp`,
      `return [new URL('http://x'), btoa('a'), Buffer, TextEncoder, JSON, Math, Promise, console, kovo.args]`,
      `/** @type {Foo} */ const x = 1; label: for (const q of [x]) { if (q) break label }`,
      `const opts = { data: 1 }; await kovo.http('alice', '/x', { ...opts, method: 'POST' }); await kovo.http('alice', '/y', { method: 'POST', ...opts })`,
      `await kovo.diff({ probe: () => kovo.http({ persona: 'alice', path: '/x', query: { a: '1' } }) })`,
    ]) {
      assert.equal(lint(script), null, script)
    }
  })

  it('explore runs the same preflight before any send; compile errors stay with the round', async () => {
    const refused = lintExploreScriptBeforeRun(
      `await kovo.http('alice', '/x', { method: 'POST', data: 1 })`,
    )
    assert.equal(refused?.ok, false)
    assert.equal(refused?.error?.reasonCode, 'sandbox_api_misuse')
    assert.equal(refused?.error?.line, 1)
    assert.match(
      refused?.error?.message ?? '',
      /'data' does not exist.*Fix: line 1: kovo\.http options/,
    )
    const expr = lintExploreScriptBeforeRun(`ko.http('alice', 'GET /x')`)
    assert.equal(expr?.error?.reasonCode, 'preflight_undefined_global')
    assert.equal(lintExploreScriptBeforeRun(`kovo.http('alice', 'GET /x')`), null)
    assert.equal(lintExploreScriptBeforeRun(`await kovo.http('alice', '/x'`), null)
    const { host, sent } = countingHost()
    const out = await host.runExploreScript({
      script: `setTimeout(() => 1, 5)\nawait kovo.http('alice', '/x')`,
    })
    assert.equal(out.ok, false)
    assert.equal(out.error?.reasonCode, 'preflight_undefined_global')
    assert.deepEqual(sent, [])
  })
})
