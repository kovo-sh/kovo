/**
 * Rung-1 (<5s, $0, no network) CLI parity + script preflight through the real `CodingProveHost`:
 *   - `kovo-run --prove <o> --dry-run` with no stdin script and the `--oracle <o>` alias parse as a zero-egress dry
 *     run; the host answers a script-less dry run with the (oracle, mode) registry contract verbatim, 0 sends, while a
 *     real proof with an empty script still fails closed;
 *   - the `--prove` preflight refuses only call-shape and V8 compile facts: SDK misuse and unknown names are the
 *     round's own runtime errors, never a static guess.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunReplayStore } from '../src/server/engine/coding-swarm/run-replay-store.ts'
import {
  isZeroEgressKovoRun,
  type KovoRunArgs,
  parseKovoRunArgv,
  proveScriptSourceOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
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
    assert.deepEqual(proveScriptSourceOf(dry, undefined, new RunReplayStore().viewOf('w1')), {
      script: '',
      state: { kind: 'live' },
    })
    const real = parseKovoRunArgv(['--prove', 'bola']) as KovoRunArgs
    const refused = proveScriptSourceOf(real, undefined, new RunReplayStore().viewOf('w1'))
    assert.ok('usage' in refused)
    assert.equal(JSON.parse(refused.usage).error, 'empty_proof_script')
  })

  it('the host lists the registry contract for a script-less dry run (0 sends); a real empty proof is refused', async () => {
    const { host, sent } = countingHost()
    const out = await host.runProofScript(
      { oracle: 'serial_twin_race', script: '' },
      { dryRun: true },
    )
    assert.equal(out.failedStage, 'dry_run')
    assert.equal(out.reasonCode, 'dry_run_ready')
    assert.match(out.hint ?? '', /^dry run \(no script\)/)
    assert.match(out.hint ?? '', /roles \[freshState, beforeRead, parallel, serial, afterRead\]/)
    const real = await host.runProofScript({ oracle: 'serial_twin_race', script: '' })
    assert.equal(real.reasonCode, 'invalid_args')
    assert.equal(real.preflightRefused, true)
    assert.deepEqual(sent, [])
  })
})

describe('script preflight: call shape + V8 compile facts only', () => {
  it('refuses a script V8 cannot compile with its script line, before any send', () => {
    const out = lint(`const r = await kovo.http('alice', '/a')\nconst = r\nreturn r`)
    assert.equal(out?.diagnostic.code, 'script_error')
    assert.equal(out?.scriptError, true)
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(out!.diagnostic.observed, /^preflight: SyntaxError at line 2/)
  })

  it('never refuses SDK misuse or unknown names: the round raises them at runtime (no static guess)', () => {
    for (const script of [
      `const r = await kovo.http('alice', '/a')\nsetTimeout(() => r, 10)\nawait ko.http('alice', 'GET /b')`,
      `await kovo.http('alice', '/x', { method: 'POST', data: { a: 1 } })`,
      `await kovo.http('alice', '/x', { followRedirects: true })`,
      `tmp = 1; return tmp`,
    ])
      assert.equal(lint(script), null, script)
  })
})
