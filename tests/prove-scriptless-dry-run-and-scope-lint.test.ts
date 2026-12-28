/**
 * Rung-1 (<5s, $0, no network) CLI parity + script preflight through the real `CodingProveHost`:
 *   - `kovo-run --prove <o> --dry-run` with no stdin script and the `--oracle <o>` alias parse as a zero-egress dry
 *     run; the host answers a script-less dry run with the (oracle, mode) registry contract verbatim, 0 sends, while a
 *     real proof with an empty script still fails closed;
 *   - the `--prove` preflight refuses only call-shape, V8 compile, `kovo.d.ts` misuse and undefined-global call facts;
 *     option typos and strictness noise are the round's own runtime errors, never a static guess.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunReplayStore } from '../src/server/engine/coding-swarm/run-replay-store.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunCommand,
  proveScriptSourceOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'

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
      personas: UNBOUND_PERSONAS,
      peerPairTenantCount: 0,
    },
    undefined,
  )

describe('kovo-run --dry-run without a script and the --oracle alias', () => {
  it('--oracle <o> is the --prove <o> alias; a second oracle still fails closed', () => {
    for (const argv of [
      ['--oracle', 'bola', '--dry-run'],
      ['--oracle=bola', '--dry-run'],
      ['--prove', '--oracle', 'bola', '--dry-run'],
      ['--prove', 'bola', '--dry-run'],
    ]) {
      const parsed = kovoRunCommandOf('prove', argv)
      assert.equal(parsed.oracle, 'bola', argv.join(' '))
      assert.equal(parsed.dryRun, true)
      assert.equal(isZeroEgressKovoRun(argv), true, argv.join(' '))
    }
    assert.equal(isZeroEgressKovoRun(['--oracle', 'bola']), false, 'a real proof needs egress')
    const twice = parseKovoRunCommand(['--prove', 'a', '--oracle', 'b'])
    assert.match(String(twice), /--prove given twice/)
  })

  it('a script-less --dry-run resolves to an empty script; a real proof keeps empty_proof_script', () => {
    const dry = kovoRunCommandOf('prove', ['--prove', 'bola', '--dry-run'])
    assert.deepEqual(proveScriptSourceOf(dry, undefined, new RunReplayStore().viewOf('w1')), {
      script: '',
      state: { kind: 'live' },
    })
    const real = kovoRunCommandOf('prove', ['--prove', 'bola', '--json'])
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

describe('script preflight: only facts the runtime is certain to throw on', () => {
  it('refuses a script V8 cannot compile with its script line, before any send', async () => {
    const out = await lint(`const r = await kovo.user('alice').fetch('/a')\nconst = r\nreturn r`)
    assert.equal(out?.diagnostic.code, 'script_error')
    assert.equal(out?.kind, 'script_error')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(out!.diagnostic.observed, /^preflight: SyntaxError at line 2/)
  })

  it('refuses an unguarded call of a name the realm does not define, before any send', async () => {
    const script = `const r = await kovo.user('alice').fetch('/a')\nprocess.nextTick(() => r)\nawait ko.http('alice', 'GET /b')`
    const out = await lint(script)
    assert.equal(out?.kind, 'script_error')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.match(out!.diagnostic.observed, /'process' is not defined in the proof-script realm/)
    assert.match(out!.diagnostic.fix.join('\n'), /kovo\.settle/)
    assert.match(out!.diagnostic.fix.join('\n'), /script:3:\d+ TS\d+ 'ko' is not defined/)
    const { host, sent } = countingHost()
    const real = await host.runProofScript({ oracle: 'tenancy_canary', script })
    assert.equal(real.reasonCode, 'script_error')
    assert.equal(real.preflightRefused, true)
    assert.deepEqual(sent, [])
  })

  it('admits the standard timers', async () => {
    const script = `const t = setTimeout(() => {}, 10)\nclearTimeout(t)\nawait new Promise(r => setTimeout(r, 1))`
    assert.equal(await lint(script), null)
  })

  it('refuses an option typo, never an implicit global or a computed init (no static guess)', async () => {
    for (const key of ['data', 'followRedirects'])
      assert.equal(
        (await lint(`await kovo.user('alice').fetch('/x', { ${key}: true })`))?.kind,
        'sandbox_api_misuse',
        key,
      )
    for (const script of [
      `const init = { data: { a: 1 } }; await kovo.user('alice').fetch('/x', { ...init })`,
      `tmp = 1; return tmp`,
    ])
      assert.equal(await lint(script), null, script)
  })
})
