/**
 * Rung-1 ($0) contract: every oracle's worked example is a script the host accepts.
 *   - every example of every registered oracle, persona preamble included, passes the host's own `--prove` preflight;
 *     the registry holds one row per `oracles/*.route.ts` file, so a new oracle is covered without editing this test;
 *   - the `xss_stored` example runs verbatim on a loopback app (real Chromium, real prove host, untouched kernel): it
 *     confirms on the vulnerable comments page and never on the escaping twin;
 *   - the `missing_authentication` example runs verbatim on a loopback app the same way.
 * The preflight cannot see which user a block speaks as, so the run is what catches a two-user phase.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  lintProofScriptBeforeRun,
  type ProvePreflightOracles,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { preflightProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-preflight.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

/** A two-tenant run that can settle every oracle: only the script itself can be refused. */
const ORACLES: ProvePreflightOracles = {
  routesOracle: oracle => resolveOracleRoute(oracle) !== null,
  oracleCapabilityStatus: () => ({ available: true }),
  tenantCount: 2,
  peerPairTenantCount: 1,
  personas: UNBOUND_PERSONAS,
}

/** The first worked example of a route oracle, exactly as `/kovo-sdk/oracles/<name>.md` shows it. */
function exampleOf(oracle: string): string {
  const script = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === oracle)?.modes[0]?.exampleScript
  assert.ok(script, `${oracle} has a worked example`)
  return script
}

describe('every oracle example passes the --prove preflight', () => {
  it('the registry holds every oracles/*.route.ts file, each with an example', () => {
    const dir = new URL('../src/server/verify/coding-prove/oracles/', import.meta.url)
    const files = readdirSync(dir).filter(f => f.endsWith('.route.ts'))
    assert.ok(files.length > 0)
    assert.equal(ROUTE_ORACLE_SPECS.length, files.length)
    for (const s of ROUTE_ORACLE_SPECS) assert.ok(s.modes.length > 0, s.canonicalName)
  })

  for (const spec of ROUTE_ORACLE_SPECS)
    it(spec.canonicalName, async () => {
      for (const { mode, exampleScript: script } of spec.modes) {
        const input = { oracle: spec.canonicalName, script }
        const refused = await lintProofScriptBeforeRun(input, ORACLES, undefined)
        assert.equal(refused, null, `${mode}: ${JSON.stringify(refused?.diagnostic)}`)
      }
    })

  it('the kernel family examples pass the same script check', async () => {
    for (const spec of ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'v8_family'))
      for (const { mode, exampleScript } of spec.modes) {
        const checked = await preflightProofTypeScript(
          exampleScript,
          'body',
          UNBOUND_PERSONAS,
          undefined,
        )
        assert.ok(checked.ok, `${spec.canonicalName}/${mode}: ${JSON.stringify(checked)}`)
      }
  })

  it('an example with a misspelled SDK member or a control after its probe is refused', async () => {
    const good = exampleOf('xss_stored')
    for (const script of [
      good.replace('kovo.setup(', 'kovo.setupp('),
      `${good}\nawait kovo.control(() => b.fetch(url))`,
    ]) {
      const refused = await lintProofScriptBeforeRun(
        { oracle: 'xss_stored', script },
        ORACLES,
        undefined,
      )
      assert.equal(refused?.kind, 'sandbox_api_misuse', script)
    }
  })
})

const prover = liveChromiumProver('kovo-oracle-example-')

/** Run the `xss_stored` example on an append-only comments page. */
async function proveStored(t: TestContext, escapes: boolean) {
  const comments: string[] = []
  const written: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    if (userOf(req.headers.cookie) === 'anonymous') return void res.writeHead(401).end()
    if (req.url !== '/fixture-a/comments') return void res.writeHead(404).end()
    if (req.method === 'POST') {
      written.push(body)
      comments.push((JSON.parse(body) as { body: string }).body)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    const shown = comments.map(c => `<li>${escapes ? c.replaceAll('<', '&lt;') : c}</li>`).join('')
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>comments</title><ul>${shown}</ul>`)
  })
  const { host } = prover.hostFor({
    runId: `run-oracle-example-${escapes ? 'clean' : 'vulnerable'}`,
    origin,
    lastWrittenBody: () => written.at(-1) ?? null,
  })
  return host.runProofScript({ oracle: 'xss_stored', script: exampleOf('xss_stored') })
}

describe('the xss_stored example, run verbatim', () => {
  it('confirms on the vulnerable page', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const out = await proveStored(t, false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('never confirms on the escaping twin (0 FP)', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const out = await proveStored(t, true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
  })
})

const ALICE: LoopbackPersona = {
  ...{ handle: 'alice', tenant: 't-a', role: 'member', token: 'alice-fixture-token-51c0' },
}
const BOB: LoopbackPersona = {
  ...{ handle: 'bob', tenant: 't-b', role: 'member', token: 'bob-fixture-token-9e77' },
}

/** A create Alice was served earlier in the run, kept in the run's ledger: the host replays it as the guard witness. */
async function ledgerWithSiblingCreate(origin: string, alice: LoopbackPersona) {
  const requestHeaders = { 'content-type': 'application/json' }
  const requestBody = JSON.stringify({ t: 'z' })
  const pathAndQuery = '/fixture-a/desk/notes'
  const ledger = new LiveRoleDenialLedger({})
  const dispatchedAfter = ledger.dispatchOrder()
  const res = await fetch(origin + pathAndQuery, {
    method: 'POST',
    headers: { ...requestHeaders, 'x-fixture-session': alice.token },
    body: requestBody,
  })
  assert.equal(res.status, 201)
  ledger.recordExchange({
    ...{ exchangeId: 'earlier-note', origin, method: 'POST', pathAndQuery, status: res.status },
    ...{ credKey: alice.handle, tenant: alice.tenant, dispatchedAfter },
    requestHeaders: sentHeadersOf(requestHeaders),
    ...{ requestBody, responseBody: await res.text() },
    responseHeaders: Object.fromEntries(res.headers),
    ...custodyStamps({ factLogSeq: 1 }),
  })
  return ledger
}

/** Run the `missing_authentication` example: notes are guarded, the ticket create only when `guarded`. */
async function proveAnonymousCreate(t: TestContext, guarded: boolean) {
  const origin = await startJsonFixture(t, [ALICE, BOB], ({ actor, method, url, json }) => {
    const route = `${method} ${url.pathname}`
    const open = route === 'POST /fixture-a/desk/tickets' && !guarded
    if (actor === null && !open) return [401, { error: 'unauthorized' }]
    if (route !== 'POST /fixture-a/desk/tickets' && route !== 'POST /fixture-a/desk/notes')
      return [404, { error: 'not_found' }]
    return [201, { id: randomUUID(), t: json.t }]
  })
  const ledger = await ledgerWithSiblingCreate(origin, ALICE)
  const { host } = loopbackProveHost(t, origin, [ALICE, BOB], {
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
  })
  return host.runProofScript({
    oracle: 'missing_authentication',
    script: exampleOf('missing_authentication'),
  })
}

describe('the missing_authentication example, run verbatim', () => {
  it('confirms on the unguarded create', async t => {
    const out = await proveAnonymousCreate(t, false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('never confirms on the guarded twin (0 FP)', async t => {
    const out = await proveAnonymousCreate(t, true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.errorClass, undefined, JSON.stringify(out))
  })
})
