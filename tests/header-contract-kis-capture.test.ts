/**
 * `header_contract` Kernel-Input Snapshot family: live capture through the real prove host (in-process seam -> run KIS
 * store), secret-free sanitization, deterministic offline replay parity (`evaluateSnapshot`: confirmed TP + clean-twin
 * rejection, ambient-auth and browser-witnessed CORS reads).
 */
import assert from 'node:assert/strict'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateHeaderContract,
  type HeaderContractInput,
} from '../src/server/kernel/index.ts'
import {
  sealWitnessedWireExchange,
  wireLeafValueDigest,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import type { ProveCorsReadPort } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureHeaderContractSnapshot,
  kernelFamilyOf,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { settleCorsRead } from './helpers/cors-read-settlement.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const TARGET = 'https://qa-host.invalid'
const CANARY = 'https://kovo-canary-7f3a9c.invalid'
const VICTIM = 'victim-operator'
const SESSION = 'session-cookie-value-41f9c2'
const BASIC_SECRET = 'cWEtb3BlcmF0b3I6d2lyZS1wYXNz'
const PRIVATE_EMAIL = 'alice.private@corp.test'

const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: TARGET,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

/** Reflected open redirect: the variant carries the canary, the benign control (completing after it) does not. */
function openRedirectInput(clean = false): HeaderContractInput {
  const variantProbe = xch(
    'redirect-variant',
    1,
    `/go?next=${encodeURIComponent(`${CANARY}/x`)}`,
    302,
    {
      responseHeaders: { location: clean ? '/dashboard' : `${CANARY}/x` },
    },
  )
  const benignControl = xch('redirect-control', 2, '/go?next=%2Fhome', 302, {
    responseHeaders: { location: '/home' },
  })
  return {
    mode: 'open_redirect',
    canaryOrigin: CANARY,
    variantProbe,
    benignControl,
    transcript: [benignControl, variantProbe],
  }
}

/** Credentialed CORS read: ambient HTTP Basic (no browser witness needed) or a cookie session + Chromium witness. */
function corsInput(auth: 'basic' | 'cookie', witnessed = auth === 'cookie'): HeaderContractInput {
  const credential =
    auth === 'basic'
      ? { authorization: `Basic ${BASIC_SECRET}` }
      : { cookie: `sid=${SESSION}; theme=dark` }
  const body = JSON.stringify({ email: PRIVATE_EMAIL, plan: 'enterprise', seats: 41 })
  return {
    mode: 'cors_credentialed_read',
    canaryOrigin: CANARY,
    victimRead: xch('cors-victim-read', 2, '/api/account', 200, {
      principal: VICTIM,
      credentialFingerprint: `credential:${VICTIM}`,
      requestHeaders: { origin: CANARY, ...credential },
      responseHeaders: {
        'content-type': 'application/json',
        'access-control-allow-origin': CANARY,
        'access-control-allow-credentials': 'true',
        vary: 'Origin',
      },
      responseBody: body,
    }),
    anonControl: xch('cors-anon-control', 1, '/api/account', 401, {
      responseBody: '{"error":"unauthorized"}',
    }),
    browserExecWitness: witnessed
      ? {
          hostWitness: createHostVerifiedExchangeWitness(
            'cors-browser-witness-1',
            'proof_receipt',
            createHash('sha256').update(body).digest('hex'),
          ),
          engine: 'chromium',
          isolated: true,
          crossOriginRead: true,
          canaryOrigin: CANARY,
          initiator: { kind: 'canary', origin: requireCanonicalOrigin(CANARY) },
          leakedLeafDigest: wireLeafValueDigest(PRIVATE_EMAIL),
        }
      : null,
  }
}

/** One in-memory KIS store row per persisted capsule (the store allocates `attemptIndex`). */
function persistThroughLiveTap(input: HeaderContractInput) {
  const rows: Array<{ oracle: string; outcome: string; snapshotJson: string }> = []
  const store: KisStoreLike & { event(runId: string, kind: string): void } = {
    insertKernelInputSnapshot: row => {
      rows.push({ oracle: row.oracle, outcome: row.outcome, snapshotJson: row.snapshotJson })
      return {
        ...row,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      }
    },
    event: () => undefined,
  }
  const personas = new Map([[VICTIM, {} as ResolvedPersona]])
  const taps = liveKernelKisTaps(() => liveKisSink(withKisReadBack(store), 'qa-run'), personas)
  const verdict = evaluateHeaderContract(input)
  taps.onProjectorSettled(captureHeaderContractSnapshot(input, verdict))
  assert.equal(rows.length, 1)
  return { verdict, row: rows[0]! }
}

/** Persist -> parse -> replay; the replay must reproduce the live verdict exactly. */
function assertReplayParity(input: HeaderContractInput) {
  const { verdict, row } = persistThroughLiveTap(input)
  assert.equal(row.oracle, 'header_contract')
  assert.equal(row.outcome, verdict.confirmed ? 'confirmed' : 'rejected')
  const parsed = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(parsed?.headerContract, 'header_contract capsule must round-trip its kernel input')
  assert.deepEqual(evaluateSnapshot(parsed), {
    confirmed: verdict.confirmed,
    reasonCode: verdict.rejectedBy,
    rejectedBy: verdict.rejectedBy,
    reason: verdict.reason,
  })
  return { verdict, row, parsed }
}

test('open_redirect capture replays to the same verdict (confirmed TP + clean-twin rejection)', () => {
  const tp = assertReplayParity(openRedirectInput())
  assert.equal(tp.verdict.confirmed, true, tp.verdict.reason)
  assert.equal(tp.parsed.claims.probe, 'redirect-variant')
  assert.deepEqual(tp.parsed.claims.controls, ['redirect-control'])
  assert.deepEqual(tp.parsed.claims.transcript, ['redirect-control', 'redirect-variant'])
  // The host-minted canary origin is kernel evidence: shielded from redaction, kept verbatim.
  assert.ok(tp.row.snapshotJson.includes(CANARY))
  const twin = assertReplayParity(openRedirectInput(true))
  assert.equal(twin.verdict.rejectedBy, 'redirect_location_not_canary_origin')
})

test('cors_credentialed_read capture is secret-free and replays ambient-auth and browser-witnessed reads', () => {
  const ambient = assertReplayParity(corsInput('basic'))
  assert.equal(ambient.verdict.confirmed, true, ambient.verdict.reason)
  assert.ok(!ambient.row.snapshotJson.includes(BASIC_SECRET), 'capsule leaks the Basic credential')
  assert.equal(ambient.parsed.claims.probe, 'cors-victim-read')
  assert.deepEqual(ambient.parsed.claims.anonControls, ['cors-anon-control'])

  const witnessed = assertReplayParity(corsInput('cookie'))
  assert.equal(witnessed.verdict.confirmed, true, witnessed.verdict.reason)
  assert.ok(!witnessed.row.snapshotJson.includes(SESSION), 'capsule leaks the session cookie value')
  assert.ok(witnessed.row.snapshotJson.includes('sid='), 'cookie names stay kernel-readable')

  // No browser witness: the kernel's own fail-closed rejection replays identically.
  const unwitnessed = assertReplayParity(corsInput('cookie', false))
  assert.equal(unwitnessed.verdict.rejectedBy, 'cors_browser_witness_missing')
})

test('a header_contract oracle without its kernel input (or with a foreign mode) is refused, never guessed', () => {
  const snapshot = captureHeaderContractSnapshot(
    openRedirectInput(),
    evaluateHeaderContract(openRedirectInput()),
  )
  const { headerContract, ...hollow } = snapshot
  assert.equal(parseKernelInputSnapshot(JSON.stringify(hollow)), null)
  assert.equal(
    parseKernelInputSnapshot(JSON.stringify({ ...snapshot, oracle: 'tenancy_canary' })),
    null,
  )
  const foreign = { ...snapshot, headerContract: { ...headerContract, mode: 'cors_preflight' } }
  assert.equal(parseKernelInputSnapshot(JSON.stringify(foreign)), null)
  // Host witnesses are re-minted on hydrate: a capsule carrying one that cannot be is refused at parse, never replayed.
  const unbranded = structuredClone(snapshot) as unknown as Record<string, any>
  unbranded.headerContract.transcript[0].hostWitness.signedExchangeId = ' '
  assert.equal(parseKernelInputSnapshot(JSON.stringify(unbranded)), null)
})

test('kernelFamilyOf maps no header_contract oracle name (the capsule carries its own kernel input)', () => {
  for (const oracle of ['header_contract', 'open_redirect', 'cors_credentialed_read']) {
    assert.equal(kernelFamilyOf(oracle), null)
  }
})

test('live prove host taps every header_contract kernel evaluation into the run KIS store', async t => {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const next = url.searchParams.get('next') ?? '/home'
    const location = url.pathname.startsWith('/vuln/') || next.startsWith('/') ? next : '/home'
    res.writeHead(302, { location })
    res.end()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      alice: { tenant: 't1', role: 'member', headers: { authorization: `Basic ${BASIC_SECRET}` } },
    },
  })
  t.after(() => rt.dispose())
  const script = (prefix: string) => `
    const canary = kovo.mint('redirectCanary')
    await kovo.probe(() => kovo.users.anon.fetch('${prefix}/go?next=' + encodeURIComponent(canary + '/landing')))
    await kovo.control('benignControl', () => kovo.users.anon.fetch('${prefix}/go?next=%2Fhome'))
  `
  const vuln = await rt.kernel.runProofScript({ oracle: 'open_redirect', script: script('/vuln') })
  assert.equal(vuln.confirmed, true, vuln.reasonCode ?? '')
  const clean = await rt.kernel.runProofScript({
    oracle: 'open_redirect',
    script: script('/clean'),
  })
  assert.equal(clean.confirmed, false)

  const store = rt.cell.seam.storage as unknown as {
    listKernelInputSnapshots(
      runId: string,
    ): Array<{ oracle: string; outcome: string; snapshotJson: string }>
  }
  const rows = store
    .listKernelInputSnapshots(rt.cell.run.id)
    .filter(r => r.oracle === 'header_contract')
  // Every kernel evaluation is tapped (a confirming round may be judged more than once); the clean twin's comes last.
  const outcomes = rows.map(r => r.outcome)
  assert.ok(outcomes.includes('confirmed'), `no confirmed capsule: ${outcomes.join(',')}`)
  assert.equal(outcomes.at(-1), 'rejected')
  for (const row of rows) {
    const parsed = parseKernelInputSnapshot(row.snapshotJson)
    assert.ok(parsed?.headerContract)
    assert.equal(evaluateSnapshot(parsed)?.confirmed, row.outcome === 'confirmed')
  }
})

test('CORS settlement hands the KIS tap the browser-witnessed input its verdict judged', async () => {
  const { victimRead, anonControl } = corsInput('cookie', false) as Extract<
    HeaderContractInput,
    { mode: 'cors_credentialed_read' }
  >
  const arms = { canaryOrigin: CANARY, victimRead, anonControl }
  const counters: string[] = []
  const host = (read: ProveCorsReadPort) => ({
    browser: {
      kind: 'bound' as const,
      forRound: () => assert.fail('kovo.browser is not driven by CORS settlement'),
      crossOriginRead: read,
      crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
    },
    onCounter: (name: string) => void counters.push(name),
    originQuiesce: { kind: 'unavailable' as const, reason: 'test_no_round_custody' },
  })
  const round = { signal: AbortSignal.timeout(4_000), session: 'r1:1', caller: RUN_SESSION_CALLER }
  const leaked: ProveCorsReadPort = {
    kind: 'bound',
    read: async () => ({
      kind: 'read',
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ email: PRIVATE_EMAIL }),
      seededCookies: 1,
      attachedCookies: 1,
      initiator: { kind: 'canary', origin: requireCanonicalOrigin(CANARY) },
    }),
  }
  const witnessed = await settleCorsRead(host(leaked), round, arms)
  assert.equal(witnessed.verdict.confirmed, true, witnessed.verdict.reason)
  assert.deepEqual(counters, ['coding_prove.cors_browser_witness.minted'])
  assert.equal(witnessed.input.mode, 'cors_credentialed_read')
  const replayed = assertReplayParity(witnessed.input)
  assert.equal(replayed.verdict.confirmed, true)

  // A browser that blocked the read mints no witness: the tapped input is the witness-free rejection, replayed as such.
  const blocked: ProveCorsReadPort = {
    kind: 'bound',
    read: async () => ({
      kind: 'blocked',
      detail: 'cors refused',
      seededCookies: 1,
      attachedCookies: null,
    }),
  }
  const refused = await settleCorsRead(host(blocked), round, arms)
  assert.equal(refused.verdict.rejectedBy, 'cors_browser_witness_missing')
  assert.equal(
    refused.input.mode === 'cors_credentialed_read' && refused.input.browserExecWitness,
    null,
  )
  assert.equal(assertReplayParity(refused.input).verdict.rejectedBy, 'cors_browser_witness_missing')
})
