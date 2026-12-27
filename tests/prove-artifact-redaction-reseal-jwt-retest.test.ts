/**
 * Persisted prove-artifact custody vs Gate-6 retest truth (Rung-1 loopback, <5s, $0): `jwt_oauth_bypass`.
 *
 * A proof script that inlines its tampered JWS as a quoted literal (non-credential variable name, header set by a
 * bracket assignment) confirms against a cookie-session target whose token check accepts `alg: none`. The artifact is
 * then persisted through the production storage row (`proveArtifactStorageRow`) and reloaded the way the findings repo
 * hands it to Gate 6. Retesting it against the SAME, still-vulnerable target must never report `fixed`: an unchanged
 * target either reproduces or the retest is inconclusive: custody redacts the stored copy for display only, keeps the
 * seal over the original script, and marks it `redacted_display_only`, which the retest refuses. The clean-twin
 * positive (the token-verifying twin) keeps the causal kernel's unserved-probe refutation, so the oracle stays 0 FP.
 *
 * Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  bindRecordedEvidence,
  NO_ROLE_DENIAL_WITNESSES,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'

const SID = 'member-session-4be1a07c93d2f615'
const b64url = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
// Unsigned (`alg: none`) JWS over a member subject: the tampered token the vulnerable twin wrongly accepts.
const FORGED_JWS = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ sub: 'user-7', role: 'member' })}.`

let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null
const seenTokens: string[] = []

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function headerAlg(token: string): string | null {
  try {
    const head = JSON.parse(Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8'))
    return typeof head?.alg === 'string' ? head.alg : null
  } catch {
    return null // not a JWS: unparseable header, treated as an invalid token by the target
  }
}

/** `/<variant>/me`: a cookie session authenticates; the vulnerable twin also accepts an unsigned `alg: none` JWS. */
function handle(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant] = url.pathname.split('/')
  const token = req.headers['x-auth-token']
  if (typeof token === 'string') seenTokens.push(token)
  const tokenOk = variant === 'vuln' && typeof token === 'string' && headerAlg(token) === 'none'
  const cookieOk = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (tokenOk || cookieOk) return sendJson(res, 200, { user: { id: 'user-7', plan: 'team' } })
  return sendJson(res, 401, { error: 'invalid_token' })
}

const server = createServer(handle)

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})

after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

// The tampered JWS is a quoted literal in a non-credential-named variable; both token headers are set by a bracket
// assignment (an object-literal `'x-auth-token': ...` pair would itself be redacted into a syntax error -> inconclusive).
const SCRIPT = [
  `await kovo.control('baseline', () => kovo.user('member').fetch(kovo.args.base + '/me'))`,
  `const controlHeaders = {};`,
  `controlHeaders['x-auth-token'] = 'junk';`,
  `await kovo.control(() => kovo.users.anon.fetch(kovo.args.base + '/me', { headers: controlHeaders }))`,
  `await kovo.control('unauthControl', () => kovo.users.anon.fetch(kovo.args.base + '/me'))`,
  `const forgedJws = '${FORGED_JWS}';`,
  `const probeHeaders = {};`,
  `probeHeaders['x-auth-token'] = forgedJws;`,
  `await kovo.probe(() => kovo.users.anon.fetch(kovo.args.base + '/me', { headers: probeHeaders }))`,
].join('\n')

const proofInput = (variant: 'vuln' | 'clean') => ({
  oracle: 'jwt_oauth_bypass',
  script: SCRIPT,
  args: { tamperKind: 'alg_none', base: `/${variant}` },
})

const builtArtifact = () =>
  buildPersistedProveArtifact({
    proof: proofInput('vuln'),
    targetOrigin: origin,
    personas: rt!.personas.map(p => ({ ...p, routingHeaders: {} })),
    createdAt: 1_765_000_000_000,
  })

/** Persist through the production storage row and reload it the way the findings repo hands it to Gate 6. */
const persistedRoundTrip = () =>
  validatePersistedProveArtifact(JSON.parse(proveArtifactStorageRow(builtArtifact()).artifactJson))

/** Gate-6 wiring shape: every retest hop is recorded into the seam's host fact log, bound as `recorded` evidence. */
function retestDeps() {
  const factLog = rt!.cell.seam.swarmRuntime!.factLog!
  const recording = bindRecordedEvidence(factLog, (persona, req) => rt!.broker.send(persona, req))
  return {
    ...proveHostTestPorts(recording.evidence),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId: rt!.cell.run.id,
    send: recording.send,
    personas: rt!.personas.map(p => ({ ...p, routingHeaders: {} })),
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
  }
}

describe('persisted jwt_oauth_bypass artifact: retest of an unchanged vulnerable target', () => {
  it('confirmation premise: the inlined-literal script confirms on the vulnerable twin', async () => {
    const out = await rt!.kernel.runProofScript(proofInput('vuln'))
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
  })

  it('clean-twin positive: the token-verifying twin is refuted as an unserved probe (0 FP)', async () => {
    const out = await rt!.kernel.runProofScript(proofInput('clean'))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(out.hint ?? '', /primitive:probe_not_served/)
  })

  it('retest-path positive: the unpersisted (verbatim) artifact reproduces on the vulnerable twin', async () => {
    const retest = await retestProveScript(builtArtifact(), retestDeps())
    assert.equal(retest.verdict, 'reproduced', JSON.stringify({ rc: retest.reasonCode }))
  })

  it('stored redacted artifact is never retested `fixed` on an unchanged vulnerable target', async () => {
    const row = proveArtifactStorageRow(builtArtifact())
    assert.equal(row.artifactJson.includes(FORGED_JWS), false, 'the inlined token never persists')
    const artifact = persistedRoundTrip()
    assert.equal(artifact.replay, 'redacted_display_only')
    assert.equal(
      artifact.scriptSha256,
      builtArtifact().scriptSha256,
      'seal stays over the original script',
    )
    const before = seenTokens.length
    const retest = await retestProveScript(artifact, retestDeps())
    const replayedTokens = seenTokens.slice(before)
    assert.notEqual(
      retest.verdict,
      'fixed',
      `unchanged vulnerable target retested fixed: ${JSON.stringify({
        reasonCode: retest.reasonCode,
        replayedTokens,
        storedScriptHasToken: artifact.scriptSource.includes(FORGED_JWS),
      })}`,
    )
    assert.deepEqual(
      [retest.verdict, retest.reasonCode, replayedTokens],
      ['inconclusive', 'prove_artifact_replay_source_redacted', []],
      'the redacted copy is never replayed',
    )
    // Relabelling the display copy as `sealed` fails the original-script seal instead of replaying.
    const relabelled = await retestProveScript({ ...artifact, replay: 'sealed' }, retestDeps())
    assert.deepEqual(
      [relabelled.verdict, relabelled.reasonCode],
      ['inconclusive', 'prove_artifact_script_seal_mismatch'],
    )
  })
})
