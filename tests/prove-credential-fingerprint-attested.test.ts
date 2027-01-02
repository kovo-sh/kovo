/**
 * Broker-attested `credentialFingerprint` end to end (C55 W2): the broker's wire fingerprint of an authenticated
 * persona hop rides `RuntimeHttpResponse` into the prove host's recorded exchange and persona identity; an
 * authenticated exchange with no attestation fails closed (`credential_fingerprint_unattested`) instead of the retired
 * synthetic `sha256(runId:persona)` identity. Real wire seam: loopback `node:http` <- real in-process seam broker.
 */
import { isErr, ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  buildProveHostCore,
  credentialFingerprintOf,
  exchangeCredentialFingerprintOf,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { withEnv } from './helpers/with-env.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:9'
const WIRE_FP = 'a1'.repeat(32)
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
]
const OK = { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const options = (send: CodingProveHostOptions['send']): CodingProveHostOptions => ({
  ...proveHostTestPorts(),
  runId: 'fp-attested',
  targetOrigin: ORIGIN,
  personas: PERSONAS,
  send,
})

const isUnattested = (fp: ReturnType<typeof exchangeCredentialFingerprintOf>): boolean =>
  isErr(fp) &&
  fp.error.kind === 'no_answer' &&
  fp.error.reasonCode === 'credential_fingerprint_unattested'

describe('broker response credential attestation projection', () => {
  const prov = (authenticated: boolean) => ({ authenticated })
  it('forwards the broker fingerprint only for an authenticated persona hop', () => {
    const fp = WIRE_FP
    assert.deepEqual(
      responseCredentialAttestationOf({
        personaHandle: 'alice',
        wireCredentialProvenance: prov(true),
        credentialFingerprint: fp,
      }),
      { credentialFingerprint: fp },
    )
    const anon = {
      personaHandle: null,
      wireCredentialProvenance: prov(true),
      credentialFingerprint: fp,
    }
    assert.deepEqual(responseCredentialAttestationOf(anon), {})
    const credentialLess = {
      personaHandle: 'alice',
      wireCredentialProvenance: prov(false),
      credentialFingerprint: fp,
    }
    assert.deepEqual(responseCredentialAttestationOf(credentialLess), {})
    assert.deepEqual(
      responseCredentialAttestationOf({ personaHandle: 'alice', credentialFingerprint: fp }),
      {},
    )
  })
})

describe('prove host credential identity is broker-attested, never synthesized', () => {
  it('an attested exchange carries the exact wire fingerprint, which becomes the persona identity', () => {
    const core = buildProveHostCore(options(async () => OK))
    assert.equal(credentialFingerprintOf(core, 'alice'), null, 'no attestation yet: no identity')
    const fp = exchangeCredentialFingerprintOf(core, 'alice', { kind: 'http', attested: WIRE_FP })
    assert.deepEqual(fp, ok(WIRE_FP))
    assert.equal(credentialFingerprintOf(core, 'alice'), WIRE_FP)
    // A WS upgrade its port attested nothing for takes the persona's wire attestation.
    assert.deepEqual(
      exchangeCredentialFingerprintOf(core, 'alice', { kind: 'ws', attested: undefined }),
      ok(WIRE_FP),
    )
    assert.deepEqual(
      exchangeCredentialFingerprintOf(core, 'anonymous', { kind: 'ws', attested: undefined }),
      ok(null),
    )
  })

  it('an authenticated exchange without attestation fails closed (no sha256(runId:persona))', () => {
    const core = buildProveHostCore(options(async () => OK))
    const synthetic = createHash('sha256').update('fp-attested:alice').digest('hex').slice(0, 24)
    const unattested = { kind: 'http', attested: undefined } as const
    assert.ok(isUnattested(exchangeCredentialFingerprintOf(core, 'alice', unattested)))
    assert.ok(
      isUnattested(
        exchangeCredentialFingerprintOf(core, 'alice', { kind: 'ws', attested: undefined }),
      ),
    )
    assert.notEqual(credentialFingerprintOf(core, 'alice'), synthetic)
    assert.equal(credentialFingerprintOf(core, 'alice'), null)
    assert.deepEqual(exchangeCredentialFingerprintOf(core, 'anonymous', unattested), ok(null))
  })

  it('createCodingProveHost: an unattested authenticated send rejects the round; an attested one proceeds', async () => {
    const script = "await kovo.probe(() => kovo.user('alice').fetch('/api/me'))"
    const unattested = createCodingProveHost(options(async () => OK))
    const out = await unattested.runProofScript({ oracle: 'tenancy_canary', script })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'credential_fingerprint_unattested', JSON.stringify(out))
    assert.equal(out.failedStage, 'http_error')

    const attested = createCodingProveHost(
      options(async () => ({ ...OK, credentialFingerprint: WIRE_FP })),
    )
    const proved = await attested.runProofScript({ oracle: 'tenancy_canary', script })
    assert.notEqual(proved.reasonCode, 'credential_fingerprint_unattested', JSON.stringify(proved))
    assert.notEqual(proved.failedStage, 'http_error', JSON.stringify(proved))
    const explore = await attested.runExploreScript({
      script: "await kovo.user('alice').fetch('/api/me')",
    })
    assert.equal(explore.ok, true, JSON.stringify(explore))
  })
})

describe('real in-process seam: live egress forwards the broker attestation onto RuntimeHttpResponse', () => {
  it('a vault-credentialed persona proof round records its exchange (never credential_fingerprint_unattested)', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const srv = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    disposers.push(() => {
      srv.closeAllConnections()
      return new Promise<void>(resolve => srv.close(() => resolve()))
    })
    const rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      personas: {
        alice: {
          headers: { authorization: 'Bearer fp-attested-token' },
          tenant: 't-a',
          role: 'member',
        },
      },
    })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      script: "await kovo.probe(() => kovo.user('alice').fetch('/api/me'))",
    })
    assert.equal(out.confirmed, false, 'a lone probe never confirms')
    assert.notEqual(out.reasonCode, 'credential_fingerprint_unattested', JSON.stringify(out))
    assert.notEqual(out.failedStage, 'http_error', JSON.stringify(out))
    assert.equal(rt.counters()['coding_prove.credential_fingerprint_unattested'], undefined)
  })
})
