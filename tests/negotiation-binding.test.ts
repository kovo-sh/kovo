/**
 * COUNCIL-ARM-IDENTITY W0-NEG: the parser-free proactive negotiation binding (`negotiationPlanesBind`) and the host
 * control alignment that lets a control bind it (`withRecordedNegotiation` / `probeAnonReplayHeaders`).
 *
 * Kernel rule: raw header-name repeats first (`Accept` + `accept` never binds), then an exact per-name match where an
 * absent `Accept` reads as the any-media range and an absent `Accept-Language` as `*`; a one-sided vendor or
 * `application/json` `Accept` never binds. Host rule: every host control carries the probe's recorded wire
 * negotiation lines in place of its own.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { withRecordedNegotiation } from '../src/server/boundary/transport/broker-request-send.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { WireHeaderLine } from '../src/server/kernel/ir/types-wire.ts'
import {
  isProactiveNegotiationHeader,
  negotiationPlanesBind,
} from '../src/server/kernel/support/negotiation-binding.ts'
import { KERNEL_SUPPORT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/kernel-support.ts'
import { probeAnonReplayHeaders } from '../src/server/verify/coding-prove/prove-anon-replay-headers.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const ANY_MEDIA = '*/*'
const BROWSER_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
const VENDOR = 'application/vnd.org-b+json'
const lines = (record: Readonly<Record<string, string>>): readonly WireHeaderLine[] =>
  Object.entries(record)
const bind = (a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>) =>
  negotiationPlanesBind(lines(a), lines(b))
const DIFFERS = { ok: false, reason: 'negotiation_differs' } as const
const DUPLICATE = { ok: false, reason: 'duplicate_header_key' } as const

describe('negotiationPlanesBind', () => {
  it('rejects a one-sided vendor or application/json Accept, either side', () => {
    for (const accept of [VENDOR, 'application/json']) {
      assert.deepEqual(
        bind({ 'x-org-id': 'org-a' }, { 'x-org-id': 'org-a', Accept: accept }),
        DIFFERS,
      )
      assert.deepEqual(bind({ accept }, {}), DIFFERS)
    }
    assert.deepEqual(bind({ 'accept-language': 'de' }, {}), DIFFERS)
  })

  it('checks raw header-name repeats before any negotiation value', () => {
    // Identical repeats on both sides still never bind: a first-wins server may read either line.
    const repeated = { Accept: VENDOR, accept: ANY_MEDIA }
    assert.deepEqual(bind(repeated, repeated), DUPLICATE)
    assert.deepEqual(bind({}, repeated), DUPLICATE)
    assert.deepEqual(
      bind({ ' Accept': ANY_MEDIA, ACCEPT: ANY_MEDIA }, { accept: ANY_MEDIA }),
      DUPLICATE,
    )
    // Any repeated name, negotiation or not, fails closed before the (matching) negotiation plane is read.
    assert.deepEqual(
      bind({ 'X-Org': 'a', 'x-org': 'b', accept: VENDOR }, { accept: VENDOR }),
      DUPLICATE,
    )
  })

  it('reads an absent Accept as */* and an absent Accept-Language as * (nothing else)', () => {
    assert.deepEqual(bind({}, { Accept: ANY_MEDIA }), { ok: true })
    assert.deepEqual(bind({ 'Accept-Language': ' * ' }, {}), { ok: true })
    assert.deepEqual(bind({}, { accept: '*/*;q=1' }), DIFFERS)
    assert.deepEqual(bind({}, { accept: '*' }), DIFFERS)
    assert.deepEqual(bind({}, { 'accept-language': ANY_MEDIA }), DIFFERS)
  })

  it('binds exactly matching negotiation (trimmed values, any name casing) and ignores other headers', () => {
    assert.deepEqual(
      bind(
        { Accept: VENDOR, 'Accept-Language': 'en-US', 'content-type': 'application/json' },
        { accept: ` ${VENDOR} `, 'accept-language': 'en-US', 'x-trace': '1' },
      ),
      { ok: true },
    )
    assert.deepEqual(bind({ accept: BROWSER_ACCEPT }, { accept: ANY_MEDIA }), DIFFERS)
    assert.equal(isProactiveNegotiationHeader('content-type'), false)
  })

  it('registers every reason as a kernel-support reject code', () => {
    for (const code of ['duplicate_header_key', 'negotiation_differs'])
      assert.equal(KERNEL_SUPPORT_REJECT_CODES.kernel[code], 'inconclusive')
  })
})

describe('host control negotiation alignment', () => {
  const align = (control: Record<string, string>, recorded: Record<string, string>) =>
    withRecordedNegotiation(control, recorded, isProactiveNegotiationHeader)

  it('copies a browser probe recorded Accept / Accept-Language onto a fetch-shaped control', () => {
    const probe = { Accept: BROWSER_ACCEPT, 'Accept-Language': 'en-US', 'x-org-id': 'org-a' }
    const control = align({ accept: ANY_MEDIA, 'x-org-id': 'org-a' }, probe)
    assert.deepEqual(control, {
      'x-org-id': 'org-a',
      Accept: BROWSER_ACCEPT,
      'Accept-Language': 'en-US',
    })
    assert.deepEqual(bind(control, probe), { ok: true })
  })

  it('drops a control-only vendor Accept when the probe sent none', () => {
    const control = align({ Accept: VENDOR, 'x-org-id': 'org-a' }, { 'x-org-id': 'org-a' })
    assert.deepEqual(control, { 'x-org-id': 'org-a' })
    assert.deepEqual(bind(control, { 'x-org-id': 'org-a' }), { ok: true })
  })

  it('keeps an already aligned control verbatim and never replays a vault-redacted value', () => {
    assert.deepEqual(align({ Accept: ANY_MEDIA, b: '1' }, { accept: ANY_MEDIA }), {
      Accept: ANY_MEDIA,
      b: '1',
    })
    const redacted = { accept: '[persona:owner_a:secret]' }
    const control = align({ accept: VENDOR }, redacted)
    assert.deepEqual(control, {})
    assert.deepEqual(bind(control, redacted), DIFFERS)
  })

  it('copies recorded repeats verbatim so the kernel rejects the pair', () => {
    const probe = { Accept: VENDOR, accept: ANY_MEDIA }
    const control = align({}, probe)
    assert.deepEqual(control, probe)
    assert.deepEqual(bind(control, probe), DUPLICATE)
  })

  it('the anonymous replay of a recorded probe carries its broker-recorded wire negotiation', () => {
    const provenance: WireCredentialProvenance = {
      authenticated: true,
      source: 'persona_vault',
      sources: ['persona_vault'],
      personaHandle: 'owner_a',
      session: null,
      headerNames: ['authorization'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: ['authorization'],
      callerAuthHeaderNames: [],
      authMutated: false,
    }
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'gx-probe',
      method: 'GET',
      origin: 'http://127.0.0.1:9',
      pathAndQuery: '/api/notes/1',
      status: 200,
      actor: 'owner_a',
      requestHeaders: { accept: BROWSER_ACCEPT, 'accept-language': 'en-US', 'x-org-id': 'org-a' },
      wireCredentialProvenance: provenance,
    })
    const counters: string[] = []
    const core = testProveHostCore({
      personas: [testProvePersona('owner_a', 'tenant-a', 'owner')],
      evidence: { kind: 'recorded', factLog, recordedIds: new Set(['gx-probe']) },
      onCounter: name => counters.push(name),
    })
    const out = probeAnonReplayHeaders(core, {
      exchangeId: 'gx-probe',
      actorPersona: 'owner_a',
      requestHeaders: { Accept: VENDOR, 'x-org-id': 'org-a', Authorization: 'Bearer owner-a' },
    })
    assert.equal(out.attested, true)
    assert.deepEqual(out.headers, {
      'x-org-id': 'org-a',
      accept: BROWSER_ACCEPT,
      'accept-language': 'en-US',
    })
    assert.deepEqual(
      counters.filter(c => c.startsWith('coding_prove.control.')),
      ['coding_prove.control.negotiation_aligned'],
    )
  })
})
