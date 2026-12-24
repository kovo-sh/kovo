/**
 * The vault custody stamp `toTenancyExchange` puts on a hop's credential plane (`kovo-credential:vault:<tag>`) is inert
 * to `firstSight`: it substring-scans every request plane in every decoded view, credential headers included, so a hex
 * HMAC stamp contained almost every 1-2 digit object ID and refuted a freshly minted small-integer ID as
 * `requester_supplied`. A letter-only (`a`-`p`) tag is not enough: its base64 decode yields digit bytes. The tag is the
 * same HMAC bytes nibble-encoded over 16 symbols outside every decoder alphabet. Negative control: a real requester-typed
 * `11` (query, body, path) still is `requester_supplied`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { BrokerWireAuthCustody } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { searchDecodedPlane } from '../src/server/kernel/support/plane-decode.ts'
import {
  credentialAtomContrast,
  credentialValueAtoms,
  isMaskedWireValue,
} from '../src/server/kernel/support/request-credentials.ts'
import { firstSight, type ValueProvenance } from '../src/server/kernel/support/first-sight.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { roundCredentialStampOf } from '../src/server/verify/coding-prove/prove-round-credential-custody.ts'

const custody = new BrokerWireAuthCustody()
const stampOf = (atoms: readonly WireBindingHmac[]): string => {
  const s = roundCredentialStampOf({ kind: 'vault_bound', atomHmacs: atoms })
  assert.ok(s !== null)
  return s
}
const PREFIX = 'kovo-credential:vault:'

const INERT = '!#$()<.?@[]^{|}~'
const TAG_RE = /^[!#$()<.?@[\]^{|}~]{64}$/
const decodedHasId = (plane: string, id: number): boolean =>
  searchDecodedPlane(plane, v => v.toLowerCase().includes(String(id))).kind !== 'absent'

test('the vault tag is a 64-char decode-inert nibble encoding of the HMAC: no digit, distinct per credential', () => {
  const tags = new Set<string>()
  let hexWithDigits = 0
  for (let i = 0; i < 100; i++) {
    const hmac = custody.bind(`run-${i % 3}`, `session-secret-${i}`)
    if (/[0-9]/.test(hmac)) hexWithDigits++
    const stamp = stampOf([hmac])
    assert.ok(stamp.startsWith(PREFIX))
    const tag = stamp.slice(PREFIX.length)
    assert.match(tag, TAG_RE)
    assert.doesNotMatch(stamp, /[0-9]/)
    for (let id = 0; id <= 99; id++)
      assert.equal(decodedHasId(stamp, id), false, `${stamp} ~ ${id}`)
    // Bijective: decoding the tag nibble for nibble gives back the HMAC bytes.
    const decoded = [...tag].map(c => INERT.indexOf(c).toString(16)).join('')
    assert.equal(decoded, hmac)
    tags.add(tag)
  }
  assert.equal(tags.size, 100)
  assert.ok(hexWithDigits > 90, 'the hex form this replaces carries decimal digits')
  const two = stampOf([custody.bind('run-0', 'a'), custody.bind('run-0', 'b')].sort())
  const [a, b] = two.slice(PREFIX.length).split('+')
  assert.match(a!, TAG_RE)
  assert.match(b!, TAG_RE)
})

test('failure class pin: a letter-only (a-p) nibble tag still decodes to digit bytes', () => {
  const hmac = custody.bind('run-pin', 'x')
  let hits = 0
  for (let i = 0; i < 50; i++) {
    const h = custody.bind('run-pin', `x-${i}`)
    const letters = [...h].map(c => 'abcdefghijklmnop'[parseInt(c, 16)]).join('')
    if ([6, 7, 8, 9].some(id => decodedHasId(`${PREFIX}${letters}`, id))) hits++
  }
  assert.ok(hits > 0, 'base64 decoding of an a-p tag yields digit bytes')
  assert.equal(decodedHasId(stampOf([hmac]), 8), false)
})

test('failure class pin: no HMAC nibble run stamps a kernel mask, so distinct credentials stay disjoint', () => {
  // `*` once encoded nibble 5: a `555` run (~1.5% of run-keyed HMACs) stamped `***`, the kernel read the credential as
  // masked and the principal unobserved, so a real cross-tenant control flaked to `third_tenant_not_contrasted`.
  const atomsOf = (nibble: string) =>
    credentialValueAtoms([['persona-vault', stampOf([nibble.repeat(64) as WireBindingHmac])]])
  for (const nibble of '0123456789abcdef') {
    const stamp = stampOf([nibble.repeat(64) as WireBindingHmac])
    assert.equal(isMaskedWireValue(stamp), false, `${nibble}: ${stamp}`)
    const other = nibble === 'a' ? 'b' : 'a'
    assert.equal(credentialAtomContrast(atomsOf(nibble), atomsOf(other)), 'disjoint', nibble)
    assert.equal(credentialAtomContrast(atomsOf(nibble), atomsOf(nibble)), 'same', nibble)
  }
})

test('a non-hex vault atom fails closed (throws), never passes through', () => {
  assert.throws(() => stampOf(['hmac-11' as WireBindingHmac]), /not a lowercase hex digest/)
})

interface Arm {
  readonly principal: string | null
  readonly request: AddressRequest
  readonly responseText: string
}

function sight(arms: readonly Arm[], value: string): ValueProvenance {
  const inputs: SealInput[] = arms.map((a, i) => ({
    exchangeId: `x${i}`,
    epoch: { id: 'epoch-1' },
    seq: i + 1,
    sent: i * 10 + 1,
    done: i * 10 + 5,
    target: a.request.target,
    status: 200,
    responseBody: {
      kind: 'raw_wire',
      text: a.responseText,
      wireBytes: Buffer.byteLength(a.responseText),
      declaredBytes: null,
      captureTruncated: false,
    },
  }))
  const view = sealLiveEvidenceView(inputs)
  const ledger = arms.map((a, i) => {
    const ref = view.ref(`x${i}`)
    assert.ok(!('kind' in ref))
    return { ref: ref as AttestedExchangeRef, principal: a.principal, request: a.request }
  })
  return firstSight(view, value, ledger, 'principal_a')
}

const req = (
  method: string,
  target: string,
  stamp: string,
  body: string | null = null,
): AddressRequest => ({
  method,
  target,
  headers: foldRequestHeaders({
    'persona-vault': stamp,
    ...(body === null ? {} : { 'content-type': 'application/json' }),
  }),
  attestedAuthHeaders: ['persona-vault'],
  body,
})

test('a vault-stamped request plane never makes a minted small-integer ID requester_supplied (1..99)', () => {
  for (let id = 1; id <= 99; id++) {
    const stampA = stampOf([custody.bind('run-fs', `principal-a-${id}`)])
    const stampB = stampOf([custody.bind('run-fs', `principal-b-${id}`)])
    const p = sight(
      [
        {
          principal: 'principal_a',
          request: req('GET', '/api/me', stampA),
          responseText: '{"ok":true}',
        },
        {
          principal: 'principal_b',
          request: req('GET', '/api/records/latest', stampB),
          responseText: JSON.stringify({ id: String(id), title: 'record' }),
        },
      ],
      String(id),
    )
    assert.equal(p.kind, 'server_minted', `id ${id}: ${JSON.stringify(p)}`)
  }
})

test('negative control: principal_a typing `11` in query, body or path is still requester_supplied', () => {
  const stampA = stampOf([custody.bind('run-nc', 'principal-a')])
  const stampB = stampOf([custody.bind('run-nc', 'principal-b')])
  const minted = {
    principal: 'principal_b',
    request: req('GET', '/api/records/latest', stampB),
    responseText: JSON.stringify({ id: '11', title: 'record-11' }),
  }
  for (const typed of [
    req('GET', '/api/records?ref=11', stampA),
    req('POST', '/api/records/search', stampA, JSON.stringify({ ref: '11' })),
    req('GET', '/api/records/11', stampA),
  ]) {
    const p = sight(
      [{ principal: 'principal_a', request: typed, responseText: '{"ok":true}' }, minted],
      '11',
    )
    assert.equal(
      p.kind,
      'requester_supplied',
      `${typed.method} ${typed.target}: ${JSON.stringify(p)}`,
    )
  }
})
