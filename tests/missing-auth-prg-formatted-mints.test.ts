/**
 * `missing_authentication` (CWE-306) PRG readback credits host formatted mints (<5s, no network).
 *
 * `kovo.mint('mutationCanary', { format })` lays a host hex draw out as a strict-field value. The `email` and
 * `httpsUrl` / `url` shapes sit on the reserved `kovo-mint.invalid` domain, a spelling no server mints on its own, so
 * the PRG persistence witness credits them like a `kovo_tc_` seed. Every value here comes from the host's own
 * `shapeCanaryFormat`, so this file also pins the kernel's grammar mirror to the host format contract.
 *
 * Clean twins fail closed: a bare `slug` / `uuid` shape (no reserved marker and no host mint ledger in the kernel
 * input), a low-entropy or off-domain value, a planted or pre-existing value, and a readback of the bare hex body
 * without the formatted value.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  shapeCanaryFormat,
  type ProveCanaryFormat,
} from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://crm.example.invalid'
const CREATE = '/app/contacts/new'
const SIBLING = '/app/contacts/import'
const LIST = '/app/contacts/'
const FORM = 'application/x-www-form-urlencoded'
const COOKIE = 'sessionid=sess-alice-0123456789abcdef'
/** A 32-hex host draw (`victimCanary`) and a 34-hex one (formatted `mutationCanary`). */
const HEX32 = 'c4e19a7b3f2d85a6e0b9d17c4f3a8e25'
const HEX34 = 'c4e19a7b3f2d85a6e0b9d17c4f3a8e25b1'

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { cookie: COOKIE },
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['sessionid'],
  vaultCookieNames: ['sessionid'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
/** Same-verb sibling guard: anonymous 401 plus the authenticated 2xx replay proving it auth-dependent. */
const guardPair = (): Ex[] => [
  anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
  owner('ex-guard-authed', 200, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie: COOKIE },
    wireCredentialProvenance: WIRE,
    body: '<p>import ready</p>',
  }),
]
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
const control = (requestBody = 'name=Grace&contact=owner-note'): Ex =>
  owner('ex-ctl', 302, {
    requestBody,
    requestHeaders: { 'content-type': FORM, cookie: COOKIE },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  })
/** The anonymous PRG create sending `value` form-encoded (`@`, `:` and `/` percent-encoded on the wire). */
const probe = (value: string): Ex =>
  anon('ex-prb', 302, {
    requestBody: `name=Ada&contact=${encodeURIComponent(value)}`,
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  })
const BEFORE = '<ul><li>Grace owner-note</li></ul>'
const after = (shown: string): string =>
  `<ul><li>Grace owner-note</li><li>Ada <a href="${shown}">${shown}</a></li></ul>`

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated contact create (CWE-306)',
    exchanges,
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}

/** The vulnerable PRG shape: the anonymous `value` is sent and a later owner read of the list echoes `shown`. */
const prg = (value: string, shown = value, extra: { before?: string; ctl?: string } = {}) =>
  verdict([
    ...guardPair(),
    read('ex-before', extra.before ?? BEFORE),
    control(extra.ctl),
    probe(value),
    read('ex-after', after(shown)),
  ])

const rejected = (v: ReturnType<typeof verdict>, label: string): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted', label)
}

describe('missing_authentication PRG readback: host formatted mints (CWE-306)', () => {
  const credited: readonly ProveCanaryFormat[] = ['email', 'httpsUrl', 'url']
  for (const format of credited)
    for (const hex of [HEX32, HEX34])
      test(`${format} mint (${hex.length}-hex) echoed by the authenticated readback -> CONFIRMED`, () => {
        const v = prg(shapeCanaryFormat(format, hex))
        assert.equal(v.confirmed, true, v.reason)
        assert.equal(v.evidence?.prgBeforeReadExchangeId, 'ex-before')
        assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
      })

  test('clean twin: bare slug / uuid shapes carry no reserved marker and no host mint ledger -> REJECTED', () => {
    for (const format of ['slug', 'uuid'] as const)
      rejected(prg(shapeCanaryFormat(format, HEX32)), format)
  })

  test('clean twin: low-entropy or off-domain formatted values are never host mints -> REJECTED', () => {
    rejected(prg(shapeCanaryFormat('email', 'ab'.repeat(16))), 'periodic hex body')
    rejected(prg(shapeCanaryFormat('email', '0'.repeat(32))), 'single-char hex body')
    rejected(prg(shapeCanaryFormat('email', HEX32.slice(0, 31))), 'short hex body')
    rejected(prg(`${HEX32}@example.invalid`), 'email on another domain')
    rejected(prg(`https://${HEX32}.example.invalid/cb`), 'url on another domain')
    rejected(
      prg(`https://${HEX32}.kovo-mint.invalid.example.invalid/cb`),
      'url under a longer host',
    )
  })

  test('clean twin: another exchange planted a window of the mint body -> REJECTED', () => {
    const email = shapeCanaryFormat('email', HEX32)
    rejected(prg(email, email, { ctl: `name=Grace&ref=${HEX32.slice(8, 28)}` }), 'control plant')
  })

  test('clean twin: the baseline read already held the formatted value -> REJECTED', () => {
    const url = shapeCanaryFormat('httpsUrl', HEX32)
    rejected(prg(url, url, { before: after(url) }), 'pre-existing value')
  })

  test('clean twin: readback shows only the bare hex body, never the formatted value -> REJECTED', () => {
    for (const format of credited)
      rejected(prg(shapeCanaryFormat(format, HEX32), HEX32), `${format} body-only echo`)
  })
})
