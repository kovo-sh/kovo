/**
 * `missing_authentication` (CWE-306) PRG readback credits host formatted mints (<5s, no network).
 *
 * `kovo.mint('mutationCanary', { format })` lays a host hex draw out as a strict-field value. The `email` and
 * `httpsUrl` / `url` shapes sit on the reserved `kovo-mint.invalid` domain, a spelling no server mints on its own, so
 * the PRG persistence witness credits them like a `kovo_tc_` seed. Every value here comes from the host's own
 * `shapeCanaryFormat`, so this file also pins the kernel's grammar mirror to the host format contract.
 *
 * A bare `slug` / `uuid` mint carries no reserved marker, so only the host canary ledger (`hostMints`, the prove-host
 * `state.canaries` plaintexts) attests it: the vulnerable twin judged with that ledger confirms.
 *
 * Clean twins fail closed, each on its exact kernel reason: a bare `slug` / `uuid` shape replayed from a receipt (no
 * ledger) or with a ledger that does not hold it, a weak or malformed ledger string, a low-entropy or off-domain value,
 * a planted or pre-existing value, and a readback of the bare hex body without the formatted value.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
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

function build(exchanges: Ex[]) {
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
  return built
}

interface Verdict {
  readonly confirmed: boolean
  readonly reason: string
  readonly evidence?: Record<string, unknown>
}
/** Receipt replay: the receipt transcript carries no host canary ledger. */
const verdict = (exchanges: Ex[]): Verdict => {
  const built = build(exchanges)
  return verifyReceipt(built.receipt, built.transcript)
}
/** Prove-host settlement shape: the same recorded transcript judged with the round's host canary ledger. */
const ledgerVerdict = (exchanges: Ex[], hostMints: readonly string[]): Verdict => {
  const { receipt, transcript } = build(exchanges)
  return assessMissingAuthenticationDifferential({
    entries: transcript.entries ?? [],
    controlId: 'ex-ctl',
    probeId: 'ex-prb',
    target: receipt.target,
    hostMints,
  })
}

/** The vulnerable PRG shape: the anonymous `value` is sent and a later owner read of the list echoes `shown`. */
const prgExchanges = (
  value: string,
  shown = value,
  extra: { before?: string; ctl?: string } = {},
) => [
  ...guardPair(),
  read('ex-before', extra.before ?? BEFORE),
  control(extra.ctl),
  probe(value),
  read('ex-after', after(shown)),
]
const prg = (value: string, shown = value, extra: { before?: string; ctl?: string } = {}) =>
  verdict(prgExchanges(value, shown, extra))
const prgLedger = (
  hostMints: readonly string[],
  value: string,
  shown = value,
  extra: { before?: string; ctl?: string } = {},
) => ledgerVerdict(prgExchanges(value, shown, extra), hostMints)

const PREFIX = 'missing_authentication rejected (mutation_not_persisted): '
/** The probe sent nothing the witness credits as a host canary. */
const NO_CANARY =
  `${PREFIX}the anonymous PRG request carries no high-entropy host canary (a kovo.mint seed, an email / url ` +
  'formatted mint, or a host-ledger slug / uuid mint) to read back.'
/** A credited canary was sent, but it was planted, pre-existing, or never echoed whole by the readback. */
const NOT_READ_BACK =
  `${PREFIX}no later authenticated 2xx GET of the exact PRG Location target echoes the anonymous host canary that ` +
  'only the probe sent, after a pre-probe authenticated GET of that target that did not (a redirect alone, a ' +
  'flash-only error, a pre-existing value or an echo on any other page is not persisted state).'

const rejected = (v: Verdict, reason: string, label: string): void => {
  assert.equal(v.reason, reason, label)
  assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted', label)
  assert.equal(v.evidence?.prgLocation, LIST, label)
}
const confirmed = (v: Verdict, label: string): void => {
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  assert.equal(v.evidence?.prgBeforeReadExchangeId, 'ex-before', label)
  assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after', label)
}

describe('missing_authentication PRG readback: host formatted mints (CWE-306)', () => {
  const credited: readonly ProveCanaryFormat[] = ['email', 'httpsUrl', 'url']
  const ledgered: readonly ProveCanaryFormat[] = ['slug', 'uuid']
  for (const format of credited)
    for (const hex of [HEX32, HEX34])
      test(`${format} mint (${hex.length}-hex) echoed by the authenticated readback -> CONFIRMED`, () => {
        confirmed(prg(shapeCanaryFormat(format, hex)), format)
      })

  for (const format of ledgered)
    for (const hex of format === 'slug' ? [HEX32, HEX34] : [HEX32])
      test(`${format} mint (${hex.length}-hex) attested by the host ledger and echoed -> CONFIRMED`, () => {
        const value = shapeCanaryFormat(format, hex)
        confirmed(prgLedger([value], value), `${format} ledger`)
        confirmed(
          prgLedger(['kovo_tc_unrelated', value, value], value),
          `${format} among ledger entries`,
        )
      })

  test('clean twin: bare slug / uuid shapes replayed from a receipt carry no host ledger -> REJECTED', () => {
    for (const format of ledgered)
      rejected(prg(shapeCanaryFormat(format, HEX32)), NO_CANARY, `${format} receipt replay`)
  })

  test('clean twin: the host ledger does not hold the slug / uuid the probe sent -> REJECTED', () => {
    const other = 'f0e1d2c3b4a5968778695a4b3c2d1e0f'
    for (const format of ledgered) {
      const value = shapeCanaryFormat(format, HEX32)
      rejected(prgLedger([], value), NO_CANARY, `${format} empty ledger`)
      rejected(
        prgLedger([shapeCanaryFormat(format, other)], value),
        NO_CANARY,
        `${format} other mint`,
      )
      rejected(
        prgLedger([value.toUpperCase()], value),
        NO_CANARY,
        `${format} case-folded ledger entry`,
      )
    }
    // The probe sent a longer value that merely contains the ledger slug: not a whole-token send.
    rejected(prgLedger([HEX32], `${HEX32}ff`), NO_CANARY, 'slug inside a longer token')
  })

  test('clean twin: weak or malformed host ledger strings are never credited -> REJECTED', () => {
    const weak: readonly [string, string][] = [
      ['ab'.repeat(16), 'periodic slug'],
      ['0'.repeat(32), 'single-char slug'],
      [HEX32.slice(0, 31), 'short slug'],
      [`${HEX32}a`, '33-hex slug'],
      [`${HEX32}${HEX32}`, '64-hex slug'],
      ['0123456789abcdefghijklmnopqrstuv', 'non-hex slug'],
      [shapeCanaryFormat('uuid', 'ab'.repeat(16)), 'periodic uuid'],
      [shapeCanaryFormat('uuid', HEX32).replace('-4', '-1'), 'v1 uuid'],
      [shapeCanaryFormat('uuid', HEX32).replaceAll('-', '_'), 'off-grammar uuid'],
      ['owner-note', 'ordinary form value'],
    ]
    for (const [mint, label] of weak) rejected(prgLedger([mint], mint), NO_CANARY, label)
  })

  test('clean twin: low-entropy or off-domain formatted values are never host mints -> REJECTED', () => {
    rejected(prg(shapeCanaryFormat('email', 'ab'.repeat(16))), NO_CANARY, 'periodic hex body')
    rejected(prg(shapeCanaryFormat('email', '0'.repeat(32))), NO_CANARY, 'single-char hex body')
    rejected(prg(shapeCanaryFormat('email', HEX32.slice(0, 31))), NO_CANARY, 'short hex body')
    rejected(prg(`${HEX32}@example.invalid`), NO_CANARY, 'email on another domain')
    rejected(prg(`https://${HEX32}.example.invalid/cb`), NO_CANARY, 'url on another domain')
    rejected(
      prg(`https://${HEX32}.kovo-mint.invalid.example.invalid/cb`),
      NO_CANARY,
      'url under a longer host',
    )
  })

  test('clean twin: another exchange planted a window of the mint body -> REJECTED', () => {
    const email = shapeCanaryFormat('email', HEX32)
    const plant = { ctl: `name=Grace&ref=${HEX32.slice(8, 28)}` }
    rejected(prg(email, email, plant), NOT_READ_BACK, 'control plant')
    for (const format of ledgered) {
      const value = shapeCanaryFormat(format, HEX32)
      rejected(prgLedger([value], value, value, plant), NOT_READ_BACK, `${format} control plant`)
    }
    const uuid = shapeCanaryFormat('uuid', HEX32)
    rejected(
      prgLedger([uuid], uuid, uuid, { ctl: `name=Grace&ref=${uuid.slice(0, 8)}` }),
      NOT_READ_BACK,
      'uuid first-segment plant',
    )
  })

  test('clean twin: the baseline read already held the formatted value -> REJECTED', () => {
    const url = shapeCanaryFormat('httpsUrl', HEX32)
    rejected(prg(url, url, { before: after(url) }), NOT_READ_BACK, 'pre-existing value')
    for (const format of ledgered) {
      const value = shapeCanaryFormat(format, HEX32)
      rejected(
        prgLedger([value], value, value, { before: after(value) }),
        NOT_READ_BACK,
        `${format} pre-existing value`,
      )
    }
  })

  test('clean twin: readback shows only the bare hex body, never the formatted value -> REJECTED', () => {
    for (const format of credited)
      rejected(
        prg(shapeCanaryFormat(format, HEX32), HEX32),
        NOT_READ_BACK,
        `${format} body-only echo`,
      )
    const uuid = shapeCanaryFormat('uuid', HEX32)
    rejected(prgLedger([uuid], uuid, HEX32), NOT_READ_BACK, 'uuid body-only echo')
    rejected(prgLedger([uuid], uuid, uuid.toUpperCase()), NOT_READ_BACK, 'uuid case-folded echo')
  })
})
