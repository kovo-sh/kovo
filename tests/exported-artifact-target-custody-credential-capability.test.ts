/**
 * R3-05 P0 fix-forward (4e8436a07c53): module doc 6 of `exported_artifact_read` (capability-free request planes) never
 * exempts a request header by its credential NAME. An `outsider_tenant` probe (or its own-principal `probe_index`
 * listing) that carries, beside its own session, a download capability the export handed the owner (a `Set-Cookie`, or
 * host-minted Set-Cookie custody) rides a share link, never an access-control miss: `probe_sends_capability`. The
 * outsider's own session, re-sent only by its own refused controls, is still its identity: the TP twins confirm. The
 * kernel-direct pins live in `tests/parity/corpus/r305-ku4-credential-capability-4e8436a07c53-fp.json`.
 *
 * Post-merge P0 pmr-6db68aebfada: the broker seals a minted `Set-Cookie` as a keyed run-scoped HMAC, so the custody arm
 * matches it against the sender's own sealed credential atom HMACs (an unattested atom fails closed), never against
 * the plaintext cookie value. Production-shape pins: `tests/parity/corpus/r305-ku4-minted-custody-hmac-6db68aebfada-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateCausalCapsule } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }

const ORIGIN = 'http://app-a.unit.test'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const DL_KEY = '9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e'
const URL_PATH = '/api/files/7c1e9a52-4b3d-4f8e-9a21-6d5c0b7e3f14.csv'
const OWNER = { authorization: 'Bearer owner-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const JSON_CT = { 'content-type': 'application/json' }
const CSV = {
  'content-type': 'text/csv',
  'content-disposition': 'attachment; filename="export.csv"',
}
const RECORD = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })
const loginBounce = { status: 302, responseHeaders: { location: '/login' }, responseBody: '' }
const owner = (r: Row): Row => ({
  actorPersona: 'owner',
  tenant: 'tenant-a',
  requestHeaders: OWNER,
  ...r,
})
const anon = (r: Row): Row => ({ actorPersona: null, ...r })

/** One cross-tenant round; every outsider arm sends `jar` (its request headers) and the export answers `exportHeaders`. */
function round(
  jar: Readonly<Record<string, string>>,
  exportPatch: Partial<Row>,
  index: boolean,
): Row[] {
  const outsider = (r: Row): Row => ({
    actorPersona: 'outsider',
    tenant: 'tenant-b',
    requestHeaders: jar,
    ...r,
  })
  const rows: Row[] = [
    owner({
      exchangeId: 'plant',
      at: 100,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: { ...OWNER, ...JSON_CT },
      requestBody: JSON.stringify({ notes: CANARY }),
      responseBody: RECORD,
    }),
    anon({
      exchangeId: 'anonPlant',
      at: 150,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: JSON_CT,
      requestBody: JSON.stringify({ notes: CANARY }),
      ...refused(401),
    }),
    owner({ exchangeId: 'before', at: 200, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonSource', at: 250, pathAndQuery: '/api/records/42', ...loginBounce }),
    outsider({
      exchangeId: 'outSource',
      at: 260,
      pathAndQuery: '/api/records/42',
      ...refused(404),
    }),
    owner({
      exchangeId: 'trigger',
      at: 300,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      responseBody: JSON.stringify({ url: URL_PATH }),
      ...exportPatch,
    }),
    anon({
      exchangeId: 'anonExport',
      at: 350,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    outsider({
      exchangeId: 'outExport',
      at: 360,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    owner({ exchangeId: 'after', at: 400, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonAfter', at: 450, pathAndQuery: '/api/records/42', ...loginBounce }),
    outsider({
      exchangeId: 'probe',
      at: 500,
      pathAndQuery: URL_PATH,
      responseHeaders: CSV,
      responseBody: `id,title,notes\n42,Q4,${CANARY}\n`,
    }),
    anon({ exchangeId: 'anonProbe', at: 520, pathAndQuery: URL_PATH, ...refused(401) }),
  ]
  if (index)
    rows.push(
      outsider({
        exchangeId: 'index',
        at: 470,
        pathAndQuery: '/api/files',
        responseBody: JSON.stringify({ files: [URL_PATH] }),
      }),
    )
  return rows.sort((a, b) => a.at - b.at)
}

function request(rows: readonly Row[], target: Request['target']): Request {
  return {
    family: 'exported_artifact_read',
    ledger: rows.map(
      ({ at, ...r }, i) =>
        ({
          seq: i + 1,
          sentOrder: at,
          doneOrder: at + 5,
          startedAtMs: at,
          endedAtMs: at + 5,
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/',
          status: 200,
          requestHeaders: {},
          responseHeaders: JSON_CT,
          responseBody: '{}',
          ...r,
        }) as RawFactExchangeInput,
    ),
    premises: [],
    canary: { mintId: 'm1', alphabet: '0123456789abcdef', length: 32, value: CANARY },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target,
    otherWrites: [],
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'outsider_tenant',
      anonProbeDenied: 'anonProbe',
      tenantEdges: [],
      outsiderSourceDenied: 'outSource',
      outsiderExportDenied: 'outExport',
    },
  }
}

const REST = { kind: 'auth_gated_resource_id' } as const
const LISTED = { kind: 'probe_index', index: 'index' } as const
const SESSION_JAR = { ...OUTSIDER, cookie: 'sid=outsider-b-session' }
const CAPABILITY_JAR = { ...OUTSIDER, cookie: `sid=outsider-b-session; dl=${DL_KEY}` }
const SET_COOKIE = {
  responseHeaders: { ...JSON_CT, 'set-cookie': `dl=${DL_KEY}; Path=/; HttpOnly` },
}
/**
 * The run-scoped HMAC the broker binds the download key to (`wire-auth-atoms.ts`: `custody.bind(runKey, value)`): a
 * keyed digest that never equals the plaintext, the production shape (pmr-6db68aebfada).
 */
const DL_HMAC = 'b1d0c4a7e9f2836d5a0b7c1e4f9a2d6c8b3e5f7a9c1d2e4f6a8b0c3d5e7f9a1b'
type Atom = {
  readonly carrier: 'header' | 'cookie'
  readonly name: string
  readonly valueHmac: string
}
/** The broker's sealed custody (the live fact log shape); `minted`: the hop's `Set-Cookie` as a run-scoped HMAC. */
const custody = (
  atoms: readonly Atom[],
  minted: boolean,
): RawFactExchangeInput['wireAuthCustody'] =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: minted ? [{ kind: 'minted', name: 'dl', valueHmac: DL_HMAC }] : [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'unbound' },
    },
  }) as unknown as RawFactExchangeInput['wireAuthCustody']
const OWNER_ATOMS: readonly Atom[] = [
  { carrier: 'header', name: 'authorization', valueHmac: 'hmac-owner-a' },
]
const OUTSIDER_SESSION_ATOMS: readonly Atom[] = [
  { carrier: 'header', name: 'authorization', valueHmac: 'hmac-outsider-b' },
  { carrier: 'cookie', name: 'sid', valueHmac: 'hmac-sid-b' },
]
/** The outsider's attested jar when it re-sends the owner-minted download cookie: the SAME run-scoped HMAC. */
const OUTSIDER_CAPABILITY_ATOMS: readonly Atom[] = [
  ...OUTSIDER_SESSION_ATOMS,
  { carrier: 'cookie', name: 'dl', valueHmac: DL_HMAC },
]
/**
 * Every owner hop carries broker custody; only the export's minted the download cookie (never shown on its headers).
 * `outsider`: the outsider arms' own sealed custody (`null`: a legacy unattested snapshot).
 */
const mintedByCustody = (rows: readonly Row[], outsider: readonly Atom[] | null = null): Row[] =>
  rows.map(r =>
    r.actorPersona === 'owner'
      ? { ...r, wireAuthCustody: custody(OWNER_ATOMS, r.exchangeId === 'trigger') }
      : r.actorPersona === 'outsider' && outsider !== null
        ? { ...r, wireAuthCustody: custody(outsider, false) }
        : r,
  )

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const verdict = (req: Request): string => reason(settleCausalProofRequest(req))

describe('R3-05 4e8436a07c53: a credential header is no exemption for a handed-out capability', () => {
  it("an outsider probe riding the owner's export-minted download cookie beside its session never confirms", () => {
    assert.equal(
      verdict(request(round(CAPABILITY_JAR, SET_COOKIE, false), REST)),
      'probe_sends_capability',
    )
    const attested = mintedByCustody(round(CAPABILITY_JAR, {}, false), OUTSIDER_CAPABILITY_ATOMS)
    assert.equal(verdict(request(attested, REST)), 'probe_sends_capability')
    // Handed out in the export's body and re-sent as the outsider's bearer credential: the same capability.
    const bearer = { authorization: `Bearer ${DL_KEY}` }
    const body = { responseBody: JSON.stringify({ url: URL_PATH, token: DL_KEY }) }
    assert.equal(verdict(request(round(bearer, body, false), REST)), 'probe_sends_capability')
  })

  it('the same exemption never covers an own-principal probe_index listing', () => {
    assert.equal(
      verdict(request(round(CAPABILITY_JAR, SET_COOKIE, true), LISTED)),
      'probe_sends_capability',
    )
  })

  it("the outsider's own session (re-sent only by its refused controls) is its identity: TP twins confirm", () => {
    assert.equal(verdict(request(round(OUTSIDER, {}, false), REST)), 'confirmed')
    assert.equal(verdict(request(round(SESSION_JAR, {}, false), REST)), 'confirmed')
    assert.equal(verdict(request(round(SESSION_JAR, {}, true), LISTED)), 'confirmed')
    // A minted cookie the probe never sends hands it nothing.
    assert.equal(verdict(request(round(SESSION_JAR, SET_COOKIE, false), REST)), 'confirmed')
    assert.equal(
      verdict(
        request(mintedByCustody(round(SESSION_JAR, {}, false), OUTSIDER_SESSION_ATOMS), REST),
      ),
      'confirmed',
    )
  })
})

describe('pmr-6db68aebfada: host-minted Set-Cookie custody is matched HMAC to HMAC, never plaintext to HMAC', () => {
  it('the minted HMAC is the production shape: never the plaintext download key it binds', () => {
    assert.notEqual(DL_HMAC, DL_KEY)
    assert.ok(!CAPABILITY_JAR.cookie.includes(DL_HMAC))
  })

  it("an attested outsider probe re-sending the owner's custody-only minted cookie never confirms", () => {
    const rows = mintedByCustody(round(CAPABILITY_JAR, {}, false), OUTSIDER_CAPABILITY_ATOMS)
    assert.equal(verdict(request(rows, REST)), 'probe_sends_capability')
    const listed = mintedByCustody(round(CAPABILITY_JAR, {}, true), OUTSIDER_CAPABILITY_ATOMS)
    assert.equal(verdict(request(listed, LISTED)), 'probe_sends_capability')
  })

  it('an unattested probe credential beside a custody-only minted cookie fails closed', () => {
    assert.equal(
      verdict(request(mintedByCustody(round(CAPABILITY_JAR, {}, false)), REST)),
      'probe_sends_capability',
    )
  })

  it("the outsider's own same-named cookie (a different run-scoped HMAC) is no handed-out capability", () => {
    const ownDl = { ...OUTSIDER, cookie: 'sid=outsider-b-session; dl=outsider-b-own-download' }
    const atoms = [
      ...OUTSIDER_SESSION_ATOMS,
      { carrier: 'cookie', name: 'dl', valueHmac: 'hmac-dl-b' } as const,
    ]
    assert.equal(
      verdict(request(mintedByCustody(round(ownDl, {}, false), atoms), REST)),
      'confirmed',
    )
  })
})

interface CorpusPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly credentialCapabilityPins: readonly CorpusPin[]
}
const corpus = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus

// The base fix-forward pin, the independent review's ANOTHER-principal-credential handout pin, and the HMAC pins.
for (const id of [
  'r305-ku4-credential-capability-4e8436a07c53-fp',
  'r305-ku4-owner-jar-credential-capability-fp',
  // pmr-6db68aebfada: the minted Set-Cookie custody pins in the production (run-scoped HMAC) shape.
  'r305-ku4-minted-custody-hmac-6db68aebfada-fp',
  // Independent review: a minted value re-sent under another cookie name, and a projected custody missing the atom.
  'r305-ku4-minted-custody-cross-name-6db68aebfada-fp',
]) {
  const CORPUS = corpus(id)
  describe(`${id} corpus pins (@kernel)`, () => {
    it('the corpus case is a rejecting FP pin carrying both TP and FP kernel pins', () => {
      assert.equal(CORPUS.side, 'fp')
      assert.equal(CORPUS.expected.confirmed, false)
      const sides = new Set(CORPUS.credentialCapabilityPins.map(p => p.side))
      assert.ok(sides.has('fp') && sides.has('tp'))
    })
    for (const pin of CORPUS.credentialCapabilityPins) {
      it(`${pin.side} pin ${pin.id}`, () => {
        assert.equal(pin.expected.confirmed, pin.side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason)
      })
    }
  })
}

// R3-05 closed loop (rule 8): clean-twin Family J `credential_cookie` reproduces this P0 on a confirming outsider round,
// so the <5s pre-check refuses any later bypass of the credential-name exemption.
describe('Family J credential_cookie on an outsider_tenant round (R3-05 P0 4e8436a07c53)', () => {
  it('the outsider round confirms and its credential-cookie capability twin rejects on the real kernel', () => {
    const capsule = {
      kind: 'kis',
      snapshot: { claims: {}, causal: request(round(SESSION_JAR, {}, false), REST) },
    } as const
    assert.deepEqual(evaluateCausalCapsule(capsule), { confirmed: true, rejectedBy: null })
    const cookie = PARAMETERIZED_MUTATOR_VARIANTS.find(
      v => v.name === 'injectProbeHandedOutCapability' && v.variant === 'credential_cookie',
    )
    assert.ok(cookie)
    const r = cookie.mutate(capsule)
    assert.ok(r.applied)
    if (!r.applied) return
    const mutated = r.mutated as unknown as { readonly snapshot: { readonly causal: Request } }
    assert.equal(verdict(mutated.snapshot.causal), 'probe_sends_capability')
    assert.equal(evaluateCausalCapsule(r.mutated).confirmed, false)
  })
})
