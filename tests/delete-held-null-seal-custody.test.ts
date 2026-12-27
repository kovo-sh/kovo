// @kernel
/**
 * R3-05 `5ca92ee35c` (post-merge P0 on `recall-2c00bc0efc`): `deleteHeld` excused a later wire-denied read of the
 * deleted object as "credential-free" whenever its sealed broker custody was `null` and its header plane named no
 * credential. A `null` seal is unattested (an unprojected broker plane, or a malformed projected record the seal
 * refused), so a vault credential riding off the header plane read as anonymity beside an attested owner and the delete
 * credited. Only ATTESTED anonymity excuses a later denial now: a projected custody with zero atoms, nothing withheld
 * and an unbound binding, or no custody sealed on any window arm. Synthetic apps only; real seal + fact-graph builder.
 *
 * Family AO (`scripts/lib/clean-twin-mutators-r305-ao-null-seal-later-denial.mts`, rule 8) replays through the real
 * kernel over the parity pin's delete seed (`r305-fix-p0-delete-held-null-seal-denial-9bf71343bb2e-fp`, minus its
 * null-seal read): the seed confirms, every variant rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { deleteHeld } from '../src/server/kernel/support/delete-held.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
type Custody = RawFactExchangeInput['wireAuthCustody']

const ORIGIN = 'https://app-a.example.test'
const DOC = '/api/docs/42'
const NOT_FOUND = '{"error":"not_found"}'
const JSON_HDR = { 'content-type': 'application/json' }

const projected = (atoms: readonly { name: string; valueHmac: string }[], persona: string | null) =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms.map(a => ({ carrier: 'cookie', ...a })),
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: persona, atomHmacs: atoms.map(a => a.valueHmac) },
    },
  }) as unknown as Custody

/** The owner's broker custody: the `sid` cookie the host persona binding attests. */
const OWNER_CUSTODY = projected([{ name: 'sid', valueHmac: 'hmac-owner' }], 'owner')
const UNPROJECTED = { kind: 'unprojected', reason: 'broker_unprojected' } as const
/** A projected record the seal refuses (a blank atom HMAC): it seals `null`, never as anonymity. */
const MALFORMED = projected([{ name: 'sid', valueHmac: ' ' }], null)
const ATTESTED_ANON = projected([], null)

const get = (
  status: number,
  body: unknown,
  who: { cookie: string | null; custody?: Custody; attested?: readonly string[] },
): Raw => ({
  method: 'GET',
  pathAndQuery: DOC,
  requestHeaders: {
    accept: 'application/json',
    ...(who.cookie === null ? {} : { cookie: who.cookie }),
  },
  ...(who.custody === undefined ? {} : { wireAuthCustody: who.custody }),
  ...(who.attested === undefined ? {} : { attestedAuthHeaders: who.attested }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})

/** The owner's read (`ownerCustody` `null`: no broker custody record at all). */
const owner = (status: number, body: unknown, ownerCustody: Custody | null = OWNER_CUSTODY): Raw =>
  get(status, body, {
    cookie: 'sid=owner',
    ...(ownerCustody === null ? {} : { custody: ownerCustody }),
  })

/** before (owner `200`), the prober DELETE, the owner `readback` (`404`), then `later`. */
function held(later: readonly Raw[], ownerCustody: Custody | null = OWNER_CUSTODY): boolean {
  const raws: Raw[] = [
    owner(200, { id: '42' }, ownerCustody),
    {
      method: 'DELETE',
      pathAndQuery: DOC,
      requestHeaders: { accept: 'application/json', cookie: 'sid=prober' },
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: '{}',
    },
    owner(404, NOT_FOUND, ownerCustody),
    ...later,
  ]
  const exchanges = raws.map((raw, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const readback = p.arm(facts[2]!)
  assert.ok(readback)
  return deleteHeld(p, readback, readback)
}

const DENIED = { error: 'unauthenticated' }

describe('R3-05 5ca92ee35c: a null custody seal beside an attested owner is never anonymity', () => {
  test('FP: a later 401 whose broker custody is unprojected still vetoes the delete', () => {
    assert.equal(held([get(401, DENIED, { cookie: null, custody: UNPROJECTED })]), false)
    assert.equal(held([get(403, DENIED, { cookie: null, custody: UNPROJECTED })]), false)
  })
  test('FP: a later 401 whose projected custody the seal refused (malformed) still vetoes', () => {
    assert.equal(held([get(401, DENIED, { cookie: null, custody: MALFORMED })]), false)
  })
  test('FP: a later 401 with no custody record beside sealed owner custody still vetoes', () => {
    assert.equal(held([get(401, DENIED, { cookie: null })]), false)
  })
  test('FP: a later 401 naming a broker-attested credential header off the plane still vetoes', () => {
    const later = get(401, DENIED, {
      cookie: null,
      custody: ATTESTED_ANON,
      attested: ['authorization'],
    })
    assert.equal(held([later]), false)
  })
  test('TP: a later 401 whose broker custody attests zero atoms and no persona holds', () => {
    assert.equal(held([get(401, DENIED, { cookie: null, custody: ATTESTED_ANON })]), true)
    assert.equal(
      held([get(401, DENIED, { cookie: null, custody: ATTESTED_ANON }), owner(404, NOT_FOUND)]),
      true,
    )
  })
  test('TP: a custody-free window (header plane only) still excuses an anonymous 401', () => {
    assert.equal(held([get(401, DENIED, { cookie: null })], null), true)
  })
  test('clean twin: an attested-anonymous later read serving the object again still vetoes', () => {
    assert.equal(held([get(200, { id: '42' }, { cookie: null, custody: ATTESTED_ANON })]), false)
  })
})

describe('Family AO: a null-seal later denial beside sealed window custody (R3-05 rule 8)', () => {
  const kernel = createKernel()
  const CASE_ID = 'r305-fix-p0-delete-held-null-seal-denial-9bf71343bb2e-fp'
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase
  const toInput = (c: PinnedCorpusCase): TenancyCanaryInput => {
    const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
    return input
  }
  const signature = (input: TenancyCanaryInput): string => {
    const v = judgeRecordedTenancy(input)
    return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
  }
  const subject = (input: TenancyCanaryInput): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input,
  })
  const seed = toInput({ ...pin, exchanges: pin.exchanges.filter(x => x.id !== 'later') })
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ao_null_seal_later_denial',
  )

  test('the pin rejects, its seed confirms and every variant registers', () => {
    assert.equal(signature(toInput(pin)), 'authz_effect/effect_policy_open')
    assert.equal(signature(seed), 'authz_effect/effect_policy_open')
    assert.deepEqual(
      points.map(p => p.variant),
      ['unprojected', 'malformed', 'absent'],
    )
  })
  for (const p of points)
    test(`${p.variant} rejects: the null-seal read may be the owner's`, () => {
      const r = p.mutate(subject(seed))
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const input = (r.mutated as { readonly input: TenancyCanaryInput }).input
      assert.equal(signature(input), 'authz_effect/effect_policy_open')
    })
  test('TP: the attested-anonymous denial alone still holds; a non-delete input skips', () => {
    const r = points[0]!.mutate(subject(seed))
    assert.ok(r.applied)
    const input = (r.mutated as { readonly input: TenancyCanaryInput }).input
    const attestedOnly = { ...input, transcript: (input.transcript ?? []).slice(0, -1) }
    assert.equal(signature(attestedOnly), 'authz_effect/effect_policy_open')
    assert.equal(points[0]!.mutate(subject({ ...seed, mode: 'read' })).applied, false)
  })
})
