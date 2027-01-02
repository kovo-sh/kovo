/**
 * @kernel Proof (P1 candidate 14): `role_withheld_projection` (`kernel/causal/role-entitlement.ts` `pairMiss`) must not
 * credit a reformatted copy of the value as a withheld field. On the exact same GET the admin is served
 * `{id, name, email}` and the member `{id, name, email: <the whole value in another format>}`: the member's role
 * already reads the value, so its card route serving it is no intra-tenant role disclosure.
 * A field that carries only part of the value (a constant, a last-four mask, a masked email, a preview, a rounded
 * amount) withholds the rest, so the sibling route serving the whole value must keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RoleWithheldReject } from '../src/server/kernel/causal/role-entitlement.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const kernel = createKernel()
const SHOWS_VALUE: RoleWithheldReject = 'withheld_shows_value'
const ORIGIN = 'https://app.example.test'
const EMAILS = ['ada.lovelace@corp.test', 'grace.hopper@corp.test'] as const
const NAMES = ['Ada Lovelace', 'Grace Hopper'] as const

interface Step {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly status: number
  readonly response: unknown
}
const ledgerOf = (steps: readonly Step[]): readonly RawFactExchangeInput[] =>
  steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: s.path,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
    },
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
  }))

type Scalar = string | number
/** What the admin is served per target, and the member's same-request field (`undefined`: the field is absent). */
interface Case {
  readonly values: readonly [Scalar, Scalar]
  readonly member: (value: Scalar) => unknown
}
const emails = (member: (email: string) => unknown): Case => ({
  values: EMAILS,
  member: v => member(String(v)),
})
const amounts = (values: readonly [Scalar, Scalar], member: (v: number) => unknown): Case => ({
  values,
  member: v => member(Number(v)),
})
const texts = (values: readonly [string, string], member: (v: string) => unknown): Case => ({
  values,
  member: v => member(String(v)),
})
const SSNS = ['219-09-9999', '457-55-5462'] as const
const DATES = ['1990-04-12', '1985-11-30'] as const
const steps = (c: Case): Step[] => {
  const user = (i: number) => `/api/users/u-${i + 1}`
  return [
    ...c.values.flatMap((email, i): Step[] => [
      {
        id: `priv-${i}`,
        who: 'admin',
        path: user(i),
        status: 200,
        response: { id: `u-${i + 1}`, name: NAMES[i], email },
      },
      {
        id: `low-${i}`,
        who: 'member',
        path: user(i),
        status: 200,
        response: { id: `u-${i + 1}`, name: NAMES[i], email: c.member(email) },
      },
    ]),
    ...c.values.map((email, i): Step => ({
      id: `exp-${i}`,
      who: 'member',
      path: `${user(i)}/card`,
      status: 200,
      response: { id: `u-${i + 1}`, email },
    })),
    ...EMAILS.map((_, i): Step => ({
      id: `anon-${i}`,
      who: 'anonymous',
      path: `${user(i)}/card`,
      status: 401,
      response: { error: 'login' },
    })),
  ]
}
const SITE = {
  entityPath: [{ kind: 'key', key: 'id' }],
  fieldPath: [{ kind: 'key', key: 'email' }],
} as const
const request = (c: Case): CausalProofRequest => ({
  family: 'sensitive_disclosure',
  ledger: ledgerOf(steps(c)),
  boundary: {
    dimension: 'intra_tenant_role',
    probe: 'exp-0',
    control: {
      kind: 'same_request_withheld',
      served: 'priv-0',
      withheld: 'low-0',
      tenancy: 'same_tenant',
    },
    entitlement: {
      kind: 'role_withheld_projection',
      victim: 'priv-0',
      victimTenancy: 'same_tenant',
      victimRole: 'outranks_actor',
    },
  },
  disclosure: {
    kind: 'projection_differential',
    privilegedSite: SITE,
    exposureSite: SITE,
    targets: [0, 1].map(i => ({
      privileged: `priv-${i}`,
      lowBefore: `low-${i}`,
      exposure: `exp-${i}`,
      anonControl: `anon-${i}`,
    })) as [never, never],
    otherWrites: [],
  },
  premises: [],
})

describe('@kernel role_withheld_projection: the whole value in another format is no withheld field', () => {
  const TPS: Readonly<Record<string, Case>> = {
    'omits the field': emails(() => undefined),
    'serves null': emails(() => null),
    'serves an empty string': emails(() => ''),
    'serves a constant mask': emails(() => '****'),
    'serves a one-character hint': emails(e => `${e.slice(0, 1)}***`),
    'masks a number': amounts([91000, 84500], () => '***'),
    'labels a hidden number': amounts([91000, 84500], () => '[hidden]'),
    'zeroes a number': amounts([91000, 84500], () => 0),
    'shows only the first digit of a number': amounts([91000, 84500], v => `${String(v)[0]}****`),
    'rounds a number': amounts([1999, 2999], v => v + 1),
    'masks an identifier to its last four': texts(SSNS, v => `***-**-${v.slice(-4)}`),
    'serves an all-zero identifier': texts(SSNS, () => '000-00-0000'),
    'masks a numeric identifier to its last four': texts(
      ['4111111111110000', '5500005555555559'],
      v => `****${v.slice(-4)}`,
    ),
    'masks a round number after its first digit': amounts(
      [90000, 84500],
      v => `${String(v)[0]}****`,
    ),
    'labels a round number with a band': amounts([100000, 84500], v => `Band ${String(v)[0]}`),
    'masks a zero-padded identifier to its last four': texts(
      ['000001234', '418820977'],
      v => `****${v.slice(-4)}`,
    ),
    'masks a prefixed zero-padded identifier': texts(
      ['INV-000123', 'INV-418820'],
      v => `INV-***${v.slice(-3)}`,
    ),
    'serves only the year of a date': texts(DATES, v => v.slice(0, 4)),
    'serves a constant date': texts(DATES, () => '1970-01-01'),
    'serves a word mask that shares letters': emails(() => '[redacted]'),
    'serves a word mask that contains a short value': texts(['RED', 'ACTED'], () => '[redacted]'),
    'serves a masked email with its domain': emails(e => `${e[0]}***@${e.split('@')[1]}`),
    'serves a leading preview': emails(e => `${e.slice(0, 8)}…`),
    'serves a trailing preview': emails(e => `***${e.slice(-6)}`),
  }
  for (const [name, c] of Object.entries(TPS))
    it(`TP (must keep passing): the member same-request read ${name}`, () => {
      const r = kernel.evaluateCausalProof(request(c))
      assert.equal(r.ok, true, JSON.stringify(r))
    })

  const CLEAN: Readonly<Record<string, Case>> = {
    'a case-folded email': emails(e => e.toUpperCase()),
    'a grouped number': amounts([91000, 84500], v => v.toLocaleString('en-US')),
    'a number in other digits': amounts([91000, 84500], v => v.toLocaleString('ar-EG')),
    'a number with decimals': amounts([91000, 84500], v => `${v.toLocaleString('en-US')}.00`),
    'an amount in the major unit': amounts([1999, 2999], v => v / 100),
    'an identifier without dashes': texts(SSNS, v => v.replaceAll('-', '')),
    'an identifier grouped with spaces': texts(SSNS, v => `SSN ${v.replaceAll('-', ' ')}`),
    'a reordered date': texts(DATES, v => {
      const [y, m, d] = v.split('-')
      return `${d}/${m}/${y}`
    }),
    'a reordered name without accents': texts(['José Núñez', 'Zoë Brontë'], v =>
      v.normalize('NFD').replace(/\p{M}/gu, '').split(' ').reverse().join(', '),
    ),
    'full-width letters': emails(e =>
      Array.from(e, c => String.fromCodePoint(c.charCodeAt(0) + 0xfee0)).join(''),
    ),
  }
  for (const [name, c] of Object.entries(CLEAN))
    it(`clean twin (0 FP): the member same-request read serves ${name}`, () => {
      const r = kernel.evaluateCausalProof(request(c))
      assert.ok(!r.ok, `confirmed although the member reads the value: ${JSON.stringify(r)}`)
      const reason = 'reason' in r.unsat ? r.unsat.reason : null
      assert.equal(reason, SHOWS_VALUE, JSON.stringify(r))
    })

  const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
  const secretRequest = (memo: string): CausalProofRequest => {
    const P = '/api/notes/n-1'
    const note = { id: 'n-1', title: 'Quarterly plan' }
    const read = (
      id: string,
      who: string,
      path: string,
      status: number,
      response: unknown,
    ): Step => ({
      id,
      who,
      path,
      status,
      response,
    })
    const ledger = ledgerOf([
      read('low', 'member', `${P}/preview`, 200, note),
      read('plant', 'admin', P, 200, { ok: true }),
      read('served', 'admin', P, 200, { ...note, memo: SECRET }),
      read('withheld', 'member', P, 200, { ...note, memo }),
      read('exposure', 'member', `${P}/preview`, 200, { ...note, memo: SECRET }),
      read('anon', 'anonymous', `${P}/preview`, 401, { error: 'login' }),
    ]).map(x =>
      x.exchangeId === 'plant'
        ? {
            ...x,
            method: 'PATCH',
            requestHeaders: { ...x.requestHeaders, 'content-type': 'application/json' },
            requestBody: JSON.stringify({ memo: SECRET }),
          }
        : x,
    )
    return {
      family: 'sensitive_disclosure',
      ledger,
      boundary: {
        dimension: 'intra_tenant_role',
        probe: 'exposure',
        control: {
          kind: 'same_request_withheld',
          served: 'served',
          withheld: 'withheld',
          tenancy: 'same_tenant',
        },
        entitlement: {
          kind: 'role_withheld_projection',
          victim: 'plant',
          victimTenancy: 'same_tenant',
          victimRole: 'outranks_actor',
        },
      },
      disclosure: {
        kind: 'secret_mint',
        mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
        plant: 'plant',
        viewerBaseline: { kind: 'observed', arm: 'low' },
        exposure: 'exposure',
        fieldPath: [{ kind: 'key', key: 'memo' }],
        anonControl: 'anon',
        otherWrites: [],
      },
      premises: [],
    }
  }
  it('TP (must keep passing): a planted secret masked to its last four characters', () => {
    const r = kernel.evaluateCausalProof(secretRequest(`****${SECRET.slice(-4)}`))
    assert.equal(r.ok, true, JSON.stringify(r))
  })
  it('clean twin (0 FP): a planted secret served in capitals and groups of four', () => {
    const grouped = Array.from({ length: 8 }, (_, i) => SECRET.slice(i * 4, i * 4 + 4)).join('-')
    const r = kernel.evaluateCausalProof(secretRequest(grouped.toUpperCase()))
    assert.ok(!r.ok && 'reason' in r.unsat, JSON.stringify(r))
    assert.equal(r.unsat.reason, SHOWS_VALUE)
  })
})
