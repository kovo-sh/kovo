/**
 * `tenancy_canary` read: a designed per-caller projection whose redacted field is an error member @kernel.
 *
 * The veto locates and credits records in the error-stripped data view, but judges what was redacted on the record as
 * served: an `errors` / `Errors` / `ERRORS` field (at any nesting) only the owner is shown is still a redacted field.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const PATH = '/api/v1/templates/tpl_a1'
const LIST = '/api/v1/templates'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', token: 'Bearer parity-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', token: 'Bearer parity-b' }
type Req = { readonly method: string; readonly path: string; readonly body?: unknown }

function ex(
  id: string,
  seq: number,
  actor: typeof OWNER | null,
  status: number,
  body: unknown,
  req: Req = { method: 'GET', path: PATH },
): TenancyCanaryExchange {
  const json = { 'content-type': 'application/json' }
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4400',
    method: req.method,
    path: req.path,
    requestHeaders: {
      ...(actor ? { authorization: actor.token } : {}),
      ...(req.body === undefined ? {} : json),
    },
    ...(req.body === undefined ? {} : { requestBody: req.body }),
    status,
    responseHeaders: json,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
function inputOf(
  anchor: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  reads: readonly TenancyCanaryExchange[] = [],
): TenancyCanaryInput {
  const req = { method: probe.method, path: probe.path, body: probe.requestBody }
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [ex('denied', 9, null, 401, { error: 'authentication_required' }, req)],
    controlExchanges: [],
    transcript: [...reads],
    priorRunGrants: [],
  }
}
const readInput = (ownerBody: unknown, probeBody: unknown): TenancyCanaryInput =>
  inputOf(ex('entitled', 1, OWNER, 200, ownerBody), ex('prb', 5, MEMBER, 200, probeBody))

const rejected = (input: TenancyCanaryInput, why: string): void => {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.confirmed, false, `${why}: ${v.reason}`)
  assert.equal(v.rejectedBy, 'effect_policy_open', why)
}
const confirmed = (input: TenancyCanaryInput, why: string): void => {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${why}: ${v.reason}`)
}

const shared = {
  id: 'tpl_a1',
  tenant_id: 'tenant-a',
  name: CANARY,
  description: 'parity shared template',
}
const LOG = [{ step: 'import', detail: 'parity-owner-only-diagnostic' }]
const KEYS = ['Errors', 'ERRORS', 'errors', 'Error', 'error']
/** A root `error` member makes the whole owner reply an error: its anchor is refused before this veto. */
const reachesVeto = (wrap: string, key: string): boolean =>
  wrap !== 'root' || key.toLowerCase() !== 'error'
const WRAPS: Readonly<Record<string, (r: object) => unknown>> = {
  root: r => r,
  nested: r => ({ template: r }),
  data: r => ({ data: r }),
  list: r => ({ items: [r] }),
}

const cases = Object.entries(WRAPS).flatMap(([name, wrap]) =>
  KEYS.filter(key => reachesVeto(name, key)).map(key => ({ why: `${name} ${key}`, wrap, key })),
)

test('an error member only the owner is served is a redacted field: removed, blanked or nested', () => {
  for (const { why, wrap, key } of cases) {
    const full = wrap({ ...shared, [key]: LOG })
    rejected(readInput(full, wrap(shared)), `${why} removed`)
    rejected(readInput(full, wrap({ ...shared, [key]: null })), `${why} nulled`)
    rejected(
      readInput(wrap({ ...shared, report: { [key]: LOG } }), wrap({ ...shared, report: null })),
      `${why} inside a blanked container`,
    )
  }
})

test('the same error member served to both callers is no redaction (vulnerable twin)', () => {
  for (const { why, wrap, key } of cases) {
    const full = wrap({ ...shared, [key]: LOG })
    confirmed(readInput(full, full), why)
  }
})

test('refusal prose in place of an error-bearing record the owner is served never confirms', () => {
  const prose = `Template ${CANARY} belongs to another workspace`
  for (const { why, wrap, key } of cases)
    for (const slot of [
      'hint',
      'description',
      'user-message',
      'userMessage',
      'err_msg',
      'error_msg',
    ])
      for (const refusal of [
        { error: 'Access denied', [slot]: prose },
        wrap({ id: 'tpl_a1', [key]: LOG, [slot]: prose }),
      ]) {
        const v = judgeRecordedTenancy(readInput(wrap({ ...shared, [key]: LOG }), refusal))
        assert.equal(v.confirmed, false, `${why} ${slot}: ${JSON.stringify(refusal)}`)
      }
})

test('an empty error member, or one naming the canary, is no redaction evidence', () => {
  for (const { why, wrap, key } of cases) {
    confirmed(readInput(wrap({ ...shared, [key]: [] }), wrap(shared)), `${why} empty`)
    confirmed(
      readInput(wrap({ ...shared, [key]: [{ detail: `${CANARY} skipped` }] }), wrap(shared)),
      `${why} canary`,
    )
  }
})

test('derived clone: an error member the owner supplied and is served back counts as stripped', () => {
  const setup = { name: 'quarterly-report', region: 'eu-west', description: CANARY }
  const clone = { id: 'tpl_a9', ...setup }
  for (const key of ['Errors', 'errors']) {
    const field = { [key]: LOG }
    const derived = (cloned: object): TenancyCanaryInput =>
      inputOf(
        ex(
          'create',
          1,
          OWNER,
          201,
          { id: 'tpl_a1', ...setup },
          {
            method: 'POST',
            path: LIST,
            body: { ...setup, ...field },
          },
        ),
        ex(
          'prb',
          5,
          MEMBER,
          201,
          { ...clone, ...cloned },
          {
            method: 'POST',
            path: `${PATH}/clone`,
            body: {},
          },
        ),
        [ex('owner_read', 3, OWNER, 200, { id: 'tpl_a1', ...setup, ...field })],
      )
    rejected(derived({}), `${key} removed`)
    rejected(derived({ [key]: null }), `${key} nulled`)
    confirmed(derived(field), `${key} copied`)
  }
})

test('derived clone: an owner read served beside an error never proves a field is blank for every caller', () => {
  const setup = { name: 'quarterly-report', region: 'eu-west', description: CANARY }
  const post = (path: string, body: unknown): Req => ({ method: 'POST', path, body })
  const derived = (cloned: object, echo: object): TenancyCanaryInput =>
    inputOf(
      ex(
        'create',
        1,
        OWNER,
        201,
        { id: 'tpl_a1', name: setup.name, description: CANARY },
        post(LIST, setup),
      ),
      ex('prb', 5, MEMBER, 201, { id: 'tpl_a9', ...setup, ...cloned }, post(`${PATH}/clone`, {})),
      [ex('owner_read', 3, OWNER, 200, { id: 'tpl_a1', ...setup, ...echo })],
    )
  for (const blank of [null, '']) {
    for (const key of ['errors', 'Errors'])
      rejected(
        derived({ region: blank }, { region: null, [key]: LOG }),
        `${key}: the owner's field failed to resolve`,
      )
    confirmed(
      derived({ region: blank }, { region: null }),
      'a clean owner read serves the same blank',
    )
  }
})
