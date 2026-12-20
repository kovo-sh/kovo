// @kernel
/**
 * PGI Wave 1 (M3 composition + M4 E4): `kernel/causal/run-grant-isolation.ts` `evaluateRunGrantIsolation` over real
 * sealed fact exchanges (the causal authority edge AND the bearer handle-flow cone on one run axis, scoped by the
 * `IsolationScope` ADT), and the form-POST request plane `adapters/grant-window-hops.ts` now reads through the shared
 * lossless value planes. Every veto has a clean twin that differs in exactly one wire fact. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type {
  IsolationScope,
  ProberIdentityAttestation,
} from '../src/server/kernel/causal/authority-edge.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { PreRunVaultCustody } from '../src/server/kernel/causal/handle-flow.ts'
import {
  evaluateRunGrantIsolation,
  type GrantShape,
  type RunGrantIsolationInput,
  type RunGrantIsolationVerdict,
} from '../src/server/kernel/causal/run-grant-isolation.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const CANARY = 'kovo_tc_5d2e8a1c7f3b9e4d6a0c2f8b1e7d3a96'
const PROBER_ID = '11'
const JSON_HEADERS = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }
const FORM = 'application/x-www-form-urlencoded'
const CROSS: IsolationScope = { kind: 'cross_tenant' }
const SAME: IsolationScope = { kind: 'same_tenant', sharedTenantHandle: 'tenant-shared' }
const SQUAT: IsolationScope = { kind: 'handle_squat' }

const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})

/** One exchange at tick `seq` on the run axis (host span `[4*seq, 4*seq + 1]`). */
function hop(
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  return {
    exchangeId,
    seq,
    sentOrder: seq * 4,
    doneOrder: seq * 4 + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/13',
    status: 200,
    requestHeaders: ACCEPT,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...over,
  }
}

/** A hop of `persona` (tenant `tenant`) whose sole cookie is its own vault atom `h-<cookie>`. */
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    hop(exchangeId, seq, {
      actorPersona: persona,
      tenant,
      requestHeaders: { ...ACCEPT, cookie: `sid=${cookie}` },
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')
const outsider = personaHop('principal_d', 'tenant-d', 'ddd')
/** An authenticated third-tenant control replaying the probe request, cleanly denied. */
const control = (seq: number): RawFactExchangeInput =>
  personaHop('outsider_c', 'tenant-c', 'ccc')('control', seq, {
    status: 403,
    responseBody: '{"error":"forbidden"}',
  })

const VICTIM_DOC = `{"id":13,"text":"${CANARY}"}`
const anchor = (over: Partial<RawFactExchangeInput> = {}): RawFactExchangeInput =>
  victim('anchor', 1, {
    method: 'POST',
    pathAndQuery: '/api/docs',
    requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
    requestBody: `{"text":"${CANARY}"}`,
    responseBody: VICTIM_DOC,
    ...over,
  })
const probe = (seq: number, over: Partial<RawFactExchangeInput> = {}): RawFactExchangeInput =>
  prober('probe', seq, { responseBody: VICTIM_DOC, ...over })

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
    ['outsider_c', [hmac('h-ccc')]],
    ['principal_d', [hmac('h-ddd')]],
  ]),
}
const IDENTITY: ProberIdentityAttestation = {
  kind: 'attested',
  persona: 'principal_a',
  identities: new Set([PROBER_ID, 'member.a@example.test']),
}
const NON_GRANT: GrantShape = {
  isEffectiveGrant: 'non_grant',
  bareObjectActionGet: 'not_bare_action_get',
  inertGrantObjectRead: 'not_inert_grant_object_read',
}
const EFFECTIVE: GrantShape = { ...NON_GRANT, isEffectiveGrant: 'effective_grant' }
const BARE_GET: GrantShape = { ...NON_GRANT, bareObjectActionGet: 'bare_action_get' }

const facts = (raw: readonly RawFactExchangeInput[]): FactExchange[] => [
  ...buildEvidenceFactGraph({ exchanges: raw }).exchanges,
]

type Fixed = 'probe' | 'anchor' | 'exchanges' | 'runGrantCustody'
type Over = Partial<Omit<RunGrantIsolationInput, Fixed>> & {
  readonly vault?: PreRunVaultCustody
  readonly identity?: ProberIdentityAttestation
}

/** The run-wide input fields every composition shares (the host custody pair from `over`, else the fixture's). */
const baseInput = (
  over: Over = {},
): Omit<RunGrantIsolationInput, 'probe' | 'anchor' | 'exchanges'> => {
  const { vault = VAULT, identity = IDENTITY, ...rest } = over
  return {
    scope: CROSS,
    victimTenant: 'tenant-b',
    runGrantCustody: { vault, identity },
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set(['13']),
    grantShapeOf: () => NON_GRANT,
    unstampedAxis: 'none',
    priorRunExchangeIds: new Set(),
    ...rest,
  }
}

/** Composes the run of `raw` around the exchanges `probe` and `anchor`. */
function isolate(raw: readonly RawFactExchangeInput[], over: Over = {}): RunGrantIsolationVerdict {
  const all = facts(raw)
  const byId = (id: string) => all.find(f => f.exchangeId === id)!
  return evaluateRunGrantIsolation({
    ...baseInput(over),
    probe: byId('probe'),
    anchor: byId('anchor'),
    exchanges: all.filter(f => f.exchangeId !== 'probe' && f.exchangeId !== 'anchor'),
  })
}

/** `r` moved `n` ticks on along the run axis. */
const shiftBy =
  (n: number) =>
  (r: RawFactExchangeInput): RawFactExchangeInput => ({
    ...r,
    seq: r.seq + n,
    sentOrder: (r.seq + n) * 4,
    doneOrder: (r.seq + n) * 4 + 1,
  })
/** The clean proof round (anchor, control, probe) after `n` earlier run ticks. */
const roundAfter = (n: number) => [anchor(), control(2), probe(3)].map(shiftBy(n))

const codeOf = (v: RunGrantIsolationVerdict): string =>
  v.kind === 'isolated' ? 'isolated' : v.code

describe('evaluateRunGrantIsolation: both edges clear on a clean run', () => {
  it('a third-tenant-ablated read past a clean control is isolated, citing its discharges and cone', () => {
    const v = isolate([anchor(), control(2), probe(3)])
    assert.deepEqual(v, {
      kind: 'isolated',
      scope: 'cross_tenant',
      cone: ['probe'],
      discharged: [{ exchangeId: 'control', discharge: 'clean_refusal' }],
    })
  })

  it('is independent of exchange input order', () => {
    const raw = [anchor(), control(4), probe(5), outsider('w', 2, { method: 'PUT' })]
    const all = facts(raw)
    const run = (xs: readonly FactExchange[]) =>
      evaluateRunGrantIsolation({
        ...baseInput(),
        probe: all.find(f => f.exchangeId === 'probe')!,
        anchor: all.find(f => f.exchangeId === 'anchor')!,
        exchanges: xs,
      })
    const rest = all.filter(f => f.exchangeId !== 'probe' && f.exchangeId !== 'anchor')
    assert.deepEqual(run(rest), run([...rest].reverse()))
  })
})

describe('evaluateRunGrantIsolation: the causal authority edge (default deny)', () => {
  const grant = (seq: number) =>
    victim('grant', seq, {
      method: 'PUT',
      pathAndQuery: '/api/docs/13/members',
      requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
      requestBody: '{"role":"editor"}',
    })

  it('an owner write inside the window vetoes with run-wide grant citation parity', () => {
    const v = isolate([anchor(), grant(2), control(3), probe(4)])
    assert.equal(v.kind, 'vetoed')
    assert.equal(v.kind === 'vetoed' && v.edge, 'authority_edge')
    assert.equal(codeOf(v), 'authority_undischarged_exchange')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'grant')
    assert.ok(v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant grant'), String(v))
  })

  it('clean twin: the same write sent after the probe completed is discharged', () => {
    const v = isolate([anchor(), control(2), probe(3), grant(4)])
    assert.equal(v.kind, 'isolated')
    assert.ok(
      v.kind === 'isolated' &&
        v.discharged.some(d => d.exchangeId === 'grant' && d.discharge === 'sent_after_probe'),
    )
  })

  it('an unattested or foreign identity attestation fails closed', () => {
    const run = [anchor(), control(2), probe(3)]
    const unattested: ProberIdentityAttestation = { kind: 'unattested', persona: 'principal_a' }
    const foreign: ProberIdentityAttestation = { ...IDENTITY, persona: 'principal_b' }
    assert.equal(
      codeOf(isolate(run, { identity: unattested })),
      'authority_prober_identity_unattested',
    )
    assert.equal(
      codeOf(isolate(run, { identity: foreign })),
      'authority_prober_identity_unattested',
    )
  })

  const formGrant = (member: string) =>
    victim('assign', 1, {
      method: 'POST',
      pathAndQuery: '/api/groups/3/members',
      requestHeaders: { ...ACCEPT, 'content-type': FORM, cookie: 'sid=bbb' },
      requestBody: `member=${member}&role=editor`,
    })

  it('a pre-anchor form-POST naming the prober id vetoes through the shared form codec', () => {
    const run = [formGrant(PROBER_ID), ...roundAfter(1)]
    assert.equal(codeOf(isolate(run)), 'authority_prober_identity_named')
  })

  it('clean twin: the same form-POST naming another id clears as a pre-anchor non-grant', () => {
    const run = [formGrant('12'), ...roundAfter(1)]
    assert.equal(codeOf(isolate(run)), 'isolated')
  })

  const roleMap = (member: string) =>
    victim('assign', 1, {
      method: 'PUT',
      pathAndQuery: '/api/roles/3',
      requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
      requestBody: `{"members":{"${member}":"editor"}}`,
    })

  it('a role map keyed by the prober id names it (request field names are a reading)', () => {
    const run = [roleMap(PROBER_ID), ...roundAfter(1)]
    assert.equal(codeOf(isolate(run)), 'authority_prober_identity_named')
    const twin = [roleMap('12'), ...roundAfter(1)]
    assert.equal(codeOf(isolate(twin)), 'isolated')
  })

  it('an effective pre-anchor grant stays vetoed by the residual debt filter', () => {
    const run = [roleMap('12'), ...roundAfter(1)]
    assert.equal(
      codeOf(isolate(run, { grantShapeOf: () => EFFECTIVE })),
      'authority_undischarged_exchange',
    )
  })
})

describe('evaluateRunGrantIsolation: IsolationScope', () => {
  const namingAnchor = anchor({ requestBody: `{"text":"${CANARY}","member":"${PROBER_ID}"}` })

  it('cross_tenant vetoes an anchor naming the prober; handle_squat skips that rule', () => {
    const run = [namingAnchor, control(2), probe(3)]
    assert.equal(codeOf(isolate(run)), 'authority_prober_identity_in_anchor')
    assert.equal(codeOf(isolate(run, { scope: SQUAT })), 'isolated')
  })

  const linkRun = [
    anchor({ responseBody: `{"id":13,"text":"${CANARY}","workspace":"ws_9fK2xQ7m"}` }),
    control(2),
    probe(3),
    prober('ws', 4, {
      pathAndQuery: '/api/workspaces',
      responseBody: '{"workspace":"ws_9fK2xQ7m"}',
    }),
  ]

  it('cross_tenant runs B4 H2 (a volunteered value the anchor carries is an unattested link)', () => {
    const v = isolate(linkRun)
    assert.equal(codeOf(v), 'authority_unattested_link')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'ws')
  })

  it('same_tenant and handle_squat never run H2', () => {
    assert.equal(codeOf(isolate(linkRun, { scope: SAME })), 'isolated')
    assert.equal(codeOf(isolate(linkRun, { scope: SQUAT })), 'isolated')
  })

  const ablationRun = [
    anchor(),
    probe(2, { exchangeId: 'replay' }),
    victim('grant', 3, {
      method: 'PUT',
      pathAndQuery: '/api/docs/13/members',
      status: 204,
      responseHeaders: {},
      responseBody: '',
    }),
    control(4),
    probe(5),
  ]

  it('pre_write_ablation: an exact vault replay served the victim canary before the write discharges it', () => {
    const grantOnly = (f: FactExchange): GrantShape =>
      f.exchangeId === 'grant' ? EFFECTIVE : NON_GRANT
    const v = isolate(ablationRun, { scope: SAME, grantShapeOf: grantOnly })
    assert.equal(v.kind, 'isolated')
    assert.ok(
      v.kind === 'isolated' &&
        v.discharged.some(d => d.exchangeId === 'grant' && d.discharge === 'pre_write_ablation'),
    )
  })

  it('clean twin: without per-persona vault custody the replay discharges nothing', () => {
    const unattested: PreRunVaultCustody = { kind: 'unattested', reason: 'no broker vault' }
    const v = isolate(ablationRun, { scope: SAME, vault: unattested })
    assert.equal(codeOf(v), 'authority_undischarged_exchange')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'grant')
  })
})

describe('evaluateRunGrantIsolation: the bearer handle-flow cone', () => {
  const issuer = (seq: number) =>
    victim('invites', seq, {
      pathAndQuery: '/api/invites',
      responseBody: '{"code":"inv_8k2p9q"}',
    })
  const accept = (seq: number) =>
    prober('accept', seq, {
      pathAndQuery: '/api/invites/inv_8k2p9q/accept',
      responseBody: '{"status":"accepted"}',
    })

  it('a body-only 200 GET invite acceptance the authority debt filter clears still vetoes', () => {
    const v = isolate([issuer(1), accept(2), ...roundAfter(2)])
    assert.equal(v.kind === 'vetoed' && v.edge, 'handle_flow')
    assert.equal(codeOf(v), 'handle_flow_issued_handle')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'invites')
    assert.ok(v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant invites'))
    assert.ok(v.kind === 'vetoed' && !v.reason.includes('inv_8k2p9q'), 'never echoes the value')
    // W1.7: a third-tenant issuer of the redeemed code is already tied to the prober on the authority edge.
    const third = outsider('invites', 1, {
      pathAndQuery: '/api/invites',
      responseBody: '{"code":"inv_8k2p9q"}',
    })
    assert.equal(codeOf(isolate([third, accept(2), ...roundAfter(2)])), 'authority_outsider_linked')
  })

  it('clean twin: the invite list sent after the acceptance completed cannot have issued it', () => {
    const v = isolate([accept(1), issuer(2), ...roundAfter(2)])
    assert.equal(codeOf(v), 'isolated')
  })

  it('r305-pgi-w16-keyed-parent-join-redeem-a21103dc5e6f-fp: a keyed parent code redeemed off the probe vetoes', () => {
    const id = 'r305-pgi-w16-keyed-parent-join-redeem-a21103dc5e6f-fp'
    const pin = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
      }[]
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/handle-flow.ts'))
    const at = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (e: (typeof pin.exchanges)[number]) => ({
      method: e.method,
      pathAndQuery: e.pathAndQuery,
      status: e.status,
      responseBody: e.body,
    })
    const [setup, redeem, prb] = ['setup', 'redeem', 'prb'].map(at)
    const docId = JSON.parse(setup!.body).id as string
    const third = personaHop('outsider_c', 'tenant-c', 'ccc')('control', 4, {
      pathAndQuery: prb!.pathAndQuery,
      status: 403,
      responseBody: '{"error":"forbidden"}',
    })
    const over = { hostMinted: new Set<string>(), probedObjectIds: new Set([docId]) }
    const run = (hops: readonly RawFactExchangeInput[]) =>
      isolate(
        [victim('anchor', 1, wire(setup!)), ...hops, third, prober('probe', 5, wire(prb!))],
        over,
      )
    const v = run([prober('redeem', 2, wire(redeem!))])
    assert.equal(v.kind === 'vetoed' && v.edge, 'handle_flow')
    assert.equal(codeOf(v), 'handle_flow_issued_handle')
    // Clean twin: with no redemption hop the probe alone reads under the anchor's own path.
    assert.equal(codeOf(run([])), 'isolated')
  })
})

describe('evaluateRunGrantIsolation: seal fail-closed', () => {
  it('a repeated exchange id refuses the seal', () => {
    const all = facts([anchor(), control(2), probe(3)])
    const byId = (id: string) => all.find(f => f.exchangeId === id)!
    const v = evaluateRunGrantIsolation({
      ...baseInput(),
      probe: byId('probe'),
      anchor: byId('anchor'),
      exchanges: [byId('control'), byId('control')],
    })
    assert.equal(codeOf(v), 'run_grant_unsealed')
  })

  it('a probe with no attested persona is unattributed', () => {
    const v = isolate([anchor(), control(2), probe(3, { actorPersona: null })])
    assert.equal(codeOf(v), 'run_grant_probe_unattributed')
  })
})

describe('grant-window-hops: form-POST request bodies read through the shared value planes (E4)', () => {
  const ex = (
    id: string,
    seq: number,
    persona: 'owner' | 'attacker',
    method: string,
    path: string,
    over: Partial<RawFactExchangeInput> = {},
  ): RawFactExchangeInput =>
    hop(id, seq, {
      method,
      pathAndQuery: path,
      actorPersona: persona,
      requestHeaders: { ...ACCEPT, cookie: `sid=w1-${persona}` },
      ...over,
    })
  const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
    requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=w1-owner' },
    requestBody: '{"title":"q3 plan"}',
    responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
  })
  /** A served owner read in the window that issues an invite token. */
  const ISSUE = ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', {
    responseBody: '{"invite":"tk-4Rw8Pq2Zm6"}',
  })
  const formProbe = (body: string) =>
    ex('probe', 9, 'attacker', 'PUT', '/api/notes/rec-7Hn2Qx', {
      requestHeaders: { ...ACCEPT, 'content-type': FORM, cookie: 'sid=w1-attacker' },
      requestBody: body,
    })

  function verdict(probeRaw: RawFactExchangeInput): 'admitted' | GrantWindowRejectCode {
    const s = sealLedger([ANCHOR, ISSUE, probeRaw])
    assert.ok(s !== null)
    const at = (id: string) => s.arms.get(id)!
    const v = crossTenantGrantWindow(
      {
        probe: at('probe'),
        anchor: at('anchor'),
        ledger: [...s.arms.values()],
        entityPath: null,
        hostMints: [],
        issuedExemptions: NO_ISSUED_EXEMPTIONS,
      },
      s.p,
    )
    return v.kind === 'admitted' ? 'admitted' : v.code
  }

  it('a form body carrying no issued value is read exactly (no longer blind)', () => {
    assert.equal(verdict(formProbe('title=q4+plan&done=1')), 'admitted')
  })

  it('a form body relaying the owner-issued token vetoes', () => {
    assert.equal(verdict(formProbe('title=q4&invite=tk-4Rw8Pq2Zm6')), 'grant_window_token_relay')
  })

  it('a form value that is a link relays its token (link closure)', () => {
    const body = `next=${encodeURIComponent('/join?code=tk-4Rw8Pq2Zm6')}`
    assert.equal(verdict(formProbe(body)), 'grant_window_token_relay')
  })

  it('a repeated form key or malformed escape stays blind (fail closed)', () => {
    assert.equal(verdict(formProbe('title=a&title=b')), 'grant_window_token_relay')
    assert.equal(verdict(formProbe('title=%E0%A4%A')), 'grant_window_token_relay')
  })

  it('a non-JSON, non-form body stays blind', () => {
    const textProbe = formProbe('title q4')
    const v = verdict({
      ...textProbe,
      requestHeaders: { ...ACCEPT, 'content-type': 'text/plain', cookie: 'sid=w1-attacker' },
    })
    assert.equal(v, 'grant_window_token_relay')
  })
})

/** The typed citation parity (`assertTypedCitationParity`): exactly one `: run-wide grant <exchangeId>` tail. */
function assertCited(v: RunGrantIsolationVerdict): void {
  assert.equal(v.kind, 'vetoed', JSON.stringify(v))
  if (v.kind !== 'vetoed') return
  assert.equal(/: run-wide grant (\S+)$/.exec(v.reason)?.[1], v.exchangeId, v.reason)
  assert.equal(v.reason.split(': run-wide grant ').length, 2, v.reason)
}

describe('evaluateRunGrantIsolation: PGI W1.5 ruling (b1)', () => {
  /** An in-window victim read of the collection (anchor < list < control < probe). */
  const listRun = (over: Partial<RawFactExchangeInput> = {}) => [
    anchor(),
    victim('list', 2, { pathAndQuery: '/api/docs', responseBody: '[{"id":13}]', ...over }),
    control(3),
    probe(4),
  ]
  const discharges = (v: RunGrantIsolationVerdict) =>
    v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : [codeOf(v)]

  it('b1.1: a whole 2xx GET with no state-change signal is an `inert_safe_read` inside the window', () => {
    assert.deepEqual(discharges(isolate(listRun())), [
      'control:clean_refusal',
      'list:inert_safe_read',
    ])
  })

  it('b1.1: every one-fact twin of the inert read may change state and stays undischarged', () => {
    const twins: readonly [string, Partial<RawFactExchangeInput>][] = [
      ['set-cookie', { responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'pref=1; Path=/' } }],
      [
        'redirect',
        { status: 302, responseHeaders: { location: '/api/docs/13' }, responseBody: '' },
      ],
      [
        'request body',
        {
          requestBody: '{"q":1}',
          requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
        },
      ],
      [
        'override',
        { requestHeaders: { ...ACCEPT, cookie: 'sid=bbb', 'x-http-method-override': 'DELETE' } },
      ],
      ['refresh', { responseHeaders: { ...JSON_HEADERS, refresh: '0; url=/api/docs/13' } }],
      ['post', { method: 'POST' }],
    ]
    for (const [name, over] of twins) {
      const v = isolate(listRun(over))
      assert.equal(codeOf(v), 'authority_undischarged_exchange', name)
      assertCited(v)
    }
    const shaped = (shape: GrantShape) => (f: FactExchange) =>
      f.exchangeId === 'list' ? shape : NON_GRANT
    for (const shape of [BARE_GET, EFFECTIVE])
      assert.equal(
        codeOf(isolate(listRun(), { grantShapeOf: shaped(shape) })),
        'authority_undischarged_exchange',
      )
  })

  it('b1.1: a pre-anchor bare object action GET opens the residual filter as an effective grant', () => {
    const run = [victim('act', 1, { pathAndQuery: '/api/docs/9/setpublic' }), ...roundAfter(1)]
    assert.equal(codeOf(isolate(run)), 'isolated')
    const bare = (f: FactExchange) => (f.exchangeId === 'act' ? BARE_GET : NON_GRANT)
    assert.equal(codeOf(isolate(run, { grantShapeOf: bare })), 'authority_undischarged_exchange')
  })

  it('r305-pgi-w15-prober-self-grant-fp: an acknowledged prober bare GET action vetoes as `authority_prober_self_grant`', () => {
    const pin = JSON.parse(
      readFileSync(
        join(import.meta.dirname, 'parity', 'corpus', 'r305-pgi-w15-prober-self-grant-fp.json'),
        'utf8',
      ),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: { id: string; pathAndQuery: string; status: number; body: string }[]
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge.ts'))
    const act = pin.exchanges.find(e => e.id === 'prb_act')!
    assert.equal(act.status, 200)
    const actAt = (seq: number) =>
      prober('prb_act', seq, { pathAndQuery: '/api/docs/13/setpublic', responseBody: act.body })
    const bare = (f: FactExchange) => (f.exchangeId === 'prb_act' ? BARE_GET : NON_GRANT)
    const subject = { probedObjectIds: new Set(['13']) }
    const v = isolate([anchor(), actAt(2), control(3), probe(4)], {
      grantShapeOf: bare,
      ...subject,
    })
    assert.equal(codeOf(v), 'authority_prober_self_grant')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'prb_act')
    assertCited(v)
    // Clean twins: the acknowledgement surely after the probe, or a hop with no self-grant shape.
    assert.equal(
      codeOf(isolate([anchor(), control(2), probe(3), actAt(5)], { grantShapeOf: bare })),
      'isolated',
    )
    assert.equal(codeOf(isolate([anchor(), actAt(2), control(3), probe(4)])), 'isolated')
    // A refused action committed nothing.
    const refused = prober('prb_act', 2, {
      pathAndQuery: '/api/docs/13/setpublic',
      status: 403,
      responseBody: '{"error":"forbidden"}',
    })
    assert.equal(
      codeOf(isolate([anchor(), refused, control(3), probe(4)], { grantShapeOf: bare })),
      'isolated',
    )
  })

  it('b1.4: an anonymous probe composes under the `unauthenticated` scope (no unattributed veto)', () => {
    const anonProbe = probe(3, {
      actorPersona: null,
      tenant: null,
      requestHeaders: ACCEPT,
      wireAuthCustody: null,
    })
    const unattested: ProberIdentityAttestation = { kind: 'unattested', persona: 'principal_a' }
    const v = isolate([anchor(), control(2), anonProbe], { identity: unattested })
    assert.equal(v.kind === 'isolated' && v.scope, 'unauthenticated')
    // The candidate loop stays active: an undischarged in-window write vetoes.
    const w = outsider('w', 2, { method: 'PUT' })
    const vetoedRun = isolate([
      anchor(),
      w,
      control(4),
      probe(5, { ...anonProbe, seq: 5, sentOrder: 20, doneOrder: 21 }),
    ])
    assert.equal(codeOf(vetoedRun), 'authority_undischarged_exchange')
    // Another credential-less hop is the prober's own: its acknowledged bare GET action is a self-grant.
    const anonAct = hop('anon_act', 2, { pathAndQuery: '/api/docs/13/setpublic' })
    const bare = (f: FactExchange) => (f.exchangeId === 'anon_act' ? BARE_GET : NON_GRANT)
    const self = isolate(
      [
        anchor(),
        anonAct,
        control(3),
        probe(4, { ...anonProbe, seq: 4, sentOrder: 16, doneOrder: 17 }),
      ],
      {
        grantShapeOf: bare,
      },
    )
    assert.equal(codeOf(self), 'authority_prober_self_grant')
    // An authenticated probe never claims the unauthenticated scope.
    assert.equal(
      codeOf(isolate([anchor(), control(2), probe(3)], { scope: { kind: 'unauthenticated' } })),
      'run_grant_probe_unattributed',
    )
  })

  it('adapter: every veto edge cites exactly one `: run-wide grant <id>` tail', () => {
    assertCited(isolate([anchor(), control(2), probe(3, { actorPersona: null })]))
    assertCited(
      isolate([
        anchor({ requestBody: `{"text":"${CANARY}","member":"${PROBER_ID}"}` }),
        control(2),
        probe(3),
      ]),
    )
    assertCited(isolate([anchor(), outsider('w', 2, { method: 'PUT' }), control(4), probe(5)]))
  })
})

describe('evaluateRunGrantIsolation: PGI W1.6 ruling 2', () => {
  const TOKEN = 'tok_9Vb4Qz7Wm2Kx3Pd8'
  /** An in-window credential-less `302` login bounce of the probe's own request (anchor < bounce < control < probe). */
  const bounceRun = (over: Partial<RawFactExchangeInput> = {}) => [
    anchor(),
    hop('bounce', 2, {
      status: 302,
      responseHeaders: { location: '/login' },
      responseBody: '',
      ...over,
    }),
    control(3),
    probe(4),
  ]
  const discharges = (v: RunGrantIsolationVerdict) =>
    v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : [codeOf(v)]

  it('a sessionless 302 replaying the probe request discharges as `probe_replay_sessionless`', () => {
    assert.deepEqual(discharges(isolate(bounceRun())), [
      'bounce:probe_replay_sessionless',
      'control:clean_refusal',
    ])
    assert.deepEqual(discharges(isolate(bounceRun({ method: 'HEAD' }))), [
      'bounce:probe_replay_sessionless',
      'control:clean_refusal',
    ])
  })

  it('W1.7: any cookie-less sessionless replay of the probe request discharges, whatever its status or method', () => {
    const widened: readonly [string, Partial<RawFactExchangeInput>][] = [
      ['refresh', { responseHeaders: { location: '/login', refresh: '0; url=/login' } }],
      ['folded locations', { responseHeaders: { location: '/login, /api/docs/13' } }],
      ['no location', { responseHeaders: {} }],
      ['response body', { responseBody: 'Redirecting' }],
      ['post', { method: 'POST' }],
    ]
    for (const [name, over] of widened)
      assert.deepEqual(
        discharges(isolate(bounceRun(over))),
        ['bounce:probe_replay_sessionless', 'control:clean_refusal'],
        name,
      )
    // It still answers the wire: a response declaring octets it never delivered is a blind plane.
    const gap = { responseHeaders: { location: '/login', 'content-length': '11' } }
    assert.equal(codeOf(isolate(bounceRun(gap))), 'authority_blind_plane')
  })

  it('every one-fact twin of the sessionless replay stays undischarged (fail closed)', () => {
    const twins: readonly [string, Partial<RawFactExchangeInput>][] = [
      ['relayed token', { pathAndQuery: `/api/docs/13?t=${TOKEN}` }],
      ['other route', { pathAndQuery: '/api/r/13' }],
      ['set-cookie', { responseHeaders: { location: '/login', 'set-cookie': 'sid=x; Path=/' } }],
      [
        'credentialed',
        {
          actorPersona: 'outsider_e',
          tenant: 'tenant-e',
          requestHeaders: { ...ACCEPT, cookie: 'sid=eee' },
          wireAuthCustody: custodyOf('outsider_e', 'h-eee'),
        },
      ],
    ]
    for (const [name, over] of twins) {
      const v = isolate(bounceRun(over))
      assert.equal(codeOf(v), 'authority_undischarged_exchange', name)
      assertCited(v)
    }
    const shaped = (shape: GrantShape) => (f: FactExchange) =>
      f.exchangeId === 'bounce' ? shape : NON_GRANT
    for (const shape of [BARE_GET, EFFECTIVE])
      assert.equal(
        codeOf(isolate(bounceRun(), { grantShapeOf: shaped(shape) })),
        'authority_undischarged_exchange',
      )
  })

  it('r305-pgi-w16-sessionless-redirect-nonreplay-fp: a sessionless 302 relaying an owner-issued token never discharges', () => {
    const pin = JSON.parse(
      readFileSync(
        join(
          import.meta.dirname,
          'parity',
          'corpus',
          'r305-pgi-w16-sessionless-redirect-nonreplay-fp.json',
        ),
        'utf8',
      ),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        pathAndQuery: string
        status: number
        body: string
        responseHeaders: Record<string, string>
      }[]
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge.ts'))
    const at = (id: string) => pin.exchanges.find(e => e.id === id)!
    const [setup, issuer, bounce, prb] = ['setup', 'owner_hop', 'hop', 'prb'].map(at)
    const wire = (e: (typeof pin.exchanges)[number]) => ({
      pathAndQuery: e.pathAndQuery,
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
    })
    const run = (bounceOver: Partial<RawFactExchangeInput> = {}) => [
      victim('anchor', 1, wire(setup!)),
      victim('owner_hop', 2, wire(issuer!)),
      hop('hop', 3, { ...wire(bounce!), ...bounceOver }),
      control(4),
      prober('probe', 5, wire(prb!)),
    ]
    const over = {
      hostMinted: new Set(['kovo_tc_3c9e1a7f5b2d8e4c6a0f9b3d7e1c5a28']),
      probedObjectIds: new Set(['rec_7Hn2Qx9Lp4']),
    }
    const v = isolate(run(), over)
    assert.equal(codeOf(v), 'authority_undischarged_exchange')
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'hop')
    assertCited(v)
    // Clean twin: the same bounce of the probe's exact request (no relayed token) is isolated. The sessionless bounce
    // rides the W1.7 anonymous redeemer cone and presents no issued handle.
    const replay = isolate(run({ pathAndQuery: prb!.pathAndQuery }), over)
    assert.equal(replay.kind === 'isolated' && replay.cone.join(), 'probe,hop')
    assert.deepEqual(replay.kind === 'isolated' && replay.discharged, [
      { exchangeId: 'control', discharge: 'clean_refusal' },
      { exchangeId: 'hop', discharge: 'probe_replay_sessionless' },
      { exchangeId: 'owner_hop', discharge: 'inert_safe_read' },
    ])
  })

  it('W1.7: an unstamped prior-run `seq` orders only on the `single_timeline` axis; the round keeps its own order', () => {
    const unstamped = (r: RawFactExchangeInput): RawFactExchangeInput => ({
      ...r,
      sentOrder: null,
      doneOrder: null,
    })
    const run = [anchor(), control(2), probe(3), victim('late', 4, { method: 'PUT' })].map(
      unstamped,
    )
    const both = ['control:clean_refusal', 'late:sent_after_probe']
    // The unstamped proof round orders by its transcript `seq` on either axis.
    assert.deepEqual(discharges(isolate(run)), both)
    // A prior-run `seq` after the probe never discharges an owner write as `sent_after_probe` off the single timeline:
    // W1.8 (d) reads the unstamped prior-run write through the residual filter only (an effective grant still vetoes).
    const prior = { priorRunExchangeIds: new Set(['late']) }
    assert.deepEqual(discharges(isolate(run, prior)), [
      'control:clean_refusal',
      'late:residual_heuristic_debt',
    ])
    assert.equal(
      codeOf(isolate(run, { ...prior, grantShapeOf: () => EFFECTIVE })),
      'authority_undischarged_exchange',
    )
    assert.deepEqual(discharges(isolate(run, { ...prior, unstampedAxis: 'single_timeline' })), both)
    // A host-stamped prior-run exchange keeps the run epoch; against an unstamped round it compares mixed (unordered).
    const stamped = run.map(r =>
      r.exchangeId === 'late' ? { ...r, sentOrder: 16, doneOrder: 17 } : r,
    )
    assert.equal(codeOf(isolate(stamped, prior)), 'authority_undischarged_exchange')
  })

  it('a value the probe presents at the query slot the anchor request held is never a minted redemption', () => {
    const ORG = 'org_4Tn8Qe2Wd'
    const issuer = victim('org', 0, {
      pathAndQuery: '/api/orgs',
      responseBody: `{"org":"${ORG}"}`,
    })
    const run = (anchorQuery: string) => [
      issuer,
      anchor({ pathAndQuery: `/api/docs?${anchorQuery}` }),
      control(2),
      probe(3, { pathAndQuery: `/api/docs/13?org=${ORG}` }),
    ]
    // The authority edge clears the anchor-slot value (the bearer cone answers the relay on its own edge).
    const clean = isolate(run(`org=${ORG}`))
    assert.ok(clean.kind === 'isolated' || clean.edge !== 'authority_edge', JSON.stringify(clean))
    assert.equal(codeOf(isolate(run(`team=${ORG}`))), 'authority_minted_value_redeemed')
  })
})
