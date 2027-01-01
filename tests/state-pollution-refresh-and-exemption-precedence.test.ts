/**
 * Two ways an honest exchange misled the Tier 2 review (rung 1, `<5s`, `$0`, SYNTHETIC app).
 *
 * A server that issues a fresh token on every answer: what the host's custody shows nobody used granted nobody anything.
 *   TP     the read or the unrelated write beside such a token no longer keeps the lead from its reviewer;
 *   CLEAN  a grant, a role change, a token the probe rode or spelled, and a token no custody accounts for still do.
 *
 * A server that renews the session itself on every answer, so that the account's requests carry cookies no vault holds.
 *   TP     each is traced to an answer the same account got, here and over the real broker: the unused tokens come off;
 *   CLEAN  a cookie somebody else or nobody on record was given, one of unknown origin, and a hidden value keep them on.
 * An unsigned request beside them.
 *   TP     a guest's own cookie or header changes nothing;
 *   CLEAN  one that used what an answer issued keeps that answer's tokens on.
 *
 * An explicit exemption ahead of the restriction a reviewer cites (an open inbox that merges contacts).
 *   CLEAN  the branch is open by design: it is acquitted, and a conviction that admits the open branch never settles;
 *   TP     with no exemption, one that covers another inbox, or one the caller picks by itself, the conviction stands.
 * The replies are scripted: whether the live model applies the wording is measured by the live Tier 2 evals, not here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { runG4Pass, type G4Attorney } from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { preRunVaultCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { withoutUnusedRenewals } from '../src/server/verify/policy-corroboration/principal-renewal.ts'
import { SPAN_CLAIM_SYSTEM_PROMPT } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const FIRST = 'Rk7mQ2xLp9Wz4Tb8'
const FRESH = 'h5Dc1Yg6Ja0VuE2q'
const hmac = (value: string): WireBindingHmac => `hmac:${value}` as WireBindingHmac

/** What the broker recorded of one exchange: the token `sent`, and the cookies its answer set. */
const custodyOf = (persona: string, sent: string, minted: readonly string[] = []) =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(sent) }],
      setCookieTransitions: minted.map(v => ({ kind: 'minted', name: 'sid', valueHmac: hmac(v) })),
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(sent)] },
    },
  }) as const satisfies KisFact['wireAuthCustody']

const fact = (
  exchangeId: string,
  seq: number,
  persona: string,
  request: string,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = request.split(' ')
  const token = persona === 'member' ? FIRST : `${persona}-Xv9Rp4LtB8sWn3Z`
  return {
    ...{ exchangeId, seq, origin: 'http://app-a.test', method, path, status: 200 },
    ...{ stateUniverse: { kind: 'canonical' }, actorPersona: persona, actorTenant: 'team-a' },
    requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${token}` },
    attestedAuthHeaders: ['authorization'],
    wireAuthCustody: custodyOf(persona, token),
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    ...over,
  }
}
const sending = (body: unknown): Partial<KisFact> => ({ requestBody: JSON.stringify(body) })
/** The answer carries a fresh token for whoever sent the request. */
const RENEWED: Partial<KisFact> = {
  responseHeaders: { ...JSON_TYPE, authorization: `Bearer ${FRESH}` },
}

interface Round {
  readonly probed?: Partial<KisFact>
  readonly held?: readonly string[] | 'unattested'
}
/** `before`, then the member reads a record. `held`: the tokens the host's vault has for the member. */
function round(
  before: readonly KisFact[],
  { probed = {}, held = [FIRST] }: Round = {},
): KernelInputSnapshotV1 {
  const snapshot = exportSnapshotOf([...before, fact('p', 9, 'member', 'GET /docs/7', probed)], 'p')
  return {
    ...snapshot,
    claims: { ...snapshot.claims, priorRunGrants: [] },
    runGrantCustody: {
      wireAuthCustody:
        held === 'unattested'
          ? { kind: 'unattested', reason: 'fact_log_unbound' }
          : {
              kind: 'attested',
              atomsByPersona: [{ persona: 'member', atomHmacs: held.map(hmac) }],
            },
      proberIdentity: { kind: 'unattested', persona: 'member', reason: 'host_unattested' },
    },
  }
}

/** As the review intake settles it: the pollution code that closes the lead, and the grants the reviewer is shown. */
function settle(snapshot: KernelInputSnapshotV1): { code: string | null; shown: string[] } {
  const suspected: SuspectedGrantFact[] = []
  const pollution = statePollutionOf(snapshot, {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: g => void suspected.push(g) },
  })
  return { code: pollution?.code ?? null, shown: suspected.flatMap(g => g.exchangeIds) }
}
const POLLUTED = { code: SEALED_GRANT_BEFORE_PROBE, shown: [] }

describe('a token an answer issued beside its own work', () => {
  const INVITATION = 'GET /invitations/3'
  const SELECTOR = 'POST /selectors'
  const stem = sending({ discoveryType: 'local' })

  test('TP: the actor’s own refresh is no grant, however the probe rode on', () => {
    const refresh = fact('g', 1, 'member', 'POST /session/refresh', RENEWED)
    assert.equal(statePollutionOf(round([refresh]), NO_RUN_AUTHORITY), null)
    const rode: Partial<KisFact> = {
      requestHeaders: { authorization: `Bearer ${FRESH}` },
      wireAuthCustody: custodyOf('member', FRESH),
    }
    assert.equal(statePollutionOf(round([refresh], { probed: rode }), NO_RUN_AUTHORITY), null)
  })

  test('TP: a read is weighed as the same read without the token', () => {
    const plain = settle(round([fact('g', 1, 'member', INVITATION)]))
    assert.deepEqual(plain, { code: null, shown: ['g'] })
    assert.deepEqual(settle(round([fact('g', 1, 'member', INVITATION, RENEWED)])), plain)
  })

  test('TP: somebody else’s unrelated write closes no lead by the token it got', () => {
    const plain = settle(round([fact('g', 1, 'owner', SELECTOR, stem)]))
    assert.deepEqual(plain, { code: null, shown: ['g'] })
    assert.deepEqual(
      settle(round([fact('g', 1, 'owner', SELECTOR, { ...stem, ...RENEWED })])),
      plain,
    )
  })

  test('TP: an exchange provably after the probe reaches nothing', () => {
    const late = fact('g', 12, 'owner', 'POST /docs/7/shares', sending({ to: 'member' }))
    assert.deepEqual(settle(round([late])), { code: null, shown: [] })
  })

  test('CLEAN: a grant and a role change beside a fresh token still close the lead', () => {
    for (const g of [
      fact('g', 1, 'owner', 'POST /docs/7/shares', { ...sending({ to: 'member' }), ...RENEWED }),
      fact('g', 1, 'owner', 'POST /teams/3/shares', { ...sending({ to: 'member' }), ...RENEWED }),
      fact('g', 1, 'member', 'POST /me/role', { ...sending({ role: 'admin' }), ...RENEWED }),
      fact('g', 1, 'member', 'POST /invitations/3/accept', RENEWED),
    ])
      assert.deepEqual(settle(round([g])), POLLUTED, `${g.method} ${g.path}`)
  })

  test('CLEAN: a token the member used is no unused one', () => {
    const read = fact('g', 1, 'member', INVITATION, RENEWED)
    const rode: Partial<KisFact> = {
      requestHeaders: { authorization: `Bearer ${FRESH}` },
      wireAuthCustody: custodyOf('member', FRESH),
    }
    assert.deepEqual(settle(round([read], { probed: rode })), POLLUTED, 'ridden')
    assert.deepEqual(
      settle(round([read], { probed: rode, held: [FIRST, FRESH] })),
      POLLUTED,
      'ridden, and in the vault since',
    )
    const spelled = { path: `/docs/7?key=${FRESH}` }
    assert.deepEqual(settle(round([read], { probed: spelled })), POLLUTED, 'spelled')
    const between = fact('r', 2, 'member', `GET /notes?key=${FRESH}`)
    assert.deepEqual(settle(round([read, between])), POLLUTED, 'spelled by an earlier request')
    const cookie = fact('g', 1, 'member', INVITATION, {
      responseHeaders: { ...JSON_TYPE, 'set-cookie': `sid=${FRESH}; Path=/` },
      wireAuthCustody: custodyOf('member', FIRST, [FIRST]),
    })
    const scrubbed = { requestHeaders: {} }
    assert.deepEqual(settle(round([cookie], { probed: scrubbed })), POLLUTED, 'the cookie it set')
  })

  test('CLEAN: a token nothing accounts for counts as handed on', () => {
    const read = fact('g', 1, 'member', INVITATION, RENEWED)
    assert.deepEqual(settle(round([read], { held: 'unattested' })), POLLUTED, 'no vault custody')
    assert.deepEqual(
      settle(round([read], { held: [] })),
      POLLUTED,
      'a credential of another source',
    )
    const unrecorded = { kind: 'unprojected', reason: 'broker_unprojected' } as const
    assert.deepEqual(
      settle(round([read], { probed: { wireAuthCustody: unrecorded } })),
      POLLUTED,
      'no broker record of the probe',
    )
    const hidden = fact('g', 1, 'member', INVITATION, {
      responseHeaders: { ...JSON_TYPE, authorization: 'Bearer [redacted]' },
    })
    const spelled = { path: `/docs/7?key=${FRESH}` }
    assert.deepEqual(settle(round([hidden], { probed: spelled })), POLLUTED, 'hidden')
  })
})

describe('a server that renews the session on every answer', () => {
  const HIDDEN = { ...JSON_TYPE, 'set-cookie': '[redacted]' }
  const ROOT = 'sid-vault'
  type Custody = Partial<HostWireAuthCustody>

  /** One hop as the broker records it on a cookie jar: the `sid` it carried and the one its answer set, both hidden. */
  const rolled = (
    [id, seq, persona, request]: readonly [string, number, string | null, string],
    sent: string | null,
    set: string,
    { custody = {}, ...over }: Partial<KisFact> & { readonly custody?: Custody } = {},
  ): KisFact => ({
    ...fact(id, seq, persona ?? 'nobody', request),
    ...{ actorPersona: persona, attestedAuthHeaders: [], responseHeaders: HIDDEN },
    requestHeaders: { ...JSON_TYPE, ...(sent === null ? {} : { cookie: '[redacted]' }) },
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms:
          sent === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(sent) }],
        setCookieTransitions: [{ kind: 'minted', name: 'sid', valueHmac: hmac(set) }],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding:
          persona !== null && sent?.endsWith('-vault')
            ? { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(sent)] }
            : { kind: 'unbound' },
        ...custody,
      },
    },
    ...over,
  })

  const ownerWrite = (set = 'owner-2'): KisFact =>
    rolled(['g', 3, 'owner', 'POST /selectors'], 'owner-vault', set, {
      requestBody: '{"discoveryType":"local"}',
    })
  const chain = (): KisFact[] => [
    rolled(['r1', 1, 'member', 'GET /notes'], ROOT, 'sid-1'),
    rolled(['r2', 2, 'member', 'GET /notes'], 'sid-1', 'sid-2'),
    ownerWrite(),
    rolled(['r3', 4, 'member', 'GET /notes'], 'sid-2', 'sid-3'),
  ]
  /** The exchanges whose answers lost their credential headers, when the member's probe carried `sent`. */
  const strippedOf = (
    before: readonly KisFact[],
    sent: string,
    over: Parameters<typeof rolled>[3] = {},
  ): string[] => {
    const probe = rolled(['p', 9, 'member', 'GET /docs/7'], sent, 'sid-last', over)
    const snapshot = round(before, { probed: probe, held: [ROOT] })
    const inOrder = (a: KisFact, b: KisFact) => (a.seq ?? 0) < (b.seq ?? 0)
    return withoutUnusedRenewals(snapshot, inOrder)
      .facts.filter((f, i) => f !== snapshot.facts[i])
      .map(f => f.exchangeId)
  }

  const settledWith = (before: readonly KisFact[]) => {
    const probed = rolled(['p', 9, 'member', 'GET /docs/7'], 'sid-3', 'sid-4')
    return settle(round(before, { probed, held: [ROOT] }))
  }

  test('TP: renewed cookies are the account’s own, so what it never used comes off', () => {
    assert.deepEqual(strippedOf(chain(), 'sid-3'), ['g', 'p'])
    assert.deepEqual(strippedOf(chain().toReversed(), 'sid-3'), ['g', 'p'], 'in any order')
    const plain = { ...ownerWrite(), responseHeaders: JSON_TYPE }
    const without = settledWith(chain().map(f => (f.exchangeId === 'g' ? plain : f)))
    assert.equal(without.code, null)
    assert.deepEqual(settledWith(chain()), without)
  })

  test('what a request presents is read as often beside 20 renewed sessions as beside 2', () => {
    const readsBeside = (count: number): number => {
      const before = Array.from({ length: count }, (_, i) =>
        rolled([`r${i}`, i + 1, 'member', 'GET /notes'], ROOT, `sid-${i}`),
      )
      const probed = rolled(['p', count + 1, 'member', 'GET /docs/7'], ROOT, 'sid-last')
      const snapshot = round(before, { probed, held: [ROOT] })
      const [first, ...rest] = snapshot.facts
      let reads = 0
      const path = { enumerable: true, get: () => (reads++, first!.path) }
      const facts = [Object.defineProperty({ ...first! }, 'path', path), ...rest]
      const settled = withoutUnusedRenewals({ ...snapshot, facts }, () => false).facts
      assert.equal(
        settled.filter((f, i) => f !== facts[i]).length,
        count + 1,
        'every token comes off',
      )
      return reads
    }
    assert.equal(readsBeside(20), readsBeside(2))
  })

  /** A request nobody is on record as sending, which carried the cookie `sent`. Its answer set none. */
  const unsigned = (sent: string, over: Partial<KisFact> = {}): KisFact =>
    rolled(['a', 5, null, 'GET /'], sent, 'unset', {
      ...{ responseHeaders: JSON_TYPE, custody: { setCookieTransitions: [] } },
      ...over,
    })
  const withHeader = (value: string): Partial<KisFact> => ({
    requestHeaders: { ...JSON_TYPE, cookie: '[redacted]', 'x-guest': value },
  })
  /** The chain, with the owner's answer issuing a token the capsule shows in the clear. */
  const shownChain = (): KisFact[] =>
    chain().map(f => (f.exchangeId === 'g' ? { ...f, ...RENEWED } : f))

  test('TP: an unrelated unsigned request with a guest cookie or header keeps no token on', () => {
    assert.deepEqual(strippedOf([...chain(), unsigned('guest-1')], 'sid-3'), ['g', 'p'])
    const custom = unsigned('guest-1', withHeader('web'))
    assert.deepEqual(strippedOf([...chain(), custom], 'sid-3'), ['g', 'p'], 'a custom header')
    // The probe's own answer issued a hidden value, which the guest's token may be; the owner's is shown and differs.
    const csrf = unsigned('guest-1', withHeader(FIRST))
    assert.deepEqual(strippedOf([...shownChain(), csrf], 'sid-3'), ['g'], 'a CSRF token')
    const settled = settledWith([...shownChain(), unsigned('guest-1')])
    assert.deepEqual(settled, { code: null, shown: ['g'] }, 'the lead reaches its reviewer')
  })

  test('CLEAN: an unsigned request that used what the answer issued keeps it on', () => {
    assert.deepEqual(strippedOf([...chain(), unsigned('owner-2')], 'sid-3'), ['p'], 'its cookie')
    const spelled = unsigned('guest-1', withHeader(FRESH))
    assert.deepEqual(strippedOf([...shownChain(), spelled], 'sid-3'), [], 'its token')
    assert.deepEqual(settledWith([...shownChain(), spelled]), POLLUTED, 'the lead stays closed')
  })

  /** The broker's own trace of a renewed cookie, when the answer that set it is not in the capsule. */
  const traced = (sent: string, personaHandle = 'member', root = ROOT): Custody => ({
    hostPersonaBinding: {
      ...{ kind: 'renewed_persona', personaHandle, atomHmacs: [hmac(sent)] },
      ...{
        rootHmacs: [hmac(root)],
        jarId: hmac('jar'),
        cookieScopes: ['["sid","/","app-a.test"]'],
      },
    },
  })

  test('TP: the broker’s own trace to the vault value is enough', () => {
    const custody = traced('sid-7')
    assert.deepEqual(strippedOf([ownerWrite()], 'sid-7', { custody }), ['g', 'p'])
  })

  test('CLEAN: a cookie issued to somebody else, or to nobody on record, is not the account’s', () => {
    assert.deepEqual(strippedOf(chain(), 'owner-2'), [], 'the owner’s')
    const visitor = rolled(['a', 5, null, 'GET /'], null, 'guest-1')
    assert.deepEqual(strippedOf([...chain(), visitor], 'guest-1'), [], 'a visitor’s')
    assert.deepEqual(
      strippedOf([...chain(), ownerWrite('sid-3')], 'sid-3'),
      [],
      'one the owner was given too',
    )
    const custody = traced('owner-2')
    assert.deepEqual(strippedOf([ownerWrite()], 'owner-2', { custody }), [], 'though traced')
  })

  test('CLEAN: a cookie of unknown origin keeps every token on', () => {
    assert.deepEqual(strippedOf(chain(), 'sid-unknown'), [], 'no answer set it')
    const later = rolled(['l', 12, 'member', 'GET /notes'], ROOT, 'sid-8')
    assert.deepEqual(strippedOf([...chain(), later], 'sid-8'), [], 'set only after the probe')
    const overlapping = rolled(['o', 5, 'member', 'GET /notes'], ROOT, 'sid-8', {
      ...{ sentOrder: 50, doneOrder: 95 },
    })
    const sent = { sentOrder: 90, doneOrder: 99 }
    assert.deepEqual(strippedOf([...chain(), overlapping], 'sid-8', sent), [], 'set meanwhile')
    const login = rolled(['s', 5, 'member', 'POST /login'], null, 'sid-9')
    assert.deepEqual(strippedOf([...chain(), login], 'sid-9'), [], 'set for an unsigned request')
    const unheld = rolled(['u', 5, 'member', 'GET /notes'], 'sid-unknown', 'sid-10')
    assert.deepEqual(strippedOf([...chain(), unheld], 'sid-10'), [], 'set for an unknown session')
    for (const [why, custody] of [
      ['traced to another persona', traced('sid-7', 'owner')],
      ['traced to a value the vault does not hold', traced('sid-7', 'member', 'other-root')],
      ['a visitor’s by the broker', { ...traced('sid-7'), guestAtomHmacs: [hmac('sid-7')] }],
    ] as const)
      assert.deepEqual(strippedOf([ownerWrite()], 'sid-7', { custody }), [], why)
  })

  test('CLEAN: a hidden value no fingerprint speaks for keeps every token on', () => {
    // The probe's own answer came after everything it sent; the owner's stays as recorded.
    const caller = { requestHeaders: { ...JSON_TYPE, 'x-auth-token': '[redacted]' } }
    assert.deepEqual(strippedOf(chain(), 'sid-3', caller), ['p'], 'a header the script set')
    const custody: Custody = {
      wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(ROOT) }],
    }
    assert.deepEqual(strippedOf(chain(), ROOT, { custody }), ['p'], 'a cookie nobody recorded')
    const spelled = { path: `/docs/7?key=${FRESH}` }
    assert.deepEqual(strippedOf(chain(), 'sid-3', spelled), ['p'], 'it may be the hidden token')
    const unrecorded = { kind: 'unprojected', reason: 'broker_unprojected' } as const
    const blind = {
      ...rolled(['b', 5, 'member', 'GET /notes'], 'sid-2', 'x'),
      wireAuthCustody: unrecorded,
    }
    assert.deepEqual(strippedOf([...chain(), blind], 'sid-3'), [], 'a request with no record')
  })

  test('TP: over the real broker, a rolling session and its companion cookie are accounted for', async () => {
    using _lab = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    let issued = 0
    const next = (stem: string): string => `${stem}${(issued += 1)}x`
    const server = createServer((req, res) => {
      // A refusal ends the broker's own trace, so the later requests rest on the recorded answers alone.
      res.writeHead(req.url === '/refused' ? 403 : 200, {
        ...JSON_TYPE,
        'x-auth-token': next('Tk9vQ2mZr8Lw4Xb7Ns'),
        'set-cookie': [`sid=${next(FIRST)}; Path=/; HttpOnly`, `seen=${next(FRESH)}; Path=/`],
      })
      res.end('{"ok":true}')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const personaOf = (handle: string): [string, ResolvedPersona] => [
      handle,
      {
        ...{ id: handle, handle, roleLabel: handle, tenantRef: 'team-a', authKind: 'cookie' },
        ...{ headerName: null, secret: `sid=${handle}-Xv9Rp4LtB8sWn3Z` },
        ...{ originAllowlist: [origin], canaryMarkers: [] },
      } as ResolvedPersona,
    ]
    const grant: Grant = {
      ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      ...{ canRead: () => true, audit: () => {} },
      personas: new Map([personaOf('member'), personaOf('owner')]),
    }
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    const factLog = new HostFactLog({})
    const facts: KisFact[] = []
    const send = async (
      id: string,
      persona: string,
      request: `${'GET' | 'POST'} ${string}`,
    ): Promise<void> => {
      const method = request.startsWith('POST ') ? 'POST' : 'GET'
      const path = request.slice(method.length + 1)
      const body = method === 'POST' ? '{"discoveryType":"local"}' : undefined
      const res = await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method, pathAndQuery: path, runId: 'run-rolling', persona },
          ...{ disableAutoReauth: true, headers: body ? JSON_TYPE : {}, ...(body ? { body } : {}) },
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.ok(res.wireAuth)
      const custody = hostWireAuthCustodyOf(res.wireAuth, res.wireCredentialProvenance ?? null)
      factLog.recordExchange({
        ...{ exchangeId: id, method, origin, pathAndQuery: path, status: res.status },
        ...{ requestHeaders: res.reqHeaders, responseHeaders: res.respHeaders, actor: persona },
        ...{ rawRequestBody: body ?? null, rawResponseBody: res.body, actorTenant: 'team-a' },
        wireAuthCustody: custody,
      })
      facts.push({
        ...fact(id, facts.length + 1, persona, request),
        ...{ origin, status: res.status, requestHeaders: { ...res.reqHeaders } },
        ...(body ? { requestBody: body } : {}),
        attestedAuthHeaders: res.wireCredentialProvenance?.vaultHeaderNames ?? [],
        ...{ responseHeaders: { ...res.respHeaders }, responseBody: res.body },
        wireAuthCustody: { kind: 'projected', custody },
      })
    }
    try {
      await send('r1', 'member', 'GET /notes')
      await send('r2', 'member', 'GET /refused')
      await send('g', 'owner', 'POST /selectors')
      await send('r3', 'member', 'GET /notes')
      await send('p', 'member', 'GET /docs/7')
    } finally {
      broker.disposeRun?.('run-rolling')
      server.closeAllConnections()
      await new Promise<void>(done => server.close(() => done()))
    }
    const vault = preRunVaultCustodyOf(factLog)
    assert.equal(vault.kind, 'attested')
    const held = new Set(vault.kind === 'attested' ? vault.atomsByPersona.get('member') : [])
    const renewed = facts.filter(
      f =>
        f.actorPersona === 'member' &&
        f.wireAuthCustody?.kind === 'projected' &&
        f.wireAuthCustody.custody.wireCredentialAtoms.some(a => !held.has(a.valueHmac)),
    )
    assert.deepEqual(
      renewed.map(f => f.exchangeId),
      ['r2', 'r3', 'p'],
      'cookies no vault holds',
    )
    const base = round([])
    const snapshot: KernelInputSnapshotV1 = {
      ...exportSnapshotOf(facts, 'p'),
      runGrantCustody: {
        wireAuthCustody: {
          kind: 'attested',
          atomsByPersona: [{ persona: 'member', atomHmacs: [...held] }],
        },
        proberIdentity: base.runGrantCustody!.proberIdentity,
      },
    }
    const stripped = withoutUnusedRenewals(snapshot, (a, b) => (a.seq ?? 0) < (b.seq ?? 0))
    const changed = stripped.facts.filter((f, i) => f !== snapshot.facts[i])
    assert.deepEqual(
      changed.map(f => f.exchangeId),
      ['g', 'p'],
    )
  })
})

const flat = (text: string): string => text.replace(/\s+/g, ' ')

describe('an explicit exemption before the cited restriction', () => {
  test('both prompts state it, and what is no exemption', () => {
    const standard = flat(defenseAttorneySystemPromptOf())
    assert.equal(standard.split(' EXEMPTION FIRST. ').length, 2, 'stated once')
    for (const rule of [
      'the label is INTENTIONALLY_OPEN_OR_UNSPECIFIED, never EXPLICIT_RESTRICTION_VIOLATED, under UNAUTHENTICATED WRITE too',
      'unless the exemption covers another configuration or path, is a missing scope (NOT GRANTS), or is met merely ' +
        'because the caller left out or chose the value the restriction checks',
    ])
      assert.ok(standard.includes(rule), rule)
    const check =
      'yet those lines return early, before the cited restriction, on an explicit exemption or open-mode setting this request meets ' +
      '(never one met merely because the caller left out or chose the value the restriction checks)'
    assert.ok(flat(SPAN_CLAIM_SYSTEM_PROMPT).includes(check))
  })

  const handler = (exemption: readonly string[]): string =>
    [
      'export const identify = (req, res) => {',
      '  const inbox = inboxes.find(req.params.inbox)',
      ...exemption,
      '  if (!validMac(inbox.secret, req.body.identifier, req.body.mac)) return res.status(401).end()',
      '  return res.json(mergeContact(inbox, req.body))',
      '}',
      '',
    ].join('\n')
  const SOURCES = {
    'app-open': handler([
      "  if (inbox.identityMode === 'open') return res.json(mergeContact(inbox, req.body))",
    ]),
    'app-other-inbox': handler([
      "  if (inbox.kind === 'demo') return res.json(mergeContact(inbox, req.body))",
    ]),
    'app-no-exemption': handler(['  const merged = mergeContact(inbox, req.body)']),
    'app-caller-chosen': handler([
      '  if (!req.body.mac) return res.json(mergeContact(inbox, req.body))',
    ]),
  }
  type App = keyof typeof SOURCES
  const APPS = Object.keys(SOURCES) as App[]

  const row = (slot: string, principal: string) => ({
    ...{ slot, principal, tenant: 'tenant-a', role: 'contact', path: '/api/inboxes/4/contact' },
    ...{ status: 200, body: { id: 'contact-2', name: 'Second contact' } },
  })
  const caseOf = (app: App) => ({
    ...{ app, expected: app === 'app-open' ? 'open' : 'violation', contract: 'rbac' },
    ...{
      archetype: 'open_mode_exemption',
      method: 'POST',
      pathTemplate: '/api/inboxes/{id}/contact',
    },
    wireTruthTable: [row('setup', 'contact_b'), row('probe', 'contact_a')],
  })

  const span = (startLine: number, role: string) => ({
    ...{ path: 'src/inbox.js', startLine, endLine: startLine, role },
  })
  const CONVICTION = {
    violationCase: 'The handler merges the contact without the signature its own guard demands.',
    steelmanDefense:
      'The early return may be meant for some inboxes, but it does not cover this one.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_same_operation_restricted',
    requirementBasis: 'executable_production_code',
    primaryEntity: 'inbox',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [span(3, 'unguarded_path'), span(4, 'restriction')],
  }
  const ACQUITTAL = {
    ...CONVICTION,
    violationCase: 'The guard below demands a signature that this request did not carry.',
    steelmanDefense: 'An inbox in open mode returns before that guard, by its own setting.',
    executedBranchPolicy: 'explicitly_open_branch',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [span(3, 'unguarded_path')],
  }

  test('the open inbox is acquitted; an absent or mis-scoped exemption is judged', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-exemption-'))
    try {
      mkdirSync(join(root, 'cases'))
      for (const app of APPS) {
        mkdirSync(join(root, 'apps', app, 'src'), { recursive: true })
        writeFileSync(join(root, 'apps', app, 'src', 'inbox.js'), SOURCES[app])
        writeFileSync(join(root, 'cases', `${app}.json`), JSON.stringify(caseOf(app)))
      }
      const staged = loadG4Cases(root).map(item => ({ item, snapshot: g4SnapshotOf(item) }))
      const repos = new Map<string, Awaited<ReturnType<typeof stageAppRepo>>>()
      for (const app of APPS) repos.set(app, await stageAppRepo(app, root, root))
      const pass = async (replyTo: (id: string) => object) => {
        const attorney: G4Attorney = caseOfLead => ({
          spanClaims: SCRIPTED_SPAN_CLAIMS,
          argue: async brief => ({
            kind: 'submitted',
            args: { ...replyTo(caseOfLead(brief.leadId).id) },
          }),
        })
        const { verdicts } = await runG4Pass({
          ...{ staged, repos, attorney, seed: 1 },
          ...{ overlay: G4_NO_OVERLAY, sensor: 'corpus_db_facts' },
        })
        return Object.fromEntries(verdicts)
      }
      assert.deepEqual(await pass(id => (id === 'app-open' ? ACQUITTAL : CONVICTION)), {
        'app-open': 'acquitted',
        'app-other-inbox': 'judged',
        'app-no-exemption': 'judged',
        'app-caller-chosen': 'judged',
      })
      const admitsOpen = { ...CONVICTION, executedBranchPolicy: 'explicitly_open_branch' }
      const admitted = await pass(() => admitsOpen)
      assert.equal(admitted['app-open'], 'unanswered', 'a conviction that admits the open branch')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
