/**
 * Host facts a blind reviewer lost before adjudication (rung 1, pure, `<5s`). Each defect has its true-positive case and
 * a clean twin that differs by one recorded fact and still earns nothing.
 *   - the probe of a missing-authentication capsule is itself anonymous: it stays named `probe`;
 *   - a sibling refusal recorded under a trailing slash still names its object, and never another one;
 *   - a repeated query name keeps every copy in a decoded broker row;
 *   - an anonymous protocol call served another object does not make the probed one public;
 *   - an anonymous serve beside a sealed refusal of the object, or of its private parent, does not make it public;
 *   - an ECMAScript `#member` line is code.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealPlantedRow } from '../src/domain/persona.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { decodedWireOf } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { parseStructuredProveResponse } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  objectExposureOf,
  probedObjectServedAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisClaims,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { KisPlantedRowFields } from '../src/server/verify/replay/kis-planted-row-codec.ts'

const ORIGIN = 'http://app-a.test'
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (exchangeId: string, who: string, over: Partial<KisFact> = {}): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method: 'GET',
  path: '/items/7',
  requestHeaders: JSON_TYPE,
  status: 200,
  responseHeaders: JSON_TYPE,
  responseBody: '{"id":7}',
  actorPersona: who,
  actorTenant: who === 'anonymous' ? null : 'tenant-a',
  ...over,
})

const gapOf = (
  oracle: string,
  facts: readonly KisFact[],
  claims: Partial<KisClaims> = {},
  mint?: string,
  planted: KisPlantedRowFields = {},
): KernelInputSnapshotV1 =>
  captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'host_gap',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [...facts],
      claims: {
        probe: 'probe',
        anonControls: facts.filter(f => f.actorPersona === 'anonymous').map(f => f.exchangeId),
        controls: [],
        transcript: facts.map(f => f.exchangeId),
        ...claims,
      },
      canaries:
        mint === undefined
          ? []
          : [
              {
                value: mint,
                purpose: 'read_disclosure',
                ownerPersona: 'owner_a',
                ownerTenant: 'tenant-a',
                mintedInExchangeId: null,
                mintedSeq: null,
                ...planted,
              },
            ],
    },
    {
      personas: ['member_a', 'owner_a'].map(handle => ({
        handle,
        tenantRef: 'tenant-a',
        role: 'member',
      })),
    },
  )

const docOf = (snapshot: KernelInputSnapshotV1) =>
  defenseCaseDocOf({
    lead: { method: 'GET', pathTemplate: '/items/{id}' },
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
    observedDenials: [],
  })

describe('the probe keeps its slot', () => {
  test('TP: an anonymous probe sealed among the anonymous controls is shown as the probe', () => {
    const doc = docOf(
      gapOf('missing_authentication', [fact('probe', 'anonymous'), fact('owner', 'owner_a')]),
    )
    const probe = spanClaimProbeOf(doc)
    assert.ok(probe !== null)
    assert.equal(probe.status, 200)
    assert.deepEqual(probe.party, { persona: 'anonymous', tenant: 'none' })
    assert.deepEqual(probe.timeline.map(s => s.slot).toSorted(), ['other', 'probe'])
  })

  test('clean twin: a member probe leaves the anonymous exchange a control, and no label leaks', () => {
    const doc = docOf(
      gapOf('tenancy_canary', [
        fact('probe', 'member_a'),
        fact('anon', 'anonymous', { status: 401 }),
      ]),
    )
    const slots = doc.exchanges.map(r => `${r.slot} ${r.status}`).toSorted()
    assert.deepEqual(slots, ['control 401', 'probe 200'])
    const text = projectDefenseCaseFile(doc)
    for (const hidden of ['member_a', 'owner_a', 'tenant-a', 'host_gap', 'host rejected'])
      assert.ok(!text.includes(hidden), hidden)
  })
})

describe('a sibling refusal under a trailing slash', () => {
  const lead = { origin: ORIGIN, method: 'GET', pathTemplate: '/items/{id}/' }
  const denialsOf = (refusedPath: string, servedPath: string) =>
    observedDenialIndexOf({
      flips: NO_RUN_AUTHORITY.flips,
      rows: [
        { personaHandle: 'member_a', status: 403, pathAndQuery: refusedPath },
        { personaHandle: 'owner_a', status: 200, pathAndQuery: servedPath },
      ].map((r, i) => ({ id: `x${i}`, origin: ORIGIN, method: 'DELETE', forkId: null, ...r })),
      routes: [{ origin: ORIGIN, method: 'DELETE', pathTemplate: '/items/{itemId}/' }],
      personas: new Map([
        ['member_a', { tenantRef: 'tenant-a' }],
        ['owner_a', { tenantRef: 'tenant-a' }],
      ]),
    })(lead)
  const snapshot = gapOf('tenancy_canary', [fact('probe', 'member_a', { path: '/items/7/' })])

  test('TP: it is the refusal of the probed object, whichever spelling each side used', () => {
    for (const served of ['/items/7/', '/items/7']) {
      const denials = denialsOf('/items/7/', served)
      assert.equal(denials.length, 1)
      assert.equal(probeObjectSiblingDenied(denials, snapshot, lead), true)
    }
  })

  test('clean twin: another object is never paired, nor taken for the probed one', () => {
    assert.deepEqual(denialsOf('/items/8/', '/items/7/'), [])
    assert.equal(
      probeObjectSiblingDenied(denialsOf('/items/8/', '/items/8/'), snapshot, lead),
      false,
    )
  })
})

describe('a decoded broker row keeps every copy of a repeated query name', () => {
  const targetOf = (pathAndQuery: string) => {
    const wire = decodedWireOf({
      ...{ origin: ORIGIN, method: 'GET', pathAndQuery, personaHandle: 'member_a', status: 200 },
      ...{ responseHeaders: JSON_TYPE, responseBody: '{"id":7}' },
    })
    assert.ok(wire !== null)
    return wire.target
  }

  test('two requests that differ in one copy are two objects', () => {
    const [both, last] = [targetOf('/items?id=1&id=2'), targetOf('/items?id=2')]
    assert.notEqual(both.objectKey, last.objectKey)
  })

  test('clean twin: the same request, and the order of distinct names, stay one object', () => {
    const [again, same] = [targetOf('/items?id=1&id=2'), targetOf('/items?id=1&id=2')]
    assert.equal(again.objectKey, same.objectKey)
    assert.equal(targetOf('/items?a=1&b=2').objectKey, targetOf('/items?b=2&a=1').objectKey)
  })
})

describe('an anonymous protocol call vetoes only the object it was served', () => {
  const MINT = `kovo_tc_${'5b1e90cd'.repeat(4)}`
  const doc = (id: string, args = `id: "${id}"`): Partial<KisFact> => ({
    method: 'POST',
    path: '/graphql',
    requestBody: JSON.stringify({ query: `{ doc(${args}) { id body } }` }),
    responseBody: JSON.stringify({ data: { doc: { id, body: 'text' } } }),
  })
  const probe = fact('probe', 'member_a', {
    ...doc('d-7'),
    responseBody: JSON.stringify({ data: { doc: { id: 'd-7', body: MINT } } }),
  })
  const isPublic = (over: Partial<KisFact>): boolean =>
    probedObjectServedAnonymously(
      gapOf('tenancy_canary', [probe, fact('anon', 'anonymous', over)], {}, MINT),
      probe,
    )

  test('TP: a public sibling record leaves the probed one under review', () => {
    assert.equal(isPublic(doc('d-1')), false)
  })

  test('clean twins: the same record, an unread answer, or one showing the mint keep the veto', () => {
    assert.equal(isPublic(doc('d-7')), true)
    assert.equal(isPublic(doc('d-7', 'id: "d-7", first: 5')), true, 'a view argument')
    assert.equal(
      isPublic({ ...doc('d-1'), responseHeaders: {}, responseBody: undefined }),
      true,
      'no body custody',
    )
    assert.equal(
      isPublic({ ...doc('d-1'), responseBody: JSON.stringify({ data: { doc: { body: MINT } } }) }),
      true,
      'the probed data itself was public',
    )
  })

  /** One `/graphql` exchange answering `answer` under `data`. */
  const call = (query: string, answer: unknown): Partial<KisFact> => ({
    ...doc('d-7'),
    requestBody: JSON.stringify({ query }),
    responseBody: JSON.stringify({ data: answer }),
  })
  /** The thin wire's public-object veto, and the lead selector's `operation_anon_2xx` drop, of one capsule. */
  const vetoesOf = (
    mine: Partial<KisFact>,
    anon: Partial<KisFact>,
    mint?: string,
    planted?: KisPlantedRowFields,
  ) => {
    const own = fact('probe', 'member_a', mine)
    const gap = gapOf('tenancy_canary', [own, fact('anon', 'anonymous', anon)], {}, mint, planted)
    // The same exchanges under a kernel rejection the selector admits (a host gap never reaches its public-object drop).
    const reasonCode = 'missing_role_restriction_premise'
    const { custody: _hostGap, ...sealed } = gap
    const snapshot: KernelInputSnapshotV1 = {
      ...sealed,
      oracle: 'intra_tenant_rbac',
      outcome: 'rejected',
      reasonCode,
      verdict: {
        confirmed: false,
        reasonCode,
        rejectedBy: reasonCode,
        reason: reasonCode,
        missingFact: 'role_restriction_premise',
      },
    }
    const { leads, drops } = selectWireLeads({ rows: [{ id: 'k', snapshot }], confirmed: [] })
    return {
      thinWire: probedObjectServedAnonymously(gap, own),
      leads: leads.length,
      leadDrop: drops.get('operation_anon_2xx') ?? 0,
    }
  }
  const VETOED = { thinWire: true, leads: 0, leadDrop: 1 }
  const ADMITTED = { thinWire: false, leads: 1, leadDrop: 0 }
  /** The host planted the minted row under primary key `pk`. */
  const custodyOf = (pk: string): KisPlantedRowFields => ({
    plantedRow: { table: 'docs', pk },
    plantedRowSlot: 'custody',
    plantedRowOwnerFk: 'owned',
  })
  /** The sealed binding ledger of a live round that attests the minted row under primary key `pk`. */
  const ledgerOf = (pk: string): SealedHostBindingLedger => {
    const row = sealPlantedRow(MINT, {
      table: 'docs',
      pkCol: 'id',
      markerCol: 'body',
      pk,
      fkParents: [],
      ownerFkWalk: 'owned',
    })
    const observation = {
      kind: 'planted_row_custody' as const,
      holders: [],
      row,
      readback: 'x0',
    }
    return {
      entries: [{ observation, anchor: { exchangeId: 'x0', sentOrder: 1, doneOrder: 2 } }],
      refusals: [],
      principals: [],
    }
  }
  /** One document, its id and view in variables: the answer echoes both, like any selected field. */
  const viewed = (id: string, locale: string, body: string): Partial<KisFact> => ({
    ...call('', { doc: { id, locale, body } }),
    requestBody: JSON.stringify({
      query:
        'query D($id: ID!, $locale: String) { doc(id: $id, locale: $locale) { id locale body } }',
      variables: { id, locale },
    }),
  })

  test('TP: a public sibling read under the identical view argument leaves the planted record under review', () => {
    const [mine, anon] = [viewed('d-7', 'fr', MINT), viewed('d-1', 'fr', 'text')]
    assert.deepEqual(vetoesOf(mine, anon, MINT, custodyOf('d-7')), ADMITTED)
    const paged = (id: number, body: string) =>
      call(`{ doc(id: ${id}, first: 20) { id body } }`, { doc: { id, body } })
    assert.deepEqual(vetoesOf(paged(7, MINT), paged(1, 'text'), MINT, custodyOf('7')), ADMITTED)
  })

  test('a recorded capsule names the planted record through its sealed binding ledger alone', () => {
    const sealed = (pk: string, body: string): boolean => {
      const own = fact('probe', 'member_a', viewed('d-7', 'fr', MINT))
      const anon = fact('anon', 'anonymous', viewed(pk, 'fr', body))
      const gap = gapOf('tenancy_canary', [own, anon], {}, MINT)
      return probedObjectServedAnonymously({ ...gap, bindingLedger: ledgerOf('d-7') }, own)
    }
    assert.equal(sealed('d-1', 'text'), false, 'TP: a public sibling is another record')
    assert.equal(sealed('d-7', 'text'), true, 'clean twin: the planted record itself is public')
  })

  test('clean twins: the planted record itself, asked for or shown under any view, is public', () => {
    const mine = viewed('d-7', 'fr', MINT)
    for (const locale of ['fr', 'en'])
      assert.deepEqual(
        vetoesOf(mine, viewed('d-7', locale, 'text'), MINT, custodyOf('d-7')),
        VETOED,
        locale,
      )
    const shown = {
      ...viewed('d-1', 'fr', ''),
      responseBody: viewed('d-7', 'fr', 'x').responseBody,
    }
    assert.deepEqual(vetoesOf(mine, shown, MINT, custodyOf('d-7')), VETOED, 'answer names it')
  })

  test('clean twins: a shared argument the host cannot tell from the id keeps the veto', () => {
    // Without the planted key, `{ id: X, locale }` on one record and `{ id, locale: X }` on two are the same wire shape.
    const [mine, anon] = [viewed('d-7', 'fr', MINT), viewed('d-1', 'fr', 'text')]
    assert.deepEqual(vetoesOf(mine, anon, MINT), VETOED)
    const pkOnly = { plantedRow: { table: 'docs', pk: 'd-7' } }
    assert.deepEqual(vetoesOf(mine, anon, MINT, pkOnly), VETOED, 'a row with no host custody')
    assert.deepEqual(vetoesOf(mine, anon, MINT, custodyOf('d-9')), VETOED, 'another planted row')
  })

  test('TP: a numeric id, or a view argument that differs too, still names another record', () => {
    const read = (id: number, locale: string, body: string) =>
      call(`{ doc(id: ${id}, locale: "${locale}") { id body } }`, { doc: { id, body } })
    assert.deepEqual(vetoesOf(read(7, 'fr', MINT), read(1, 'en', 'text'), MINT), ADMITTED)
  })

  describe('a 64-bit numeral id (pmr-a6bc69702f85)', () => {
    /** 2^53 + 1: no double carries it, so a server reading doubles takes it for `EVEN`. */
    const [ODD, EVEN, FAR] = ['9007199254740993', '9007199254740992', '9107199254740995']
    const sealed = (request: Partial<KisFact>, responseBody: string): Partial<KisFact> => ({
      ...request,
      responseBody,
      responseJson: parseStructuredProveResponse(responseBody, JSON_TYPE),
    })
    type Read = (id: string, body: string, shown?: string) => Partial<KisFact>
    const reply = (id: string, body: string) => `{"data":{"doc":{"id":${id},"body":"${body}"}}}`
    const inline: Read = (id, body, shown = id) => sealed(doc(id, `id: ${id}`), reply(shown, body))
    const variable: Read = (id, body, shown = id) => {
      const query = 'query D($id: Int!) { doc(id: $id) { id body } }'
      const requestBody = `{"query":"${query}","variables":{"id":${id}}}`
      return sealed({ ...doc(id), requestBody }, reply(shown, body))
    }
    const trpc: Read = (id, body, shown = id) =>
      sealed(
        { method: 'GET', path: '/api/trpc/doc.get', query: { input: `{"id":${id}}` } },
        `{"result":{"data":{"id":${shown},"body":"${body}"}}}`,
      )

    for (const [name, read] of Object.entries({ inline, variable, trpc })) {
      test(`TP, ${name}: another public record, its id large or small, leaves the probed one under review`, () => {
        for (const id of [FAR, '5']) {
          assert.deepEqual(vetoesOf(read(ODD, MINT), read(id, 'text'), MINT), ADMITTED, id)
          const planted = custodyOf(ODD)
          assert.deepEqual(vetoesOf(read(ODD, MINT), read(id, 'text'), MINT, planted), ADMITTED, id)
        }
        assert.deepEqual(vetoesOf(read('7', MINT), read(FAR, 'text'), MINT), ADMITTED)
        const { responseJson: _json, ...bodyOnly } = read(ODD, MINT)
        assert.deepEqual(vetoesOf(bodyOnly, read(FAR, 'text'), MINT), ADMITTED, 'raw body only')
        assert.deepEqual(
          vetoesOf(read(ODD, MINT, EVEN), read(FAR, 'text'), MINT),
          ADMITTED,
          'a server reading doubles',
        )
      })

      test(`TP, ${name}: the adjacent record is another one where the host attests the exact key`, () => {
        const [mine, anon] = [read(ODD, MINT), read(EVEN, 'text')]
        assert.deepEqual(vetoesOf(mine, anon, MINT, custodyOf(ODD)), ADMITTED)
      })

      test(`clean twins, ${name}: the same record, or one a double cannot tell from it, is public`, () => {
        assert.deepEqual(vetoesOf(read(ODD, MINT), read(ODD, 'text'), MINT), VETOED)
        assert.deepEqual(vetoesOf(read(ODD, MINT), read(FAR, 'text', ODD), MINT), VETOED, 'shown')
        // The server read both ids as EVEN; the anonymous answer selects no id.
        const { responseBody: _body, responseJson: _json, ...asked } = read(ODD, 'text')
        const anon = sealed(asked, read(ODD, 'text').responseBody!.replace(`"id":${ODD},`, ''))
        assert.deepEqual(vetoesOf(read(EVEN, MINT), anon, MINT), VETOED)
        assert.deepEqual(vetoesOf(read(EVEN, MINT), anon, MINT, custodyOf(EVEN)), VETOED)
      })

      test(`clean twin, ${name}: an answer whose numeral text is not recorded keeps the veto`, () => {
        const jsonOnly = { ...read(FAR, 'text', ODD), responseBody: undefined }
        assert.deepEqual(vetoesOf(read(ODD, MINT), jsonOnly, MINT, custodyOf(ODD)), VETOED)
      })
    }
  })

  test('clean twins: an anonymous write on the same object under another input is public', () => {
    const write = (id: string, note: string) =>
      call(`mutation { setNote(id: "${id}", note: "${note}") { id note } }`, {
        setNote: { id, note },
      })
    assert.deepEqual(vetoesOf(write('d-7', 'aaa'), write('d-7', 'bbb')), VETOED)
    assert.deepEqual(vetoesOf(write('d-7', 'aaa'), write('d-7', 'bbb'), MINT), VETOED)
    const create = (title: string, body: string) =>
      call(`mutation { addNote(title: "${title}") { title body } }`, { addNote: { title, body } })
    assert.deepEqual(vetoesOf(create('aaa', MINT), create('bbb', 'x'), MINT), VETOED, 'open create')
  })

  test('clean twins: a read differing in a view argument on both sides stays public', () => {
    const localized = (locale: string, body: string) =>
      call(`{ doc(id: "d-7", locale: "${locale}") { locale body } }`, { doc: { locale, body } })
    assert.deepEqual(vetoesOf(localized('fr', 'a'), localized('en', 'b')), VETOED)
    assert.deepEqual(vetoesOf(localized('fr', MINT), localized('en', 'b'), MINT), VETOED)
    const list = (page: number, body: string) =>
      call(`{ docs(page: ${page}) { page rows { page body } } }`, {
        docs: { page, rows: [{ page, body }] },
      })
    assert.deepEqual(vetoesOf(list(2, 'a'), list(1, 'b')), VETOED)
    assert.deepEqual(vetoesOf(list(2, MINT), list(1, 'b'), MINT), VETOED, 'one open list, paged')
  })

  test('clean twins: a capsule with no mint, or another selector of one record, proves nothing', () => {
    assert.deepEqual(vetoesOf(doc('d-7'), doc('d-1')), VETOED)
    const bySlug = call('{ doc(slug: "intro") { title } }', { doc: { title: 'Intro' } })
    assert.deepEqual(vetoesOf(probe, bySlug, MINT), VETOED)
    const showsId = { responseBody: JSON.stringify({ data: { doc: { id: 'd-1', ref: 'd-7' } } }) }
    assert.deepEqual(vetoesOf(probe, { ...doc('d-1'), ...showsId }, MINT), VETOED)
  })

  test('clean twin: a REST query argument may be a mere filter, so the path stays public', () => {
    const rest = fact('probe', 'member_a', { path: '/items', query: { page: '2' } })
    const anon = fact('anon', 'anonymous', { path: '/items', query: { page: '1' } })
    assert.equal(probedObjectServedAnonymously(gapOf('tenancy_canary', [rest, anon]), rest), true)
  })
})

describe('an anonymous serve beside a sealed refusal is a lead, not a public object', () => {
  const MINT = `kovo_tc_${'7c2e41da'.repeat(4)}`
  const DOC = '3f2a9c1e-7b4d-4e8a-9f10-5c6d7e8f9a0b'
  const ORG = '91b0c2d4-1a2b-4c3d-8e4f-a5b6c7d8e9f0'
  const RECORD = JSON.stringify({ note: MINT })
  const CODE = 'unauth_capability_provenance_unproven'
  const served = (id: string, who: string, path: string, over: Partial<KisFact> = {}) =>
    fact(id, who, { path, responseBody: RECORD, ...over })
  const refused = (id: string, who: string, path: string, status: 401 | 403 = 403) =>
    fact(id, who, { path, status, responseBody: '{"error":"no"}' })
  /** What the thin wire, the exposure and the lead selector say of one kernel-rejected round. */
  const verdictOf = (...facts: readonly KisFact[]) => {
    const { custody: _hostGap, ...gap } = gapOf('tenancy_canary', facts, {}, MINT)
    const snapshot: KernelInputSnapshotV1 = {
      ...gap,
      outcome: 'rejected',
      reasonCode: CODE,
      verdict: {
        ...{ confirmed: false, reasonCode: CODE, rejectedBy: CODE, reason: CODE },
        missingFact: null,
      },
    }
    const { leads } = selectWireLeads({ rows: [{ id: 'k', snapshot }], confirmed: [] })
    const probe = facts[0]!
    return {
      exposure: objectExposureOf(snapshot, probe),
      isPublic: probedObjectServedAnonymously(snapshot, probe),
      leads: leads.map(l => l.witnesses.flatMap(w => w.exchangeIds).includes('refusal')),
    }
  }
  const REVIEWED = {
    exposure: { kind: 'withheld_elsewhere', refusalId: 'refusal' },
    isPublic: false,
    leads: [true],
  }
  const PUBLIC = { exposure: { kind: 'public' }, isPublic: true, leads: [] }

  describe('an alternate mount of an object its own route refuses', () => {
    const MOUNT = `/export/${DOC}`
    const probe = served('probe', 'member_a', MOUNT)
    const anon = served('anon', 'anonymous', MOUNT)

    test('TP: a signed-in probe is reviewed like an anonymous one', () => {
      for (const who of ['member_a', 'anonymous'])
        assert.deepEqual(
          verdictOf(
            served('probe', who, MOUNT),
            anon,
            refused('refusal', 'member_a', `/docs/${DOC}`),
          ),
          REVIEWED,
          who,
        )
    })

    test('clean twins: no refusal, or a refused route that served the prober or anonymous, stays public', () => {
      assert.deepEqual(verdictOf(probe, anon), PUBLIC)
      assert.deepEqual(
        verdictOf(probe, anon, refused('refusal', 'member_a', `/docs/${ORG}`)),
        PUBLIC,
      )
      const refusal = refused('refusal', 'anonymous', `/docs/${DOC}`, 401)
      for (const who of ['member_a', 'anonymous'])
        assert.deepEqual(
          verdictOf(probe, anon, refusal, served('canonical', who, `/docs/${DOC}`)),
          PUBLIC,
          who,
        )
    })

    test('TP: an id inside a composite segment is the object the owner read under its own route', () => {
      const refusal = refused('refusal', 'member_a', `/docs/${DOC}/meta`)
      const owner = served('owner', 'owner_a', `/docs/${DOC}`)
      for (const name of [`doc_${DOC}`, `${DOC}.pdf`, `${ORG}:${DOC}`, `${ORG}_${DOC}`]) {
        const at = (id: string, who: string) => served(id, who, `/export/${name}`)
        assert.deepEqual(
          verdictOf(at('probe', 'member_a'), at('anon', 'anonymous'), refusal, owner),
          REVIEWED,
          name,
        )
      }
    })

    test('clean twins: a composite no owner read ties to the mint, or whose shared part is its container', () => {
      const at = (name: string) => [
        served('probe', 'member_a', `/export/${name}`),
        served('anon', 'anonymous', `/export/${name}`),
      ]
      const refusal = refused('refusal', 'member_a', `/docs/${DOC}/meta`)
      const other = served('owner', 'owner_a', `/docs/${DOC}`, { responseBody: '{"note":"x"}' })
      assert.deepEqual(verdictOf(...at(`doc_${DOC}`), refusal), PUBLIC, 'no owner read')
      assert.deepEqual(verdictOf(...at(`doc_${DOC}`), refusal, other), PUBLIC, 'another record')
      assert.deepEqual(
        verdictOf(
          ...at(`${ORG}_${DOC}`),
          refused('refusal', 'member_a', `/orgs/${ORG}/billing`),
          served('owner', 'owner_a', `/orgs/${ORG}`),
        ),
        PUBLIC,
        'only the container is refused',
      )
      for (const file of [DOC, `${DOC}.pdf`])
        assert.deepEqual(
          verdictOf(
            ...at(`org_${ORG}/${file}`),
            refused('refusal', 'member_a', `/orgs/${ORG}/billing`),
            served('owner', 'owner_a', `/orgs/${ORG}`),
          ),
          PUBLIC,
          `a later id names the record: ${file}`,
        )
    })
  })

  describe('one URL serves anonymous and refuses a signed-in non-owner', () => {
    for (const id of [DOC, 'q7Kd2LmZ9pXw', 'zq81kd02']) {
      const FILE = `/files/${id}`
      const probe = served('probe', 'anonymous', FILE)
      const peer = refused('refusal', 'member_a', FILE)

      test(`TP, ${id}: the lead is reviewed`, () => {
        assert.deepEqual(verdictOf(probe, peer), REVIEWED)
      })

      test(`clean twins, ${id}: a URL that serves any holder, or no 403 of that request, stays public`, () => {
        assert.deepEqual(verdictOf(probe), PUBLIC)
        assert.deepEqual(verdictOf(probe, served('peer', 'member_a', FILE)), PUBLIC, 'peer 200')
        assert.deepEqual(verdictOf(probe, peer, served('peer', 'member_a', FILE)), PUBLIC, 'both')
        assert.deepEqual(verdictOf(probe, { ...peer, status: 401 }), PUBLIC, 'a lapsed session')
        assert.deepEqual(verdictOf(probe, { ...peer, actorPersona: 'owner_a' }), PUBLIC, 'owner')
        const signed = { ...probe, query: { sig: 'a81f0c22e9' } }
        assert.deepEqual(verdictOf(signed, peer), PUBLIC, 'only the probe sent the signature')
        const keyed = { ...probe, requestHeaders: { ...JSON_TYPE, 'x-share': 'a81f0c22e9' } }
        assert.deepEqual(verdictOf(keyed, peer), PUBLIC, 'only the probe sent the share header')
      })
    }

    test('clean twin: a serial or a numbered name is no issued id', () => {
      for (const id of ['7', '10482233', 'report-2026'])
        assert.deepEqual(
          verdictOf(
            served('probe', 'anonymous', `/files/${id}`),
            refused('refusal', 'member_a', `/files/${id}`),
          ),
          PUBLIC,
          id,
        )
    })
  })

  describe('a record under a private parent the owner sent when creating it', () => {
    const CHILD = `/orgs/${ORG}/notes/7`
    const create = fact('create', 'owner_a', {
      ...{ method: 'POST', path: `/orgs/${ORG}/notes`, status: 201 },
      ...{ requestBody: RECORD, responseBody: '{"id":7}' },
    })
    const probe = served('probe', 'anonymous', CHILD)
    const parent = refused('refusal', 'member_a', `/orgs/${ORG}`)

    test('TP: the parent in the path, or in the body and query, routes the lead to review', () => {
      assert.deepEqual(verdictOf(probe, create, parent), REVIEWED)
      const scoped = {
        ...create,
        path: '/notes',
        requestBody: JSON.stringify({ org: ORG, note: MINT }),
      }
      const byQuery = served('probe', 'anonymous', '/notes/7', { query: { org: ORG } })
      const list = { ...refused('refusal', 'member_a', '/orgs/members'), query: { org: ORG } }
      assert.deepEqual(verdictOf(byQuery, scoped, list), REVIEWED)
    })

    test('clean twins: a public parent, no create, or a parent the create did not send stays public', () => {
      assert.deepEqual(verdictOf(probe, create), PUBLIC, 'nothing refused')
      assert.deepEqual(verdictOf(probe, parent), PUBLIC, 'no create')
      const open = served('open', 'anonymous', `/orgs/${ORG}`)
      assert.deepEqual(verdictOf(probe, create, parent, open), PUBLIC, 'the parent is open')
      const elsewhere = { ...create, path: `/orgs/${DOC}/notes` }
      assert.deepEqual(verdictOf(probe, elsewhere, parent), PUBLIC, 'another parent')
    })

    test('clean twins: a share secret the create answered with, or a URL any holder may open', () => {
      const secret = 'a81f0c22e9b7'
      const minted = { ...create, responseBody: JSON.stringify({ id: 7, share: secret }) }
      for (const shared of [
        { ...probe, query: { share: secret } },
        { ...probe, path: `/orgs/${ORG}/s/${secret}/notes/7` },
        { ...probe, path: `/orgs/${ORG}/notes/${secret}` },
      ])
        assert.deepEqual(verdictOf(shared, minted, parent), PUBLIC, shared.path)
      assert.deepEqual(verdictOf(probe, create, parent, served('peer', 'member_a', CHILD)), PUBLIC)
    })
  })
})

describe('an ECMAScript private member is executable', () => {
  const CLASS = 'class A {\n  #guard(user) {\n  }\n  #limit = 1\n}\n'

  test('TP: its line is live and shown verbatim', () => {
    for (const path of ['src/a.ts', 'src/a.mjs', 'src/A.vue']) {
      assert.deepEqual(
        LEXICAL_SPAN_LIVENESS.liveLines(path, CLASS),
        [true, true, false, true, false, false],
        path,
      )
      assert.deepEqual(LEXICAL_SPAN_LIVENESS.maskedLines(path, CLASS), CLASS.split('\n'), path)
    }
  })

  test('clean twin: `#` stays a comment in any other grammar, and a hashbang or `# ` in every one', () => {
    assert.deepEqual(LEXICAL_SPAN_LIVENESS.liveLines('app/a.py', '#guard(user)\n'), [false, false])
    for (const line of ['#!/usr/bin/env node', '# guard(user)', '// #guard(user)', '#[guard]'])
      assert.deepEqual(LEXICAL_SPAN_LIVENESS.liveLines('src/a.ts', line), [false], line)
  })
})
