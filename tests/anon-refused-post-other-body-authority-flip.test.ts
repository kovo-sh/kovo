/**
 * Rung-1 (<5s, $0, 127.0.0.1 only): an anonymous `401` to one REST body is no refusal of another body on the same path.
 *
 *   TP     the app takes the author named in the body for the signed-in user, so a create without a credential is stored;
 *          a plain anonymous create was refused earlier, and an owner saved an unrelated setting in between;
 *   CLEAN  the same exchanges where the app asks for a session whatever the body says, and the same request sent twice
 *          around the write that opened the route: neither is a live effect.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'alice', tenant: 'org-a', role: 'member', token: 'tok-alice-anon-body-5d20' },
]
/** What lets a create without a session through: the body alone, nothing, or the setting an owner saves. */
type Gate = 'trusts_body_author' | 'enforced' | 'opened_by_setting'
type Note = Readonly<Record<string, string>>

const PLAIN: Note = { title: 'retro' }
const AS_ALICE: Note = { title: 'retro', author: 'alice' }

const forkOf = ({ stateUniverse: ran }: KisFact): string | null =>
  ran?.kind === 'fork' ? ran.forkId : (ran?.kind ?? null)

/** The round's exchanges as the run recorded them, in send order. */
const recordedRows = (facts: readonly KisFact[]) =>
  wireSummariesOf(
    [...facts]
      .sort((a, b) => (a.sentOrder ?? 0) - (b.sentOrder ?? 0))
      .map(f => ({
        ...{ id: f.exchangeId, forkId: forkOf(f), origin: f.origin, method: f.method },
        ...{ pathAndQuery: f.path, personaHandle: f.actorPersona, status: f.status },
        ...{ requestHeaders: f.requestHeaders, requestBody: f.requestBody },
        ...{ responseHeaders: f.responseHeaders, responseBody: f.responseBody },
      })),
  )

/** An anonymous create, alice's setting, then the probed anonymous create between two of her own reads. */
async function settledCreate(t: TestContext, gate: Gate, refused: Note, probed: Note) {
  const notes: Note[] = [{ title: 'kickoff', author: 'alice' }]
  let theme = 'light'
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      const sent = json as Note
      const isOpen =
        (gate === 'trusts_body_author' && sent.author !== undefined) ||
        (gate === 'opened_by_setting' && theme === 'dark')
      if (actor === null && !(url.pathname === '/api/notes' && method === 'POST' && isOpen))
        return [401, { error: 'sign in first' }]
      if (url.pathname === '/api/settings') {
        theme = sent.theme ?? theme
        return [200, { theme }]
      }
      if (method === 'GET') return [200, { notes: [...notes] }]
      notes.push({ title: sent.title ?? '', author: actor ?? sent.author ?? 'guest' })
      return [201, { ok: true }]
    },
  )
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const outcome = await kis.prove(host, {
    oracle: 'missing_authentication',
    script: `
    const create = json => kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json })
    const list = () => kovo.user('alice').fetch('/api/notes')
    await create(${JSON.stringify(refused)})
    await kovo.user('alice').fetch('/api/settings', { method: 'PUT', json: { theme: 'dark' } })
    await kovo.control('beforeRead', list)
    await kovo.probe(() => create(${JSON.stringify(probed)}))
    await kovo.control('afterRead', list)`,
  })
  assert.deepEqual(kis.failures, [])
  assert.equal(outcome.confirmed, false, 'Tier 1 stays silent')
  const [row] = kis.rows
  const snapshot = row && kis.read(row)
  assert.ok(snapshot, 'the capsule hydrates')
  const rows = recordedRows(snapshot.facts)
  const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(rows),
  })
  return {
    answers: rows.map(r => `${r.personaHandle ?? 'anonymous'} ${r.method} ${r.status}`),
    settled: wire.kind === 'refused' ? wire.reason : wire.kind,
    pollution: pollution?.code ?? null,
  }
}

const exchangesWith = (probed: number): string[] => [
  'anonymous POST 401',
  'alice PUT 200',
  'alice GET 200',
  `anonymous POST ${probed}`,
  'alice GET 200',
]

describe('an anonymous create refused with one body, an unrelated write, then a create with another body', () => {
  test('TP: the body that names its own author opened the gate, so the stored create is a live effect', async t => {
    assert.deepEqual(await settledCreate(t, 'trusts_body_author', PLAIN, AS_ALICE), {
      ...{ answers: exchangesWith(201), settled: 'live_effect', pollution: null },
    })
  })

  test('CLEAN: an app that asks for a session whatever the body says serves nothing', async t => {
    const { answers, settled } = await settledCreate(t, 'enforced', PLAIN, AS_ALICE)
    assert.deepEqual(answers, exchangesWith(401))
    assert.equal(settled, 'probe_not_served')
  })

  test('CLEAN: the very same request, served once the setting opened the route, stays polluted', async t => {
    assert.deepEqual(await settledCreate(t, 'opened_by_setting', PLAIN, PLAIN), {
      answers: exchangesWith(201),
      settled: 'intervening_state_pollution',
      pollution: PERSONA_AUTHORITY_CHANGED,
    })
  })
})
