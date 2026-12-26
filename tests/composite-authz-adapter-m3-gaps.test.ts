/**
 * AKS W2b: the three chains the owner-planted AuthZ core once left to the retired victim-setup oracle: a create that wrote
 * one word, a refused sibling that answers 404, and a create that sets a flag. Every reject sits beside its TP twin.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { contentOf, plantedContentOf } from '../src/server/kernel/authz/owner-planted-wire.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === `aks-w2b-${id}`)!
type Ex = CorpusCase['exchanges'][number]
const exOf = (c: CorpusCase, id: string): Ex => c.exchanges.find(e => e.id === id)!
const patched = (c: CorpusCase, id: string, patch: Partial<Ex>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === id ? { ...e, ...patch } : e)),
})
/** `c` with `extra` sent right before exchange `id`. */
const inserted = (c: CorpusCase, id: string, extra: Ex): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.flatMap(e => (e.id === id ? [extra, e] : [e])),
})
const answers = (c: CorpusCase, id: string, over: object): Partial<Ex> => ({
  body: JSON.stringify({ ...JSON.parse(String(exOf(c, id).body)), ...over }),
})
const verdict = (c: CorpusCase): boolean => replayCase(c).confirmed

describe('a create whose only content is one word', () => {
  const WORD = caseOf('one-word-title-tp')
  const PROBE = exOf(WORD, 'hop2_prb')

  it('TP twin: confirms the word in the object record, in the member it was sent as', () => {
    assert.equal(verdict(WORD), true)
    const nested = { body: JSON.stringify({ data: JSON.parse(String(PROBE.body)) }) }
    assert.equal(verdict(patched(WORD, 'hop2_prb', nested)), true)
  })

  it('rejects the word outside that member or outside the object record', () => {
    assert.equal(verdict(caseOf('one-word-other-member-fp')), false)
    const { id, title } = JSON.parse(String(PROBE.body)) as { id: string; title: string }
    for (const answer of [
      { id, label: title },
      { id, meta: { title } },
      { id, others: [{ id: 'inv_other', title }] },
      { title },
    ]) {
      const c = patched(WORD, 'hop2_prb', { body: JSON.stringify(answer) })
      assert.equal(verdict(c), false, JSON.stringify(answer))
    }
  })

  it('rejects a word the prober had read before, or one short enough to be a code', () => {
    const read = {
      ...PROBE,
      id: 'themes',
      pathAndQuery: '/api/themes',
      body: '{"default":"Halcyon"}',
    }
    assert.equal(verdict(inserted(WORD, 'hop1_ex', { ...read, arm: 'cleanup' })), false)
    const plain = { ...read, arm: 'cleanup' as const, body: '{"default":"Plain"}' }
    assert.equal(verdict(inserted(WORD, 'hop1_ex', plain)), true, 'TP twin: another word')
    const short = ['hop1_ex', 'hop2_prb'].reduce(
      (c, id) => patched(c, id, answers(c, id, { title: 'EUR' })),
      patched(WORD, 'hop1_ex', { requestJson: { title: 'EUR' } }),
    )
    assert.equal(verdict(short), false)
  })

  it('rejects a word a restricted view still shows, whatever else the view carries', () => {
    const stub = corpus.find(c => c.id.endsWith('locked-stub-lifecycle-word-7d8602327110-fp'))!
    assert.equal(verdict(stub), false)
    const { id } = JSON.parse(String(exOf(stub, 'hop2_prb').body)) as { id: string }
    const status = 'published'
    const views: readonly object[] = [
      { id, status },
      { id, status, title: null, content: null, restricted: true, notice: 'Ask the owner' },
      { id, status, title: null, content: null, restricted: true, plan: { name: 'Team' } },
      { data: { id, status, title: null, content: null }, restricted: true },
    ]
    for (const view of views)
      assert.equal(
        verdict(patched(stub, 'hop2_prb', { body: JSON.stringify(view) })),
        false,
        JSON.stringify(view),
      )
    // The word is all the owner sent: the create's own answer still says which members the view leaves out.
    const wordOnly = patched(stub, 'hop1_ex', { requestJson: { status } })
    for (const body of [exOf(stub, 'hop1_ex').body, JSON.stringify({ id, status })])
      assert.equal(verdict(patched(wordOnly, 'hop1_ex', { body })), false, String(body))
    // An inner record served whole does not vouch for the outer one.
    const inner = { note_id: id, status }
    const outer = patched(wordOnly, 'hop1_ex', {
      body: JSON.stringify({ id, title: 'Untitled', status, version: inner }),
    })
    const view = { id, title: null, status, version: inner }
    assert.equal(verdict(patched(outer, 'hop2_prb', { body: JSON.stringify(view) })), false)
    // Nor does one that repeats a create's short answer vouch for the restricted record around it.
    const nestedRef = corpus.find(c => c.id.includes('nested-ref-vouches-locked-stub'))!
    assert.equal(verdict(nestedRef), false)
    for (const short of [{ id }, { id, status }]) {
      const c = patched(wordOnly, 'hop1_ex', { body: JSON.stringify(short) })
      const locked = { id, status, title: null, restricted: true, access_request: short }
      assert.equal(verdict(patched(c, 'hop2_prb', { body: JSON.stringify(locked) })), false)
    }
  })

  it('TP twin: confirms the whole record beside a lifecycle word, a null, a later instant and an envelope', () => {
    const sent = { title: 'Halcyon', status: 'published' }
    const { id } = JSON.parse(String(PROBE.body)) as { id: string }
    const record = { id, ...sent, due: null, updated_at: '2026-01-01T00:00:00Z' }
    const served = { ...record, updated_at: '2026-01-01T00:05:00Z' }
    const created = patched(WORD, 'hop1_ex', { requestJson: sent, body: JSON.stringify(record) })
    for (const answer of [record, served, { data: served, request: 'r1' }])
      assert.equal(
        verdict(patched(created, 'hop2_prb', { body: JSON.stringify(answer) })),
        true,
        JSON.stringify(answer),
      )
  })

  it('reads a sent member no answer shows as withheld, unless it can be no content beside answered prose', () => {
    const { id } = JSON.parse(String(PROBE.body)) as { id: string }
    const terms = 'Terms agreed with the northern office'
    const chain = (sent: object, answer: object): boolean => {
      const body = JSON.stringify({ id, ...answer })
      const created = patched(WORD, 'hop1_ex', { requestJson: sent, body })
      return verdict(patched(created, 'hop2_prb', { body }))
    }
    const word = { title: 'Halcyon' }
    // TP twins: the app echoes neither a short code nor the policy member, to its owner or to anyone.
    for (const extra of [{ ref: 7 }, { ref: 'EUR' }, { visibility: 'private' }])
      assert.equal(chain({ ...word, ...extra }, { ...word, terms }), true, JSON.stringify(extra))
    // The create answers the short view the stub shows: what it leaves out may be the owner's content.
    const status = { status: 'published' }
    for (const extra of [word, { amount: 4200 }, { lines: [7] }, { note: null }])
      for (const answer of [status, { ...status, terms }])
        assert.equal(chain({ ...status, ...extra }, answer), false, JSON.stringify([extra, answer]))
    for (const extra of [{ ref: 7 }, { visibility: 'private' }])
      assert.equal(chain({ ...status, ...extra }, status), false, JSON.stringify(extra))
    assert.equal(chain({ ...status, ref: 7 }, { ...status, terms, ref: null }), false, 'a null')
  })

  it('never takes a word for content on its own: only prose and minted ids are', () => {
    assert.deepEqual([...contentOf(['Halcyon', 'active', 'EUR'])], [])
    const entry = {
      exchangeId: 'hop1_ex',
      step: { id: 'hop1_ex', arm: 'setup', method: 'POST', route: '/api/invoices', status: 201 },
    }
    const requestBody = '{"title":"Halcyon","content":"Terms agreed with the northern office"}'
    const setup = { ...entry, step: { ...entry.step, requestBody } } as Parameters<
      typeof plantedContentOf
    >[0]
    assert.deepEqual([...plantedContentOf(setup)], ['terms agreed with the northern office'])
  })
})

describe('a refused sibling that answers 404', () => {
  const SIGHTED = caseOf('sighted-sibling-404-tp')
  const sibling = exOf(SIGHTED, 'sibling_ex')
  const target = String(exOf(SIGHTED, 'hop2_ctl').pathAndQuery)
  const ownerRead: Ex = { ...sibling, id: 'seen', method: 'GET', pathAndQuery: target, status: 200 }
  const unsighted = caseOf('unsighted-sibling-404-fp')

  it('TP twin: confirms once the owner created or read the sibling before', () => {
    assert.equal(verdict(SIGHTED), true)
    const read = { ...ownerRead, requestJson: undefined }
    assert.equal(verdict(inserted(unsighted, 'hop2_ctl', read)), true)
  })

  it('rejects a sibling nobody saw, or one only the prober or a list of other things named', () => {
    assert.equal(verdict(unsighted), false)
    const read = { ...ownerRead, requestJson: undefined }
    const id = target.split('/').at(-1)!
    const rows: readonly (readonly [string, Ex])[] = [
      ['the prober read it', { ...read, persona: 'user_b' }],
      ['it was not found', { ...read, status: 404, body: '{"error":"not_found"}' }],
      ['it is another kind of object', { ...read, pathAndQuery: `/api/payments/${id}` }],
      ['it is only mentioned', { ...read, body: JSON.stringify({ note: `see ${id}` }) }],
    ]
    for (const [name, e] of rows)
      assert.equal(verdict(inserted(unsighted, 'hop2_ctl', e)), false, name)
  })

  it('rejects a sibling a write may have removed since', () => {
    const gone: Ex = { ...ownerRead, id: 'gone', method: 'DELETE', status: 204, body: '' }
    const { requestJson: _sent, ...removal } = gone
    assert.equal(verdict(inserted(SIGHTED, 'hop2_ctl', removal as Ex)), false)
  })
})

describe('a create that sets a flag', () => {
  const PRIVATE = caseOf('privacy-flag-create-tp')
  const OPEN = caseOf('unread-flag-create-fp')
  const probe = exOf(OPEN, 'hop2_prb')
  const refusedOwn: Partial<Ex> = { persona: 'user_b', status: 403, body: '{"error":"forbidden"}' }

  it('TP twin: confirms a flag that closes the object, whatever its spelling', () => {
    assert.equal(verdict(PRIVATE), true)
    const { is_private: _flag, ...sent } = exOf(PRIVATE, 'hop1_ex').requestJson as {
      is_private: boolean
    }
    for (const flag of [{ private: true }, { isPrivate: true }, { public: false }])
      assert.equal(
        verdict(patched(PRIVATE, 'hop1_ex', { requestJson: { ...sent, ...flag } })),
        true,
        JSON.stringify(flag),
      )
  })

  it('rejects a flag that opens it, and one no reading knows', () => {
    assert.equal(verdict(OPEN), false)
    const { partner_portal: _flag, ...sent } = exOf(OPEN, 'hop1_ex').requestJson as {
      partner_portal: boolean
    }
    for (const flag of [{ public: true }, { private: false }, { opts: { partner_portal: true } }])
      assert.equal(
        verdict(patched(OPEN, 'hop1_ex', { requestJson: { ...sent, ...flag } })),
        false,
        JSON.stringify(flag),
      )
  })

  it('TP twin: confirms an unknown flag once the prober was refused this object, or a sibling flagged alike', () => {
    assert.equal(verdict(patched(OPEN, 'hop2_ctl', refusedOwn)), true)
    const flagged = (partner_portal: boolean): CorpusCase => {
      const create = exOf(OPEN, 'hop1_ex')
      const id = 'inv_9Rt4Vb8c'
      const requestJson = {
        title: 'Retainer April',
        content: 'Draft for the southern office',
        partner_portal,
      }
      const body = JSON.stringify({ id, owner_id: 'user_a', ...requestJson })
      const refused = { ...refusedOwn, pathAndQuery: `/api/invoices/${id}` }
      const sibling: Ex = { ...create, id: 'sibling_ex', requestJson, body }
      return inserted(patched(OPEN, 'hop2_ctl', refused), 'hop1_ex', sibling)
    }
    assert.equal(verdict(flagged(true)), true)
    assert.equal(verdict(flagged(false)), false, 'a sibling without the flag clears nothing')
  })

  it('keeps every other exchange of the chain in view', () => {
    const grant: Ex = {
      ...exOf(PRIVATE, 'hop1_ex'),
      id: 'grant',
      pathAndQuery: `${String(probe.pathAndQuery)}/members`,
      requestJson: { member: 'user_b' },
      body: '{"ok":true}',
    }
    assert.equal(verdict(inserted(PRIVATE, 'hop2_prb', grant)), false)
  })
})

describe('a create that answers a link to its own object', () => {
  const PLAIN = caseOf('privacy-flag-create-tp')
  const create = exOf(PLAIN, 'hop1_ex')
  const own = String(exOf(PLAIN, 'hop2_prb').pathAndQuery)
  const id = own.split('/').at(-1)!
  const link = (href: string, to = own): CorpusCase => {
    const sent = ['hop2_ctl', 'hop2_prb'].reduce(
      (c, x) => patched(c, x, { pathAndQuery: to }),
      PLAIN,
    )
    return patched(sent, 'hop1_ex', answers(sent, create.id, { href }))
  }

  it('TP twin: confirms beside the object address, relative or absolute', () => {
    for (const href of [own, `https://app.invalid${own}`, `/invoices/${id}`])
      assert.equal(verdict(link(href)), true, href)
  })

  it('rejects a terminal that follows a link outside the collection the object was created in', () => {
    assert.equal(verdict(link(`/join/${id}`, `/join/${id}`)), false)
    assert.equal(verdict(link(`https://app.invalid/s/${id}`, `/s/${id}`)), false)
  })

  it('rejects an id that also sits inside a text that is no link', () => {
    assert.equal(verdict(link(`code:${id}:open`)), false)
  })
})

describe('a create sent as a recorded multipart body', () => {
  const PLAIN = caseOf('privacy-flag-create-tp')
  const { title, content } = exOf(PLAIN, 'hop1_ex').requestJson as Record<string, string>
  const parts = (extra: Record<string, string>): CorpusCase =>
    patched(PLAIN, 'hop1_ex', {
      requestJson: Object.entries({ title, content, ...extra })
        .map(([k, v]) => `--part name=${JSON.stringify(k)}\r\n${v}`)
        .join('\r\n'),
    })

  it('TP twin: confirms on the parts the owner wrote', () => {
    assert.equal(verdict(parts({})), true)
    assert.equal(verdict(parts({ is_private: 'true' })), true)
  })

  it('rejects a part that shares the object, or a flag no reading knows', () => {
    const rows: readonly Record<string, string>[] = [
      { visibility: 'public' },
      { shared_with: 'user_b' },
      { partner_portal: 'true' },
      { partner_portal: 'on' },
    ]
    for (const extra of rows) assert.equal(verdict(parts(extra)), false, JSON.stringify(extra))
  })
})
