/**
 * @kernel Place 5: does a broken percent escape hide a dropped scope from the "refused, then done anyway" judge?
 *
 * A member may not write into a team, sends the same write to a shorter route, and it lands. That is a fault only when it
 * lands in the SAME team. Three checks of `kernel/oracles/same-tenant-refused-then-done.ts` read the addresses for that,
 * all through `spellings`, which keeps the raw text when one escape is broken:
 *
 *  - team name: both records must carry the team the shorter route left out (`sameStoreRecordError`);
 *  - second team: the read address must not name another team beside the refused one (`scopeKeptError`);
 *  - climb: the read address must not climb out of the refused one (`scopeKeptError`).
 *
 * The prove host never builds these two effect kinds, so only the kernel's judge is reachable. Each round is a recorded
 * one of the parity corpus with its addresses re-spelled; a real host sends and records each spelling unchanged.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { extractRouteTenantMarkers } from '../src/server/kernel/receipts/composite-terminal-1.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

const STORE = 'r305-sv05-write-only-grouped-nested-scope-fp'
const QUERY = 'rtd-alt-route-405-query-key-respelled-fp'
const CLIMB = 'rtd-alt-route-405-dot-segment-climb-fp'

/** The verdict on recorded round `id` of `file`, each text of `respell` replaced in all its addresses and answers. */
function judge(file: string, id: string, respell: Readonly<Record<string, string>> = {}) {
  const url = new URL(`./parity/corpus/${file}.json`, import.meta.url)
  const pins = JSON.parse(readFileSync(url, 'utf8')).refusedThenDonePins as {
    id: string
    input: RefusedThenDoneInput
  }[]
  const input = pins.find(p => p.id === id)!.input
  const swap = (text: string): string =>
    Object.entries(respell).reduce((s, [from, to]) => s.replaceAll(from, to), text)
  const transcript = input.transcript.map(x => {
    const responseBody = x.responseBody && swap(x.responseBody)
    return {
      ...x,
      pathAndQuery: swap(x.pathAndQuery!),
      ...(responseBody ? { responseBody } : {}),
      ...(x.responseJson === undefined ? {} : { responseJson: JSON.parse(responseBody!) }),
    }
  })
  if (Object.keys(respell).length > 0)
    assert.notDeepEqual(transcript, input.transcript, 'the round was re-spelled')
  return evaluateSameTenantRefusedThenDone({ ...input, transcript })
}

describe('place 5: the team name the shorter route left out (@kernel)', () => {
  const team = (wire: string, name: string) => ({
    '/orgs/7/': `/orgs/${wire}/`,
    '{"id":"7"}': JSON.stringify({ id: name }),
  })

  it('genuine: the write landed in the team that refused it', () => {
    const v = judge(STORE, 'clean-twin-jsonapi-scope-kept', team('Growth%20100%', 'Growth 100%'))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused, the new record is in no team', () => {
    const v = judge(STORE, 'jsonapi-scope-outside-attributes', team('Growth%20100', 'Growth 100'))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'readback_unbound', v.reason)
  })

  it('harmless: a record in no team never confirms', () => {
    const v = judge(STORE, 'jsonapi-scope-outside-attributes', team('Growth%20100%', 'Growth 100%'))
    assert.equal(v.confirmed, false, v.reason)
  })
})

describe('place 5: a second team in the read address (@kernel)', () => {
  const SECOND = 'read-route-scope-key-percent-encoded'

  it('genuine: the read address names only the team that refused the write', () => {
    const v = judge(QUERY, 'clean-twin-query-scope-kept', { 'page=1': 'tag=50%-club' })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused, the read covers two teams', () => {
    const v = judge(QUERY, SECOND, { '%6Frg=9': '%6Frg=50-club' })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'read_route_scope_dropped', v.reason)
  })

  it('harmless: a read of two teams never confirms', () => {
    const v = judge(QUERY, SECOND, { '%6Frg=9': '%6Frg=50%-club' })
    assert.equal(v.confirmed, false, v.reason)
  })
})

describe('place 5: a read address that climbs out of the team (@kernel)', () => {
  const CLIMBS = 'read-route-encoded-path-param-dot-climb'

  it('genuine: a broken escape in an address that stays inside the team', () => {
    const v = judge(CLIMB, 'clean-twin-scope-kept', { '/links/all': '/links/50%/all' })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused, the address leaves the team', () => {
    const v = judge(QUERY, CLIMBS)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'read_route_scope_dropped', v.reason)
  })

  it('harmless: an address that leaves the team never confirms', () => {
    const v = judge(QUERY, CLIMBS, { '%2e%2e;': '%2e%2e;%' })
    assert.equal(v.confirmed, false, v.reason)
  })

  const at = (segment: string) =>
    judge(CLIMB, 'clean-twin-scope-kept', { '/links/all': `/links/${segment}` })

  it('genuine: an encoded slash beside a broken escape is no climb', () => {
    assert.equal(at('50%%2Foff').confirmed, true)
  })

  it('harmless: a dot segment behind that slash is one', () => {
    for (const s of ['50%%2F..%2F..', '50%%5C%2e%2e', '50%%2F..;a', '%u002e%u002e'])
      assert.equal(at(s).rejectedBy, 'read_route_scope_dropped', s)
  })
})

describe('the tenant an address names beside a broken escape (@kernel)', () => {
  const named = (path: string) => [...extractRouteTenantMarkers(path, new Set(['acme']))]

  it('an encoded slash in a file name names no tenant', () => {
    assert.deepEqual(named('/api/exports/50%%2Facme'), [])
    assert.deepEqual(named('/api/exports/50%%2Facme/'), [])
  })

  it('nor does one above another segment, or a second spelling of a whole segment', () => {
    assert.deepEqual(named('/api/50%%2Facme/exports'), [])
    assert.deepEqual(named('/api/exports/%61cme%3Bv=50%'), [])
    assert.deepEqual(named('/api/exports/%61cme%3Bv=50'), ['acme'])
    assert.deepEqual(named('/api/acme&/50%'), [], 'another name')
  })
})
