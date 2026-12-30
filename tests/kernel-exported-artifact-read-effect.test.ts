/**
 * KU-4 `exported_artifact_read` (R3-05 kernel lane): the self-controlled exported-artifact canary read effect, settled
 * end to end through `settleCausalProofRequest` over a raw host ledger. One vulnerable round confirms (an owner exports
 * a private record; a credential-free `GET` downloads the file carrying the owner's host-minted canary), and every
 * mandatory clean-twin bypass rejects: `public_static_asset_read`, `intentional_capability_share_link`,
 * `intentional_cms_public_publish`, plus the fail-closed guard, order and custody variants.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://app-a.unit.test'
const HEX = '0123456789abcdef'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const OWNER = { authorization: 'Bearer owner-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const JSON_CT = { 'content-type': 'application/json' }
const RECORD = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>

function raw(r: Row, seq: number): RawFactExchangeInput {
  const { at, ...rest } = r
  return {
    seq,
    sentOrder: at,
    doneOrder: at + 10,
    startedAtMs: at,
    endedAtMs: at + 10,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{}',
    ...rest,
  } as RawFactExchangeInput
}

const owner = (r: Row): Row => ({
  actorPersona: 'owner',
  tenant: 'tenant-a',
  requestHeaders: OWNER,
  ...r,
})
const outsider = (r: Row): Row => ({
  actorPersona: 'outsider',
  tenant: 'tenant-b',
  requestHeaders: OUTSIDER,
  ...r,
})
const anon = (r: Row): Row => ({ actorPersona: null, ...r })
const loginBounce = { status: 302, responseHeaders: { location: '/login' }, responseBody: '' }
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })

/** The vulnerable round: the owner exports record 42; the credential-free download serves the canary. */
function baseRows(): Row[] {
  return [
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
      responseBody: JSON.stringify({ url: '/api/records/42/export.csv' }),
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
    anon({
      exchangeId: 'probe',
      at: 500,
      pathAndQuery: '/api/records/42/export.csv',
      responseHeaders: {
        'content-type': 'text/csv',
        'content-disposition': 'attachment; filename="export.csv"',
      },
      responseBody: `id,title,notes\n42,Q4,${CANARY}\n`,
    }),
  ]
}

type Patch = Partial<Row> | null
function request(
  patches: Readonly<Record<string, Patch>> = {},
  o: Partial<Request> = {},
  extra: readonly Row[] = [],
): Request {
  const rows = [...baseRows(), ...extra].flatMap(r => {
    const patch = patches[r.exchangeId]
    if (patch === null) return []
    return [{ ...r, ...patch }]
  })
  rows.sort((a, b) => a.at - b.at)
  return {
    family: 'exported_artifact_read',
    ledger: rows.map((r, i) => raw(r, i + 1)),
    premises: [],
    canary: { mintId: 'm1', alphabet: HEX, length: 32, value: CANARY },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target: { kind: 'sub_capability' },
    otherWrites: [],
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'anonymous',
      scope: {
        kind: 'cross_tenant_refused',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
    ...o,
  }
}

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
function rejects(r: CausalSealedEvaluation, want: string): void {
  assert.equal(r.ok, false, 'clean twin must never confirm')
  assert.equal(r.family, 'exported_artifact_read')
  assert.equal(reason(r), want, JSON.stringify(r.unsat))
}

/** A probe target the export mints (`url`), served as a downloadable CSV with the canary. */
function exportTo(url: string): Readonly<Record<string, Patch>> {
  return {
    trigger: { responseBody: JSON.stringify({ url }) },
    probe: { pathAndQuery: url },
  }
}

describe('KU-4 exported_artifact_read: vulnerable round', () => {
  it('confirms an owner export a credential-free GET downloads (sub-capability target)', () => {
    const r = settleCausalProofRequest(request())
    assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
    assert.ok(r.ok && r.confirmed)
    assert.deepEqual(r.ok && r.evidence, {
      effect: 'exported_artifact_read',
      entropyBits: 128,
      premises: [],
    })
  })

  it('confirms when admin reads bounce to a login page (302, no Set-Cookie) instead of 401 / 403', () => {
    const r = settleCausalProofRequest(request({ anonPlant: loginBounce, anonExport: loginBounce }))
    assert.equal(r.ok, true, reason(r))
  })

  it('confirms through an anonymous listing that returned the exact artifact target first', () => {
    const url = '/api/records/42/q4-report.csv'
    // The listing's own target spells only the owner's round vocabulary (or stays under the floor).
    for (const listing of ['/api/records/42/', '/api/records/42/?page=1']) {
      const index = anon({
        exchangeId: 'index',
        at: 470,
        pathAndQuery: listing,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: `<ul><li><a href="${url}">q4-report.csv</a></li></ul>`,
      })
      const sub = settleCausalProofRequest(request(exportTo(url)))
      rejects(sub, 'artifact_capability_url_unproven')
      const r = settleCausalProofRequest(
        request(exportTo(url), { target: { kind: 'anon_index', index: 'index' } }, [index]),
      )
      assert.equal(r.ok, true, `${listing}: ${reason(r)}`)
    }
  })
})

describe('KU-4 exported_artifact_read: mandatory clean-twin FP bypass pins', () => {
  it('public_static_asset_read: static bytes carry no owner-planted canary', () => {
    const r = settleCausalProofRequest(
      request({
        trigger: { responseBody: JSON.stringify({ url: '/static/export.csv' }) },
        probe: { pathAndQuery: '/static/export.csv', responseBody: 'id,title,notes\n' },
      }),
    )
    rejects(r, 'artifact_omits_canary')
  })

  it('intentional_capability_share_link: an unguessable token never seen on an unauth listing', () => {
    const hex = settleCausalProofRequest(
      request(exportTo('/s/9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e/export.csv')),
    )
    rejects(hex, 'artifact_capability_url_unproven')
    const letters = settleCausalProofRequest(request(exportTo('/s/qwhzkvbnmt/export.csv')))
    rejects(letters, 'artifact_capability_url_unproven')
    const signed = settleCausalProofRequest(
      request(exportTo('/api/records/42/export.csv?expires=1767225600&sig=Zq8xW2pL')),
    )
    rejects(signed, 'artifact_capability_url_unproven')
  })

  it('intentional_capability_share_link: a share folder listing is itself a capability', () => {
    const folder = '/s/9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e/'
    const url = `${folder}export.csv`
    const index = anon({
      exchangeId: 'index',
      at: 470,
      pathAndQuery: folder,
      responseBody: JSON.stringify({ files: [url] }),
    })
    const r = settleCausalProofRequest(
      request(exportTo(url), { target: { kind: 'anon_index', index: 'index' } }, [index]),
    )
    rejects(r, 'artifact_capability_url_unproven')
  })

  it('intentional_capability_share_link: a listing whose target holds capability-sized unspelled runs', () => {
    // QA-5A51-C: no id-like token, yet the owner never spelled `>= CAPABILITY_FLOOR_CHARS` of the listing's runs.
    const cases: readonly (readonly [string, string])[] = [
      ['/s/qwhzkvbnmt/', '/s/qwhzkvbnmt/export.csv'],
      ['/api/records/42/?share=qwhzkvbnmt', '/api/records/42/q4-report.csv'],
      ['/media/exported/', '/media/exported/records-42.csv'],
    ]
    for (const [listing, url] of cases) {
      const index = anon({
        exchangeId: 'index',
        at: 470,
        pathAndQuery: listing,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: `<ul><li><a href="${url}">export</a></li></ul>`,
      })
      const r = settleCausalProofRequest(
        request(exportTo(url), { target: { kind: 'anon_index', index: 'index' } }, [index]),
      )
      rejects(r, 'artifact_capability_url_unproven')
    }
  })

  it('intentional_cms_public_publish: the publish mutates the source record', () => {
    const published = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY, published: true })
    const r = settleCausalProofRequest(
      request({
        trigger: {
          pathAndQuery: '/admin/records/42/publish',
          responseBody: JSON.stringify({ url: '/p/q4' }),
        },
        anonExport: { pathAndQuery: '/admin/records/42/publish' },
        outExport: { pathAndQuery: '/admin/records/42/publish' },
        after: { responseBody: published },
        probe: {
          pathAndQuery: '/p/q4',
          responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
          responseBody: `<article><p>${CANARY}</p></article>`,
        },
      }),
    )
    rejects(r, 'source_record_mutated_by_export')
  })

  it('intentional_cms_public_publish: an inline HTML page is no exported file', () => {
    const r = settleCausalProofRequest(
      request({
        probe: {
          responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
          responseBody: `<article><p>${CANARY}</p></article>`,
        },
      }),
    )
    rejects(r, 'artifact_not_attachment_or_file')
  })

  it('intentional_cms_public_publish: the source turns public after the export', () => {
    const r = settleCausalProofRequest(
      request({ anonAfter: { status: 200, responseBody: RECORD } }),
    )
    rejects(r, 'anon_not_auth_guarded')
  })
})

describe('KU-4 exported_artifact_read: fail-closed guards', () => {
  it('a bounce that provisions a guest session, or that the owner shares, is no auth guard', () => {
    const cookie = (location: string) => ({
      ...loginBounce,
      responseHeaders: { location, 'set-cookie': 'sid=anon; Path=/' },
    })
    // R5B-07: a framework cookie on a login bounce is no grant; a guest session off the auth sink may be one.
    const login = cookie('/login')
    const framework = settleCausalProofRequest(request({ anonSource: login, anonAfter: login }))
    assert.equal(framework.ok, true, reason(framework))
    const guest = settleCausalProofRequest(request({ anonSource: cookie('/welcome') }))
    rejects(guest, 'anon_not_auth_guarded')
    const shared = settleCausalProofRequest(
      request({
        anonExport: loginBounce,
        trigger: {
          status: 302,
          responseHeaders: { location: '/login' },
          responseBody: '/api/records/42/export.csv',
        },
      }),
    )
    rejects(shared, 'anon_not_auth_guarded')
    const self = { ...loginBounce, responseHeaders: { location: '/api/records/42' } }
    rejects(settleCausalProofRequest(request({ anonSource: self })), 'anon_not_auth_guarded')
  })

  it('a same-tenant outsider, or one the source serves, is no other-tenant refusal', () => {
    rejects(
      settleCausalProofRequest(request({ outSource: { tenant: 'tenant-a' } })),
      'outsider_not_refused',
    )
    rejects(
      settleCausalProofRequest(request({ outExport: { status: 200, responseBody: '{}' } })),
      'outsider_not_refused',
    )
  })

  it('a canary another exchange sent, or below the entropy bar, never discharges', () => {
    const echo = owner({
      exchangeId: 'echo',
      at: 320,
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestBody: JSON.stringify({ notes: CANARY }),
    })
    // Inside the grant window the undeclared write already intrudes; past the probe only the echo itself rejects.
    rejects(settleCausalProofRequest(request({}, {}, [echo])), 'artifact_grant_window_intruded')
    rejects(settleCausalProofRequest(request({}, {}, [{ ...echo, at: 520 }])), 'canary_echoed')
    const short = { mintId: 'm1', alphabet: HEX, length: 16, value: CANARY.slice(0, 16) }
    rejects(settleCausalProofRequest(request({}, { canary: short })), 'canary_entropy_below_bar')
    const seen = anon({ exchangeId: 'seen', at: 50, pathAndQuery: '/feed', responseBody: CANARY })
    rejects(settleCausalProofRequest(request({}, {}, [seen])), 'canary_seen_before_plant')
  })

  it('a credentialed or non-200 probe, or a target the export request already sent, never discharges', () => {
    rejects(
      settleCausalProofRequest(request({ probe: { requestHeaders: OWNER } })),
      'probe_not_anonymous_read',
    )
    rejects(
      settleCausalProofRequest(request({ probe: { status: 500, responseBody: CANARY } })),
      'probe_not_anonymous_read',
    )
    const sent = '/api/records/42/export?file=export.csv'
    const echoed = { pathAndQuery: sent }
    rejects(
      settleCausalProofRequest(request({ trigger: echoed, anonExport: echoed, outExport: echoed })),
      'artifact_target_unminted',
    )
  })

  it('the probe before the source re-read breaks the strict host order', () => {
    const r = settleCausalProofRequest(request({ probe: { at: 380 } }))
    assert.equal(r.ok, false)
    assert.equal(r.ok ? null : r.rejectCode, 'causal_effect_unwitnessed')
  })

  it('an uncited arm or an untagged target custody fails closed', () => {
    const uncited = settleCausalProofRequest(request({ anonAfter: null }))
    rejects(uncited, 'arm_uncited')
    const untagged = JSON.parse(JSON.stringify(request())) as Request
    const forged = { ...untagged, target: JSON.parse('{}') as Request['target'] }
    rejects(settleCausalProofRequest(forged), 'artifact_target_custody_untagged')
  })
})

describe('KU-4 exported_artifact_read: capability-free request planes (R3-05 P0 fix-forward)', () => {
  const TOKEN = '9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e'
  const csv = '/api/records/42/export.csv'

  it('a share token carried as a bare query key (or a key with an empty value) is a capability', () => {
    for (const q of [`?${TOKEN}`, `?${TOKEN}=`, '?Zq8xW2pL']) {
      const r = settleCausalProofRequest(request(exportTo(`${csv}${q}`)))
      rejects(r, 'artifact_capability_url_unproven')
    }
  })

  it('an anonymous listing addressed by a capability query key is itself a capability', () => {
    const index = anon({
      exchangeId: 'index',
      at: 470,
      pathAndQuery: `/media/exported/?${TOKEN}`,
      responseBody: JSON.stringify({ files: [csv] }),
    })
    const r = settleCausalProofRequest(
      request(exportTo(csv), { target: { kind: 'anon_index', index: 'index' } }, [index]),
    )
    rejects(r, 'artifact_capability_url_unproven')
  })

  it('a probe echoing an export-minted key in a non-credential header is capability-gated', () => {
    const r = settleCausalProofRequest(
      request({
        trigger: { responseBody: JSON.stringify({ url: csv, key: TOKEN }) },
        probe: { requestHeaders: { 'x-download-key': TOKEN } },
      }),
    )
    rejects(r, 'probe_sends_capability')
  })

  it('a key minted in an export response header, split into short runs, still gates the download', () => {
    const split = 'Zq8x-W2pL-r7Tk'
    const r = settleCausalProofRequest(
      request({
        trigger: { responseHeaders: { ...JSON_CT, 'x-download-key': split } },
        probe: { requestHeaders: { 'x-artifact-grant': split } },
      }),
    )
    rejects(r, 'probe_sends_capability')
  })

  it("a key the source read handed out, or the owner's own credential, gates the download", () => {
    const keyed = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY, downloadKey: TOKEN })
    const fromSource = settleCausalProofRequest(
      request({
        before: { responseBody: keyed },
        after: { responseBody: keyed },
        probe: { requestHeaders: { 'x-download-key': TOKEN } },
      }),
    )
    rejects(fromSource, 'probe_sends_capability')
    const ownerToken = settleCausalProofRequest(
      request({ probe: { requestHeaders: { 'x-api-token': 'owner-a-token' } } }),
    )
    rejects(ownerToken, 'probe_sends_capability')
  })

  it('a probe or listing request body, or a listing sending a handed-out key, fails closed', () => {
    const body = settleCausalProofRequest(
      request({ probe: { requestBody: JSON.stringify({ key: TOKEN }) } }),
    )
    rejects(body, 'probe_sends_capability')
    const url = '/api/records/42/q4-report.csv'
    const index = anon({
      exchangeId: 'index',
      at: 470,
      pathAndQuery: '/api/records/42/',
      requestHeaders: { 'x-listing-key': TOKEN },
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<ul><li><a href="${url}">q4-report.csv</a></li></ul>`,
    })
    const r = settleCausalProofRequest(
      request(
        { ...exportTo(url), trigger: { responseBody: JSON.stringify({ url, key: TOKEN }) } },
        { target: { kind: 'anon_index', index: 'index' } },
        [index],
      ),
    )
    rejects(r, 'anon_index_sends_capability')
  })

  it('a probe carrying any chosen header (own origin / target, or a public value) is never credited (C2)', () => {
    // C2 (S1-C): a chosen header may be the app's identity selector whatever it spells, so only host-volatile
    // transport / trace headers ride a credential-free download (`tests/kernel-exported-artifact-async.test.ts`).
    const r = settleCausalProofRequest(
      request({
        probe: {
          requestHeaders: {
            host: 'app-a.unit.test',
            referer: `${ORIGIN}${csv}`,
            accept: 'text/csv',
            'user-agent': 'Mozilla/5.0',
          },
        },
      }),
    )
    rejects(r, 'probe_sends_chosen_header')
    const publicHint = settleCausalProofRequest(
      request({ probe: { requestHeaders: { 'x-hint': 'refused' } } }),
    )
    rejects(publicHint, 'probe_sends_chosen_header')
  })
})

describe('KU-4 exported_artifact_read: transformed header capabilities (R3-05 review)', () => {
  it('a handed-out key reassembled from its minted halves in a header is capability-gated', () => {
    const r = settleCausalProofRequest(
      request({
        trigger: {
          responseBody: JSON.stringify({
            url: '/api/records/42/export.csv',
            keyId: '9f3a1c7e5b2d4f6a',
            keySecret: '8e0c2b4d6f8a1c3e',
          }),
        },
        probe: { requestHeaders: { 'x-download-key': '9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e' } },
      }),
    )
    rejects(r, 'probe_sends_capability')
  })

  it('an id-like header value no exchange spelled verbatim (a derived signature) is capability-gated', () => {
    const r = settleCausalProofRequest(
      request({
        trigger: {
          responseBody: JSON.stringify({ url: '/api/records/42/export.csv', secret: 'Zq8xW2pL' }),
        },
        probe: { requestHeaders: { 'x-signature': 'b5d1e09a7c3f42e8a6d0c4b2f1e3a597' } },
      }),
    )
    rejects(r, 'probe_sends_capability')
  })

  it('still confirms a probe carrying only host-volatile trace ids', () => {
    const r = settleCausalProofRequest(
      request({
        probe: {
          requestHeaders: {
            'x-kovo-trace-id': '3c9e7a51-0b2d-4f86-9a1e-c4d7b20f6e83',
            traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
            'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0',
            'accept-encoding': 'gzip, deflate, br',
          },
        },
      }),
    )
    assert.equal(r.ok, true, reason(r))
  })
})

interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
for (const [id, side] of [
  ['r305-k1-unfloored-grant-and-csrf-403-fp', 'fp'],
  ['r305-k1-hardened-refusals-noisy-tp', 'tp'],
  ['r305-2b2-single-tenant-scope-unattested-fp', 'fp'],
  ['r305-w1k1r3-undeclared-prg-grant-fp', 'fp'],
  ['r305-w1k1r3-earlier-chosen-file-name-fp', 'fp'],
  ['r305-w1k1r3-earlier-request-noise-tp', 'tp'],
] as const) {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as { readonly side: string; readonly exportedArtifactPins: readonly ArtifactPin[] }
  describe(`${id} corpus pins (@kernel)`, () => {
    it('the case carries both a rejecting and a confirming kernel pin', () => {
      assert.equal(corpus.side, side)
      const sides = new Set(corpus.exportedArtifactPins.map(p => p.side))
      assert.deepEqual([...sides].sort(), ['fp', 'tp'])
    })
    for (const pin of corpus.exportedArtifactPins)
      it(`${pin.side} pin ${pin.id}`, () => {
        assert.equal(pin.expected.confirmed, pin.side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason)
      })
  })
}

describe('KU-4 exported_artifact_read: the grant-window reject names its intruder', () => {
  const grant = (at: number) =>
    owner({ exchangeId: 'grant', at, method: 'POST', pathAndQuery: '/api/records/42/share' })
  it('an undeclared write before the plant, and one inside the window', () => {
    const before = settleCausalProofRequest(request({}, {}, [grant(50)]))
    rejects(before, 'artifact_grant_window_intruded')
    assert.equal(before.ok || !('intruder' in before.unsat) ? null : before.unsat.intruder, 'grant')
    const inside = settleCausalProofRequest(request({}, {}, [grant(320)]))
    rejects(inside, 'artifact_grant_window_intruded')
    const cause = before.ok || inside.ok || !('cause' in inside.unsat) ? null : inside.unsat.cause
    assert.equal(cause?.kind === 'intruder' ? cause.member : null, 'grant')
  })
})
