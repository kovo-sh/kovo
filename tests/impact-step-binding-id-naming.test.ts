// @kernel @fixes PMR-92B358965831
/**
 * PMR-92B358965831: the kernel had two "does this step name a created id" checks: `requestMayNameId` /
 * `responseMayNameId` (impact-step-binding, used by `readsCreatedObject`) and `requestCarriesId` / `stepMentionsId`
 * (oracle-invariants-4, the host-transcript freshness check). They disagreed, so one decision could call an id fresh
 * on one copy and named on the other. One primitive (`requestMayNameId` / `stepMayNameId`) now serves both. Pins:
 * planes only the newer copy saw (request headers, `;` queries) veto transcript freshness, and planes only the older
 * copy saw (a response whose JSON is `null`, escaped JSON text, a request body repeating a JSON key) veto
 * `readsCreatedObject`. A genuinely fresh id still persists.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  readsCreatedObject,
  stepMayNameId,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import { findPersistence } from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import { resourceIdsInJson } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

const ADMIN: ActorIdentity = {
  handle: 'admin_b',
  role: 'admin',
  tenant: 'tenant-b',
  auth: 'bearer',
  sameSite: null,
}
const NEW = 'u_9Nw4QzLpHx'
const ESCAPED_NEW = `\\u0075${NEW.slice(1)}` // JSON text spelling `u` as an escape

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  json: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status: 200,
  actor: ADMIN,
  route: path,
  pathAndQuery: path,
  json,
  body: JSON.stringify(json),
})

const before = step('before', 'control', 'GET', '/api/settings', { theme: 'dark' })
const probe = step('prb', 'probe', 'POST', '/api/users', { id: NEW, display_name: 'Zed' })
const after = step('after', 'control', 'GET', `/api/users/${NEW}`, { id: NEW, display_name: 'Zed' })
const persisted = (allTranscriptSteps: ImpactStep[]) =>
  findPersistence({ impactClass: 'csrf', steps: [before, probe, after], allTranscriptSteps }, probe)
const created = (prior: ImpactStep) =>
  readsCreatedObject([prior, before, probe, after], probe, after, resourceIdsInJson)

describe('PMR-92B358965831: one id-naming primitive for created-object freshness', () => {
  test('true-positive twin: an id unseen anywhere before the probe persists on both paths', () => {
    const r = persisted([before, probe, after])
    assert.equal(r.persisted, true, r.reason)
    assert.equal(created(step('x', 'control', 'GET', '/api/me', { theme: 'dark' })), true)
  })

  test('an uncited pre-probe step naming the id in a request header is not fresh', () => {
    const seen = {
      ...step('seen', 'control', 'GET', '/api/me', { ok: true }),
      requestHeaders: { 'x-ref': NEW },
    }
    assert.equal(persisted([seen, before, probe, after]).persisted, false)
  })

  test('an uncited pre-probe step naming the id in a `;`-delimited query pair is not fresh', () => {
    const seen = step('seen', 'control', 'GET', `/api/me?a=1;ref=${NEW}`, { ok: true })
    assert.equal(persisted([seen, before, probe, after]).persisted, false)
  })

  test('a prior response with null JSON whose text names the id vetoes readsCreatedObject', () => {
    const seen = { ...step('seen', 'control', 'GET', '/api/me', null), body: `see ${NEW}` }
    assert.equal(stepMayNameId(seen, NEW, resourceIdsInJson), true)
    assert.equal(created(seen), false)
  })

  test('a prior unparsed JSON response spelling the id with an escape vetoes readsCreatedObject', () => {
    const seen: ImpactStep = {
      ...step('seen', 'control', 'GET', '/api/me', undefined),
      body: `{"ref":"${ESCAPED_NEW}"}`,
    }
    assert.equal(created(seen), false)
  })

  test('a prior request body repeating a JSON key (folded reading) vetoes readsCreatedObject', () => {
    const seen: ImpactStep = {
      ...step('seen', 'control', 'POST', '/api/notes/7', { ok: true }),
      requestBody: `{"ref":"${ESCAPED_NEW}","ref":"x"}`,
    }
    assert.equal(created(seen), false)
  })

  test('R3-05: a malformed percent escape in a sibling form field never hides a percent-encoded id', () => {
    const encoded = `%75${NEW.slice(1)}`
    const seen: ImpactStep = {
      ...step('seen', 'control', 'POST', '/api/notes', { ok: true }),
      requestBody: `note=100%&id=${encoded}`,
    }
    assert.equal(stepMayNameId(seen, NEW, resourceIdsInJson), true)
    assert.equal(persisted([seen, before, probe, after]).persisted, false)
    assert.equal(created(seen), false)

    const semi: ImpactStep = {
      ...step('semi', 'control', 'POST', '/api/notes', { ok: true }),
      requestBody: `a=1;id=${encoded}`,
    }
    assert.equal(persisted([semi, before, probe, after]).persisted, false)
    assert.equal(created(semi), false)
  })

  test('R3-05: a parsed JSON response naming the id in a URL query leaf or standalone token is not fresh', () => {
    const urlLeaf = step('seen', 'control', 'GET', '/api/dashboard', {
      next: `/api/users?id=${NEW}`,
    })
    assert.equal(stepMayNameId(urlLeaf, NEW, resourceIdsInJson), true)
    assert.equal(persisted([urlLeaf, before, probe, after]).persisted, false)
    assert.equal(created(urlLeaf), false)

    const textLeaf = step('seen2', 'control', 'GET', '/api/dashboard', {
      summary: `active user ${NEW}`,
    })
    assert.equal(persisted([textLeaf, before, probe, after]).persisted, false)
    assert.equal(created(textLeaf), false)
  })

  test('R3-05: structured headers (cookie, ETag, fragment-bearing Location) veto freshness; benign prose %/? stays TP', () => {
    const cookieSeen: ImpactStep = {
      ...step('ck', 'control', 'GET', '/api/me', { ok: true }),
      requestHeaders: { cookie: `target=${NEW}; sid=abc` },
    }
    const etagSeen: ImpactStep = {
      ...step('et', 'control', 'GET', '/api/me', { ok: true }),
      responseHeaders: { etag: `"${NEW}"` },
    }
    const locFragSeen: ImpactStep = {
      ...step('lf', 'control', 'GET', '/api/redirect', undefined),
      body: '',
      responseHeaders: { location: `/api/users/${NEW}#details` },
    }
    for (const seen of [cookieSeen, etagSeen, locFragSeen]) {
      assert.equal(persisted([seen, before, probe, after]).persisted, false, seen.id)
      assert.equal(created(seen), false, seen.id)
    }

    const benign: ImpactStep = {
      ...step('benign', 'control', 'POST', '/api/notes', { faq: 'Why? 50% off', page: 1 }),
      requestBody: 'note=100% discount',
    }
    assert.equal(persisted([benign, before, probe, after]).persisted, true)
    assert.equal(created(benign), true)
  })
})
