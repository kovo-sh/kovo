/**
 * Benign UI-crawl safety regression: the WireTap classifier hard-aborts destructive requests and admits benign
 * framework-RPC creates.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { classifyBrowserHttpRequest } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'

const APP = 'https://app.crawl.example'

// ---- WireTap classifier --------------------------------------------------------------------------------------------

function classify(method: string, path: string, body?: string) {
  return classifyBrowserHttpRequest({
    method,
    url: `${APP}${path}`,
    ...(body !== undefined ? { body } : {}),
    tier: 2,
    canRead: origin => origin === APP,
    allowLocalLab: false,
    scopePolicy: undefined,
    harvestMode: 'safe_interactive',
  })
}

describe('safe_interactive WireTap classifier aborts destructive requests', () => {
  test('any DELETE is hard-aborted', () => {
    const del = classify('DELETE', '/api/projects/42')
    assert.equal(del.allowed, false)
    assert.equal(del.reason, 'harvest_delete_blocked')
  })

  test('benign framework-RPC creates stay admitted (control)', () => {
    assert.equal(
      classify('POST', '/api/trpc/project.create', '{"json":{"name":"a"}}').allowed,
      true,
    )
    const create = JSON.stringify({ query: 'mutation C { createProject(name: "a") { id } }' })
    assert.equal(classify('POST', '/graphql', create).allowed, true)
  })
})
