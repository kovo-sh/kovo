/**
 * The screened in-memory `set_input_files` action of an isolated visit, over the real bounded lease pool. The port fake runs
 * the REAL pre-flight `validateVisitActions` and the REAL interactive runner against a recording page, so the tests
 * pin in-memory payload custody (exact bytes, no path form), media-type / basename / byte-budget rejections, the
 * destructive-content screen, and that every session — accepted or rejected — closes its browser lease.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'

import { createBoundedBrowserPort, createBrowserPort } from '../src/server/boundary/browser/port.ts'
import type { BrowserScope } from '../src/server/boundary/browser/port.ts'
import { SetInputFilesRejectedError } from '../src/server/boundary/browser/scoped-browser-file-inputs.ts'
import type { SetInputFilesRejectReason } from '../src/server/boundary/browser/scoped-browser-file-inputs.ts'
import { runInteractiveActions } from '../src/server/boundary/browser/scoped-browser-interactive.ts'
import type {
  BrowserInteractiveAction,
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightFilePayload,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { validateVisitActions } from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import type { RuntimeBrowserInputFile } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { realGrant } from './helpers/real-grant.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:13191'
const MARKER = 'kovo-canary-input-fakes-91c0'
const SVG = `<svg xmlns="http://www.w3.org/2000/svg"><text>${MARKER}</text></svg>`

interface UploadCall {
  readonly selector: string
  readonly files: readonly PlaywrightFilePayload[]
  readonly options: { strict: true; timeout: number }
}

interface Harness {
  readonly uploads: UploadCall[]
  /** The origin of every denial the run has stored. */
  denied(): unknown[]
  readonly leases: { opened: number; closed: number }
  run(actions: BrowserInteractiveAction[]): Promise<BrowserVisitResult>
}

function recordingPage(uploads: UploadCall[]): PlaywrightPage {
  const other = (): never => assert.fail('a file step uses no other call of the page')
  return {
    url: () => `${ORIGIN}/upload`,
    setInputFiles: async (selector, files, options) => {
      uploads.push({ selector, files, options })
    },
    ...{ on: other, goto: other, waitForTimeout: other, title: other, evaluate: other },
    close: other,
  }
}

function visitResult(actionResults: BrowserVisitResult['actionResults']): BrowserVisitResult {
  const result = {
    ...QUIESCED_VISIT_OUTCOME,
    origin: ORIGIN,
    finalUrl: `${ORIGIN}/upload`,
    title: 'upload',
    status: 200,
    domSnippet: '<form></form>',
    xhrRequests: [],
    consoleMessages: [],
    actionResults,
  }
  return result as unknown as BrowserVisitResult
}

function harness(
  t: TestContext,
  hasDestructiveInput: (text: string) => boolean = () => false,
): Harness {
  const uploads: UploadCall[] = []
  const leases = { opened: 0, closed: 0 }
  const port = createBrowserPort({
    openBrowser: async (_scope: BrowserScope) => {
      leases.opened += 1
      return {
        browser: {
          openLivePage: unexpectedHandleLivePage,
          visitPage: async (req: BrowserVisitRequest, grant: Grant) => {
            const actions = req.actions ?? []
            validateVisitActions(
              actions,
              `${req.origin}${req.pathAndQuery}`,
              grant,
              hasDestructiveInput,
            )
            const { actionResults } = await runInteractiveActions(recordingPage(uploads), actions, {
              deadline: AbortSignal.timeout(4_000),
              budgetMs: 4_000,
              startedAt: Date.now(),
              xhrRequests: [],
              xhrWaiters: [],
              secrets: [],
            })
            return visitResult(actionResults)
          },
        },
        close: async () => {
          leases.closed += 1
        },
      }
    },
  })
  const { grant, stored } = realGrant(t, { origins: [ORIGIN], capabilityTier: 2 })
  const pool = createBoundedBrowserPort(port, 1)
  return {
    uploads,
    denied: () => stored.events('broker.denied').map(({ detail }) => detail.origin),
    leases,
    run: async actions => {
      const { scopePolicy } = grant
      await using lease = await pool.open({ allowedOrigins: [ORIGIN], scopePolicy })
      return await lease.browser.visitPage(
        {
          ...{ runId: scopePolicy?.runId ?? null, origin: ORIGIN, pathAndQuery: '/upload' },
          ...{ universe: CANONICAL_LOGIN, requestGuard: UNGUARDED_REQUESTS, actions },
        },
        grant,
        lease.signal,
      )
    },
  }
}

function svgFile(encoding: RuntimeBrowserInputFile['encoding']): RuntimeBrowserInputFile {
  const content = encoding === 'utf8' ? SVG : Buffer.from(SVG, 'utf8').toString('base64')
  return { name: 'canary.svg', mimeType: 'image/svg+xml', content, encoding }
}

function uploadStep(files: readonly RuntimeBrowserInputFile[]): BrowserInteractiveAction {
  return { type: 'set_input_files', selector: '#upload', files }
}

async function assertSessionRejected(
  h: Harness,
  files: readonly RuntimeBrowserInputFile[],
  reason: SetInputFilesRejectReason,
): Promise<void> {
  await assert.rejects(
    h.run([uploadStep(files)]),
    (err: unknown) => err instanceof SetInputFilesRejectedError && err.reason === reason,
  )
  assert.equal(h.uploads.length, 0, `${reason}: no payload ever reaches the page`)
  assert.deepEqual(h.denied().at(-1), ORIGIN, `${reason}: the denial is audited`)
  assert.equal(h.leases.closed, h.leases.opened, `${reason}: the lease is torn down`)
}

describe('setInputFiles session step uploads in-memory screened payloads', () => {
  test('utf8 and base64 files reach the page as exact in-memory buffers under a strict selector', async t => {
    const h = harness(t)
    const result = await h.run([uploadStep([svgFile('utf8'), svgFile('base64')])])
    assert.deepEqual(
      result.actionResults?.map(a => [a.type, a.ok]),
      [['set_input_files', true]],
    )
    assert.equal(h.uploads.length, 1)
    const call = h.uploads[0]
    assert.ok(call)
    assert.equal(call.selector, '#upload')
    assert.equal(call.options.strict, true)
    assert.ok(call.options.timeout > 0 && call.options.timeout <= 5_000)
    for (const file of call.files) {
      assert.deepEqual(Object.keys(file).sort(), ['buffer', 'mimeType', 'name'], 'no path form')
      assert.equal(file.name, 'canary.svg')
      assert.equal(file.mimeType, 'image/svg+xml')
      assert.equal(file.buffer.toString('utf8'), SVG)
    }
    assert.deepEqual(h.leases, { opened: 1, closed: 1 })
  })
})

describe('setInputFiles session step fails closed before any upload', () => {
  test('non-RFC 6838 media types are rejected', async t => {
    const h = harness(t)
    for (const mimeType of ['svg', 'image/', 'image/svg+xml; charset=utf-8', '']) {
      await assertSessionRejected(h, [{ ...svgFile('utf8'), mimeType }], 'invalid_mime_type')
    }
  })

  test('path-bearing names and non-canonical base64 are rejected', async t => {
    const h = harness(t)
    for (const name of ['../canary.svg', 'dir/canary.svg', 'c:\\canary.svg', '..', ' canary.svg']) {
      await assertSessionRejected(h, [{ ...svgFile('utf8'), name }], 'invalid_file_name')
    }
    await assertSessionRejected(
      h,
      [{ ...svgFile('base64'), content: 'not base64!' }],
      'invalid_encoding',
    )
    await assertSessionRejected(h, [], 'empty_files')
  })

  test('a decoded total above the registered codec window is rejected, never truncated', async t => {
    const h = harness(t)
    const half = Math.floor(MAX_JSON_PARSE_CHARS / 2) + 1
    const big = (name: string): RuntimeBrowserInputFile => ({
      name,
      mimeType: 'text/plain',
      content: 'a'.repeat(half),
      encoding: 'utf8',
    })
    await assertSessionRejected(h, [big('a.txt'), big('b.txt')], 'byte_budget_exceeded')
  })

  test('destructive or webshell content is screened on name and decoded bytes', async t => {
    const h = harness(t, text => text.includes(MARKER))
    await assertSessionRejected(h, [svgFile('base64')], 'blocked_content')
    await assertSessionRejected(
      h,
      [{ name: `${MARKER}.txt`, mimeType: 'text/plain', content: 'ok', encoding: 'utf8' }],
      'blocked_content',
    )
  })

  test('a rejected session leaves the lease pool reusable for the next session', async t => {
    const h = harness(t)
    await assertSessionRejected(h, [{ ...svgFile('utf8'), mimeType: 'nope' }], 'invalid_mime_type')
    const result = await h.run([uploadStep([svgFile('utf8')])])
    assert.equal(result.actionResults?.[0]?.ok, true)
    assert.equal(h.uploads.length, 1)
    assert.deepEqual(h.leases, { opened: 2, closed: 2 })
  })
})
