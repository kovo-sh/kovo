/**
 * `set_input_files` browser action contract: in-memory canary files (UTF-8 or base64) populate a real Chromium
 * `<input type="file">` and fire its `change` event with the exact filename, MIME type and bytes; pre-flight
 * validation fails closed with a typed rejection on path-bearing names, an empty file list, non-canonical base64,
 * malformed media types, denylisted content, and a decoded total above the registered codec window.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { Browser } from 'playwright-core'

import { MAX_JSON_PARSE_CHARS } from '../../src/server/core/budgets/run-safety-budgets-transport.ts'
import { SetInputFilesRejectedError } from '../../src/server/boundary/browser/scoped-browser-file-inputs.ts'
import type { SetInputFilesRejectReason } from '../../src/server/boundary/browser/scoped-browser-file-inputs.ts'
import { runInteractiveActions } from '../../src/server/boundary/browser/scoped-browser-interactive.ts'
import type { InteractiveActionContext } from '../../src/server/boundary/browser/scoped-browser-interactive.ts'
import type {
  BrowserInputFile,
  BrowserInteractiveAction,
  PlaywrightPage,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { validateVisitActions } from '../../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import { realGrant } from '../helpers/real-grant.ts'
import { assertLayoutGates } from './_gates.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:13190'
const MARKER = 'kovo-canary-set-input-files-7f3a'
const SVG = `<svg xmlns="http://www.w3.org/2000/svg"><text>${MARKER}</text></svg>`

const FORM =
  '<form><input type="file" id="upload" multiple></form><script>' +
  'window.__seen = null;' +
  'document.getElementById("upload").addEventListener("change", async e => {' +
  '  const out = [];' +
  '  for (const f of e.target.files) out.push({ name: f.name, type: f.type, text: await f.text() });' +
  '  window.__seen = out;' +
  '});</script>'

function svgFile(encoding: BrowserInputFile['encoding']): BrowserInputFile {
  const content = encoding === 'utf8' ? SVG : Buffer.from(SVG, 'utf8').toString('base64')
  return { name: 'canary.svg', mimeType: 'image/svg+xml', content, encoding }
}

/** The grant of a run on the app, and the origin of every refusal the run has stored. */
function recordingGrant(t: TestContext) {
  const { grant, stored } = realGrant(t, { origins: [ORIGIN], capabilityTier: 2 })
  return { grant, denied: () => stored.events('broker.denied').map(({ detail }) => detail.origin) }
}

const neverDestructive = (): boolean => false

function ctx(): InteractiveActionContext {
  return {
    deadline: AbortSignal.timeout(4_000),
    budgetMs: 4_000,
    startedAt: Date.now(),
    xhrRequests: [],
    xhrWaiters: [],
    secrets: [],
    canaryToken: null,
  }
}

function assertRejected(
  t: TestContext,
  files: readonly BrowserInputFile[],
  reason: SetInputFilesRejectReason,
  hasDestructiveInput: (text: string) => boolean = neverDestructive,
): void {
  const { grant, denied } = recordingGrant(t)
  const actions: BrowserInteractiveAction[] = [
    { type: 'set_input_files', selector: '#upload', files },
  ]
  assert.throws(
    () => validateVisitActions(actions, ORIGIN, grant, hasDestructiveInput),
    (err: unknown) => err instanceof SetInputFilesRejectedError && err.reason === reason,
  )
  assert.deepEqual(denied(), [ORIGIN], `${reason} denial is audited`)
}

describe('set_input_files pre-flight validation fails closed', () => {
  test('path-bearing file names are rejected', t => {
    for (const name of [
      '../../etc/passwd',
      'dir/canary.svg',
      'dir\\canary.svg',
      '..',
      '.',
      '',
      'a\nb',
    ]) {
      assertRejected(t, [{ ...svgFile('utf8'), name }], 'invalid_file_name')
    }
  })

  test('an empty file list is rejected', t => {
    assertRejected(t, [], 'empty_files')
  })

  test('non-canonical base64 and malformed media types are rejected', t => {
    assertRejected(t, [{ ...svgFile('base64'), content: 'not base64!' }], 'invalid_encoding')
    assertRejected(t, [{ ...svgFile('base64'), content: 'QUJD=' }], 'invalid_encoding')
    assertRejected(t, [{ ...svgFile('utf8'), mimeType: 'image' }], 'invalid_mime_type')
    assertRejected(
      t,
      [{ ...svgFile('utf8'), mimeType: 'text/plain; charset=utf-8' }],
      'invalid_mime_type',
    )
  })

  test('decoded totals above the registered codec window are rejected', t => {
    const half = Math.floor(MAX_JSON_PARSE_CHARS / 2) + 1
    const big = (name: string): BrowserInputFile => ({
      name,
      mimeType: 'text/plain',
      content: Buffer.alloc(half, 0x61).toString('base64'),
      encoding: 'base64',
    })
    assertRejected(t, [big('a.txt'), big('b.txt')], 'byte_budget_exceeded')
  })

  test('denylisted decoded content is rejected (base64 is no bypass)', t => {
    const shell = Buffer.from('<?php echo 1; ?>', 'utf8').toString('base64')
    assertRejected(
      t,
      [{ name: 'x.php', mimeType: 'text/plain', content: shell, encoding: 'base64' }],
      'blocked_content',
    )
    assertRejected(t, [svgFile('base64')], 'blocked_content', text => text.includes(MARKER))
  })

  test('canonical in-budget files pass', t => {
    const { grant, denied } = recordingGrant(t)
    const actions: BrowserInteractiveAction[] = [
      { type: 'set_input_files', selector: '#upload', files: [svgFile('utf8'), svgFile('base64')] },
    ]
    validateVisitActions(actions, ORIGIN, grant, neverDestructive)
    assert.deepEqual(denied(), [])
  })

  test('a rejecting setInputFiles fails the action closed (no DOM fallback)', async () => {
    const page = {
      setInputFiles: async () => {
        throw new Error('input not found')
      },
    } as unknown as PlaywrightPage
    const actions: BrowserInteractiveAction[] = [
      { type: 'set_input_files', selector: '#upload', files: [svgFile('utf8')] },
    ]
    const { actionResults } = await runInteractiveActions(page, actions, ctx())
    assert.equal(actionResults.length, 1)
    assert.equal(actionResults[0]?.ok, false)
    assert.match(actionResults[0]?.detail ?? '', /input not found/)
  })
})

let browser: Browser | null = null
before(async () => {
  if (existsSync(chromium.executablePath())) browser = await chromium.launch()
})
after(async () => {
  await browser?.close()
})

async function runOnForm(t: TestContext, files: BrowserInputFile[]) {
  assert.ok(browser)
  const context = await browser.newContext()
  t.after(() => context.close())
  const page = await context.newPage()
  await page.setContent(FORM)
  await assertLayoutGates(page, { label: 'set_input_files form', cta: '#upload' })
  const scoped = page as unknown as PlaywrightPage
  const actions: BrowserInteractiveAction[] = [
    { type: 'set_input_files', selector: '#upload', files },
  ]
  const { actionResults } = await runInteractiveActions(scoped, actions, ctx())
  await page.waitForFunction(() => (window as unknown as { __seen: unknown }).__seen !== null)
  const seen = await page.evaluate(() => (window as unknown as { __seen: unknown }).__seen)
  await assertLayoutGates(page, { label: 'set_input_files form after change' })
  return { outcome: actionResults[0], seen }
}

describe('set_input_files drives a real Chromium file input', () => {
  for (const encoding of ['utf8', 'base64'] as const) {
    test(`${encoding} canary file reaches the change event verbatim`, async t => {
      if (!browser) return t.skip('chromium not installed')
      const { outcome, seen } = await runOnForm(t, [svgFile(encoding)])
      assert.deepEqual(seen, [{ name: 'canary.svg', type: 'image/svg+xml', text: SVG }])
      assert.equal(outcome?.ok, true)
      const bytes = Buffer.byteLength(SVG, 'utf8')
      assert.deepEqual(outcome?.data, {
        selector: '#upload',
        files: [{ name: 'canary.svg', mimeType: 'image/svg+xml', bytes }],
        totalBytes: bytes,
      })
      assert.ok(!JSON.stringify(outcome).includes(MARKER), 'telemetry never carries file content')
    })
  }
})
