/**
 * Handle teardown for verify-side external handles: the upload→render Playwright page is closed exactly once on
 * every exit (navigation/binding throws included), and a local `kovo_verify` candidate never spawns once its
 * signal is aborted and is reaped as a whole process group (grandchildren included) on abort/timeout.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  runUploadBrowserChoreo,
  type UploadPlaywrightPage,
} from '../src/server/verify/inline/upload-browser-choreo.ts'
import { runCandidateLocally } from '../src/server/verify/script/verify-runner.ts'

function fakePlaywright(fail: { readonly goto?: boolean; readonly binding?: boolean }) {
  const counts = { opened: 0, closed: 0 }
  let upload = 0
  return {
    counts,
    playwright: {
      async brokeredUpload() {
        upload += 1
        return { exchangeId: `upload_${upload}`, status: 201 }
      },
      async openPage(): Promise<UploadPlaywrightPage> {
        counts.opened += 1
        return {
          async exposeBinding() {
            if (fail.binding) throw new Error('binding install crashed')
          },
          async goto() {
            if (fail.goto) throw new Error('navigation timeout')
            return { status: () => 200, headers: () => ({ 'content-type': 'text/html' }) }
          },
          async evaluate<T>(): Promise<T> {
            return '' as T
          },
          async close() {
            counts.closed += 1
          },
        }
      },
    },
  }
}

const choreoArgs = {
  runId: 'run_handle_teardown',
  targetOrigin: 'http://127.0.0.1:9',
  vulnClass: 'xss_stored',
  uploadPath: '/api/uploads',
  renderPathTemplate: '/uploads/latest',
  timeoutMs: 1_000,
}

describe('upload→render Playwright page teardown', () => {
  for (const [label, fail] of [
    ['goto', { goto: true }],
    ['exposeBinding', { binding: true }],
  ] as const) {
    test(`${label} throw still closes the opened page exactly once`, async () => {
      const fake = fakePlaywright(fail)
      await assert.rejects(runUploadBrowserChoreo({ ...choreoArgs, playwright: fake.playwright }))
      assert.equal(fake.counts.opened, 1)
      assert.equal(fake.counts.closed, 1)
    })
  }

  test('a clean render closes each page exactly once', async () => {
    const fake = fakePlaywright({})
    await runUploadBrowserChoreo({ ...choreoArgs, playwright: fake.playwright })
    assert.ok(fake.counts.opened >= 2)
    assert.equal(fake.counts.closed, fake.counts.opened)
  })
})

describe('local verify candidate process teardown', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-handle-teardown-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const sdkDir = join(scratch, 'sdk')
  mkdirSync(sdkDir, { recursive: true })
  writeFileSync(join(sdkDir, 'kovo_verify.ts'), 'export {}\n')
  const candidate = {
    name: 'c.ts',
    runtime: 'ts' as const,
    code: 'return ctx.result({ title: "t" })',
  }
  const baseOptions = {
    socketPath: join(scratch, 's'),
    tokenPath: join(scratch, 't'),
    contextPath: join(scratch, 'c'),
    nonce: 'nonce_handle_teardown',
    sdkDir,
  }

  function shim(name: string, body: string): string {
    const path = join(scratch, name)
    writeFileSync(path, `#!/bin/sh\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }

  function alive(pid: number): boolean {
    try {
      process.kill(pid, 0)
      return true
    } catch {
      return false
    }
  }

  async function waitGone(pid: number): Promise<boolean> {
    for (let i = 0; i < 40; i += 1) {
      if (!alive(pid)) return true
      await delay(50)
    }
    return false
  }

  async function grandchildPid(pidFile: string): Promise<number> {
    for (let i = 0; i < 60; i += 1) {
      if (existsSync(pidFile)) {
        const pid = Number(readFileSync(pidFile, 'utf8').trim())
        if (Number.isSafeInteger(pid) && pid > 0) return pid
      }
      await delay(25)
    }
    throw new Error('grandchild never started')
  }

  test('a pre-aborted signal spawns nothing and reports a timed-out attempt', async () => {
    const marker = join(scratch, 'spawned.marker')
    const controller = new AbortController()
    controller.abort()
    const out = await runCandidateLocally(candidate, {
      ...baseOptions,
      nodePath: shim('marker.sh', `touch '${marker}'`),
      signal: controller.signal,
    })
    assert.equal(out.timedOut, true)
    assert.equal(out.result, null)
    assert.equal(existsSync(marker), false, 'candidate process must never be spawned')
  })

  test('abort reaps the grandchild the candidate forked', async () => {
    const pidFile = join(scratch, 'abort.pid')
    const controller = new AbortController()
    const running = runCandidateLocally(candidate, {
      ...baseOptions,
      nodePath: shim('abort.sh', `sleep 30 &\necho $! > '${pidFile}'\nwait`),
      signal: controller.signal,
      timeoutMs: 30_000,
    })
    const pid = await grandchildPid(pidFile)
    assert.equal(alive(pid), true)
    const abortedAt = Date.now()
    controller.abort()
    const out = await running
    assert.equal(out.timedOut, true)
    assert.ok(
      Date.now() - abortedAt < 3_000,
      'an orphaned grandchild holding the stdio pipes stalls the attempt',
    )
    assert.equal(await waitGone(pid), true, 'grandchild must not be orphaned after abort')
  })

  test('timeout reaps the grandchild the candidate forked', async () => {
    const pidFile = join(scratch, 'timeout.pid')
    const startedAt = Date.now()
    const out = await runCandidateLocally(candidate, {
      ...baseOptions,
      nodePath: shim('timeout.sh', `sleep 30 &\necho $! > '${pidFile}'\nwait`),
      timeoutMs: 400,
    })
    assert.equal(out.timedOut, true)
    assert.ok(
      Date.now() - startedAt < 3_000,
      'an orphaned grandchild holding the stdio pipes stalls the attempt',
    )
    const pid = await grandchildPid(pidFile)
    assert.equal(await waitGone(pid), true, 'grandchild must not be orphaned after timeout')
  })
})
