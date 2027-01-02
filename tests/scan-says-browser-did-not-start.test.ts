/**
 * A scan whose browser cannot start says so, and how to repair it: on the run page, in every report and in the JSON of the `kovo`
 * command. A scan whose browser starts says nothing. The run session, the launcher, Playwright, the store, the server's handlers
 * and the command are the product's own; the browser is a stub executable that ends as a blocked one does. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
// @ts-expect-error untyped zero-dependency CLI module
import { runCli } from '../packages/cli/src/cli.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { CHROMIUM_USERNS_HINT } from '../packages/cli/src/runtime/chromium-userns.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import * as wire from '../packages/cli/src/wire.mjs'
import { createActionContext } from '../src/server/app/action-context.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import type { PlaywrightChromiumLaunchOptions } from '../src/server/boundary/browser/launch.ts'
import { launchChromium } from '../src/server/boundary/browser/scoped-browser.ts'
import { Execution } from '../src/server/execution.ts'
import { createNullTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import { exportReportMarkdown, exportReportText } from '../src/server/report-export.ts'
import { DOCTOR_SANDBOX_HINT, type RunBrowserStarts } from '../src/shared/browser-starts.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { placeRun } from './helpers/place-run.ts'
import { realGrant } from './helpers/real-grant.ts'
import { mountSourceRepo, sourceDirOf } from './helpers/source-repo.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { BrowserStartsNotice } =
  await import('../src/components/run/views/browser-starts-notice.tsx')

const ORIGIN = 'http://127.0.0.1:9'
const SAYS_SOMETHING = /Browser checks did not run/
type Launch = NonNullable<NonNullable<Parameters<typeof launchChromium>[0]>['launch']>

const fakeBrowser = {
  newContext: async () => ({}) as never,
  isConnected: () => true,
  close: async () => undefined,
}

/** Playwright's own launch of an executable that prints `lastWords` and ends. */
function endsSaying(t: TestContext, lastWords: string): Launch {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-blocked-browser-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const executablePath = join(dir, 'chromium')
  writeFileSync(executablePath, `#!/bin/sh\necho '${lastWords}' >&2\nexit 1\n`)
  chmodSync(executablePath, 0o755)
  return async (options: PlaywrightChromiumLaunchOptions) => {
    await chromium.launch({ ...options, env: undefined, executablePath })
    throw new Error('the stub started')
  }
}

/** One scan of the product's own run session; its checks start a browser with each of `launches`. */
async function scan(t: TestContext, launches: readonly Launch[]) {
  const env = holdEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_INSECURE_NO_SANDBOX: undefined,
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  })
  t.after(() => env[Symbol.dispose]())
  const { graph, run, stored } = realGrant(t, { origins: [ORIGIN] })
  const { store } = stored
  mountSourceRepo(store.directory, stored.projectId)
  const seen: { failures: string[] } = { failures: [] }
  await runRunSession(
    graph,
    run,
    {
      ...createNullTurnSource(),
      drive: async () => {
        for (const launch of launches)
          await launchChromium({ env: {}, launch }).catch(
            error => void seen.failures.push(String(error)),
          )
      },
    },
    sourceDirOf(graph.storage, run.id),
  )
  store.writeReport(store.run(run.id), false)
  placeRun(store, run.id, { phase: 'complete', status: 'complete' })
  // After the run: none of its checks.
  await launchChromium({
    env: {},
    launch: async () => Promise.reject(new Error("Executable doesn't exist at /x")),
  }).catch(() => undefined)

  const execution = new Execution(store)
  const context = createActionContext({ store: () => store, execution: () => execution })
  const data = runProjectionRpc.runData(context, { runId: run.id })
  const [report] = data.reports
  assert.ok(report)
  const root = mkdtempSync(join(tmpdir(), 'kovo-browser-note-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  const handlers: Record<string, (ctx: typeof context, data: never) => unknown> = {
    runData: runProjectionRpc.runData,
    exportSarifAction: reportsRpc.exportSarif,
    findingReproductionsAction: reportsRpc.findingReproductions,
  }
  const names = Object.keys(wire.SERVER_FNS)
  const nameOf = new Map(names.map(name => [wire.serverFnId(name) as string, name]))
  const request = async (url: string) => {
    const { pathname, searchParams } = new URL(url)
    const handler = handlers[nameOf.get(pathname.split('/').at(-1)!) ?? '']
    if (!handler) return { status: 404, headers: {}, text: '{}' }
    const asked = wire.decodePayload(JSON.parse(searchParams.get('payload')!)).data as never
    const text = JSON.stringify(wire.encodePayload({ result: await handler(context, asked) }).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  const kovo = async (...args: string[]) => {
    let [stdout, stderr] = ['', '']
    const server = ['--dir', root, '--url', 'http://127.0.0.1:8000', '--token', 'a'.repeat(64)]
    const code = await runCli([...args, ...server], {
      ...{ env: {}, homedir: root, cwd: repo, now: () => 1_800_000_000_000, request },
      ...{ sleep: async () => {}, stdout: (text: string) => void (stdout += text) },
      stderr: (text: string) => void (stderr += text),
    })
    assert.equal(code, 0, stdout + stderr)
    return stdout
  }
  await kovo('runs', 'export', run.id, '--repo', repo)
  const file = (name: string) => readFileSync(join(repo, '.kovo', 'runs', run.id, name), 'utf8')
  const answer = JSON.parse(await kovo('wait', run.id, '--json'))
  const waited = await kovo('wait', run.id)
  await execution.stop()
  return {
    starts: data.browserStarts,
    failures: seen.failures,
    page: renderToStaticMarkup(createElement(BrowserStartsNotice, { starts: data.browserStarts })),
    reports: [
      file('report.md'),
      exportReportMarkdown(store, run.id, report.id).content,
      exportReportText(store, run.id, report.id).content,
      waited,
    ],
    stored: JSON.parse(file('run.json')).browserStarts as RunBrowserStarts,
    answer: answer.data as { message: string; browserStarts: RunBrowserStarts },
  }
}

const textOf = (html: string) => html.replace(/<[^>]+>/g, '').replaceAll('&#x27;', "'")

test('a scan whose browser the system blocks says so everywhere, with the repair of kovo doctor', async t => {
  const blocked = endsSaying(t, 'FATAL:zygote_host_impl_linux.cc(128)] No usable sandbox!')
  const { starts, failures, page, reports, stored, answer } = await scan(t, [blocked, blocked])
  assert.equal(failures.length, 2)
  assert.ok(starts.kind === 'failed')
  assert.deepEqual(starts.causes, ['sandbox_blocked'], 'once, and nothing from after the run')
  const { note } = starts
  assert.match(note, SAYS_SOMETHING)
  assert.ok(note.includes('`kovo doctor`') && note.includes(CHROMIUM_USERNS_HINT), note)
  assert.doesNotMatch(note, /NO_SANDBOX|no-sandbox/)
  assert.equal(textOf(page), note.replaceAll('`', ''))
  for (const report of reports) assert.equal(report.split(note).length, 2, report)
  assert.deepEqual([stored, answer.browserStarts], [starts, starts])
  assert.ok(answer.message.includes(note), answer.message)
})

test('a scan whose browser starts has no notice', async t => {
  const { starts, failures, page, reports, stored, answer } = await scan(t, [
    async () => fakeBrowser,
  ])
  assert.deepEqual([starts, failures, page], [{ kind: 'no_failure_recorded' }, [], ''])
  for (const report of [...reports, answer.message]) assert.doesNotMatch(report, SAYS_SOMETHING)
  assert.deepEqual([stored, answer.browserStarts], [starts, starts])
})

test('a browser that is not installed or lacks libraries is named, and a failure of another kind is not', async t => {
  const libraries = endsSaying(t, 'chromium: error while loading shared libraries: libnss3.so')
  const { starts } = await scan(t, [
    async () => Promise.reject(new Error(`Executable doesn't exist at /${randomUUID()}`)),
    libraries,
    async () => Promise.reject(new Error('Timeout 30000ms exceeded.')),
  ])
  assert.ok(starts.kind === 'failed')
  assert.deepEqual(starts.causes, ['not_installed', 'missing_libraries'])
  assert.match(starts.note, /install chromium`.*install-deps chromium`/)
  assert.doesNotMatch(starts.note, /kovo setup/)

  const other = await scan(t, [endsSaying(t, 'some other end')])
  assert.equal(other.failures.length, 1)
  assert.deepEqual(other.starts, { kind: 'no_failure_recorded' })
})

test('the server repeats the repair of kovo doctor word for word', () => {
  assert.equal(DOCTOR_SANDBOX_HINT, CHROMIUM_USERNS_HINT)
})
