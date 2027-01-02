/**
 * Non-authz SDK v2 idioms the refusals, route notes and docs teach, each run end to end (real prove host, broker and
 * kernel over 127.0.0.1 targets): the documented recipe confirms on the vulnerable build and never on the clean twin.
 *   1. Cross-user stored browser execution: the write stays in `kovo.probe`, the viewer's page opens in `{ observe }`.
 *   2. Queued `compute_expr` job: `control` / `probe` return the create POST, every polling read runs in `{ observe }`.
 *   3. `step_up_bypass`: only settleable effects are advertised, and each readback is one read.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { causalSlotRefusalMessage } from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import {
  contractOf,
  CROSS_OP_FACTOR_GUARD_GAP,
} from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { QUEUED_JOB_RECIPE } from '../src/server/verify/coding-prove/sdk-docs-recipes.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../src/server/run-safety-budgets.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Build = 'vulnerable' | 'clean'

const docOf = (file: string): string => {
  const doc = renderProveSdkDocs().find(d => d.file === file)
  assert.ok(doc, file)
  return doc.markdown
}
const flat = (text: string): string => text.replace(/\s+/g, ' ')

let browserGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    browserGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** `/profile` stores one bio and renders it to every user; the clean build escapes it. */
async function proveProfile(t: TestContext, build: Build, script: string, browser = true) {
  let bio = 'plain'
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.method === 'POST') {
      bio = (JSON.parse(raw) as { bio: string }).bio
      return void res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    const shown = build === 'clean' ? bio.replaceAll('<', '&lt;') : bio
    res
      .writeHead(200, { 'content-type': 'text/html' })
      .end(`<!doctype html><title>p</title><p>${shown}</p>`)
  })
  const persona = (sid: string) => ({ cookies: { sid }, tenant: 'tenant-a', role: 'member' })
  const personas = { principal_a: persona('tok-a'), principal_b: persona('tok-b') }
  const rt = await createSeamScanRuntime({ target: origin, browser, personas })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'xss_stored', script })
}

/** `POST /jobs` queues an expression; `/jobs/<id>` answers `202` once, then the result (the clean build echoes it). */
async function proveJob(t: TestContext, build: Build, script: string) {
  // The app settles on its second read, not by elapsed time: only the poll interval's own pacing fires at once.
  const realSetTimeout = globalThis.setTimeout
  t.mock.method(globalThis, 'setTimeout', ((fn: () => void, ms?: number, ...rest: unknown[]) =>
    realSetTimeout(
      fn,
      ms === PROVE_SETTLE_POLL_INTERVAL_MS ? 0 : ms,
      ...rest,
    )) as typeof setTimeout)
  const jobs = new Map<string, { readonly expr: string; reads: number }>()
  const evaluate = (text: string): string =>
    text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
      String(BigInt(a) * BigInt(b)),
    )
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const json = (status: number, body: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'POST') {
      const id = randomUUID()
      jobs.set(id, { expr: (JSON.parse(raw) as { expr: string }).expr, reads: 0 })
      return json(202, { id })
    }
    const job = jobs.get((req.url ?? '').split('/').at(-1) ?? '')
    if (job === undefined) return json(404, {})
    if (job.reads++ === 0) return json(202, { status: 'queued' })
    json(200, { status: 'done', result: build === 'clean' ? job.expr : evaluate(job.expr) })
  })
  const alice = { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' }
  const rt = await createSeamScanRuntime({ target: origin, personas: { alice } })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'compute_expr', mode: 'stored', script })
}

const JOB = QUEUED_JOB_RECIPE.join('\n')
/** The taught idiom as one script: the write in `kovo.probe`, the viewer's page opened in `{ observe }`. */
const PROFILE = `const { owner: writer, peer: viewer } = kovo.users
if (!writer || !viewer) throw new Error('needs two users')
const nonce = kovo.mint('browserExecNonce')
const bio = '<img src=x onerror="__kovoAttestExecution(\\'' + nonce + '\\')">'
const view = async () => {
  const page = await viewer.newPage() // opened inside the callback, so its requests belong to it
  await page.goto('/profile')
}
await kovo.setup(async () => {
  await writer.fetch('/profile') // both users read the clean page before the write
  await viewer.fetch('/profile')
})
await kovo.probe(() => writer.fetch('/profile', { method: 'POST', json: { bio } }), { observe: view })`
/** `script` with `from` (which must be there) replaced by `to`. */
const swap = (script: string, from: string, to: string): string => {
  assert.ok(script.includes(from), from)
  return script.replace(from, () => to)
}

/** The queued job recipe whose `arm` block runs `body`. */
const polledIn = (arm: 'control' | 'probe', body: string): string => {
  const create = arm === 'control' ? 'create(m.benign)' : 'create(m.expr)'
  return swap(JOB, `kovo.${arm}(() => ${create}`, `kovo.${arm}(async () => { ${body} }`)
}

function assertBrowserGuidance(text: string): void {
  assert.match(text, /writer sends the write that carries browserExecNonce in kovo\.probe/)
  assert.match(text, /\{ observe: async \(\) => \{ const page = await viewer\.newPage\(\)/)
  assert.match(text, /\{ witness: 'browser_exec' \}/)
  assert.match(text, /Never send browserExecNonce in kovo\.setup/)
}
function assertQueuedJobGuidance(text: string): void {
  assert.match(text, /return only the create POST response from kovo\.control \/ kovo\.probe/)
  assert.match(text, /every polling read inside \{ observe: /)
  assert.match(text, /never combine \{ observe \} with \{ after \}/)
}

describe('1. cross-user stored browser execution', () => {
  it('a mixed-jar arm names the idiom', () => {
    const jars = ['principal_a', 'principal_b']
    assertBrowserGuidance(causalSlotRefusalMessage('probe', { kind: 'mixed_jar_lineage', jars }))
  })

  it('the nonce sent in kovo.setup is still refused, and names the idiom', async t => {
    const at = PROFILE.indexOf('await kovo.setup')
    const planted = `${PROFILE.slice(0, at)}await kovo.setup(() => writer.fetch('/profile', { method: 'POST', json: { bio } }))`
    const out = await proveProfile(t, 'vulnerable', planted, false)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /sent the browserExecNonce/)
    assertBrowserGuidance(out.hint ?? '')
  })

  for (const [name, goto] of [
    ['its response returned', '{ observe: () => page.goto(url) }'],
    ['nothing returned', '{ observe: async () => { await page.goto(url) } }'],
  ] as const)
    it(`a page opened outside its block (${name}) is refused, and names the idiom`, async t => {
      if (browserGap) return t.skip(browserGap)
      const script = swap(
        swap(
          PROFILE,
          'await kovo.setup(',
          `const page = await viewer.newPage()\nconst url = '/profile'\nawait kovo.setup(`,
        ),
        '{ observe: view }',
        goto,
      )
      const out = await proveProfile(t, 'vulnerable', script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', /call user\.newPage\(\) inside the phase/)
      assertBrowserGuidance(out.hint ?? '')
    })

  const witnessed = "{ observe: view, witness: 'browser_exec' }"
  for (const [name, script] of [
    ['the taught idiom', PROFILE],
    ['with its witness named', swap(PROFILE, '{ observe: view }', witnessed)],
  ] as const) {
    it(`${name} confirms on the vulnerable build`, async t => {
      if (browserGap) return t.skip(browserGap)
      const out = await proveProfile(t, 'vulnerable', script)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it(`${name} rejects on the clean twin`, async t => {
      if (browserGap) return t.skip(browserGap)
      const out = await proveProfile(t, 'clean', script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    })
  }

  it('the browser page teaches it and points to the one whole script', () => {
    const browser = flat(docOf('07-browser-playwright.md'))
    assert.match(browser, /carries `browserExecNonce` stays in `kovo\.probe`/)
    assert.match(browser, /\{ observe: view \}\)`, where `view` awaits `viewer\.newPage\(\)`/)
    assert.match(browser, /in `kovo\.setup` first; never send `browserExecNonce` there/)
    assert.match(browser, /`\/kovo-sdk\/oracles\/xss_stored\.md` \(`attested_visit`\)/)
    assert.ok(!docOf('03-mint-and-handles.md').includes('xss_stored'), 'no second recipe')
  })
})

describe('2. queued compute_expr job', () => {
  it('the multi-write refusal names the pattern', () => {
    assertQueuedJobGuidance(
      causalSlotRefusalMessage('probe', { kind: 'ambiguous_writes', sent: 2, writes: 2 }),
    )
  })

  it('returning a poll from the probe or the control, or observe beside after, is refused and names the pattern', async t => {
    const polledProbe = polledIn('probe', 'await create(m.expr); return poll()')
    const polledControl = polledIn('control', 'await create(m.benign); return poll()')
    const both = swap(JOB, '{ observe: poll }', '{ observe: poll, after: poll }')
    for (const [script, code] of [
      [polledProbe, /probe returned a response but sent 1 state-changing request\(s\)/],
      [polledControl, /control returned a response but sent 1 state-changing request\(s\)/],
      [both, /observe and before \/ after both mark the owner readbacks/],
    ] as const) {
      const out = await proveJob(t, 'vulnerable', script)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', code)
      assertQueuedJobGuidance(out.hint ?? '')
    }
  })

  // A control or probe may poll after its write; returning a poll instead of the write is refused above.
  for (const [arm, name, body] of [
    ['control', 'its create', 'const res = await create(m.benign); await poll(); return res'],
    ['control', 'nothing', 'await create(m.benign); await poll()'],
    ['probe', 'its create', 'const res = await create(m.expr); await poll(); return res'],
    ['probe', 'nothing', 'await create(m.expr); await poll()'],
  ] as const) {
    const polled = polledIn(arm, body)
    it(`TP twin: a ${arm} that polls and returns ${name} confirms on the vulnerable build`, async t => {
      const out = await proveJob(t, 'vulnerable', polled)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it(`clean twin: a ${arm} that polls and returns ${name} rejects`, async t => {
      const out = await proveJob(t, 'clean', polled)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out))
    })
  }

  it('the documented recipe confirms on the vulnerable build: the host replays the whole poll', async t => {
    const out = await proveJob(t, 'vulnerable', JOB)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('the documented recipe rejects on the clean twin', async t => {
    const out = await proveJob(t, 'clean', JOB)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out))
  })

  it('the route note and the mint page teach it', () => {
    const note = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'compute_expr')?.note ?? ''
    assert.match(note, /return only the create POST response/)
    assert.match(note, /polling read runs inside \{ observe \}, never in control \/ probe/)
    const doc = docOf('03-mint-and-handles.md')
    assert.ok(doc.includes(JOB))
    assert.match(flat(doc), /never combine `\{ observe \}` with `\{ after \}`/)
  })
})

describe('3. step_up_bypass effects', () => {
  const IN_SESSION =
    /in_session[^:]*: factor_removal \| resource_deletion \| secret_rotation \| identity_rebind(?! \|)/
  const params = contractOf('step_up_bypass').requiredParams
  const summaryOf = (name: string): string => params.find(p => p.name === name)?.summary ?? ''

  it('the mode card and the hint list the 4 in-session effects apart from session_elevation', () => {
    for (const text of [summaryOf('effect'), CROSS_OP_FACTOR_GUARD_GAP]) {
      assert.match(text, IN_SESSION)
      assert.match(text, /session_elevation/)
      assert.match(text, /credential_rotation is not settleable/)
      assert.equal(text.split('credential_rotation').length, 2, 'named once, as not settleable')
    }
  })

  it('both say each readback is one read, with token fetches in kovo.setup', () => {
    for (const text of [summaryOf('statePath'), CROSS_OP_FACTOR_GUARD_GAP]) {
      assert.match(text, /beforeRead and afterRead send 1 read request each/)
      assert.match(text, /CSRF tokens in kovo\.setup/)
    }
  })

  it('the login-stage mode card names which identity leaf settles', () => {
    assert.match(
      summaryOf('effect'),
      /identityPath \(leaf serving the enrolled login email or token subject, never a role\)/,
    )
  })
})
