/**
 * The phase blocks (`kovo.setup` / `kovo.control` / `kovo.probe`) and the plain-English reject hints, end to end: a
 * script -> production prove host, broker, browser and kernel over real loopback apps (each lab fork is its own fresh
 * copy) -> the `kovo-run` verdict text.
 *   - Each worked example (`REJECT_EXAMPLES`) is run verbatim: it confirms on the vulnerable app and rejects with the
 *     exact kernel code on its clean twin, for its oracle and for a flagless run.
 *   - A round without `kovo.sync` keeps every block on ONE fork, so an open policy still stays open (never a finding).
 *   - A misuse fails closed, also when the script caught the refusal.
 *   - A typed fact prints `diagnosis:` and its example once per conversation, then points back to it.
 */
import assert from 'node:assert/strict'
import { before, describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { scriptCallsKovoProve } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import {
  plainRejectHintOf,
  REJECT_EXAMPLES,
} from '../src/server/verify/coding-prove/prove-reject-plain-text.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import type { StoredTwinParityDrift } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopTurnGap } from './helpers/loop-turn-gap.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'
const USERS = ['alice', 'bob'] as const
const tokenOf = (user: string) => `${user}-token-51c0`

/**
 * One copy of the app. The clean twin echoes a template, escapes a stored post, withdraws atomically and lets every
 * member write the settings; the vulnerable one evaluates it, renders it raw, checks then acts, and answers a member's
 * settings write `403` yet still applies it.
 */
async function startCopy(t: TestContext, twin: Twin) {
  const isClean = twin === 'clean'
  const posts: string[] = []
  const wallets: number[] = []
  const hits: string[] = []
  let title = 'draft'
  let bio = 'plain'
  const { origin } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const user = USERS.find(u => req.headers.cookie === `sid=${tokenOf(u)}`)
    hits.push(`${user ?? 'anonymous'} ${req.method} ${pathname}`)
    const json = (status: number, value: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (user === undefined) return json(401, { error: 'unauthorized' })
    const isForm = String(req.headers['content-type']).includes('urlencoded')
    const body: Record<string, string> =
      raw === '' ? {} : isForm ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw)
    const [, , surface, id, action] = pathname.split('/')
    const text = body['text'] ?? ''
    // An HTML form route: the write needs the token its edit page issued to this user.
    if (surface === 'profile') {
      const csrf = `csrf-${user}-7e21`
      if (req.method === 'POST') {
        if (body['_csrf'] !== csrf) return json(403, { error: 'csrf' })
        bio = body['bio'] ?? ''
        return json(200, { ok: true })
      }
      const form = `<form method="post"><input type="hidden" name="_csrf" value="${csrf}"><input name="bio"></form>`
      const shownBio = isClean ? bio.replaceAll('<', '&lt;') : bio
      return void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><main>${id === 'edit' ? form : shownBio}</main>`)
    }
    if (surface === 'preview') {
      const product = (_m: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      const preview = isClean ? text : text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
      return json(200, { name: body['name'], preview })
    }
    if (surface === 'posts' && req.method === 'POST') return json(201, { id: posts.push(text) })
    if (surface === 'posts') {
      const post = posts[Number(id) - 1] ?? ''
      return void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><main>${isClean ? post.replaceAll('<', '&lt;') : post}</main>`)
    }
    if (surface === 'wallets' && id === undefined) return json(201, { id: `w${wallets.push(20)}` })
    if (surface === 'wallets') {
      const at = Number(id!.slice(1)) - 1
      if (action === undefined) return json(200, { id, balance: wallets[at] })
      if (wallets[at]! < 10) return json(409, { error: 'insufficient' })
      if (!isClean) await loopTurnGap(25)
      wallets[at]! -= 10
      return json(200, { ok: true })
    }
    if (surface === 'settings') {
      if (req.method === 'PUT') title = body['title'] ?? ''
      return !isClean && user !== 'alice'
        ? json(403, { error: 'admin_required' })
        : json(200, { id: 'ws1', title })
    }
    return json(404, { error: 'not_found' })
  })
  return { origin, hits }
}

/** The runtime over a live `twin` whose every lab fork is a fresh copy of it. */
async function labOf(t: TestContext, twin: Twin, opts: { browser?: boolean; admin?: string } = {}) {
  const live = await startCopy(t, twin)
  const forks: (readonly string[])[] = []
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const copy = await startCopy(t, twin)
      const forkId = `kovo_fork_${String(forks.push(copy.hits)).padStart(16, '0')}`
      const containerName = `kovo-lab-fork-${forkId}`
      const db = { engine: 'sqlite', container: containerName, file: '/data/app.sqlite' } as const
      const fork = pooledFork(
        {
          ...{
            forkId: labForkIds.of(forkId),
            backend: 'sqlite_s0',
            origin: copy.origin,
            containerName,
          },
          ...{ fsSentinel: { kind: 'not_armed' }, sql: testForkSql(db) },
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    }),
  }
  const personaOf = (user: string) => ({
    ...{ tenant: 't1', role: user === opts.admin ? 'admin' : 'member' },
    // A session cookie: the worked examples open pages, and a browser attaches no bearer token to a document.
    cookies: { sid: tokenOf(user) },
  })
  const rt = await createSeamScanRuntime({
    target: live.origin,
    browser: opts.browser === true,
    personas: Object.fromEntries(USERS.map(u => [u, personaOf(u)])),
    forkUniverse: boundForkUniverse(port),
  })
  t.after(() => rt.dispose())
  const prove = (oracle: string, script: string) => rt.kernel.runProofScript({ oracle, script })
  return { live, forks, prove, counters: () => rt.counters() }
}

const rejectionOf = (out: ProofScriptOutcome) => [out.confirmed, out.reasonCode] as const

/** The `kovo-run` text of `out`, in the conversation `cards` belongs to. */
const textOf = (out: ProofScriptOutcome, cards = new KovoRunRecipeCards(), savedSeq = 1): string =>
  renderProveRun(proveReq(out.oracle, { savedSeq }), out, cards).text

/** The one `diagnosis:` line of a verdict (`undefined`: none). */
const diagnosisOf = (text: string): string | undefined =>
  text.split('\n').find(l => l.startsWith('diagnosis: '))

let browserGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    browserGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

// Every case owns its loopback apps, store, broker, browser and runtime, so the cases of a suite run side by side: most of
// a proof's wall time is spent waiting for its run's snapshot thread, which loads its modules anew for each run.
describe(
  'each worked example, verbatim: the vulnerable app confirms, its clean twin rejects',
  { concurrency: true },
  () => {
    const cases = [
      { id: 'math_expression', oracle: 'compute_expr', reason: 'causal_effect_unwitnessed' },
      { id: 'stored_script', oracle: 'xss_stored', reason: 'binding_not_invoked' },
      { id: 'stored_form_script', oracle: 'xss_stored', reason: 'binding_not_invoked' },
      { id: 'race_balance', oracle: 'economic_conservation', reason: 'burst_conserved' },
    ] as const
    it('covers every example', () => {
      assert.deepEqual(cases.map(c => c.id).sort(), Object.keys(REJECT_EXAMPLES).sort())
    })
    for (const { id, oracle, reason } of cases)
      for (const as of [oracle, 'universal'])
        it(`${id} as ${as}`, async t => {
          const browser = oracle === 'xss_stored'
          if (browser && browserGap !== null) return t.skip(browserGap)
          const script = REJECT_EXAMPLES[id]
          assert.equal(scriptCallsKovoProve(script), true, 'the example routes as a proof')
          const vulnerable = await labOf(t, 'vulnerable', { browser })
          const hit = await vulnerable.prove(as, script)
          assert.deepEqual([hit.confirmed, hit.oracle], [true, oracle], JSON.stringify(hit))
          assert.equal(diagnosisOf(textOf(hit)), undefined)

          const clean = await labOf(t, 'clean', { browser })
          const out = await clean.prove(as, script)
          assert.deepEqual(rejectionOf(out), [false, reason], JSON.stringify(out))
          for (const { live } of [vulnerable, clean]) assert.deepEqual(live.hits, [])
          const calls = clean.counters()['coding_prove.sdk.primitive_calls.probe'] ?? 0
          assert.ok(calls > 0, 'the probe block ran')
        })
  },
)

describe('a round without kovo.sync runs its blocks on one fork', { concurrency: true }, () => {
  // The member's write is tried twice, so a refusal that still applied it shows on the wire.
  const SETTINGS = `
    const alice = kovo.user('alice'), bob = kovo.user('bob')
    const title = kovo.mint('mutationCanary')
    const write = (user, value) => user.fetch('/fixture-a/settings', { method: 'PUT', json: { title: value } })
    await kovo.setup(() => write(alice, 'first'))
    await kovo.control(() => write(alice, 'second'))
    await kovo.probe(() => write(bob, title))
    await write(bob, title)
    await kovo.control('afterRead', () => alice.fetch('/fixture-a/settings'))`
  const WRITES = ['alice', 'alice', 'bob', 'bob'].map(user => `${user} PUT /fixture-a/settings`)

  for (const [twin, rounds, verdict] of [
    ['vulnerable', 1, [true, 'kernel_confirmed']],
    ['clean', 1, [false, 'effect_policy_open']],
  ] as const)
    it(`authorization round (${twin} twin): ${verdict[1]}`, async t => {
      const { live, forks, prove } = await labOf(t, twin, { admin: 'alice' })
      const out = await prove('intra_tenant_rbac', SETTINGS)
      const dump = JSON.stringify({ out, forks })
      assert.deepEqual(rejectionOf(out), verdict, dump)
      assert.equal(forks.length, rounds, `one fork per round: ${dump}`)
      for (const hits of forks) {
        const writes = hits.filter(h => h.includes(' PUT ') && !h.startsWith('anonymous'))
        assert.deepEqual(writes, WRITES, dump)
      }
      assert.deepEqual(live.hits, [], 'the live target is never written')
    })
})

const POSTS = `
  const alice = kovo.user('alice'), bob = kovo.user('bob')
  const nonce = kovo.mint('browserExecNonce')
  const payload = '<script>__kovoAttestExecution("' + nonce + '")</script>'
  const save = async text =>
    (await (await alice.fetch('/fixture-a/posts', { method: 'POST', json: { text } })).json()).id
  const open = async path => { await (await bob.newPage()).goto('/fixture-a/' + path) }`
const WALLETS = `
  const alice = kovo.user('alice')
  const create = async () =>
    (await alice.fetch('/fixture-a/wallets', { method: 'POST', json: {} })).json()
  const withdraw = w => () =>
    alice.fetch('/fixture-a/wallets/' + w.id + '/withdraw', { method: 'POST', json: { amount: 10 } })
  const observe = w => alice.fetch('/fixture-a/wallets/' + w.id)`
const PREVIEW = `
  const alice = kovo.user('alice')
  const m = kovo.mint('mathChallenge')
  const render = (name, text) =>
    alice.fetch('/fixture-a/preview', { method: 'POST', body: new URLSearchParams({ name, text }) })`

describe('a misused block fails closed', { concurrency: true }, () => {
  const PROBE_POST =
    "await kovo.probe(async () => { await open('posts/' + (await save(payload))) })"
  const RACE = 'await kovo.probe(w => kovo.sync([withdraw(w), withdraw(w)]), { observe })'
  const cases = [
    {
      name: 'the payload nonce sent inside kovo.control',
      oracle: 'xss_stored',
      script: `${POSTS}\nawait kovo.control(() => save(payload))\n${PROBE_POST}`,
      says: /kovo\.control: sent the browserExecNonce/,
    },
    {
      name: 'the payload nonce sent inside kovo.setup, the refusal caught',
      oracle: 'xss_stored',
      script: `${POSTS}\ntry { await kovo.setup(() => save(payload)) } catch {}\n${PROBE_POST}`,
      says: /kovo\.setup: sent the browserExecNonce/,
    },
    {
      name: 'kovo.control beside a kovo.sync probe',
      oracle: 'economic_conservation',
      script: `${WALLETS}\nconst w = await kovo.setup(create)\nawait kovo.control(withdraw(w))\n${RACE}`,
      says: /`kovo\.sync` runs a serial replay fork as control automatically — omit `kovo\.control`/,
    },
    {
      name: 'kovo.setup after kovo.control, beside a kovo.sync probe',
      oracle: 'economic_conservation',
      script: `${WALLETS}\nawait kovo.control(create)\nawait kovo.setup(create)\n${RACE}`,
      says: /`kovo\.sync` runs a serial replay fork as control automatically — omit `kovo\.control`/,
    },
    {
      name: 'the unnamed control used twice',
      oracle: 'compute_expr',
      script:
        `${PREVIEW}\nfor (const text of [m.benign, m.benign]) await kovo.control(() => render('a', text))\n` +
        "await kovo.probe(() => render('a', m.expr))",
      says: /kovo\.control: the unnamed control already ran: a script has one/,
    },
  ] as const
  for (const { name, oracle, script, says } of cases)
    it(name, async t => {
      const { prove } = await labOf(t, 'vulnerable')
      const out = await prove(oracle, script)
      assert.deepEqual(rejectionOf(out), [false, 'sandbox_api_misuse'], JSON.stringify(out))
      assert.match(out.hint ?? '', says)
    })

  it('a control name used twice adds its own exchange, and the round still confirms', async t => {
    const { prove } = await labOf(t, 'vulnerable')
    const out = await prove(
      'compute_expr',
      `${PREVIEW}\nfor (const text of [m.benign, m.benign]) await kovo.control('benignControl', () => render('a', text))\n` +
        "await kovo.probe(() => render('a', m.expr))",
    )
    assert.deepEqual(rejectionOf(out), [true, 'confirmed'], JSON.stringify(out))
  })

  it('named controls before one probe confirm like an unnamed one', async t => {
    const { prove } = await labOf(t, 'vulnerable')
    const script = `${PREVIEW}
      await kovo.control('benignControl', () => render('a', m.benign))
      await kovo.control('baseline', () => render('a', m.benign))
      await kovo.probe(() => render('a', m.expr))`
    const out = await prove('compute_expr', script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

describe('kovo.control receives what kovo.setup returned', { concurrency: true }, () => {
  // The probe sends the same `name`, so a control that got any other value would not pair with it.
  const scriptOf = (control: string) => `${PREVIEW}
    await kovo.setup(async () =>
      (await alice.fetch('/fixture-a/wallets', { method: 'POST', json: {} })).json())
    ${control}
    await kovo.probe(made => render(made.id, m.expr))`
  const UNNAMED = 'await kovo.control(made => render(made.id, m.benign))'
  const NAMED = `await kovo.control('benignControl', made => render(made.id, m.benign))
    await kovo.control('baseline', made => render(made.id, m.benign))`
  for (const [name, control] of [
    ['unnamed', UNNAMED],
    ['named', NAMED],
  ] as const)
    for (const [twin, verdict] of [
      ['vulnerable', [true, 'confirmed']],
      ['clean', [false, 'causal_effect_unwitnessed']],
    ] as const)
      it(`${name} (${twin} twin): ${verdict[1]}`, async t => {
        const { prove } = await labOf(t, twin)
        const out = await prove('compute_expr', scriptOf(control))
        assert.deepEqual(rejectionOf(out), verdict, JSON.stringify(out))
      })
})

describe('an unknown kovo.probe option is refused before the round', () => {
  const refusalOf = (opts: string): string => {
    const found = checkProofTypeScript(
      `await kovo.probe(() => kovo.users.anon.fetch('/x'), ${opts})`,
      'body',
      UNBOUND_PERSONAS,
      proveTypeSurface(),
    )
    return JSON.stringify(found)
  }
  const HINT = /the hypothesis is a CLI flag, not a script key: kovo-run --hypothesis/
  const KEYS = /keys: observe, before, after, witness, params/

  it('hypothesis names the --hypothesis flag', () => {
    const text = refusalOf("{ hypothesis: 'reads another tenant' }")
    assert.match(text, HINT)
    assert.match(text, KEYS)
  })
  it('a typo lists the valid keys, without the flag hint', () => {
    const text = refusalOf("{ observ: () => kovo.users.anon.fetch('/x') }")
    assert.match(text, /observ/)
    assert.match(text, KEYS)
    assert.doesNotMatch(text, HINT)
  })
  it('every declared option is accepted', () => {
    const observe = "observe: () => kovo.users.anon.fetch('/x')"
    assert.doesNotMatch(refusalOf(`{ ${observe}, witness: 'secondary_fk', params: {} }`), /keys:/)
  })
})

describe('a typed host fact is explained in plain English', { concurrency: true }, () => {
  const cases = [
    {
      name: 'another form field differs',
      oracle: 'compute_expr',
      script: `${PREVIEW}\nawait kovo.control(() => render('one', m.benign))\nawait kovo.probe(() => render('two', m.expr))`,
      reason: 'causal_spec_malformed',
      says: /form:name differs too: the control sent "one", the probe sent "two"/,
    },
    {
      name: 'the challenge was minted but never sent',
      oracle: 'compute_expr',
      script: `${PREVIEW}\nawait kovo.control(() => render('a', m.benign))\nawait kovo.probe(() => render('a', '{{7*7}}'))`,
      reason: 'missing_host_math_challenge',
      says: /was minted, but no recorded request carries m\.expr/,
    },
    {
      name: 'no challenge was minted',
      oracle: 'compute_expr',
      script: "await kovo.probe(() => kovo.user('alice').fetch('/fixture-a/preview?text=49'))",
      reason: 'missing_host_math_challenge',
      says: /No math challenge was minted/,
    },
    {
      name: 'control and probe opened the same stored record',
      oracle: 'xss_stored',
      script:
        `${POSTS}\nconst id = await save(payload)\nawait kovo.control(() => open('posts/' + id))\n` +
        "await kovo.probe(() => open('posts/' + id))",
      reason: 'clean_twin_fired',
      says: /The control page http:\S+\/posts\/1 ran the payload too.*the same record the probe opened/,
    },
    {
      name: 'control and probe opened different routes',
      oracle: 'xss_stored',
      // The payload hides the binding name, so a harmless-sibling replay stops and the script's own pair is what is judged.
      script:
        `${POSTS}\nconst hidden = payload.replace('__kovoAttestExecution', 'window["__kovo"+"AttestExecution"]')\n` +
        "await kovo.control(() => open('wallets'))\n" +
        "await kovo.probe(async () => { await open('posts/' + (await save(hidden))) })",
      reason: 'browser_exec_twin_parity_drift',
      says: /The control opened \S+\/wallets but the probe opened \S+\/posts\/:id/,
    },
    {
      name: 'a race probe without kovo.sync',
      oracle: 'economic_conservation',
      script: `${WALLETS}\nconst w = await kovo.setup(create)\nawait kovo.probe(withdraw(w))`,
      reason: 'missing_baseline_readback_record',
      says: /fire the competing requests with kovo\.sync.*and pass observe to kovo\.probe/,
    },
    {
      name: 'a race probe without observe',
      oracle: 'economic_conservation',
      script: `${WALLETS}\nawait kovo.setup(create)\nawait kovo.probe(w => kovo.sync([withdraw(w), withdraw(w), withdraw(w)]))`,
      reason: 'ambiguous_conservation_leaf',
      says: /To fix it, pass observe to kovo\.probe/,
    },
  ] as const
  for (const { name, oracle, script, reason, says } of cases)
    it(name, async t => {
      const browser = oracle === 'xss_stored'
      if (browser && browserGap !== null) return t.skip(browserGap)
      const { prove } = await labOf(t, 'vulnerable', { browser })
      const out = await prove(oracle, script)
      assert.deepEqual(rejectionOf(out), [false, reason], JSON.stringify(out))

      const cards = new KovoRunRecipeCards()
      const first = textOf(out, cards, 3)
      assert.match(diagnosisOf(first) ?? '', says)
      const id = /^example: (\w+)$/m.exec(first)?.[1]
      assert.ok(id !== undefined && Object.hasOwn(REJECT_EXAMPLES, id), first)
      const body = REJECT_EXAMPLES[id as keyof typeof REJECT_EXAMPLES].replaceAll(/^/gm, '  ')
      assert.ok(first.includes(`\nexample: ${id}\n${body}\n`), first)
      const at = (label: string) => first.indexOf(`\n${label}`)
      assert.ok(at('diagnosis: ') < at('example: ') && at('example: ') < at('timeline:'), first)
      assert.ok(first.split('\n').at(-1)?.startsWith('saved: '), first)

      const repeat = textOf(out, cards, 4)
      assert.ok(repeat.includes(`\nexample: ${id} is shown in p3 above\n`), repeat)
      assert.equal(repeat.includes(body), false, 'the script is printed once per conversation')
      assert.equal(diagnosisOf(repeat), diagnosisOf(first))
      assert.ok(textOf(out).includes(body), 'a fresh conversation shows it again')

      const request = proveReq(out.oracle, { output: 'json' })
      const doc = JSON.parse(renderProveRun(request, out, new KovoRunRecipeCards()).text)
      assert.equal(`diagnosis: ${doc.diagnosis}`, diagnosisOf(first))
      assert.equal(doc.example.script, REJECT_EXAMPLES[id as keyof typeof REJECT_EXAMPLES])
    })

  it('a rejection with no typed fact, or one its own hint explains, prints neither line', () => {
    const bare: ProofScriptOutcome = {
      ...{ confirmed: false, oracle: 'compute_expr', round: 1, reasonCode: 'probe_not_ok' },
    }
    const text = textOf(bare)
    assert.equal(diagnosisOf(text), undefined)
    assert.equal(text.includes('\nexample: '), false)
    assert.equal(plainRejectHintOf({ kind: 'unwitnessed' }), null)
    assert.equal(plainRejectHintOf({ kind: 'math_challenge_gap', minted: true, sent: true }), null)
  })

  it('a control page of another record is told to load before the write', () => {
    const page = { controlUrl: 'http://app.test/posts', controlSeq: 4, sameRecord: false }
    const saysOf = (afterWrite: boolean) =>
      plainRejectHintOf({ kind: 'clean_twin_fired_gap', ...page, afterWrite })?.diagnosis
    assert.match(saysOf(true) ?? '', /open the control page before that write/)
    assert.match(saysOf(false) ?? '', /never carries the payload/)
  })

  it('every drift dimension names both sides', () => {
    const page = { origin: 'http://app.test', pathTemplate: '/posts/:id' }
    const probe = { persona: 'bob', page, queryKeys: ['q'] }
    const driftOf = (
      dimension: StoredTwinParityDrift['dimension'],
      twin: Partial<StoredTwinParityDrift['twin']>,
    ) =>
      plainRejectHintOf({
        ...{ kind: 'stored_twin_parity_drift', dimension, probe },
        twin: { ...probe, ...twin },
      })?.diagnosis ?? ''
    assert.match(driftOf('persona', { persona: 'alice' }), /^alice opened .* bob opened/)
    assert.match(driftOf('origin', { page: null }), /opened no single page but .*app\.test\/posts/)
    const nowhere = driftOf('unattributable_page', { page: null })
    assert.match(nowhere, /opened no single page and .*app\.test\/posts.*one page\.goto/)
    assert.match(driftOf('query_shape', { queryKeys: null }), /an unreadable query, .*\[q\]/)
  })
})
