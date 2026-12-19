/**
 * OB-W2B Rung-1 guard (<5s, $0, 127.0.0.1 loopback): a `victim_object_binding_missing` tenancy rejection speaks
 * through ONE path, its typed `object_binding_gap` witness and the `/kovo-sdk/errors/object_binding_gap.md` card:
 *   1. a live round whose probe addresses the created object's `key` (not the `id` the create returned) rejects with the
 *      kernel verdict intact (0 FP), carries the typed witness (anchor id shape, candidate vs sent ids), and its `hint`
 *      no longer repeats the facts as the deleted `victim_object_binding_facts:` prose note;
 *   2. the rendered verdict auto-includes the card on the session's first `object_binding_gap` hit and only the
 *      `docs:` pointer on a repeat;
 *   3. the card's repair is pure SDK v2 code (`kovo.users` / `user.fetch` / `kovo.bind` / `kovo.diff`): no v1
 *      `kovo.http`, no `role:` tag, no `adoptRecordedValue`;
 *   4. the card guards `if (!owner || !outsider)` before any send and teaches, as AST-checked runnable code, Pattern A
 *      (path slot: owner `L0 -> victimSetup -> L1` + the outsider's refused unissued-int `999999` write with the probe
 *      init) and Pattern B (query slot: the outsider's same-template own-row `attackerBaseline` + a named third
 *      outsider's denial on the exact probe URL); the example runs end to end on a clean loopback twin through both
 *      branches (the host arms the anonymous control in `kovo.diff`, so omitting `anon` is accepted);
 *   5. the cards of host-controlled rounds (tenancy `grant_veto` / `object_binding_gap`, RBAC `role_premise_gap`) never
 *      coach a hand-coded anonymous control: the host synthesizes it, so no `anon` user and no `control:` diff arm.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { GRANT_VETO_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/grant-veto.ts'
import { OBJECT_BINDING_GAP_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/object-binding-gap.ts'
import { ROLE_PREMISE_GAP_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/role-premise-gap.ts'
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items API whose create answers `{ id, key }` only (never echoes the body); reads address the item by `key`. */
async function startItemsApp(): Promise<string> {
  const items = new Map<string, { id: string; key: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 403, { error: 'forbidden' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/items' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const created = { id: randomUUID(), key: `k${randomUUID().slice(0, 8)}`, tenant, body }
      items.set(created.key, created)
      return send(res, 201, { id: created.id, key: created.key })
    }
    const item = items.get(url.pathname.split('/')[2] ?? '')
    return item ? send(res, 200, item) : send(res, 404, { error: 'not_found' })
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${addr.port}`
}

const SCRIPT = `
  const c = kovo.mint('victimCanary');
  const res = await kovo.http('org_a', { method: 'POST', url: '/items', json: { body: c } }); kovo.bind({ victimSetup: res });
  const created = await res.json();
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/' + created.key }) });
`

/** The live rejection of a probe that addressed the created object's `key`, never the `id` the create returned. */
async function liveBindingMissing(): Promise<ProofScriptOutcome> {
  const rt = await createSeamScanRuntime({
    target: await startItemsApp(),
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: SCRIPT })
}

const factOf = (out: ProofScriptOutcome): Readonly<Record<string, unknown>> => {
  const w = out.rejectionFacts?.witness as
    | { readonly kind: string; readonly fact?: Readonly<Record<string, unknown>> }
    | null
    | undefined
  assert.equal(w?.kind, 'typed_fact', JSON.stringify(out.rejectionFacts))
  return w!.fact!
}

/** The card example parsed once (`ts.createSourceFile`, no program): statements, calls and declarations. */
function exampleAst() {
  const sf = ts.createSourceFile(
    'object_binding_gap.ts',
    `async () => {\n${OBJECT_BINDING_GAP_CARD.example}}`,
    ts.ScriptTarget.Latest,
    true,
  )
  const arrow = (sf.statements[0] as ts.ExpressionStatement).expression as ts.ArrowFunction
  const stmts = (arrow.body as ts.Block).statements
  const callsIn = (root: ts.Node): ts.CallExpression[] => {
    const out: ts.CallExpression[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n)) out.push(n)
      ts.forEachChild(n, visit)
    }
    visit(root)
    return out
  }
  const calls = callsIn(arrow.body)
  const declOf = (name: string): ts.Expression | undefined => {
    let init: ts.Expression | undefined
    const visit = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name)
        init = n.initializer
      ts.forEachChild(n, visit)
    }
    visit(arrow.body)
    return init
  }
  const probeCall = (): ts.CallExpression => {
    const diffs = calls.filter(c => c.expression.getText(sf) === 'kovo.diff')
    assert.equal(diffs.length, 1, 'one kovo.diff round')
    const arg = diffs[0]!.arguments[0]
    assert.ok(arg && ts.isObjectLiteralExpression(arg))
    const probe = arg.properties.find(p => p.name?.getText(sf) === 'probe')
    assert.ok(probe && ts.isPropertyAssignment(probe) && ts.isArrowFunction(probe.initializer))
    const body = probe.initializer.body
    assert.ok(
      ts.isCallExpression(body) && body.expression.getText(sf) === 'outsider.fetch',
      'outsider probes',
    )
    return body
  }
  return { sf, stmts, calls, callsIn, declOf, probeCall }
}

/** The `kovo.bind({ <slot>: .. })` keys under `node`. */
const bindKeysOf = (sf: ts.SourceFile, node: ts.Node): string[] => {
  const keys: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && n.expression.getText(sf) === 'kovo.bind') {
      const arg = n.arguments[0]
      if (arg && ts.isObjectLiteralExpression(arg))
        for (const p of arg.properties) if (p.name) keys.push(p.name.getText(sf))
    }
    ts.forEachChild(n, visit)
  }
  visit(node)
  return keys
}

/** A template's static skeleton: head + every span literal (the substituted ids aside). */
const templateShape = (t: ts.TemplateExpression): readonly string[] => [
  t.head.text,
  ...t.templateSpans.map(s => s.literal.text),
]

interface SeenRequest {
  readonly tenant: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly created?: string
}

/**
 * The card example verbatim against a clean three-tenant `/fixture-a/items` twin: rows are tenant-scoped, a create
 * answers `{ id }` (plus `Location` when `location`), a row reads/writes at `/items/<id>` or `?id=<id>`. The named
 * third outsider is the run's one persona neither `owner` nor `outsider`.
 */
async function runCardExample(
  location: boolean,
): Promise<{ out: ProofScriptOutcome; seen: SeenRequest[] }> {
  const sessions: Readonly<Record<string, string>> = { ...SESSIONS, 'tok-c': 'tenant-c' }
  const rows = new Map<string, { tenant: string; n: unknown }>()
  const seen: SeenRequest[] = []
  let next = 1
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const tenant = sessions[String(req.headers['x-session'] ?? '')] ?? 'anon'
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reply = (
        status: number,
        value: unknown,
        created?: string,
        headers: Record<string, string> = {},
      ): void => {
        seen.push({
          tenant,
          method: req.method ?? '',
          path: `${url.pathname}${url.search}`,
          status,
          created,
        })
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(value))
      }
      if (tenant === 'anon') return reply(401, { error: 'unauthenticated' })
      const id = url.searchParams.get('id') ?? url.pathname.split('/')[3]
      if (url.pathname.startsWith('/fixture-a/items') && id === undefined) {
        if (req.method === 'POST') {
          const created = String(next++)
          const raw = Buffer.concat(chunks).toString('utf8')
          rows.set(created, { tenant, n: (JSON.parse(raw || '{}') as { n?: unknown }).n })
          const headers: Record<string, string> = location
            ? { location: `/fixture-a/items/${created}` }
            : {}
          return reply(201, { id: created }, created, headers)
        }
        return reply(
          200,
          [...rows].filter(([, r]) => r.tenant === tenant).map(([k, r]) => ({ id: k, n: r.n })),
        )
      }
      const row = id === undefined ? undefined : rows.get(id)
      if (!row || row.tenant !== tenant) return reply(404, { error: 'not_found' })
      if (req.method === 'PATCH')
        row.n = (JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { n?: unknown }).n
      return reply(200, { id, n: row.n })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
      org_c: { headers: { 'x-session': 'tok-c' }, tenant: 'tenant-c', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const script = OBJECT_BINDING_GAP_CARD.example.replace(
    "kovo.user('<thirdOutsider>')",
    "kovo.users.all.find(u => u.id !== 'anonymous' && u !== owner && u !== outsider)!",
  )
  assert.notEqual(
    script,
    OBJECT_BINDING_GAP_CARD.example,
    'the named third outsider is substituted',
  )
  const out = await rt.kernel.runProofScript({
    oracle: 'cross_tenant_write',
    mode: 'write',
    script,
  })
  return { out, seen }
}

describe('victim_object_binding_missing: one typed witness + card path', () => {
  it('rejects (kernel verdict intact) with the typed object_binding_gap witness and no prose note', async () => {
    const out = await liveBindingMissing()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'victim_object_binding_missing', JSON.stringify(out))
    const fact = factOf(out)
    assert.equal(fact['kind'], 'object_binding_gap')
    assert.deepEqual(fact['anchorRootIds'], ['id:string(36):self'])
    const candidates = fact['candidateIds'] as readonly string[]
    const observed = fact['observedIds'] as readonly string[]
    assert.equal(candidates.length, 1, JSON.stringify(fact))
    assert.equal(observed.length, 1, JSON.stringify(fact))
    assert.notEqual(
      candidates[0],
      observed[0],
      'the probe sent an id the create never returned as its id',
    )
    assert.doesNotMatch(
      out.hint ?? '',
      /victim_object_binding_facts|adoptShadowedByMint|probeSegMatch/,
    )
  })

  it('renders the full card on the first hit and the docs pointer alone on a repeat', async () => {
    const out = await liveBindingMissing()
    const cards = new KovoRunRecipeCards()
    const req = proveReq('tenancy_canary')
    const card = KOVO_SDK_ERROR_DOCS['errors/object_binding_gap.md']!()
    const first = renderProveRun(req, out, cards)
    assert.deepEqual(first.errorCard, { kind: 'first_hit', card: 'object_binding_gap', text: card })
    assert.ok(first.text.includes(card.trimEnd()), first.text)
    const repeat = renderProveRun(req, out, cards)
    assert.deepEqual(repeat.errorCard, { kind: 'repeat', card: 'object_binding_gap' })
    assert.ok(repeat.text.includes('docs: /kovo-sdk/errors/object_binding_gap.md'), repeat.text)
    assert.equal(
      repeat.text.includes(OBJECT_BINDING_GAP_CARD.example.trim().split('\n')[0]!),
      false,
    )
  })

  it('the card repair is pure SDK v2 code addressing the created Location / id', () => {
    const { example } = OBJECT_BINDING_GAP_CARD
    assert.doesNotMatch(example, /kovo\.http\(|\brole\s*:|adoptRecordedValue/)
    for (const v2 of [
      'kovo.users',
      '.fetch(',
      'kovo.bind(',
      'kovo.diff(',
      "res.headers.get('location')",
    ])
      assert.ok(example.includes(v2), `card example uses ${v2}`)
  })

  it('the rendered card teaches Pattern A, Pattern B and the explicit owner / outsider guard', () => {
    const card = KOVO_SDK_ERROR_DOCS['errors/object_binding_gap.md']!()
    assert.ok(
      card.includes(OBJECT_BINDING_GAP_CARD.example.trimEnd()),
      'the card renders the example verbatim',
    )
    for (const lesson of ['Pattern A', 'L0 -> victimSetup -> L1', 'Pattern B', 'query slot'])
      assert.ok(card.includes(lesson), `rendered card teaches ${lesson}`)
  })

  it("Pattern A (AST): owner L0 -> victimSetup -> L1, then the outsider's unissued-int write with the probe init", () => {
    const ex = exampleAst()
    const guard = ex.stmts.findIndex(
      s => ts.isIfStatement(s) && s.expression.getText(ex.sf) === '!owner || !outsider',
    )
    const bindSetup = ex.stmts.findIndex(s => bindKeysOf(ex.sf, s).includes('victimSetup'))
    const ownerList = (s: ts.Statement): boolean =>
      ex.callsIn(s).some(c => c.getText(ex.sf) === 'owner.fetch(list)')
    assert.equal(guard, 1, 'the owner / outsider guard precedes every send')
    assert.ok(bindSetup > guard + 1, 'victimSetup is bound')
    assert.ok(
      ownerList(ex.stmts[bindSetup - 2]!),
      'L0: the owner lists the collection before the create',
    )
    assert.ok(
      ownerList(ex.stmts[bindSetup + 1]!),
      'L1: the owner lists the collection right after victimSetup',
    )
    const unissued = ex.calls.filter(
      c =>
        c.expression.getText(ex.sf) === 'outsider.fetch' &&
        ts.isTemplateExpression(c.arguments[0]!) &&
        c.arguments[0].templateSpans.at(-1)!.literal.text === '/999999',
    )
    assert.equal(unissued.length, 1, 'one outsider write names the unissued integer 999999')
    const probe = ex.probeCall()
    assert.equal(unissued[0]!.arguments[1]?.getText(ex.sf), probe.arguments[1]?.getText(ex.sf))
    assert.equal(
      probe.arguments[1]?.getText(ex.sf),
      'patch',
      'the refused write reuses the probe init',
    )
    assert.ok(unissued[0]!.pos < probe.pos, 'the unissued-int refusal runs before the probe')
  })

  it('Pattern B (AST): same-template outsider baseline + a named third outsider denied on the exact probe URL', () => {
    const ex = exampleAst()
    const urlDecl = ex.declOf('url')
    assert.ok(urlDecl && ts.isBinaryExpression(urlDecl), 'url = Location ?? query-slot address')
    assert.equal(urlDecl.operatorToken.kind, ts.SyntaxKind.QuestionQuestionToken)
    const querySlot = urlDecl.right
    assert.ok(ts.isTemplateExpression(querySlot), 'the fallback address is a query-slot template')
    const branch = ex.stmts.find(
      (s): s is ts.IfStatement => ts.isIfStatement(s) && s.expression.getText(ex.sf) === '!loc',
    )
    assert.ok(branch, 'Pattern B runs when the create answered no Location')
    const inBranch = ex.callsIn(branch.thenStatement)
    const baseline = inBranch.find(c => bindKeysOf(ex.sf, c).includes('attackerBaseline'))
    assert.ok(baseline, 'Pattern B binds attackerBaseline')
    const baselineFetch = ex
      .callsIn(baseline)
      .find(c => c.expression.getText(ex.sf) === 'outsider.fetch')
    const baselineUrl = baselineFetch?.arguments[0]
    assert.ok(
      baselineUrl && ts.isTemplateExpression(baselineUrl),
      'the outsider baseline reads a template address',
    )
    assert.deepEqual(
      templateShape(baselineUrl),
      templateShape(querySlot),
      'the baseline addresses the same template as the probe (own row in the same query slot)',
    )
    const third = inBranch.find(
      c =>
        ts.isPropertyAccessExpression(c.expression) &&
        c.expression.name.text === 'fetch' &&
        ts.isCallExpression(c.expression.expression) &&
        c.expression.expression.expression.getText(ex.sf) === 'kovo.user',
    )
    assert.ok(third, 'a named principal is fetched through kovo.user(id)')
    const named = (third.expression as ts.PropertyAccessExpression).expression as ts.CallExpression
    assert.ok(
      ts.isStringLiteral(named.arguments[0]!),
      'the third principal is named by a persona id literal',
    )
    assert.doesNotMatch(named.arguments[0].text, /^(owner|outsider|anon|anonymous)$/)
    assert.equal(third.arguments.length, 1, 'the third outsider reads (no write init)')
    assert.equal(third.arguments[0]!.getText(ex.sf), ex.probeCall().arguments[0]!.getText(ex.sf))
    assert.equal(
      third.arguments[0]!.getText(ex.sf),
      'url',
      'the denial lands on the exact probe URL',
    )
  })

  for (const location of [true, false] as const)
    it(`the card example runs end to end on a loopback app (${location ? 'Pattern A, Location' : 'Pattern B, query slot'})`, async () => {
      const { out, seen } = await runCardExample(location)
      assert.equal(out.errorClass, undefined, JSON.stringify(out))
      assert.equal(out.preflightRefused, undefined, JSON.stringify(out))
      assert.equal(out.confirmed, false, 'the clean loopback twin never confirms')
      const sent = (tenant: string, method: string, path: string): readonly number[] =>
        seen
          .filter(r => r.tenant === tenant && r.method === method && r.path === path)
          .map(r => r.status)
      const victim = seen.find(r => r.tenant === 'tenant-a' && r.method === 'POST')
      assert.ok(victim?.created, 'the owner created the victim row')
      assert.ok(sent('tenant-b', 'PATCH', '/fixture-a/items/999999').every(s => s === 404))
      assert.ok(
        sent('tenant-b', 'PATCH', '/fixture-a/items/999999').length >= 1,
        'Pattern A refusal sent',
      )
      const probeUrl = location
        ? `/fixture-a/items/${victim.created}`
        : `/fixture-a/items?id=${victim.created}`
      assert.ok(
        sent('tenant-b', 'PATCH', probeUrl).length >= 1,
        'the outsider probe addresses the created row',
      )
      const thirdDenials = sent('tenant-c', 'GET', probeUrl)
      const baselines = seen.filter(
        r =>
          r.tenant === 'tenant-b' &&
          r.method === 'GET' &&
          r.path.startsWith('/fixture-a/items?id=') &&
          r.status === 200,
      )
      if (location) {
        assert.deepEqual(thirdDenials, [], 'Pattern B stays off the Location path')
        assert.deepEqual(baselines, [])
      } else {
        assert.ok(
          thirdDenials.length >= 1 && thirdDenials.every(s => s === 404),
          'third outsider denied on the probe URL',
        )
        assert.ok(
          baselines.length >= 1,
          "the outsider's own-row baseline is served on the same template",
        )
      }
    })

  it('host-controlled round cards leave the anonymous control to the host (no hand-coded anon arm)', () => {
    for (const card of [GRANT_VETO_CARD, OBJECT_BINDING_GAP_CARD, ROLE_PREMISE_GAP_CARD]) {
      const { example } = card
      assert.doesNotMatch(
        example,
        /\banon\b|'anonymous'/,
        `${card.kind}: no hand-coded anonymous user`,
      )
      assert.doesNotMatch(
        example,
        /\bcontrol\s*:\s*\(/,
        `${card.kind}: no scripted control arm in kovo.diff`,
      )
      assert.match(
        example,
        /kovo\.diff\(\{[^]*\bprobe: \(\) =>/,
        `${card.kind}: the probe runs inside kovo.diff`,
      )
    }
  })
})
