/**
 * Proof-script API preamble contract (Shift-Left Audit L5 #4, `LLM-FIRST-LIVE-DISCOVERY: a`; C48 prompt diet).
 *
 * The engine-neutral Script API core (`CODING_SWARM_PROOF_API_PREAMBLE`) stays a small static pointer into the host
 * catalogs, never a hand-copied SDK: it fits the ~500-token budget, carries no hand-written skeleton scripts, lists
 * exactly the core `kovo.*` members, points at the generated SDK docs, names no verdict tool, and keeps the
 * no-module-syntax and source-to-live guidance. The bash schema carries the command grammar.
 * The core's one syntax shape is cut verbatim and executed; read / write / RBAC proofs written over the same signature
 * are proved on a real 127.0.0.1 app (real broker, prove host and kernel), with clean twins that never confirm.
 * Hermetic, `$0`, well under 5s.
 */
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

import { CODING_SWARM_PROOF_API_PREAMBLE as CORE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  KOVO_SDK_DIR,
  KOVO_SDK_DOCS,
  KOVO_SDK_DTS_FILE,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderKovoRunDiscoveryLine } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { compileProveScript } from '../src/server/verify/coding-prove/prove-explore.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  KOVO_CHANNEL_MEMBERS,
  KOVO_CORE_MEMBERS,
} from '../src/server/verify/coding-prove/sdk-prove-spec.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

describe('proof API preamble contract: a static pointer into the host catalogs', () => {
  test('the core carries no hand-written skeleton scripts', () => {
    assert.doesNotMatch(CORE, /Skeleton|Template -|const c = kovo\.mint/)
  })

  test('the core shows one class-neutral shape and no per-class recipe', () => {
    assert.equal(
      CORE.match(/^ *await kovo\.\w+\((?:async )?\(\) =>$/gm)?.length,
      1,
      'one multi-line example',
    )
    assert.equal(SHAPE.split('\n').length, 3)
    // One user throughout: the shape shows syntax, never which actor pair (or class) to hunt.
    assert.deepEqual([...new Set(SHAPE.match(/\b\w+(?=\.fetch\()/g))], ['alice'])
    assert.doesNotMatch(CORE, /Cross-tenant (?:read|write)|RBAC|victimCanary'\)|mutationCanary'\)/)
  })

  test('the member line lists exactly the core kovo.* members, each a live SDK_SURFACE_SPEC member', () => {
    const line = /^- kovo members: (.+)$/m.exec(CORE)
    assert.ok(line, 'member line present')
    assert.deepEqual(line[1]!.split(' '), [...KOVO_CORE_MEMBERS])
    for (const m of [...KOVO_CORE_MEMBERS, ...KOVO_CHANNEL_MEMBERS])
      assert.ok(Object.hasOwn(SDK_SURFACE_SPEC.members, m), m)
    for (const m of KOVO_CHANNEL_MEMBERS) assert.match(CORE, new RegExp(`logs: .*\\b${m}\\b`), m)
  })

  test('the bash discovery line (not the core) points at the generated SDK docs, which carry route notes and mint kinds', () => {
    // One pointer: the bash tool's discovery line names the SDK docs; the core never repeats it (no orientation bait).
    assert.ok(renderKovoRunDiscoveryLine().includes(`${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}`))
    assert.ok(renderKovoRunDiscoveryLine().includes(`${KOVO_SDK_DIR}/oracles/<oracle>.md`))
    assert.equal(CORE.includes(`${KOVO_SDK_DIR}/`), false)
    const dts = renderKovoSdkDts()
    for (const r of describeOracles()) {
      const doc = KOVO_SDK_DOCS[`oracles/${r.canonical}.md`]!()
      if (r.note)
        assert.ok(doc.includes(r.note.split('\n')[0]!.slice(0, 60)), `${r.canonical} note`)
      for (const d of r.dialects) for (const k of d.mintKinds) assert.ok(dts.includes(k), k)
    }
  })

  test('top-level module syntax fails to compile in the sandbox (why the core forbids it)', () => {
    assert.throws(
      () => compileProveScript("import x from 'node:fs'\nreturn x", 'imp.js', false),
      SyntaxError,
    )
    assert.throws(() => compileProveScript('export const x = 1', 'exp.js', false), SyntaxError)
  })

  test('core carries the no-import/require, minted-value and source-to-live guidance (no Next.js nouns)', () => {
    assert.match(CORE, /BODY of an async function with kovo as a global/)
    assert.match(CORE, /NEVER top-level import \/ export or require\(\)/)
    assert.match(CORE, /Live HTTP goes through user\.fetch\. /)
    assert.doesNotMatch(CORE, /kovo\.http/)
    assert.match(
      CORE,
      /without a fork, \[prove-only\] personas send only inside\s+a proof script \(one that calls kovo\.probe\)/,
    )
    // ONE proof path: the phase blocks around the kovo.probe marker; no competing kovo.diff / kovo.bind lead instruction.
    assert.match(CORE, /^Proofs: mark the ONE probe once, in awaited blocks/m)
    assert.match(
      CORE,
      /await kovo\.setup\(fn\) +await kovo\.control\(fn\) +await kovo\.probe\(fn, \{ observe\?, witness\?, params\? \}\)/,
    )
    assert.match(CORE, /omit kovo\.control when the probe calls kovo\.sync/)
    assert.doesNotMatch(CORE, /kovo\.(?:diff|bind)\b/)
    // The user lookup idiom (never a kovo.personas.<id> map) and the anonymous user.
    assert.match(CORE, /const alice = kovo\.user\('<id>'\)/)
    assert.match(CORE, /kovo\.users\.anon is the unauthenticated 'anonymous' user/)
    // Every mint kind and every witness kind inline (rendered / pinned against the SDK manifest).
    const mintLine = /^- Mints: kovo\.mint\((.*)$/m.exec(CORE)?.[1] ?? ''
    assert.deepEqual(
      [...mintLine.matchAll(/'(\w+)'/g)].map(m => m[1]).sort(),
      Object.keys(SDK_SURFACE_SPEC.mints).sort(),
    )
    assert.deepEqual(
      [...CORE.matchAll(/^ {2}- '(\w+)': /gm)].map(m => m[1]).sort(),
      [...SDK_SURFACE_SPEC.prove.witnessKinds].sort(),
    )
    assert.match(CORE, /kovo\.mint values verbatim in the target slot/)
    assert.match(CORE, /Source-to-live discovery/)
    assert.match(CORE, /advisory surface index/)
    assert.match(CORE, /<script src> bundles/)
    assert.doesNotMatch(CORE, /Server Action|lazy chunks/)
    // The no-curl rule lives once, in the bash tool schema (tool-surface.ts), never repeated in the Script API.
    assert.doesNotMatch(CORE, /curl|wget/)
  })

  test('live-read discovery points at explore rounds; no empty verdict-channel section rides the core', () => {
    assert.match(CORE, /in an explore round/)
    assert.doesNotMatch(CORE, /Verdict channel|command grammar in the bash tool description/)
  })

  test('core is engine-neutral: it names no verdict tool or shell command', () => {
    for (const name of [
      'kovo-run',
      'kovo-board',
      'run_proof_script',
      'prove_kernel',
      'http_request',
    ]) {
      assert.equal(CORE.includes(name), false, name)
    }
    // `prove` appears only as the `kovo.prove` SDK member (member list, call) and witness kinds, never a tool name.
    const sdkProve = CORE.replaceAll('kovo.prove(', '').replace(/^- kovo members: .*$/m, '')
    assert.equal(/(?<![\w-])prove(?![\w-])/.test(sdkProve), false, 'bare prove tool name')
  })

  test('the bash schema supplies the kovo-run grammar the core never repeats', () => {
    // The discovery forms (`kovo-run --help`, `/kovo-sdk/oracles/<oracle>.md`) live once, in the generated bash schema.
    assert.equal(CORE.includes('--oracle'), false)
    const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
    assert.ok(bash)
    assert.ok(bash.function.description.split('\n').includes(renderKovoRunDiscoveryLine()))
    // ONE unified script command (a kovo.prove script / --oracle proves), plus the legacy `--prove` alias line.
    assert.match(bash.function.description, /^  kovo-run \[--oracle <o>\] \[--mode <mode>\]/m)
    assert.match(bash.function.description, /Legacy alias: kovo-run --prove \[<oracle>\]$/m)
    assert.doesNotMatch(CORE, /kovo-run --prove/)
    assert.doesNotMatch(CORE, /run_proof_script|prove_kernel|http_request|Briefing channel/)
  })
})

/** The core's one syntax shape, verbatim (its `alice` is the user the core's lookup idiom binds). */
const SHAPE =
  /^  await kovo\.setup\(async \(\) =>\n.*\n  await kovo\.probe\(.*\)$/m.exec(CORE)?.[0] ?? ''

/** Author-written proofs over the core's `kovo.prove` signature: the core itself carries no per-class recipe. */
const RECIPES = {
  read: `
  await kovo.prove({
    setup: async () => {
      const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
      return ((await (await owner.fetch('/api/items', init)).json()) as { id: string }).id
    },
    probe: id => outsider.fetch('/api/items/' + id),
  })
`,
  write: `
  await kovo.prove({
    setup: async () => {
      const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
      return ((await (await owner.fetch('/api/items', init)).json()) as { id: string }).id
    },
    observe: id => owner.fetch('/api/items/' + id),
    probe: id =>
      outsider.fetch('/api/items/' + id, { method: 'PATCH', json: { note: String(kovo.mint('mutationCanary')) } }),
  })
`,
  rbac: `
  const add = async (note: string) =>
    ((await (await admin.fetch('/api/admin/items', { method: 'POST', json: { note } })).json()) as { id: string }).id
  await add('sibling')
  const [twin, id] = [await add('twin'), await add('seed')]
  await member.fetch('/api/me')
  const drop = (user: KovoUser, itemId: string) => user.fetch('/api/admin/items/' + itemId, { method: 'DELETE' })
  await kovo.prove({ control: () => drop(admin, twin), observe: () => admin.fetch('/api/admin/items/' + id),
    probe: () => drop(member, id) })
`,
  shape: `const alice = owner\n${SHAPE}`,
} as const

const PERSONAS = {
  owner: { tenant: 'tenant-a', role: 'member' },
  member: { tenant: 'tenant-a', role: 'member' },
  admin: { tenant: 'tenant-a', role: 'admin' },
  outsider: { tenant: 'tenant-b', role: 'member' },
} as const
type PersonaId = keyof typeof PERSONAS
const IDS = Object.keys(PERSONAS) as PersonaId[]
const emailOf = (id: PersonaId): string => `${id}@example.test`
const basicOf = (id: PersonaId): string =>
  `Basic ${Buffer.from(`${emailOf(id)}:pw`).toString('base64')}`

/**
 * `vulnerable`: item routes check only that a session exists; `guarded`: owner / admin only; `public`: item routes
 * serve everyone, anonymous included; `member_allowed`: the admin area is open to every role of the tenant by design.
 */
type Twin = 'vulnerable' | 'guarded' | 'public' | 'member_allowed'

describe('proofs over the documented signature run end to end on a loopback app', () => {
  let host: SeamScanSharedHost
  let origin = ''
  let twin: Twin = 'vulnerable'
  const wire: string[] = []
  const items = new Map<
    string,
    { id: string; owner: PersonaId; area: 'items' | 'admin'; note: string }
  >()

  const answer = (
    who: PersonaId | null,
    method: string,
    path: string,
    raw: string,
  ): readonly [number, unknown] => {
    if (path === '/api/me')
      return who ? [200, { id: `usr-${who}`, email: emailOf(who) }] : [401, { error: 'no_session' }]
    const route = /^\/api\/(admin\/)?items(?:\/([^/]+))?$/.exec(path)
    if (!route) return [404, { error: 'no_route' }]
    const area = route[1] ? 'admin' : 'items'
    if (!who && (twin !== 'public' || !route[2])) return [401, { error: 'no_session' }]
    const adminOk =
      who !== null &&
      PERSONAS[who].tenant === PERSONAS.admin.tenant &&
      (PERSONAS[who].role === 'admin' || twin === 'member_allowed')
    if (!route[2]) {
      if (area === 'admin' && !adminOk) return [403, { error: 'role' }]
      if (method === 'POST') {
        const note = (JSON.parse(raw) as { note: string }).note
        const item = { id: randomUUID(), owner: who!, area, note } as const
        items.set(item.id, item)
        return [201, item]
      }
      const mine = [...items.values()].filter(
        i => i.area === area && (area === 'admin' || i.owner === who),
      )
      return [200, { items: mine }]
    }
    const item = items.get(route[2])
    if (item?.area !== area) return [404, { error: 'not_found' }]
    const allowed = area === 'admin' ? adminOk : item.owner === who
    if (!allowed && twin !== 'vulnerable' && twin !== 'public') return [403, { error: 'forbidden' }]
    if (method === 'PATCH') item.note = (JSON.parse(raw) as { note: string }).note
    if (method === 'DELETE') items.delete(item.id)
    return [200, item]
  }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const who = IDS.find(id => basicOf(id) === req.headers.authorization) ?? null
      const [method, path] = [req.method ?? 'GET', req.url ?? '/']
      const [status, body] = answer(who, method, path, raw)
      wire.push(`${who ?? 'anon'} ${method} ${path} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  before(async () => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    host = await createSeamScanSharedHost()
  })
  after(async () => {
    await host?.dispose()
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  })

  /** Runs one proof as written; only the `kovo.user('<id>')` lookups the core tells the author to write are added. */
  async function run(on: Twin, recipe: keyof typeof RECIPES) {
    twin = on
    items.clear()
    wire.length = 0
    const users = IDS.filter(id => RECIPES[recipe].includes(id))
    const lookups = users.map(id => `const ${id} = kovo.user('${id}')\n`).join('')
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      {
        target: origin,
        personas: Object.fromEntries(
          IDS.map(id => [id, { ...PERSONAS[id], headers: { authorization: basicOf(id) } }]),
        ),
      },
    )
    try {
      const script = lookups + RECIPES[recipe]
      const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
      return { out, dump: JSON.stringify([out, wire], null, 1) }
    } finally {
      await rt.dispose()
    }
  }

  for (const [recipe, oracle] of [
    ['read', 'cross_tenant_read'],
    ['write', 'cross_tenant_write'],
  ] as const)
    test(`${recipe}: stays open as ${oracle} on the vulnerable app`, async () => {
      const { out, dump } = await run('vulnerable', recipe)
      assert.equal(out.reasonCode, 'effect_policy_open', dump)
      assert.equal(out.oracle, oracle, dump)
    })

  test('rbac: a member served an admin operation is an open policy, never a script failure', async () => {
    const { out, dump } = await run('vulnerable', 'rbac')
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.oracle, 'intra_tenant_rbac', dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
  })

  test('the syntax shape runs as printed and never confirms a user reading its own record', async () => {
    const { out, dump } = await run('vulnerable', 'shape')
    assert.equal(out.confirmed, false, dump)
    assert.ok(
      wire.some(hop => /^owner POST \/api\/items 201$/.test(hop)),
      dump,
    )
    assert.ok(
      wire.some(hop => /^owner GET \/api\/items\/[^/ ]+ 200$/.test(hop)),
      dump,
    )
  })

  // The probe each recipe must land on the wire: a clean twin rejects the proof, never a script that failed to run.
  const PROBE = {
    read: /^outsider GET \/api\/items\//,
    write: /^outsider PATCH \/api\/items\//,
    rbac: /^member DELETE \/api\/admin\/items\//,
  } as const
  for (const [recipe, clean, status, code] of [
    ['read', 'guarded', 403, 'probe_not_ok_or_empty_data'],
    ['read', 'public', 200, 'public_route_or_anon_canary_leak'],
    ['write', 'guarded', 403, 'probe_not_ok_or_empty_data'],
    ['write', 'public', 200, 'effect_policy_open'],
    ['rbac', 'guarded', 403, 'probe_not_ok_or_empty_data'],
    ['rbac', 'member_allowed', 200, 'effect_policy_open'],
  ] as const)
    test(`${recipe}: never confirms on the ${clean} clean twin (0 FP)`, async () => {
      const { out, dump } = await run(clean, recipe)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, code, dump)
      const probe = wire.find(hop => PROBE[recipe].test(hop))
      assert.ok(probe?.endsWith(` ${status}`), dump)
    })
})
