/**
 * DJ-2 Stream 2: the four target-model SDK friction walls, pinned (<5s, `$0`, loopback only; zero kernel edits).
 *   1. v8 oracle families are visible: the prompt menu lists their `--mode`s, `oracles/<family>.md` carries the
 *      family's negative-control summary and a one-line slot contract, and `same_principal_not_replay` routes to the
 *      `signed_scope_replay_gap` card (a script-binding fix, `flash_suppliable`).
 *   2. `kovo.d.ts` type-checks beside the standard `lib.dom.d.ts` WITHOUT `skipLibCheck` (no second `FormData` value),
 *      the DOM form-extraction idiom passes `tsc --strict` and the host preflight, and the realm lib still types
 *      `FormData`.
 *   3. An unauthenticated hop carries the target-wide routing selector every configured persona declares (never a
 *      per-tenant one), and `kovo.personas[i].fetch` fails fast with the exact fix.
 *   4. A standing `collection_audience_unscoped` names the leaked child item's exact identifier leaves.
 * Defensive QA verification only: benign GETs to a stubbed loopback send port.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'

import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { kovoRunHelpOf } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import {
  KOVO_SDK_ERROR_DOCS,
  rejectCodeCardOf,
} from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { KOVO_SDK_ORACLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { listingChildIdNote } from '../src/server/verify/coding-prove/oracles/tenancy/child-id-chain.obligation.ts'
import { anonTargetRoutingHeaders } from '../src/server/verify/coding-prove/prove-anon-replay-headers.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { KOVO_REALM_LIB_DECLARATIONS } from '../src/server/verify/coding-prove/prove-realm-lib-dts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { lintExploreScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

describe('1. v8 oracle families in the --help catalog, oracle docs and rejection cards', () => {
  it('kovo-run --help lists each v8 family; the prompt names the families kovo.prove never infers', () => {
    const v8 = kovoRunHelpOf(['--help'])!
      .text.split('\n')
      .find(l => l.startsWith('kernel v8 families: '))
    assert.ok(v8?.includes('cryptographic_scope_replay'), String(v8))
    assert.ok(v8?.includes('cross_surface_pivot'), String(v8))
    assert.match(CODING_SWARM_PROOF_API_PREAMBLE, /kernel v8 families\) still name their oracle/)
  })

  it('oracles/cryptographic_scope_replay.md carries the control summary, modes and a one-line slot contract', () => {
    const doc = KOVO_SDK_ORACLE_DOCS['oracles/cryptographic_scope_replay.md']!()
    assert.doesNotMatch(doc, /settles by exact id/)
    assert.match(
      doc,
      /negative control `in_scope_issuance_and_denied_control`\): Signed token\/artifact issued/,
    )
    assert.match(doc, /^- modes \(`--mode`\): `signed_scope_replay`$/m)
    assert.match(
      doc,
      /^- `signed_scope_replay` in one line: bind `tamperedSignatureControl` .* and `replayedAcceptance` \(the probe\); required slots in host order: `sourceValidIssuance tamperedSignatureControl > replayedAcceptance`$/m,
    )
  })

  it('same_principal_not_replay routes to the signed_scope_replay_gap card (a script fix, never a refutation)', () => {
    for (const code of ['same_principal_not_replay', 'same_tenant_and_scope_not_replay']) {
      assert.equal(rejectCodeCardOf(code), 'signed_scope_replay_gap')
      assert.equal(classifyKernelRejectCode(code), 'flash_suppliable')
    }
    const card = KOVO_SDK_ERROR_DOCS['errors/signed_scope_replay_gap.md']!()
    assert.match(card, /the minting `POST` is never `sourceValidIssuance`/)
    assert.match(card, /Bind as `sourceValidIssuance` the in-scope read/)
    assert.match(
      card,
      /`kovo-run --prove cryptographic_scope_replay --mode signed_scope_replay \| /,
    )
  })
})

/** `tsc --strict` diagnostics of `script` (a round body) beside `kovo.d.ts` and the standard DOM lib, lib-checked. */
function strictDomDiagnostics(script: string): string[] {
  const files: Record<string, string> = {
    '/kovo.d.ts': renderKovoSdkDts(),
    '/script.ts': `export {}\nvoid (async () => {\n${script}\n})()\n`,
  }
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
    skipLibCheck: false,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const base = { get: host.getSourceFile, exists: host.fileExists, read: host.readFile }
  host.getSourceFile = (name, lang, ...rest) =>
    name in files ? ts.createSourceFile(name, files[name]!, lang) : base.get(name, lang, ...rest)
  host.fileExists = name => name in files || base.exists(name)
  host.readFile = name => files[name] ?? base.read(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts
    .getPreEmitDiagnostics(program)
    .map(d => `${d.file?.fileName ?? ''} ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`)
}

const FORM_SCRIPT = `const owner = kovo.users.owner
if (!owner) throw new Error('needs a signed-in user')
const res = await owner.fetch('/fixture-a/settings')
const doc = new DOMParser().parseFromString(await res.text(), 'text/html')
const form = doc.querySelector('form')
if (!form) throw new Error('no form')
const fd = new FormData(form)
fd.set('display_name', 'variant_input')
const csrf = doc.querySelector<HTMLInputElement>('input[name=csrf]')?.value ?? ''
const fd2 = new FormData(doc.querySelector('form') as HTMLFormElement)
for (const [k, v] of fd2.entries()) console.log(k, v)
console.log(csrf, form.action, fd.get('display_name'))
await owner.fetch(form.action, { method: 'POST', body: fd })
await kovo.http(owner.id, 'POST /fixture-a/settings', { form: fd })`

describe('2. DOMParser / FormData types under tsc --strict with the standard DOM lib', () => {
  it('kovo.d.ts declares no FormData value and lib-checks cleanly beside lib.dom.d.ts', () => {
    assert.doesNotMatch(renderKovoSdkDts(), /\b(?:const|var) FormData\b/)
    assert.deepEqual(strictDomDiagnostics(FORM_SCRIPT), [])
  })

  it('the 04-dom-and-forms example narrows the form and type-checks', () => {
    const md = renderProveSdkDocs().find(d => d.file === '04-dom-and-forms.md')!.markdown
    const body = md.split('```ts\n')[1]!.split('```')[0]!
    assert.match(body, /if \(!form\) throw/)
    const script = `const owner = kovo.users.owner\nif (!owner) throw new Error('x')\n${body}`
    assert.deepEqual(strictDomDiagnostics(script), [])
  })

  it('the host preflight admits the DOM form idiom; the realm lib still types FormData', () => {
    assert.equal(lintExploreScriptBeforeRun(FORM_SCRIPT), null)
    assert.match(KOVO_REALM_LIB_DECLARATIONS, /declare var FormData: \{ new \(form\?: object/)
  })
})

const declared = (value: string) => ({ source: 'declared_routing', value }) as const
const persona = (
  id: string,
  tenant: string,
  routingHeaders: CodingProvePersonaInfo['routingHeaders'],
): CodingProvePersonaInfo => ({ id, tenant, role: 'member', authenticated: true, routingHeaders })

describe('3. kovo.users.anon routing headers and kovo.personas[i].fetch', () => {
  it('forwards only the selector every configured persona declares at one value; script headers win', () => {
    const personas = [
      persona('alice', 't-a', { 'X-Platform': declared('acme'), 'X-Tenant': declared('t-a') }),
      persona('bob', 't-b', { 'x-platform': declared('acme'), 'X-Tenant': declared('t-b') }),
    ]
    const routed = (ps: readonly CodingProvePersonaInfo[], names: readonly string[] = []) =>
      Object.fromEntries(anonTargetRoutingHeaders(ps, names))
    assert.deepEqual(routed(personas), { 'x-platform': 'acme' })
    assert.deepEqual(routed(personas, ['X-PLATFORM']), {})
    assert.deepEqual(routed([personas[0]!, persona('carol', 't-c', {})]), {})
    assert.deepEqual(routed([]), {})
  })

  async function run(script: string, personas: readonly CodingProvePersonaInfo[]) {
    const sent: { readonly persona: string; readonly headers: Record<string, string> }[] = []
    const send = (async (p: string, req: Parameters<CodingProveHostOptions['send']>[1]) => {
      sent.push({ persona: p, headers: { ...req.headers } })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    }) as CodingProveHostOptions['send']
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'dj2-s2-anon-routing',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas(personas),
      send,
    })
    return { out: await host.runExploreScript({ script }), sent }
  }

  it('an anonymous hop carries the shared selector on the wire', async () => {
    const shared = { 'X-Platform': declared('acme') }
    const { sent } = await run("await kovo.users.anon.fetch('/fixture-a/public')", [
      persona('alice', 't-a', shared),
      persona('bob', 't-b', shared),
    ])
    const anon = sent.filter(s => !['alice', 'bob'].includes(s.persona))
    assert.ok(anon.length > 0, JSON.stringify(sent))
    for (const s of anon) assert.equal(s.headers['x-platform'], 'acme')
  })

  it('kovo.personas[i].fetch fails fast with the kovo.user(id) fix; keys and JSON stay metadata', async () => {
    const { out, sent } = await run(
      `console.log(JSON.stringify(Object.keys(kovo.personas[0])))
      await kovo.personas[0].fetch('/fixture-a/items')`,
      [persona('alice', 't-a', {})],
    )
    assert.equal(sent.length, 0)
    const text = JSON.stringify(out)
    assert.match(text, /kovo\.personas entries are metadata only \(no fetch\)/)
    assert.match(text, /kovo\.user\(\\"alice\\"\)\.fetch\(url, init\)/)
    assert.match(
      text,
      /\[\\"id\\",\\"tenant\\",\\"role\\",\\"authenticated\\",\\"rank\\",\\"label\\"\]/,
    )
  })
})

function exchange(id: string, body: unknown, over: Partial<RecordedProveExchange> = {}) {
  const text = JSON.stringify(body)
  return {
    exchangeId: id,
    seq: 1,
    status: 200,
    method: 'GET',
    path: '/fixture-a/items',
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    responseJson: body,
    actorPersona: 'outsider',
    ...over,
  } as RecordedProveExchange
}

describe('4. collection_audience_unscoped names the leaked child item', () => {
  const CANARY = 'kovo-canary-7f3a'
  const listing = exchange('ex-probe', {
    data: [
      { id: 41, owner: 7, title: 'other' },
      { id: 42, owner: 7, title: `note ${CANARY}`, slug: 'minted-slug-1' },
    ],
  })
  const create = exchange(
    'ex-create',
    { id: 42, owner: 7, title: `note ${CANARY}`, slug: 'minted-slug-1' },
    { method: 'POST', actorPersona: 'owner', status: 201 },
  )

  it('lists the canary element identifier leaves shared with the owner create, never a mint or canary', () => {
    const note = listingChildIdNote({
      probe: listing,
      victimSetup: create,
      victimPlaintext: CANARY,
      mintPlaintexts: ['minted-slug-1'],
    })
    assert.match(note, /served outsider the owner's item at `\/data\/1`/)
    assert.match(note, /`\/data\/1\/id` = 42, `\/data\/1\/owner` = 7\./)
    assert.match(note, /single-item read route/)
    assert.doesNotMatch(note, new RegExp(`${CANARY}|minted-slug-1|= 41`))
  })

  it('fails closed: no canary, no element, or two leaked elements make no note', () => {
    const base = { probe: listing, victimSetup: create, mintPlaintexts: [] }
    assert.equal(listingChildIdNote({ ...base, victimPlaintext: undefined }), '')
    assert.equal(listingChildIdNote({ ...base, victimPlaintext: 'absent-canary' }), '')
    const flat = exchange('ex-flat', { title: CANARY, id: 42 })
    assert.equal(listingChildIdNote({ ...base, probe: flat, victimPlaintext: CANARY }), '')
    const twice = exchange('ex-twice', [{ t: CANARY }, { t: CANARY }])
    assert.equal(listingChildIdNote({ ...base, probe: twice, victimPlaintext: CANARY }), '')
  })
})
