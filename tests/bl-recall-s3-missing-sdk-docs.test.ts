/**
 * Rung-1 (<5s, `$0`, no network) contract of the topic docs (`/kovo-shared/docs/*.md`): every mint kind and
 * `kovo.crossSite` render from `SDK_SURFACE_SPEC`, and the race phase rules state what the phase blocks enforce.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  renderProveSdkDocs,
  type ProveSdkDocFile,
} from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const docOf = (file: ProveSdkDocFile): string => {
  const doc = renderProveSdkDocs().find(d => d.file === file)
  assert.ok(doc, file)
  return doc.markdown
}

describe('topic docs cover the implemented SDK primitives', () => {
  it('renders deterministically', () => {
    assert.deepEqual(renderProveSdkDocs(), renderProveSdkDocs())
  })

  it('03-mint-and-handles.md renders every mint kind from SDK_SURFACE_SPEC.mints', () => {
    const md = docOf('03-mint-and-handles.md')
    for (const kind of [
      'fsSentinel',
      'fsSnapshot',
      'archiveEntryCanary',
      'blindExecChallenge',
      'booleanPair',
    ])
      assert.ok(md.includes(`### \`${kind}\``), kind)
    const headings = [...md.matchAll(/^### `(\w+)`$/gm)].map(m => m[1])
    assert.deepEqual(headings, Object.keys(SDK_SURFACE_SPEC.mints))
    for (const [kind, spec] of Object.entries(SDK_SURFACE_SPEC.mints)) {
      const entry = md.split(`### \`${kind}\`\n`)[1]?.split('\n### ')[0] ?? ''
      assert.ok(entry.includes(spec.doc), `${kind} doc`)
      assert.ok(entry.includes(`- Returns: \`${spec.returns}\`\n`), `${kind} returns`)
      const call =
        spec.opts === 'Record<string, never>'
          ? `kovo.mint('${kind}')`
          : `kovo.mint('${kind}', opts${spec.optsRequired ? '' : '?'}: ${spec.opts})`
      assert.ok(entry.includes(`- Call: \`${call}\`\n`), `${kind} call`)
    }
  })

  it('07-browser-playwright.md renders kovo.crossSite from the spec with an example', () => {
    const section = docOf('07-browser-playwright.md').split('## Cross-site pages')[1] ?? ''
    const { type, doc } = SDK_SURFACE_SPEC.members['crossSite']!
    for (const text of [`Type: \`${type}\``, ...doc]) assert.ok(section.includes(text), text)
    assert.ok(section.includes('const xs = await kovo.crossSite({'))
  })
})

describe('05-sync-and-concurrency.md states the race phase rules the host enforces', () => {
  const md = docOf('05-sync-and-concurrency.md')
  const rules = md.slice(md.indexOf('Phase rules of a race'))

  /** Run one proof round; the refusal it settled as, and what it put on the wire. */
  async function round(script: string) {
    const sent: string[] = []
    let made = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'race-phase-rules',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => {
        const { pathname } = new URL(req.url)
        sent.push(`${req.method} ${pathname}`)
        const body = pathname === '/api/c' ? { id: `c-${++made}` } : { left: 1 }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }
      },
    })
    const out = await host.runProofScript({
      oracle: 'race_condition',
      script: `const owner = kovo.user('alice'); ${script}`,
    })
    assert.equal(out.confirmed, false)
    return { reasonCode: out.reasonCode, hint: String(out.hint), sent }
  }
  const SETUP =
    "await kovo.setup(async () => (await (await owner.fetch('/api/c', { method: 'POST', json: {} })).json()).id);"
  const ARMS =
    "kovo.sync([1, 2].map(() => () => owner.fetch('/api/c/' + id, { method: 'POST', json: {} })))"
  const READ = "id => owner.fetch('/api/c/' + id)"
  const refuses = async (script: string, why: RegExp): Promise<void> => {
    const { reasonCode, hint, sent } = await round(script)
    assert.equal(reasonCode, 'sandbox_api_misuse', `${script}\n${hint}`)
    assert.match(hint, why, script)
    assert.ok(!sent.includes('POST /api/c/undefined'), 'no raced arm rode a missing record')
  }

  it('states every rule', () => {
    assert.ok(rules.startsWith('Phase rules of a race; a breach throws `sandbox_api_misuse`'))
  })

  it('kovo.setup is required, and hands its value to the thunks', async () => {
    assert.ok(rules.includes('`kovo.setup` is required and creates the raced record'))
    await refuses(`const id = 'c-1'; await kovo.probe(() => ${ARMS})`, /setup must be a thunk/)
    await refuses(
      `const made = JSON.parse('{}'); await kovo.setup(made); await kovo.probe(id => ${ARMS})`,
      /expected a function/,
    )
  })

  it('the probe is a thunk firing one kovo.sync and nothing else', async () => {
    assert.ok(rules.includes('The probe fires ONE `kovo.sync([...])` and sends nothing else'))
    await refuses(
      `${SETUP} const res = JSON.parse('{}'); await kovo.probe(res)`,
      /expected a function/,
    )
    await refuses(
      `${SETUP} await kovo.probe(async id => { await owner.fetch('/api/c/' + id); return ${ARMS} })`,
      /ONE kovo\.sync\(\[\.\.\.\]\) barrier and send nothing else/,
    )
  })

  it('the state reads are observe, or before and after, or neither', async () => {
    assert.ok(
      rules.includes(
        'The state reads are `observe`, or both `before` and `after` as functions, or neither',
      ),
    )
    for (const half of ['before', 'after'])
      await refuses(
        `${SETUP} await kovo.probe(id => ${ARMS}, { ${half}: ${READ} })`,
        /pass observe, or before and after both as functions, or none of them/,
      )
    for (const half of ['before', 'after'])
      await refuses(
        `${SETUP} await kovo.probe(id => ${ARMS}, { observe: ${READ}, ${half}: ${READ} })`,
        /pass one of them/,
      )
    for (const opts of ['', `, { observe: ${READ} }`, `, { before: ${READ}, after: ${READ} }`]) {
      const { reasonCode, hint, sent } = await round(
        `${SETUP} await kovo.probe(id => ${ARMS}${opts})`,
      )
      assert.notEqual(reasonCode, 'sandbox_api_misuse', `${opts}: ${hint}`)
      // Serial and burst twin, two arms each on the record its own setup made.
      const arms = sent.filter(s => s.startsWith('POST /api/c/'))
      assert.equal(arms.length, 4, `${opts}: ${sent.join()}`)
      assert.equal(new Set(arms).size, 2, `${opts}: ${sent.join()}`)
    }
  })

  it('no kovo.control beside a race, named or not', async () => {
    assert.ok(rules.includes('No `kovo.control`, named or not: the serial twin is the control'))
    for (const control of ['kovo.control(', "kovo.control('prerequisite', "])
      await refuses(
        `${SETUP} await ${control}() => owner.fetch('/api/c/x')); await kovo.probe(id => ${ARMS})`,
        /control/,
      )
  })
})
