/**
 * Live parts with one half missing (`scripts/lib/check-unwired-capability-ports.ts`): a function-holding field of a
 * `src/server/**` type fails when product code fills it and never reads it, or reads it and never fills it. Each way a
 * value can change its type on the way has a case here, with the half connected and, where it matters, cut.
 * The last test runs the real `scripts/check-unwired.ts` over a fixture checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main } from '../scripts/check-unwired.ts'
import {
  checkLiveParts,
  type LivePartExceptions,
  type LivePartFinding,
  type LivePartReport,
  renderLivePartFinding,
  renderOutdatedException,
} from '../scripts/lib/check-unwired-capability-ports.ts'
import { createPerTreeProgramCache } from '../scripts/lib/static-program-cache.mts'

type Files = Readonly<Record<string, string>>

function tree(t: TestContext, files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'live-parts-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function reportOf(
  t: TestContext,
  files: Files,
  exceptions: LivePartExceptions = { unread: [], unfilled: [] },
  followExcused = true,
): LivePartReport {
  const rootDir = tree(t, files)
  const product = Object.keys(files).filter(f => !f.startsWith('tests/') && !f.endsWith('.d.ts'))
  const programs = createPerTreeProgramCache({
    lockfileSha: '',
    maxBytes: 1024 ** 3,
    onEvict: () => assert.fail('one small tree is never evicted'),
  })
  const program = programs.program(
    { root: rootDir, treeOid: rootDir, checkerTreeOid: '' },
    Object.keys(files),
    {
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      target: ts.ScriptTarget.ES2024,
      lib: ['lib.es2024.d.ts'],
      types: [],
      allowImportingTsExtensions: true,
      noEmit: true,
      strict: true,
    },
  )
  return checkLiveParts({ program, rootDir, files: product, exceptions, followExcused })
}
const check = (...args: Parameters<typeof reportOf>) => reportOf(...args).findings

/** `unread Fork.journal` per finding. */
const named = (findings: readonly LivePartFinding[]): readonly string[] =>
  findings.map(f => `${f.kind} ${f.part}`)

const FORK = `
export interface Journal { readonly open: () => string }
export interface Fork { readonly id: string; readonly journal: Journal }
export const openJournal = (): Journal => ({ open: () => 'statement' })
export const launch = (id: string): Fork => ({ id, journal: openJournal() })
`
const OPEN_ALL = `
import { openJournal } from './fork.ts'
export const text = () => openJournal().open()
`
const READ_IN_TEST = `
import { launch } from '../src/server/fork.ts'
launch('a').journal.open()
`
const BASE: Files = {
  'src/server/fork.ts': FORK,
  'src/server/open.ts': OPEN_ALL,
  'tests/fork.test.ts': READ_IN_TEST,
}
const reader = (body: string): Files => ({
  ...BASE,
  'src/server/reader.ts': `import type { Fork, Journal } from './fork.ts'\n${body}\n`,
})

test('the journal case: a part that product code fills and only a test reads fails', t => {
  const findings = check(t, BASE)
  assert.deepEqual(findings, [
    {
      kind: 'unread',
      part: 'Fork.journal',
      declared: 'src/server/fork.ts:3',
      other: 'src/server/fork.ts:5',
    },
  ])
  assert.equal(
    renderLivePartFinding(findings[0]!),
    'FAIL [unread-live-part]: live part Fork.journal (src/server/fork.ts:3) is written at src/server/fork.ts:5 ' +
      'and no product code reads it: connect it or delete it',
  )
})

const HOOK = `
export interface Options { readonly name: string; readonly onDenied?: (why: string) => void }
export const run = (o: Options) => o.onDenied?.(o.name)
`
test('a hook that product code asks for and only a test fills fails', t => {
  const findings = check(t, {
    'src/server/run.ts': `${HOOK}export const go = () => run({ name: 'a' })\n`,
    'tests/run.test.ts': `import { run } from '../src/server/run.ts'\nrun({ name: 'a', onDenied: () => {} })\n`,
  })
  assert.deepEqual(findings, [
    {
      kind: 'unfilled',
      part: 'Options.onDenied',
      declared: 'src/server/run.ts:2',
      other: 'src/server/run.ts:3',
    },
  ])
  assert.match(
    renderLivePartFinding(findings[0]!),
    /Options\.onDenied \(src\/server\/run\.ts:2\) is read at src\/server\/run\.ts:3 and no product code fills it/,
  )
})

test('null and undefined fill nothing; a later assignment does', t => {
  const slot = `
export interface Slot { hook: (() => void) | null }
export const slot: Slot = { hook: null }
export const call = () => slot.hook?.()
`
  assert.deepEqual(named(check(t, { 'src/server/slot.ts': slot })), ['unfilled Slot.hook'])
  const filled = `${slot}export const arm = () => { slot.hook = () => {} }\n`
  assert.deepEqual(check(t, { 'src/server/slot.ts': filled }), [])
})

test('plain data, kernel types and types outside src/server are not live parts', t => {
  const data = `export interface Row { readonly lost: number; readonly tags: readonly string[] }
export const row: Row = { lost: 1, tags: [] }\n`
  const port = `export interface Port { readonly lost: () => void }
export const port: Port = { lost: () => {} }\n`
  assert.deepEqual(
    check(t, { 'src/server/row.ts': data, 'src/server/kernel/p.ts': port, 'src/lib/p.ts': port }),
    [],
  )
})

const READS: Readonly<Record<string, string>> = {
  'member access': `export const f = (h: Fork) => h.journal.open()`,
  'optional member access': `export const f = (h: Fork | null) => h?.journal`,
  'element access': `export const f = (h: Fork) => h['journal']`,
  'computed element access': `export const f = (h: Fork, k: keyof Fork) => h[k]`,
  'parameter destructuring': `export const f = ({ journal }: Fork) => journal`,
  'renamed destructuring': `export const f = (h: Fork) => { const { journal: j } = h; return j }`,
  'destructuring assignment': `export const f = (h: Fork) => { let j; ({ journal: j } = h); return j }`,
  Pick: `export const f = (h: Pick<Fork, 'journal'>) => h.journal`,
  intersection: `export const f = (h: Fork & { extra: 1 }) => h.journal`,
}
for (const [name, read] of Object.entries(READS))
  test(`a part is read through ${name}`, t => assert.deepEqual(check(t, reader(read)), []))

test('a field of the same name on an unconnected type is not a read', t => {
  const other = `export const f = (o: { journal: Journal }) => o.journal`
  assert.deepEqual(named(check(t, reader(other))), ['unread Fork.journal'])
})

/** `View` is another layer's own declaration of the same object; each case hands a `Fork` on to it. */
const VIEW = `
import { launch } from './fork.ts'
interface View { readonly journal: Journal }
const use = (v: View) => v.journal.open()
`
const HANDED_ON: Readonly<Record<string, string>> = {
  'an argument': `export const f = () => use(launch('a'))`,
  'a return': `const view = (): View => launch('a')\nexport const f = () => use(view())`,
  'an assignment': `export const f = () => { let v: View; v = launch('a'); return use(v) }`,
  'a spread': `export const f = () => use({ ...launch('a') })`,
  'a spread with more members': `export const f = () => { const v: View = { ...launch('a'), ...{ n: 1 } }; return use(v) }`,
  'a member of the same name': `export const f = (h: Fork) => use({ journal: h.journal })`,
  'an async return': `const view = async (): Promise<View> => launch('a')\nexport const f = async () => use(await view())`,
  'a callback parameter': `const each = (cb: (h: Fork) => void) => cb(launch('a'))\nexport const f = () => each((v: View) => use(v))`,
  'a type parameter': `const g = <T extends View>(v: T) => v.journal\nexport const f = () => g(launch('a'))`,
  'an argument of super': `class Base { constructor(readonly v: View) { use(v) } }
export class Own extends Base { constructor() { super(launch('a')) } }`,
  'an annotated callback': `export const f = () => ['a'].flatMap((id): View[] => [launch(id)]).length`,
  'one of two returns': `const pick = (n: number) => { if (n > 1) return launch('a'); return null as View | null }
export const f = () => { const v = pick(1); return v && use(v) }`,
}
for (const [name, body] of Object.entries(HANDED_ON))
  test(`a value is followed through ${name}`, t =>
    assert.deepEqual(check(t, reader(`${VIEW}${body}`)), []))

test('a cast finds again what a wider type hid', t => {
  const hold = (body: string) => `
import { launch } from './fork.ts'
const hold = (x: { readonly id: string }) => ${body}
export const f = () => hold(launch('a'))`
  assert.deepEqual(check(t, reader(hold(`(x as Fork).journal`))), [])
  assert.deepEqual(named(check(t, reader(hold(`x.id`)))), ['unread Fork.journal'])
  // The cast may name another layer's type of the same object.
  const other = `interface View { readonly id: string; readonly journal: Journal }${hold(`(x as View).journal`)}`
  assert.deepEqual(check(t, reader(other)), [])
})

test('a cast finds again what a wider type hid one level down', t => {
  const body = (keep: string) => `
import { launch } from './fork.ts'
interface View { readonly id: string; readonly journal: Journal }
interface Held { readonly inner: { readonly id: string } }
const hold = (held: Held) => ${keep}
export const f = () => hold({ inner: launch('a') })`
  assert.deepEqual(check(t, reader(body(`(held.inner as View).journal`))), [])
  assert.deepEqual(named(check(t, reader(body(`held.inner.id`)))), ['unread Fork.journal'])
})

/** `low.ts` declares its own type for what it is handed, and imports nothing: only `mid.ts` knows both. */
const HANDED_DOWN: Files = {
  'src/server/fork.ts': FORK,
  'src/server/open.ts': OPEN_ALL,
  'src/server/low.ts': `
export const pace = (input: { readonly journal: { readonly open: () => string } }) => input.journal.open()
`,
  'src/server/mid.ts': `
import { launch } from './fork.ts'
import { pace } from './low.ts'
export const f = () => pace(launch('a'))
`,
}
test('a part handed down to a module that does not know its file is read there, whatever else is open', t => {
  assert.deepEqual(check(t, HANDED_DOWN), [])
  const { 'src/server/low.ts': text, 'src/server/mid.ts': mid, ...known } = HANDED_DOWN
  const shared = {
    'src/shared/low.ts': text!,
    'src/server/mid.ts': mid!.replace('./low', '../shared/low'),
  }
  assert.deepEqual(check(t, { ...known, ...shared }), [])
  const other = `export interface Other { readonly lost: () => void }
export const other: Other = { lost: () => {} }\n`
  const low = HANDED_DOWN['src/server/low.ts']!
  const files = { ...HANDED_DOWN, 'src/server/low.ts': `${low}${other}` }
  const exceptions = { unread: ['Other.lost'], unfilled: [] }
  for (const followExcused of [true, false])
    assert.deepEqual(reportOf(t, files, exceptions, followExcused).findings, [])
})

test('two parts of one name need two exceptions, followed or not', t => {
  const files: Files = { ...BASE, 'src/server/second.ts': FORK }
  for (const followExcused of [true, false]) {
    const left = (unread: readonly string[]) =>
      named(reportOf(t, files, { unread, unfilled: [] }, followExcused).findings).filter(
        f => f === 'unread Fork.journal',
      ).length
    assert.equal(left(['Fork.journal']), 1)
    assert.equal(left(['Fork.journal', 'Fork.journal']), 0)
  }
})

test('handing a part on is no read: a chain that nobody reads at its end fails on every link', t => {
  const chain = `
import { launch } from './fork.ts'
interface View { readonly journal: Journal }
const keep: View[] = []
export const f = () => { const v: View = launch('a'); keep.push(v) }
`
  assert.deepEqual(named(check(t, reader(chain))), ['unread Fork.journal', 'unread View.journal'])
})

const REALM_DTS = `
declare module 'node:vm' {
  interface Context { [key: string]: any }
  export function createContext(globals: Context): Context
}
`
const realm = (body: string): Files => ({
  'types/vm.d.ts': REALM_DTS,
  'src/server/page.ts': `
/// <reference path="../../types/vm.d.ts" />
import { createContext } from 'node:vm'
export interface Locator { readonly click: () => void }
export interface Page { readonly goto: (url: string) => void; readonly locator: () => Locator }
const page: Page = { goto: () => {}, locator: () => ({ click: () => {} }) }
${body}
`,
})
test('what is handed to the script realm is read there, down to the objects its functions return', t => {
  assert.deepEqual(check(t, realm(`export const f = () => createContext({ page })`)), [])
  assert.deepEqual(
    check(
      t,
      realm(`export const f = () => createContext(Object.freeze({ page: Object.freeze(page) }))`),
    ),
    [],
  )
  const cut = `export const f = () => createContext({ page: 'none' })\nexport const kept = page`
  assert.deepEqual(named(check(t, realm(cut))), [
    'unread Locator.click',
    'unread Page.goto',
    'unread Page.locator',
  ])
})

const PORT = `
export interface Port { readonly send: (x: string) => void }
export const use = (p: Port) => p.send('x')
`
const FILLS: Readonly<Record<string, string>> = {
  'a class that implements the interface': `class Wire implements Port { send(x: string) { void x } }
export const f = () => use(new Wire())`,
  'a class that only has its shape': `class Wire { send(x: string) { void x } }
export const f = () => use(new Wire())`,
  'a mixin': `const withSend = <B extends new (...a: any[]) => object>(Base: B) =>
  class extends Base { send(x: string) { void x } }
class Wire extends withSend(Object) {}
export const f = () => use(new Wire())`,
  'a factory with an inferred type': `const make = () => ({ send: (x: string) => void x })
export const f = () => use(make())`,
  'a member under another name': `const wire = { post: (x: string) => void x }
export const f = () => use({ send: wire.post })`,
  'an object built out of sight': `export const f = () => use(Object.fromEntries([['send', () => {}]]) as object as Port)`,
  'a cast from unknown': `export const f = (raw: unknown) => use(raw as Port)`,
  'a type argument that only names the result': `declare const load: <T>() => T
export const f = () => use(load<Port>())`,
}
for (const [name, body] of Object.entries(FILLS))
  test(`a part is filled by ${name}`, t =>
    assert.deepEqual(check(t, { 'src/server/port.ts': `${PORT}${body}\n` }), []))

test('an object from a package is filled out there; without it the part is unfilled', t => {
  const files = (body: string): Files => ({
    'node_modules/driver/package.json': '{"name":"driver","version":"1.0.0","types":"index.d.ts"}',
    'node_modules/driver/index.d.ts':
      'export interface Driver { send(x: string): void }\nexport function connect(): Driver\n',
    'src/server/port.ts': `import { connect } from 'driver'\n${PORT}${body}\n`,
  })
  const product = (f: Files) => check(t, f)
  assert.deepEqual(product(files(`export const f = () => use(connect())`)), [])
  assert.deepEqual(named(product(files(`export const f = () => connect().send('x')`))), [
    'unfilled Port.send',
  ])
})

test('a generic method that returns its own type is followed to an end', t => {
  const list = `
export interface List<T> { readonly map: <U>(f: (x: T) => U) => List<U>; readonly first: () => T }
export const show = (x: unknown) => void x
export const f = (l: List<number>) => show(l)
export const make = (): List<number> => ({ map: f => ({ map: null as never, first: () => f(1) }), first: () => 1 })
`
  assert.deepEqual(check(t, { 'src/server/list.ts': list }), [])
})

test('an exception excuses one part, and is only noted once the part is connected or gone', t => {
  const exceptions = { unread: ['Fork.journal'], unfilled: [] }
  assert.deepEqual(check(t, BASE, exceptions), [])
  const connected = reportOf(t, reader(READS['member access']!), exceptions)
  assert.deepEqual(connected.findings, [])
  assert.deepEqual(connected.outdated, [{ half: 'unread', part: 'Fork.journal' }])
  assert.match(renderOutdatedException(connected.outdated[0]!), /^NOTE .*UNREAD_LIVE_PARTS/)
  const second: Files = { ...BASE, 'src/server/second.ts': FORK }
  assert.deepEqual(named(check(t, second, exceptions)).includes('unread Fork.journal'), true)
})

/** `ask` answers an `Answer`; `lost` is the field under test. */
const asking = (body: string, answer = 'Answer'): Files => ({
  'src/server/result.ts': `
export type Ok<T> = { readonly ok: true; readonly value: T }
export type Err<E> = { readonly ok: false; readonly error: E }
export type Result<T, E> = Ok<T> | Err<E>
`,
  'src/server/ask.ts': `
import type { Result } from './result.ts'
export interface Answer { readonly status: number; readonly lost: number }
export interface Port { readonly ask: (url: string) => Promise<${answer}> }
export const answer: Answer = { status: 200, lost: 1 }
export const use = async (port: Port) => { ${body} }
export type Used = Result<string, string>
`,
})
const STATUS_ONLY = `return (await port.ask('a')).status`
/** Without the findings on \`Port.ask\` itself, which no fixture here fills. */
const answerFindings = (t: TestContext, files: Files): readonly LivePartFinding[] =>
  check(t, files).filter(f => f.kind === 'unread_answer')

test('a plain field of an asynchronous answer that nobody reads fails', t => {
  const files = asking(STATUS_ONLY)
  const findings = answerFindings(t, files)
  assert.deepEqual(findings, [
    {
      kind: 'unread_answer',
      part: 'Answer.lost',
      declared: 'src/server/ask.ts:3',
      other: 'src/server/ask.ts:5',
    },
  ])
  assert.equal(
    renderLivePartFinding(findings[0]!),
    'FAIL [unread-answer-field]: Answer.lost (src/server/ask.ts:3) is written at src/server/ask.ts:5 and ' +
      'no product code reads it: read it or delete it',
  )
  const readInTest = `import { answer } from '../src/server/ask.ts'\nexport const n = answer.lost\n`
  assert.equal(answerFindings(t, { ...files, 'tests/ask.test.ts': readInTest }).length, 1)
})

test('an answer field that nobody even writes fails too', t => {
  const files = asking(STATUS_ONLY)
  const text = files['src/server/ask.ts']!
  const unwritten = text.replace('lost: number', 'lost?: number').replace(', lost: 1', '')
  const findings = answerFindings(t, { ...files, 'src/server/ask.ts': unwritten })
  assert.deepEqual(named(findings), ['unread_answer Answer.lost'])
  assert.match(renderLivePartFinding(findings[0]!), /is declared, but no product code reads it/)
})

const ANSWER_READS: Readonly<Record<string, string>> = {
  destructuring: `const { status, lost } = await port.ask('a'); return status + lost`,
  'a spread into another type that is read': `
  const view: { status: number; lost: number } = { ...(await port.ask('a')) }
  return view.status + view.lost`,
  JSON: `return JSON.stringify(await port.ask('a'))`,
  'a race and a then that wraps the answer': `
  const race = <T,>(work: Promise<T>): Promise<T> => Promise.race([work])
  const settled = await race(port.ask('a')).then(
    found => ({ kind: 'found' as const, found }),
    (err: unknown) => ({ kind: 'error' as const, err }),
  )
  const all = new Map<string, Answer>()
  if (settled.kind === 'found') {
    all.set('a', settled.found)
    return settled.found.status + settled.found.lost
  }
  return 0`,
}
for (const [name, body] of Object.entries(ANSWER_READS))
  test(`an answer field is read through ${name}`, t =>
    assert.deepEqual(answerFindings(t, asking(body)), []))

test('an answer field handed to the script realm is read there', t => {
  const files = (handed: string) => ({
    ...asking(STATUS_ONLY),
    'types/vm.d.ts': REALM_DTS,
    'src/server/page.ts': `
/// <reference path="../../types/vm.d.ts" />
import { createContext } from 'node:vm'
import type { Port } from './ask.ts'
export const f = (port: Port) => createContext({ ask: ${handed} })
`,
  })
  assert.deepEqual(answerFindings(t, files('port.ask')), [])
  assert.deepEqual(named(answerFindings(t, files(`'none'`))), ['unread_answer Answer.lost'])
})

for (const answer of [
  'Result<Answer, string>',
  'readonly Answer[]',
  'Answer | null',
  'Result<readonly Answer[] | null, string>',
])
  test(`the fields of ${answer} are looked at`, t => {
    const files = asking(`void (await port.ask('a')); return answer.status`, answer)
    assert.deepEqual(named(answerFindings(t, files)).includes('unread_answer Answer.lost'), true)
  })

test('only the plain fields of an asynchronous answer itself are looked at', t => {
  const files = (member: string, field: string): Files => ({
    'src/server/ask.ts': `
export interface Inner { readonly deep: number }
export interface Answer { readonly status: number; ${field} }
export interface Port { ${member} }
export const use = async (port: Port) => { const a = await port.ask('a'); return a.status }
`,
  })
  const asked = 'ask(url: string): Promise<Answer>'
  const lost = 'readonly lost: number'
  assert.deepEqual(named(answerFindings(t, files(asked, lost))), ['unread_answer Answer.lost'])
  assert.deepEqual(answerFindings(t, files('ask(url: string): Answer', lost)), [])
  assert.deepEqual(answerFindings(t, files(asked, `readonly kind: 'one'`)), [])
  const nested = named(answerFindings(t, files(asked, 'readonly inner: Inner')))
  assert.deepEqual(nested, ['unread_answer Answer.inner'])
})

test('check-unwired: --prod-only and the default mode (real process) exit 1 on an unread answer field', t => {
  const root = tree(t, {
    'src/server/ask.ts': `
export interface Answer { readonly status: number; readonly lost: number }
export interface Port { readonly ask: () => Promise<Answer> }
const port: Port = { ask: async () => ({ status: 200, lost: 1 }) }
export const status = async () => (await port.ask()).status
`,
  })
  const script = resolve(import.meta.dirname, '../scripts/check-unwired.ts')
  for (const mode of [[], ['--prod-only']]) {
    const args = [script, '--root', root, ...mode]
    const res = spawnSync(process.execPath, args, { encoding: 'utf8' })
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.match(res.stderr, /\[unread-answer-field\]: Answer\.lost .* is written at/)
    assert.doesNotMatch(res.stderr, /-live-part\]/)
  }
})

test('check-unwired: --prod-only and the default mode (real process) exit 1 on a live part with a half missing', t => {
  const root = tree(t, {
    'src/server/session.ts':
      'export interface Session { readonly lost: () => void }\nexport const s: Session = { lost: () => {} }\n',
  })
  assert.equal(main(['--root', root, '--prod-only']), 1)
  const script = resolve(import.meta.dirname, '../scripts/check-unwired.ts')
  const res = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' })
  assert.equal(res.status, 1, res.stdout + res.stderr)
  assert.match(res.stderr, /\[unread-live-part\]: live part Session\.lost .* is written at/)
})
