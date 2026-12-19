/**
 * Read-only W3C DOM for proof scripts (`layer: verify`): `new DOMParser().parseFromString(html, 'text/html')` and the
 * standard `new FormData(formEl, submitter?)` / `new URLSearchParams(formData)` over a parsed form.
 *
 * The host parses with `linkedom` (no script execution: it has no JS engine; `<script>` bodies stay inert text) and
 * keeps every parsed node host-side behind an integer handle. The realm sees only realm-built shim classes compiled into
 * the proof realm (`REALM_DOM_SOURCE`): each shim holds its handle in a `#private` slot and calls the host bridge with
 * primitives, which answers with primitives or JSON text parsed by the realm's own `JSON` — so no host object, function,
 * array or prototype ever reaches script code. The DOM is strictly read-only: there are no setters and no mutators.
 *
 * `document.forms` / `form.elements` / control `value` / `checked` and the FormData entry list follow the HTML
 * "constructing the entry list" algorithm structurally (submittable elements, disabled / fieldset exclusion, checked
 * radios and checkboxes, selected options, the submitter button only), never by field-name vocabulary.
 */
import { createRequire } from 'node:module'
import { Script, type Context } from 'node:vm'
import { realmGuard, type ProveRealmMembrane } from './prove-sandbox-binary.ts'

/** The `linkedom` surface this module reads (declared locally: the package is resolved lazily at first parse). */
interface LdNode {
  readonly nodeType: number
  readonly parentNode: LdNode | null
  readonly textContent: string | null
}
interface LdElement extends LdNode {
  readonly tagName: string
  readonly localName: string
  readonly parentElement: LdElement | null
  readonly children: ArrayLike<LdElement>
  readonly outerHTML: string
  readonly innerHTML: string
  getAttribute(name: string): string | null
  hasAttribute(name: string): boolean
  getAttributeNames(): string[]
  querySelector(sel: string): LdElement | null
  querySelectorAll(sel: string): ArrayLike<LdElement>
  closest(sel: string): LdElement | null
  matches(sel: string): boolean
}
interface LdDocument extends LdNode {
  readonly documentElement: LdElement | null
  readonly head: LdElement | null
  readonly body: LdElement | null
  querySelector(sel: string): LdElement | null
  querySelectorAll(sel: string): ArrayLike<LdElement>
}
type LdParser = new () => { parseFromString(text: string, type: string): LdDocument }

const ELEMENT_NODE = 1
/** WebIDL `DOMParserSupportedType`: the closed enum `DOMParser.parseFromString` accepts (anything else throws). */
type DOMParserSupportedType =
  | 'text/html'
  | 'text/xml'
  | 'application/xml'
  | 'application/xhtml+xml'
  | 'image/svg+xml'
function isDOMParserSupportedType(type: string): type is DOMParserSupportedType {
  switch (type) {
    case 'text/html':
    case 'text/xml':
    case 'application/xml':
    case 'application/xhtml+xml':
    case 'image/svg+xml':
      return true
    default:
      return false
  }
}
/** HTML "listed" form-associated elements (`form.elements`), in tree order. */
const LISTED_SELECTOR = 'button, fieldset, input, object, output, select, textarea'
/** HTML submit `input`s (with submit `button`s, the only legal `FormData` submitters); `type` matches ASCII-case-insensitively. */
const SUBMIT_INPUT_SELECTOR = 'input[type=submit i], input[type=image i]'
/** Button-like `input`s that never contribute an entry unless they are the submitter. */
const BUTTON_INPUT_SELECTOR = `${SUBMIT_INPUT_SELECTOR}, input[type=reset i], input[type=button i]`

let parserCtor: LdParser | undefined
/** `linkedom` loads on the first parse only, so a tree without it fails just the `DOMParser` call (never module load). */
function linkedomParser(): LdParser {
  if (parserCtor !== undefined) return parserCtor
  const mod = createRequire(import.meta.url)('linkedom') as { DOMParser: LdParser }
  parserCtor = mod.DOMParser
  return parserCtor
}

/** One entry of the HTML form entry list: a text pair, or an empty file control (an empty `File`). */
type FormEntryWire = readonly [name: string, value: string, kind: 'text' | 'file']

const lower = (s: string | null): string => (s ?? '').toLowerCase()
const inputTypeOf = (el: LdElement): string => {
  const t = lower(el.getAttribute('type'))
  return t === '' ? 'text' : t
}
const isButtonElement = (el: LdElement): boolean => el.localName === 'button'
const buttonTypeOf = (el: LdElement): string => {
  const t = lower(el.getAttribute('type'))
  return t === 'reset' || t === 'button' ? t : 'submit'
}
const isSubmitButton = (el: LdElement): boolean =>
  isButtonElement(el)
    ? buttonTypeOf(el) === 'submit'
    : el.localName === 'input' && el.matches(SUBMIT_INPUT_SELECTOR)
/** HTML "ASCII whitespace" (tab, LF, FF, CR, space). */
const ASCII_WHITESPACE = '\t\n\f\r '
/** HTML "strip and collapse ASCII whitespace". */
function collapse(s: string): string {
  const words: string[] = []
  let word = ''
  for (const ch of s) {
    if (!ASCII_WHITESPACE.includes(ch)) {
      word += ch
    } else if (word !== '') {
      words.push(word)
      word = ''
    }
  }
  if (word !== '') words.push(word)
  return words.join(' ')
}

function optionValueOf(opt: LdElement): string {
  return opt.getAttribute('value') ?? collapse(opt.textContent ?? '')
}
function optionsOf(select: LdElement): readonly LdElement[] {
  return Array.from(select.querySelectorAll('option'))
}
/** The selectedness of a `select`'s options (a single-select with none selected selects its first enabled option). */
function selectedOptionsOf(select: LdElement): readonly LdElement[] {
  const options = optionsOf(select)
  const selected = options.filter(o => o.hasAttribute('selected'))
  if (select.hasAttribute('multiple')) return selected
  if (selected.length > 0) return [selected[selected.length - 1]!]
  const first = options.find(o => !o.hasAttribute('disabled'))
  return first === undefined ? [] : [first]
}

/** HTML `value` IDL of a form control (read-only projection of its content attributes / children). */
function controlValueOf(el: LdElement): string | null {
  switch (el.localName) {
    case 'input': {
      const v = el.getAttribute('value')
      const t = inputTypeOf(el)
      if (v === null) return t === 'checkbox' || t === 'radio' ? 'on' : ''
      return v
    }
    case 'textarea':
      return el.textContent ?? ''
    case 'select': {
      const [first] = selectedOptionsOf(el)
      return first === undefined ? '' : optionValueOf(first)
    }
    case 'option':
      return optionValueOf(el)
    case 'button':
    case 'output':
    case 'data':
      return el.getAttribute('value') ?? ''
    default:
      return null
  }
}

/** Disabled per HTML: its own `disabled`, or a disabled ancestor `fieldset` outside that fieldset's first `legend`. */
function isDisabled(el: LdElement): boolean {
  if (el.hasAttribute('disabled')) return true
  let child: LdElement = el
  for (let p = el.parentElement; p !== null; child = p, p = p.parentElement) {
    if (p.localName !== 'fieldset' || !p.hasAttribute('disabled')) continue
    const firstLegend = Array.from(p.children).find(c => c.localName === 'legend')
    if (child !== firstLegend) return true
  }
  return false
}

/** The form owner of a listed element: its `form=` attribute target, else its nearest ancestor `form`. */
function formOwnerOf(doc: LdDocument, el: LdElement): LdElement | null {
  const forId = el.getAttribute('form')
  if (forId !== null) {
    const target = Array.from(doc.querySelectorAll('form')).find(
      f => f.getAttribute('id') === forId,
    )
    return target ?? null
  }
  return el.parentElement?.closest('form') ?? null
}

/** `form.elements`: every listed element whose form owner is `form`, in tree order. */
function formElementsOf(doc: LdDocument, form: LdElement): readonly LdElement[] {
  return Array.from(doc.querySelectorAll(LISTED_SELECTOR)).filter(
    el => formOwnerOf(doc, el) === form,
  )
}

/** HTML "constructing the entry list" for `form` with an optional submitter (`FormData(form, submitter)`). */
function formEntryListOf(
  doc: LdDocument,
  form: LdElement,
  submitter: LdElement | null,
): readonly FormEntryWire[] {
  if (submitter !== null && (!isSubmitButton(submitter) || formOwnerOf(doc, submitter) !== form)) {
    throw new TypeError(
      "FormData: the submitter is not a submit button of this form ('NotFoundError')",
    )
  }
  const entries: FormEntryWire[] = []
  for (const el of formElementsOf(doc, form)) {
    if (el.localName === 'fieldset' || el.localName === 'output' || el.localName === 'object') {
      continue
    }
    if (isDisabled(el)) continue
    const isInput = el.localName === 'input'
    const type = isInput ? inputTypeOf(el) : ''
    const buttonLike = isButtonElement(el) || (isInput && el.matches(BUTTON_INPUT_SELECTOR))
    if (buttonLike && el !== submitter) continue
    if (isInput && (type === 'checkbox' || type === 'radio') && !el.hasAttribute('checked'))
      continue
    const name = el.getAttribute('name') ?? ''
    if (isInput && type === 'image') {
      const prefix = name === '' ? '' : `${name}.`
      entries.push([`${prefix}x`, '0', 'text'], [`${prefix}y`, '0', 'text'])
      continue
    }
    if (name === '') continue
    if (el.localName === 'select') {
      for (const opt of selectedOptionsOf(el)) {
        if (!opt.hasAttribute('disabled')) entries.push([name, optionValueOf(opt), 'text'])
      }
      continue
    }
    if (isInput && type === 'file') {
      entries.push([name, '', 'file'])
      continue
    }
    if (isInput && type === 'hidden' && name.toLowerCase() === '_charset_') {
      entries.push([name, 'UTF-8', 'text'])
      continue
    }
    entries.push([name, controlValueOf(el) ?? '', 'text'])
  }
  return entries
}

/** HTML `DOMStringMap` key of a `data-*` suffix: each `-` followed by an ASCII lower alpha becomes that letter upper-cased. */
function datasetKeyOf(suffix: string): string {
  let key = ''
  for (let i = 0; i < suffix.length; i += 1) {
    const next = suffix[i + 1]
    if (suffix[i] === '-' && next !== undefined && next >= 'a' && next <= 'z') {
      key += next.toUpperCase()
      i += 1
    } else key += suffix[i]
  }
  return key
}

/** `element.dataset`: every `data-*` attribute, its name camel-cased per HTML. */
function datasetOf(el: LdElement): Record<string, string> {
  const out: Record<string, string> = {}
  for (const attr of el.getAttributeNames()) {
    if (!attr.startsWith('data-')) continue
    out[datasetKeyOf(attr.slice(5))] = el.getAttribute(attr) ?? ''
  }
  return out
}

/** Realm side: shim classes over node handles; every bridge answer is a primitive or JSON text. */
const REALM_DOM_SOURCE = String.raw`'use strict';
(bridge, BaseFormData, File) => {
  const nodes = new Map()
  let mint
  const nodeOf = id => {
    if (id === null || id === undefined) return null
    let n = nodes.get(id)
    if (n === undefined) { n = mint(id); nodes.set(id, n) }
    return n
  }
  const listOf = json => Object.freeze(JSON.parse(json).map(nodeOf))
  let handleOf
  class Node {
    #id
    constructor(token, id) {
      if (token !== bridge) throw new TypeError('Illegal constructor')
      this.#id = id
    }
    static {
      handleOf = v => (v !== null && typeof v === 'object' && #id in v ? v.#id : undefined)
      mint = id => {
        const kind = bridge.kindOf(id)
        return kind === 'document' ? new Document(bridge, id) : new Element(bridge, id)
      }
    }
    get nodeType() { return bridge.prop(this.#id, 'nodeType') }
    get nodeName() { return bridge.prop(this.#id, 'nodeName') }
    get textContent() { return bridge.prop(this.#id, 'textContent') }
    get parentNode() { return nodeOf(bridge.rel(this.#id, 'parentNode')) }
    get parentElement() { return nodeOf(bridge.rel(this.#id, 'parentElement')) }
    get children() { return listOf(bridge.list(this.#id, 'children')) }
    querySelector(sel) { return nodeOf(bridge.query(this.#id, String(sel))) }
    querySelectorAll(sel) { return listOf(bridge.queryAll(this.#id, String(sel))) }
    getElementById(id) { return nodeOf(bridge.byId(this.#id, String(id))) }
  }
  class Document extends Node {
    get documentElement() { return nodeOf(bridge.rel(handleOf(this), 'documentElement')) }
    get head() { return nodeOf(bridge.rel(handleOf(this), 'head')) }
    get body() { return nodeOf(bridge.rel(handleOf(this), 'body')) }
    get title() { return bridge.prop(handleOf(this), 'title') }
    get forms() { return listOf(bridge.list(handleOf(this), 'forms')) }
    get [Symbol.toStringTag]() { return 'Document' }
  }
  const attr = name => function () { return bridge.attr(handleOf(this), name) }
  class Element extends Node {
    get tagName() { return bridge.prop(handleOf(this), 'tagName') }
    get localName() { return bridge.prop(handleOf(this), 'localName') }
    get id() { return bridge.attr(handleOf(this), 'id') ?? '' }
    get className() { return bridge.attr(handleOf(this), 'class') ?? '' }
    get name() { return bridge.attr(handleOf(this), 'name') ?? '' }
    get innerHTML() { return bridge.prop(handleOf(this), 'innerHTML') }
    get outerHTML() { return bridge.prop(handleOf(this), 'outerHTML') }
    get dataset() { return Object.freeze(JSON.parse(bridge.dataset(handleOf(this)))) }
    get value() { return bridge.prop(handleOf(this), 'value') }
    get checked() { return bridge.prop(handleOf(this), 'checked') }
    get selected() { return bridge.prop(handleOf(this), 'selected') }
    get disabled() { return bridge.prop(handleOf(this), 'disabled') }
    get type() { return bridge.prop(handleOf(this), 'type') }
    get form() { return nodeOf(bridge.rel(handleOf(this), 'form')) }
    get elements() { return listOf(bridge.list(handleOf(this), 'elements')) }
    get options() { return listOf(bridge.list(handleOf(this), 'options')) }
    getAttribute(name) { return bridge.attr(handleOf(this), String(name)) }
    hasAttribute(name) { return bridge.attr(handleOf(this), String(name)) !== null }
    getAttributeNames() { return JSON.parse(bridge.attrNames(handleOf(this))) }
    closest(sel) { return nodeOf(bridge.closest(handleOf(this), String(sel))) }
    matches(sel) { return bridge.matches(handleOf(this), String(sel)) }
    get [Symbol.toStringTag]() { return 'Element' }
  }
  for (const n of ['action', 'method', 'enctype', 'href', 'src']) {
    Object.defineProperty(Element.prototype, n, { get: attr(n), configurable: true })
  }
  class DOMParser {
    parseFromString(text, type) {
      return nodeOf(bridge.parse(String(text), String(type)))
    }
    get [Symbol.toStringTag]() { return 'DOMParser' }
  }
  class FormData extends BaseFormData {
    constructor(form, submitter) {
      super()
      if (form === undefined) return
      const f = handleOf(form)
      const s = submitter === undefined || submitter === null ? null : handleOf(submitter)
      if (f === undefined || (submitter !== undefined && submitter !== null && s === undefined)) {
        throw new TypeError('FormData(form, submitter?) needs a DOMParser form element (and submit button)')
      }
      for (const [name, value, kind] of JSON.parse(bridge.formEntries(f, s))) {
        if (kind === 'file') this.append(name, new File([], '', { type: 'application/octet-stream' }))
        else this.append(name, value)
      }
    }
  }
  return { DOMParser, FormData }
}`

/**
 * Compile the DOM shims into `sandbox` (after the binary realm, whose `FormData` / `File` it extends) and return the
 * globals to install: `DOMParser` and the form-aware `FormData` (a subclass: its body carrier is the base snapshot).
 */
export function installProveDomRealm(
  sandbox: Context,
  membrane: ProveRealmMembrane,
  binary: Record<string, unknown>,
): Record<string, unknown> {
  const guard = realmGuard(membrane)
  const bridge: Record<string, unknown> = {}
  const factory = new Script(REALM_DOM_SOURCE, { filename: 'kovo-sandbox-dom.js' }).runInContext(
    sandbox,
  ) as (b: object, base: unknown, file: unknown) => Record<string, unknown>
  const dom = factory(bridge, binary['FormData'], binary['File'])
  // Round-scoped handle table: it lives in this realm's bridge closure and dies with the realm.
  const handles: (LdNode | undefined)[] = []
  const idOf = new WeakMap<object, number>()
  const docOf = new WeakMap<object, LdDocument>()
  const handle = (n: LdNode | null | undefined, doc: LdDocument): number | null => {
    if (n === null || n === undefined) return null
    const known = idOf.get(n)
    if (known !== undefined) return known
    const id = handles.push(n) - 1
    idOf.set(n, id)
    docOf.set(n, doc)
    return id
  }
  const nodeAt = (id: unknown): LdNode => {
    const n = typeof id === 'number' ? handles[id] : undefined
    if (n === undefined) throw new TypeError('DOM: not a parsed node')
    return n
  }
  const elementAt = (id: unknown): LdElement => {
    const n = nodeAt(id)
    if (n.nodeType !== ELEMENT_NODE) throw new TypeError('DOM: not an element')
    return n as LdElement
  }
  const ownerOf = (n: LdNode): LdDocument => docOf.get(n)!
  const listJson = (items: Iterable<LdNode>, doc: LdDocument): string =>
    JSON.stringify(Array.from(items, n => handle(n, doc)))
  const isElement = (n: LdNode): n is LdElement => n.nodeType === ELEMENT_NODE
  const rootOf = (n: LdNode): LdDocument | LdElement => n as LdDocument | LdElement
  Object.assign(bridge, {
    parse: guard((text: string, type: string) => {
      if (!isDOMParserSupportedType(type)) {
        throw new TypeError(`DOMParser.parseFromString: unsupported type ${JSON.stringify(type)}`)
      }
      const parser = new (linkedomParser())()
      let doc = parser.parseFromString(text, type)
      // The HTML parser always yields `html` / `head` / `body`; linkedom keeps a fragment's first element as the root.
      if (type === 'text/html' && doc.documentElement?.localName !== 'html') {
        doc = parser.parseFromString(
          `<!doctype html><html><head></head><body>${text}</body></html>`,
          type,
        )
      }
      return handle(doc, doc)
    }),
    kindOf: guard((id: number) => (isElement(nodeAt(id)) ? 'element' : 'document')),
    prop: guard((id: number, name: string) => {
      const n = nodeAt(id)
      if (!isElement(n)) {
        if (name === 'title') return collapse(titleOf(n as LdDocument))
        if (name === 'nodeType') return n.nodeType
        if (name === 'nodeName') return '#document'
        return null
      }
      switch (name) {
        case 'nodeType':
          return n.nodeType
        case 'nodeName':
        case 'tagName':
          return n.tagName
        case 'localName':
          return n.localName
        case 'textContent':
          return n.textContent ?? ''
        case 'innerHTML':
          return n.innerHTML
        case 'outerHTML':
          return n.outerHTML
        case 'value':
          return controlValueOf(n) ?? undefined
        case 'checked':
          return n.hasAttribute('checked')
        case 'selected':
          return n.localName === 'option' && optionSelected(n)
        case 'disabled':
          return isDisabled(n)
        case 'type':
          return n.localName === 'input'
            ? inputTypeOf(n)
            : n.localName === 'button'
              ? buttonTypeOf(n)
              : n.localName === 'select'
                ? n.hasAttribute('multiple')
                  ? 'select-multiple'
                  : 'select-one'
                : (n.getAttribute('type') ?? '')
        default:
          throw new TypeError(`DOM: unknown property ${name}`)
      }
    }),
    rel: guard((id: number, name: string) => {
      const n = nodeAt(id)
      const doc = ownerOf(n)
      switch (name) {
        case 'parentNode':
          return handle(n.parentNode, doc)
        case 'parentElement':
          return handle(isElement(n) ? n.parentElement : null, doc)
        case 'documentElement':
        case 'head':
        case 'body':
          return handle(isElement(n) ? null : (n as LdDocument)[name], doc)
        case 'form':
          return handle(isElement(n) ? formOwnerOf(doc, n) : null, doc)
        default:
          throw new TypeError(`DOM: unknown relation ${name}`)
      }
    }),
    list: guard((id: number, name: string) => {
      const n = nodeAt(id)
      const doc = ownerOf(n)
      switch (name) {
        case 'children':
          return listJson(
            isElement(n) ? Array.from(n.children) : rootChildren(n as LdDocument),
            doc,
          )
        case 'forms':
          return listJson(isElement(n) ? [] : Array.from(doc.querySelectorAll('form')), doc)
        case 'elements':
          return listJson(isElement(n) && n.localName === 'form' ? formElementsOf(doc, n) : [], doc)
        case 'options':
          return listJson(isElement(n) && n.localName === 'select' ? optionsOf(n) : [], doc)
        default:
          throw new TypeError(`DOM: unknown list ${name}`)
      }
    }),
    query: guard((id: number, sel: string) => {
      const n = nodeAt(id)
      return handle(rootOf(n).querySelector(sel), ownerOf(n))
    }),
    queryAll: guard((id: number, sel: string) => {
      const n = nodeAt(id)
      return listJson(Array.from(rootOf(n).querySelectorAll(sel)), ownerOf(n))
    }),
    byId: guard((id: number, want: string) => {
      const n = nodeAt(id)
      const hit = Array.from(rootOf(n).querySelectorAll('[id]')).find(
        e => e.getAttribute('id') === want,
      )
      return handle(hit, ownerOf(n))
    }),
    attr: guard((id: number, name: string) => elementAt(id).getAttribute(name)),
    attrNames: guard((id: number) => JSON.stringify(elementAt(id).getAttributeNames())),
    dataset: guard((id: number) => JSON.stringify(datasetOf(elementAt(id)))),
    closest: guard((id: number, sel: string) => {
      const el = elementAt(id)
      return handle(el.closest(sel), ownerOf(el))
    }),
    matches: guard((id: number, sel: string) => elementAt(id).matches(sel)),
    formEntries: guard((formId: number, submitterId: number | null) => {
      const form = elementAt(formId)
      if (form.localName !== 'form') throw new TypeError('FormData(form): not a <form> element')
      const submitter = submitterId === null ? null : elementAt(submitterId)
      return JSON.stringify(formEntryListOf(ownerOf(form), form, submitter))
    }),
  })
  return { ...binary, ...dom }
}

function optionSelected(opt: LdElement): boolean {
  const select = opt.closest('select')
  return select === null ? opt.hasAttribute('selected') : selectedOptionsOf(select).includes(opt)
}

function titleOf(doc: LdDocument): string {
  return doc.querySelector('title')?.textContent ?? ''
}

function rootChildren(doc: LdDocument): readonly LdNode[] {
  return doc.documentElement === null ? [] : [doc.documentElement]
}
