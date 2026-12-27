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
 * "constructing the entry list" algorithm structurally (submittable elements, disabled / fieldset / optgroup exclusion,
 * `datalist` barring, checked radios and checkboxes, selected options, the submitter button only, `input` value modes and
 * sanitization), never by field-name vocabulary. Form owners (`form=` id references included) come from one per-document
 * index built in a single tree walk (`buildDocFormIndex`), so every form read is linear in the document.
 *
 * The parse lives in `prove-dom-parser.ts`, the form semantics in `prove-dom-form.ts`; this file holds the realm shims.
 */
import { Script, type Context } from 'node:vm'
import {
  buildDocFormIndex,
  buttonTypeOf,
  collapse,
  controlValueOf,
  type DocFormIndex,
  formElementsOf,
  formEntryListOf,
  formOwnerOfElement,
  inputTypeOf,
  isCheckedControl,
  isDisabled,
  optionSelected,
  optionsOf,
} from './prove-dom-form.ts'
import {
  createProveDocument,
  isDOMParserSupportedType,
  type LdDocument,
  type LdElement,
  type LdNode,
} from './prove-dom-parser.ts'
import { realmGuard, type ProveRealmMembrane } from './prove-sandbox-binary.ts'

export { createProveDocument } from './prove-dom-parser.ts'

const ELEMENT_NODE = 1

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
  const out = new Map<string, string>()
  for (const attr of el.getAttributeNames())
    if (attr.startsWith('data-')) out.set(datasetKeyOf(attr.slice(5)), el.getAttribute(attr) ?? '')
  return Object.fromEntries(out)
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

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_DOM = new Script(REALM_DOM_SOURCE, {
  filename: 'kovo-sandbox-dom.js',
})

/**
 * Evaluate the DOM shims in `sandbox` (after the binary realm, whose `FormData` / `File` it extends) and return the
 * globals to install: `DOMParser` and the form-aware `FormData` (a subclass: its body carrier is the base snapshot).
 */
export function installProveDomRealm(
  sandbox: Context,
  membrane: ProveRealmMembrane,
  binary: Record<string, unknown>,
): Record<string, unknown> {
  const guard = realmGuard(membrane)
  const bridge: Record<string, unknown> = {}
  const factory = REALM_DOM.runInContext(sandbox) as (
    b: object,
    base: unknown,
    file: unknown,
  ) => Record<string, unknown>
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
  // One form index per parsed document, built on first use (the parsed DOM is read-only); dies with the realm.
  const formIndexes = new WeakMap<LdDocument, DocFormIndex>()
  const formIndexOf = (doc: LdDocument): DocFormIndex => {
    const known = formIndexes.get(doc)
    if (known !== undefined) return known
    const built = buildDocFormIndex(doc)
    formIndexes.set(doc, built)
    return built
  }
  const listJson = (items: Iterable<LdNode>, doc: LdDocument): string =>
    JSON.stringify(Array.from(items, n => handle(n, doc)))
  const isElement = (n: LdNode): n is LdElement => n.nodeType === ELEMENT_NODE
  const rootOf = (n: LdNode): LdDocument | LdElement => n as LdDocument | LdElement
  Object.assign(bridge, {
    parse: guard((text: string, type: string) => {
      if (!isDOMParserSupportedType(type)) {
        throw new TypeError(`DOMParser.parseFromString: unsupported type ${JSON.stringify(type)}`)
      }
      const doc = createProveDocument(text, type)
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
          return isCheckedControl(formIndexOf(ownerOf(n)), n)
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
          return handle(isElement(n) ? formOwnerOfElement(formIndexOf(doc), n) : null, doc)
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
          return listJson(
            isElement(n) && n.localName === 'form' ? formElementsOf(formIndexOf(doc), n) : [],
            doc,
          )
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
      if (!isElement(n)) return handle(formIndexOf(ownerOf(n)).firstById.get(want), ownerOf(n))
      const hit = Array.from(n.querySelectorAll('[id]')).find(e => e.getAttribute('id') === want)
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
      return JSON.stringify(formEntryListOf(formIndexOf(ownerOf(form)), form, submitter))
    }),
  })
  return { ...binary, ...dom }
}

function titleOf(doc: LdDocument): string {
  return doc.querySelector('title')?.textContent ?? ''
}

function rootChildren(doc: LdDocument): readonly LdNode[] {
  return doc.documentElement === null ? [] : [doc.documentElement]
}
