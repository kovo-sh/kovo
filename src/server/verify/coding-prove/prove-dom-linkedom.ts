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
/** HTML "listed" form-associated elements (`form.elements`, image buttons excepted), by local name. */
function isListed(el: LdElement): boolean {
  switch (el.localName) {
    case 'button':
    case 'fieldset':
    case 'input':
    case 'object':
    case 'output':
    case 'select':
    case 'textarea':
      return true
    default:
      return false
  }
}

let parserCtor: LdParser | undefined
/** The one host parse behind `DOMParser.parseFromString` (and RCDATA reference decoding): linkedom, with the HTML
 *  parser's guaranteed `html` / `head` / `body` (linkedom keeps a fragment's first element as the root). */
export function createProveDocument(text: string, type: DOMParserSupportedType): LdDocument {
  const parser = new (linkedomParser())()
  const doc = parser.parseFromString(text, type)
  if (type !== 'text/html' || doc.documentElement?.localName === 'html') return doc
  return parser.parseFromString(
    `<!doctype html><html><head></head><body>${text}</body></html>`,
    type,
  )
}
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
/** The HTML `input` `type` state: its keyword ASCII-lowercased; a missing or unknown keyword is the Text state. */
function inputTypeOf(el: LdElement): string {
  const t = lower(el.getAttribute('type'))
  switch (t) {
    case 'hidden':
    case 'search':
    case 'tel':
    case 'url':
    case 'email':
    case 'password':
    case 'date':
    case 'month':
    case 'week':
    case 'time':
    case 'datetime-local':
    case 'number':
    case 'range':
    case 'color':
    case 'checkbox':
    case 'radio':
    case 'file':
    case 'submit':
    case 'image':
    case 'reset':
    case 'button':
      return t
    default:
      return 'text'
  }
}
const isButtonElement = (el: LdElement): boolean => el.localName === 'button'
const buttonTypeOf = (el: LdElement): string => {
  const t = lower(el.getAttribute('type'))
  return t === 'reset' || t === 'button' ? t : 'submit'
}
/** Submit `button`s and `input type=submit | image`: the only legal `FormData` submitters. */
const isSubmitButton = (el: LdElement): boolean => {
  if (isButtonElement(el)) return buttonTypeOf(el) === 'submit'
  if (el.localName !== 'input') return false
  const type = inputTypeOf(el)
  return type === 'submit' || type === 'image'
}
/** Button-like controls: they never contribute an entry unless they are the submitter. */
const isButtonLike = (el: LdElement): boolean => {
  if (isButtonElement(el)) return true
  if (el.localName !== 'input') return false
  const type = inputTypeOf(el)
  return type === 'submit' || type === 'image' || type === 'reset' || type === 'button'
}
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
/** HTML "strip leading and trailing ASCII whitespace". */
function stripAsciiWhitespace(s: string): string {
  let start = 0
  let end = s.length
  while (start < end && ASCII_WHITESPACE.includes(s[start]!)) start++
  while (end > start && ASCII_WHITESPACE.includes(s[end - 1]!)) end--
  return s.slice(start, end)
}
/** HTML "strip newlines": every U+000A LF and U+000D CR removed. */
const stripNewlines = (s: string): string => s.replaceAll('\n', '').replaceAll('\r', '')

const isAsciiDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9'
/** HTML "valid floating-point number": `-`? (digits (`.` digits)? | `.` digits) ([eE] [+-]? digits)?. */
function isValidFloatingPointNumber(s: string): boolean {
  let i = 0
  const digits = (): number => {
    const start = i
    while (isAsciiDigit(s[i])) i++
    return i - start
  }
  if (s[i] === '-') i++
  const whole = digits()
  if (s[i] === '.') {
    i++
    if (digits() === 0) return false
  } else if (whole === 0) return false
  if (s[i] === 'e' || s[i] === 'E') {
    i++
    if (s[i] === '+' || s[i] === '-') i++
    if (digits() === 0) return false
  }
  return i === s.length
}
/** HTML "valid simple color": `#` then six ASCII hex digits. */
function isValidSimpleColor(s: string): boolean {
  if (s.length !== 7 || s[0] !== '#') return false
  for (const ch of s.slice(1).toLowerCase())
    if (!isAsciiDigit(ch) && !(ch >= 'a' && ch <= 'f')) return false
  return true
}

/** HTML value sanitization of an `input` in the "value" mode (the types whose sanitization needs no locale). */
function sanitizedInputValue(type: string, raw: string): string {
  switch (type) {
    case 'text':
    case 'search':
    case 'tel':
    case 'password':
      return stripNewlines(raw)
    case 'url':
    case 'email':
      return stripAsciiWhitespace(stripNewlines(raw))
    case 'number':
      return isValidFloatingPointNumber(raw) ? raw : ''
    case 'color':
      return isValidSimpleColor(raw) ? raw.toLowerCase() : '#000000'
    default:
      return raw
  }
}

/** HTML `input` `value` IDL per value mode: filename (`file`: no file is ever chosen), default/on, default, value. */
function inputValueOf(el: LdElement): string {
  const type = inputTypeOf(el)
  const attr = el.getAttribute('value')
  switch (type) {
    case 'file':
      return ''
    case 'checkbox':
    case 'radio':
      return attr ?? 'on'
    case 'hidden':
    case 'submit':
    case 'image':
    case 'reset':
    case 'button':
      return attr ?? ''
    default:
      return sanitizedInputValue(type, attr ?? '')
  }
}

function optionValueOf(opt: LdElement): string {
  return opt.getAttribute('value') ?? collapse(opt.textContent ?? '')
}
/** A `select`'s list of options: its `option` children and the `option` children of its `optgroup` children. */
function optionsOf(select: LdElement): readonly LdElement[] {
  const out: LdElement[] = []
  for (const child of Array.from(select.children)) {
    if (child.localName === 'option') out.push(child)
    else if (child.localName === 'optgroup')
      for (const opt of Array.from(child.children)) if (opt.localName === 'option') out.push(opt)
  }
  return out
}
/** The `select` an `option` belongs to (its parent, or its `optgroup` parent's parent), else `null`. */
function selectOfOption(opt: LdElement): LdElement | null {
  const parent = opt.parentElement
  if (parent?.localName === 'select') return parent
  const grand = parent?.localName === 'optgroup' ? parent.parentElement : null
  return grand?.localName === 'select' ? grand : null
}
/** An `option` is disabled by its own `disabled` or its `optgroup` parent's. */
const isOptionDisabled = (opt: LdElement): boolean =>
  opt.hasAttribute('disabled') ||
  (opt.parentElement?.localName === 'optgroup' && opt.parentElement.hasAttribute('disabled'))
/** HTML "display size": a valid `size` > 0, else 4 for `multiple`, else 1. */
function displaySizeOf(select: LdElement): number {
  const size = select.getAttribute('size')
  const n = size !== null && size !== '' && [...size].every(isAsciiDigit) ? Number(size) : 0
  return n > 0 ? n : select.hasAttribute('multiple') ? 4 : 1
}
/** The selectedness of a `select`'s options: a single-select keeps its last selected option; a drop-down (display
 *  size 1) with none selected selects its first enabled option; a list box may select none. */
function selectedOptionsOf(select: LdElement): readonly LdElement[] {
  const options = optionsOf(select)
  const selected = options.filter(o => o.hasAttribute('selected'))
  if (select.hasAttribute('multiple')) return selected
  if (selected.length > 0) return [selected[selected.length - 1]!]
  if (displaySizeOf(select) !== 1) return []
  const first = options.find(o => !isOptionDisabled(o))
  return first === undefined ? [] : [first]
}

/** HTML `value` IDL of a form control (read-only projection of its content attributes / children). */
function controlValueOf(el: LdElement): string | null {
  switch (el.localName) {
    case 'input':
      return inputValueOf(el)
    case 'textarea':
      return textareaValueOf(el)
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

/** HTML `<textarea>` default value: its RCDATA text (CRLF / CR -> LF) minus the ONE leading newline the parser drops,
 *  character references decoded once by the same linkedom text decoder (linkedom keeps RCDATA references raw). */
function textareaValueOf(el: LdElement): string {
  const raw = (el.textContent ?? '').replaceAll('\r\n', '\n').replaceAll('\r', '\n')
  const text = raw.startsWith('\n') ? raw.slice(1) : raw
  if (!text.includes('&')) return text
  return (
    createProveDocument(`<p>${text.replaceAll('<', '&lt;')}</p>`, 'text/html').body?.textContent ??
    ''
  )
}

/** Disabled per HTML: an `option` by itself or its `optgroup`; any other element by its own `disabled`, or a disabled
 *  ancestor `fieldset` outside that fieldset's first `legend`. */
function isDisabled(el: LdElement): boolean {
  if (el.localName === 'option') return isOptionDisabled(el)
  if (el.hasAttribute('disabled')) return true
  let child: LdElement = el
  for (let p = el.parentElement; p !== null; child = p, p = p.parentElement) {
    if (p.localName !== 'fieldset' || !p.hasAttribute('disabled')) continue
    const firstLegend = Array.from(p.children).find(c => c.localName === 'legend')
    if (child !== firstLegend) return true
  }
  return false
}

/**
 * One document's form association, built in a single tree-order walk (the parsed DOM is read-only, so it never goes
 * stale): the first element per `id`, every listed element's form owner, each form's listed elements in tree order,
 * and the listed elements under a `datalist` (barred from every entry list).
 */
interface DocFormIndex {
  readonly firstById: ReadonlyMap<string, LdElement>
  readonly ownerOf: ReadonlyMap<LdElement, LdElement | null>
  readonly listedOf: ReadonlyMap<LdElement, readonly LdElement[]>
  readonly inDatalist: ReadonlySet<LdElement>
  /** Checked-attribute radios a later checked radio of the same group (owner, name) unchecked while parsing. */
  readonly uncheckedRadios: ReadonlySet<LdElement>
}

function buildDocFormIndex(doc: LdDocument): DocFormIndex {
  const firstById = new Map<string, LdElement>()
  const listed: Array<{ readonly el: LdElement; readonly ancestorForm: LdElement | null }> = []
  const inDatalist = new Set<LdElement>()
  // The HTML parser's "form element pointer": a `<form>` start tag while a form is open is ignored (linkedom still
  // nests it), and that ignored form's `</form>` closes the OPEN form: the outer form owns the nested controls, and
  // none after that end tag. An ignored form never exists, so its `id` names nothing.
  let pointer: LdElement | null = null
  const ignored = new Set<LdElement>()
  type Frame = { readonly el: LdElement; readonly datalist: boolean; readonly exit: boolean }
  const stack: Frame[] =
    doc.documentElement === null ? [] : [{ el: doc.documentElement, datalist: false, exit: false }]
  for (let f = stack.pop(); f !== undefined; f = stack.pop()) {
    const { el, datalist } = f
    if (f.exit) {
      pointer = null
      continue
    }
    const isForm = el.localName === 'form'
    if (isForm && pointer !== null) ignored.add(el)
    else if (isForm) pointer = el
    const id = el.getAttribute('id')
    if (id !== null && !firstById.has(id) && !ignored.has(el)) firstById.set(id, el)
    if (isListed(el)) {
      listed.push({ el, ancestorForm: pointer })
      if (datalist) inDatalist.add(el)
    }
    if (isForm) stack.push({ el, datalist, exit: true })
    const kids = Array.from(el.children)
    const underDatalist = datalist || el.localName === 'datalist'
    for (let i = kids.length - 1; i >= 0; i--)
      stack.push({ el: kids[i]!, datalist: underDatalist, exit: false })
  }
  const ownerOf = new Map<LdElement, LdElement | null>()
  const listedOf = new Map<LdElement, LdElement[]>()
  const lastCheckedRadio = new Map<LdElement | null, Map<string, LdElement>>()
  const uncheckedRadios = new Set<LdElement>()
  for (const { el, ancestorForm } of listed) {
    // A `form` attribute names the first element with that id, which must itself be a form; else the nearest ancestor.
    const forId = el.getAttribute('form')
    const target = forId === null ? undefined : firstById.get(forId)
    const owner = forId === null ? ancestorForm : target?.localName === 'form' ? target : null
    ownerOf.set(el, owner)
    // A radio group is (form owner, non-empty name): a parsed checked radio unchecks the group's earlier one (last wins).
    const radio =
      el.localName === 'input' && inputTypeOf(el) === 'radio' && el.hasAttribute('checked')
    const radioName = radio ? (el.getAttribute('name') ?? '') : ''
    if (radioName !== '') {
      const group = lastCheckedRadio.get(owner) ?? new Map<string, LdElement>()
      const prior = group.get(radioName)
      if (prior !== undefined) uncheckedRadios.add(prior)
      lastCheckedRadio.set(owner, group.set(radioName, el))
    }
    if (owner === null) continue
    const list = listedOf.get(owner)
    if (list === undefined) listedOf.set(owner, [el])
    else list.push(el)
  }
  return { firstById, ownerOf, listedOf, inDatalist, uncheckedRadios }
}

/** HTML checkedness of a parsed control: its `checked` attribute, unless a later radio of its group took it. */
const isCheckedControl = (index: DocFormIndex, el: LdElement): boolean =>
  el.hasAttribute('checked') && !index.uncheckedRadios.has(el)

/** `form.elements`: every listed element whose form owner is `form`, in tree order, image buttons excepted. */
function formElementsOf(index: DocFormIndex, form: LdElement): readonly LdElement[] {
  return (index.listedOf.get(form) ?? []).filter(
    el => el.localName !== 'input' || inputTypeOf(el) !== 'image',
  )
}

/** HTML "constructing the entry list" for `form` with an optional submitter (`FormData(form, submitter)`). */
function formEntryListOf(
  index: DocFormIndex,
  form: LdElement,
  submitter: LdElement | null,
): readonly FormEntryWire[] {
  if (submitter !== null && (!isSubmitButton(submitter) || index.ownerOf.get(submitter) !== form)) {
    throw new TypeError(
      "FormData: the submitter is not a submit button of this form ('NotFoundError')",
    )
  }
  const entries: FormEntryWire[] = []
  for (const el of index.listedOf.get(form) ?? []) {
    if (el.localName === 'fieldset' || el.localName === 'output' || el.localName === 'object') {
      continue
    }
    if (index.inDatalist.has(el) || isDisabled(el)) continue
    const isInput = el.localName === 'input'
    const type = isInput ? inputTypeOf(el) : ''
    if (isButtonLike(el) && el !== submitter) continue
    if (isInput && (type === 'checkbox' || type === 'radio') && !isCheckedControl(index, el))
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
        if (!isOptionDisabled(opt)) entries.push([name, optionValueOf(opt), 'text'])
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

/** The `form` IDL: a listed element's form owner; an `option` reports its `select`'s; anything else `null`. */
function formOwnerOfElement(index: DocFormIndex, el: LdElement): LdElement | null {
  const listed = index.ownerOf.get(el)
  if (listed !== undefined) return listed
  const select = el.localName === 'option' ? selectOfOption(el) : null
  return select === null ? null : (index.ownerOf.get(select) ?? null)
}

function optionSelected(opt: LdElement): boolean {
  const select = selectOfOption(opt)
  return select === null ? opt.hasAttribute('selected') : selectedOptionsOf(select).includes(opt)
}

function titleOf(doc: LdDocument): string {
  return doc.querySelector('title')?.textContent ?? ''
}

function rootChildren(doc: LdDocument): readonly LdNode[] {
  return doc.documentElement === null ? [] : [doc.documentElement]
}
