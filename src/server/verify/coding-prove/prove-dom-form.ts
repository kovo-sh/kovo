/**
 * HTML form semantics over a parsed, read-only document (`prove-dom-linkedom.ts`): input types and value sanitization,
 * options and selectedness, disabled state, the per-document form index and the entry list behind `new FormData(form)`.
 * Every rule follows the HTML standard structurally, never field-name vocabulary.
 */
import { createProveDocument, type LdDocument, type LdElement } from './prove-dom-parser.ts'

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

/** One entry of the HTML form entry list: a text pair, or an empty file control (an empty `File`). */
type FormEntryWire = readonly [name: string, value: string, kind: 'text' | 'file']

const lower = (s: string | null): string => (s ?? '').toLowerCase()
/** The HTML `input` `type` state: its keyword ASCII-lowercased; a missing or unknown keyword is the Text state. */
export function inputTypeOf(el: LdElement): string {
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
export const buttonTypeOf = (el: LdElement): string => {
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
export function collapse(s: string): string {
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
export function optionsOf(select: LdElement): readonly LdElement[] {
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
export function controlValueOf(el: LdElement): string | null {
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
export function isDisabled(el: LdElement): boolean {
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
export interface DocFormIndex {
  readonly firstById: ReadonlyMap<string, LdElement>
  readonly ownerOf: ReadonlyMap<LdElement, LdElement | null>
  readonly listedOf: ReadonlyMap<LdElement, readonly LdElement[]>
  readonly inDatalist: ReadonlySet<LdElement>
  /** Checked-attribute radios a later checked radio of the same group (owner, name) unchecked while parsing. */
  readonly uncheckedRadios: ReadonlySet<LdElement>
}

export function buildDocFormIndex(doc: LdDocument): DocFormIndex {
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
export const isCheckedControl = (index: DocFormIndex, el: LdElement): boolean =>
  el.hasAttribute('checked') && !index.uncheckedRadios.has(el)

/** `form.elements`: every listed element whose form owner is `form`, in tree order, image buttons excepted. */
export function formElementsOf(index: DocFormIndex, form: LdElement): readonly LdElement[] {
  return (index.listedOf.get(form) ?? []).filter(
    el => el.localName !== 'input' || inputTypeOf(el) !== 'image',
  )
}

/** HTML "constructing the entry list" for `form` with an optional submitter (`FormData(form, submitter)`). */
export function formEntryListOf(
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

/** The `form` IDL: a listed element's form owner; an `option` reports its `select`'s; anything else `null`. */
export function formOwnerOfElement(index: DocFormIndex, el: LdElement): LdElement | null {
  const listed = index.ownerOf.get(el)
  if (listed !== undefined) return listed
  const select = el.localName === 'option' ? selectOfOption(el) : null
  return select === null ? null : (index.ownerOf.get(select) ?? null)
}

export function optionSelected(opt: LdElement): boolean {
  const select = selectOfOption(opt)
  return select === null ? opt.hasAttribute('selected') : selectedOptionsOf(select).includes(opt)
}
