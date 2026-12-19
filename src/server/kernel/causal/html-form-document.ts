/**
 * W3C HTML form-control codec document (`layer: kernel` k2; pure, sync, zero-I/O, zero-wordlist).
 *
 * Reads a whole `text/html` page through the one universal WHATWG codec (`core/http/html-wire-codec.ts`
 * `htmlFormScopes`: the tree builder's form element pointer, comments, RCDATA / RAWTEXT bodies and inert `<template>`
 * content already resolved) into the named controls each form would submit. A control's path is its form's WHATWG
 * submission-target key (Gap 2A W1 `FormKey`: the declared method and `action`, resolved against the read's URL and
 * `<base href>` only where a probe is bound, `./small-domain-diff.ts`) plus its exact `name`; its reading is the W3C
 * entry-list contribution of its server-rendered state and its markup-declared `ControlDomain`: a non-button
 * `<input>`'s `value` (a checkbox reads its `checked` state over `{off, on}`, an unchecked box included; a radio group
 * its one checked option over the group's own options), a `<select>`'s selected option(s) over THIS read's own options
 * (the first enabled option when a single-row select selects none), a `<textarea>`'s text (hidden and text inputs are
 * `unbounded_text`). Submit buttons are parsed as submitters: a `formaction` / `formmethod` override re-targets the form,
 * and each enabled one with an exact `name` and value is a declared `(name, value)` of its form (Gap 2A W2).
 * Only element and attribute names the HTML standard defines are read; no value or text is ever classified.
 * Fail closed:
 *  - a name a form submits more than once, an option without a `value` attribute (its label is not a codec token), a
 *    line break, or a character reference the codec may read differently from a browser (anything beyond exact
 *    numeric scalars outside the C1 remap band and the five lower-case XML names) is an `ambiguous` reading;
 *  - `method=dialog` (or any method beyond `get` / `post`), an inexact `action`, a submitter override, or two forms
 *    declaring the same `(method, action)` make that form's target `ambiguous` (every control under it too);
 *  - a control associated by a `form` attribute, foreign content (`<svg>` / `<math>`), two `<base href>` elements, a
 *    disabled `<fieldset>` / `<optgroup>`, a sized or multi-selected single `<select>` makes the whole page
 *    `html_document` (non-positional).
 */
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
  type HtmlToken,
} from '../../core/http/html-wire-codec.ts'
import type {
  CodecDocument,
  CodecPath,
  ControlDomain,
  HtmlControlReading,
  HtmlForm,
  HtmlFormControl,
  HtmlFormTarget,
  HtmlSubmitter,
} from './entity-binding.ts'

const UNDECIDABLE: CodecDocument = Object.freeze({ kind: 'html_document' })

/** Listed, form-associated elements a `form` attribute may re-associate (HTML Standard 4.10.2). */
const LISTED = ['input', 'select', 'textarea', 'button', 'fieldset', 'object', 'output']
/** Foreign-content roots: the tokenizer the codec models does not apply inside them. */
const FOREIGN = ['svg', 'math']
/** `<input>` types the entry list skips unless the control is the activated submitter (or a file part); a submit /
 * image input is still read as a submitter that may re-target its form. */
const UNSUBMITTED_INPUTS = ['submit', 'image', 'reset', 'button', 'file']
/** Tokens a `<select>` holds in the "in select" insertion mode (any other start tag ends or is outside it). */
const IN_SELECT = ['option', 'optgroup', 'hr']
const XML_NAMED_REFS = ['amp', 'lt', 'gt', 'quot', 'apos']

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
const isHexDigit = (c: string | undefined): boolean =>
  isDigit(c) || (c !== undefined && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
const isAlnum = (c: string | undefined): boolean =>
  isDigit(c) || (c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))

/**
 * Every character reference in `raw` is one a browser and `decodeHtmlWireCharRefs` read identically: `&#N;` /
 * `&#xH;` naming a scalar outside `0`, the surrogates and the C1 band the parser remaps, or an exact lower-case
 * `&amp;` `&lt;` `&gt;` `&quot;` `&apos;`. A bare `&` (not before `#` or an alphanumeric) is literal for both.
 */
function exactRefs(raw: string): boolean {
  for (let i = raw.indexOf('&'); i >= 0; i = raw.indexOf('&', i + 1)) {
    if (raw[i + 1] === '#') {
      const hex = raw[i + 2] === 'x' || raw[i + 2] === 'X'
      let j = i + (hex ? 3 : 2)
      const start = j
      while (j < raw.length && (hex ? isHexDigit(raw[j]) : isDigit(raw[j]))) j++
      const digits = raw.slice(start, j)
      if (digits.length === 0 || digits.length > (hex ? 6 : 7) || raw[j] !== ';') return false
      const code = Number.parseInt(digits, hex ? 16 : 10)
      if (code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false
      if (code >= 0x80 && code <= 0x9f) return false
      continue
    }
    if (!isAlnum(raw[i + 1])) continue
    let j = i + 1
    while (j < raw.length && isAlnum(raw[j])) j++
    if (raw[j] !== ';' || !XML_NAMED_REFS.includes(raw.slice(i + 1, j))) return false
  }
  return true
}

/** A raw spelling's exact single-line value (`null`: a reference or line break two readers may read differently). */
function exactValue(raw: string): string | null {
  if (!exactRefs(raw)) return null
  const value = decodeHtmlWireCharRefs(raw)
  return value.includes('\n') || value.includes('\r') ? null : value
}

/** One raw contribution to a form's entry list (`null` value: a spelling never read as a value). */
interface Entry {
  readonly kind: 'entry'
  readonly name: string
  readonly value: string | null
  readonly spelling: string
  readonly domain: ControlDomain
}

/** One radio button of a group: its option value (`null`: inexact) and whether the markup checks it. */
interface RadioDecl {
  readonly kind: 'radio'
  readonly name: string
  readonly option: string | null
  readonly checked: boolean
  readonly spelling: string
}

type Decl = Entry | RadioDecl

const UNBOUNDED: ControlDomain = Object.freeze({ kind: 'unbounded_text' })
const AMBIGUOUS_TARGET: HtmlFormTarget = Object.freeze({ kind: 'ambiguous' })

const has = (token: HtmlToken, attr: string): boolean => htmlAttributeOf(token, attr) !== undefined

/** The declared, decoded control name (`undefined`: the control submits nothing; `null`: undecidable). */
function controlName(token: HtmlToken): string | null | undefined {
  const raw = htmlAttributeOf(token, 'name')
  if (raw === undefined || raw.length === 0) return undefined
  const name = exactValue(raw)
  return name === null || name.length === 0 ? null : name
}

/** A submit button that re-targets its form (`formaction` / `formmethod`): the form's target is undecidable. */
const overridesTarget = (token: HtmlToken): boolean =>
  has(token, 'formaction') || has(token, 'formmethod')

/**
 * Gap 2A W2: the `(name, value)` entry an enabled submit button adds when activated (`undefined`: none, or a spelling
 * two readers may read differently). A `<button>` without `value` submits `''`; an `<input type=submit>` without
 * `value` submits its user-agent label, so it declares nothing.
 */
function submitterOf(token: HtmlToken, type: string): HtmlSubmitter | undefined {
  const name = controlName(token)
  if (name == null || has(token, 'disabled')) return undefined
  const raw = htmlAttributeOf(token, 'value')
  if (raw === undefined && (token.name !== 'button' || type !== 'submit')) return undefined
  const value = raw === undefined ? '' : exactValue(raw)
  return value === null ? undefined : Object.freeze({ name, value })
}

/** The `<input>` declaration (`undefined`: none submitted). */
function inputDecl(token: HtmlToken, name: string): Decl | undefined {
  const type = (htmlAttributeOf(token, 'type') ?? 'text').trim().toLowerCase()
  if (UNSUBMITTED_INPUTS.includes(type)) return undefined
  const checked = has(token, 'checked')
  if (type === 'radio') {
    const spelling = htmlAttributeOf(token, 'value') ?? 'on'
    const option = exactValue(spelling)
    return { kind: 'radio', name, option, checked, spelling: `${checked ? '+' : '-'}${spelling}` }
  }
  if (type === 'checkbox') {
    // An unchecked box is the explicit `off` state of its closed `{off, on}` domain (never a dropped key); an empty
    // `on` value spells both states alike and is never read.
    const raw = htmlAttributeOf(token, 'value') ?? 'on'
    const on = exactValue(raw)
    const spelling = `${checked ? '+' : '-'}${raw}`
    if (on === null || on.length === 0)
      return { kind: 'entry', name, value: null, spelling, domain: UNBOUNDED }
    const domain: ControlDomain = Object.freeze({ kind: 'checkbox_boolean', on, checked })
    return { kind: 'entry', name, value: checked ? on : '', spelling, domain }
  }
  // W3C: a hidden `_charset_` control submits the form's encoding, never its own `value`.
  if (type === 'hidden' && name === '_charset_')
    return { kind: 'entry', name, value: null, spelling: '', domain: UNBOUNDED }
  const spelling = htmlAttributeOf(token, 'value') ?? ''
  return { kind: 'entry', name, value: exactValue(spelling), spelling, domain: UNBOUNDED }
}

/** The entries of the `<select>` at `contents[at]` and the index after its option run (`null`: undecidable). */
function selectEntries(
  contents: readonly HtmlToken[],
  at: number,
  name: string | undefined,
): { readonly entries: readonly Entry[]; readonly next: number } | null {
  const select = contents[at]!
  if (has(select, 'size')) return null
  const options: { readonly token: HtmlToken; readonly raw: string | undefined }[] = []
  let next = at + 1
  for (; next < contents.length; next++) {
    const token = contents[next]!
    if (token.kind === 'rawText' && token.name === 'script') continue
    if (token.kind !== 'tag' || !IN_SELECT.includes(token.name)) break
    if (token.name === 'optgroup' && has(token, 'disabled')) return null
    if (token.name === 'option') options.push({ token, raw: htmlAttributeOf(token, 'value') })
  }
  if (name === undefined || has(select, 'disabled')) return { entries: [], next }
  const multiple = has(select, 'multiple')
  const chosen = options.filter(o => has(o.token, 'selected'))
  if (!multiple && chosen.length > 1) return null
  const firstEnabled = options.filter(o => !has(o.token, 'disabled')).slice(0, 1)
  const picked = multiple || chosen.length === 1 ? chosen : firstEnabled
  // The closed domain is THIS read's own option values; one label-only or inexact option leaves it open (unread).
  const values = options.map(o => (o.raw === undefined ? null : exactValue(o.raw)))
  const closed = values.every((v): v is string => v !== null)
  const domain: ControlDomain = closed
    ? Object.freeze({ kind: 'select_options', options: Object.freeze(values) })
    : UNBOUNDED
  const entries = picked
    .filter(o => !has(o.token, 'disabled'))
    .map(o => ({
      kind: 'entry' as const,
      name,
      value: o.raw === undefined || !closed ? null : exactValue(o.raw),
      spelling: o.raw ?? '',
      domain,
    }))
  return { entries, next }
}

/** The textarea's RCDATA text (a single leading line break is the parser's, never the value's). */
function textareaEntry(token: HtmlToken & { readonly kind: 'rawText' }, name: string): Entry {
  const { text } = token
  const spelling = text.startsWith('\r\n')
    ? text.slice(2)
    : text.startsWith('\n') || text.startsWith('\r')
      ? text.slice(1)
      : text
  return { kind: 'entry', name, value: exactValue(spelling), spelling, domain: UNBOUNDED }
}

/**
 * Every declaration one form's contents submit, in document order, its declared submitters, and whether a submit
 * button re-targets the form (`null`: the whole page is undecidable).
 */
function formDecls(contents: readonly HtmlToken[]): {
  readonly decls: readonly Decl[]
  readonly submitters: readonly HtmlSubmitter[]
  readonly retargeted: boolean
} | null {
  const decls: Decl[] = []
  const submitters: HtmlSubmitter[] = []
  const submitter = (token: HtmlToken, type: string): void => {
    const s = submitterOf(token, type)
    if (s !== undefined) submitters.push(s)
  }
  let retargeted = false
  for (let i = 0; i < contents.length; i++) {
    const token = contents[i]!
    if (token.name === 'fieldset' && has(token, 'disabled')) return null
    if (token.name === 'button') {
      const type = (htmlAttributeOf(token, 'type') ?? 'submit').trim().toLowerCase()
      retargeted ||= type === 'submit' && overridesTarget(token)
      if (type === 'submit') submitter(token, type)
      continue
    }
    const listed = token.name === 'input' || token.name === 'select' || token.name === 'textarea'
    if (!listed) continue
    const name = controlName(token)
    if (name === null) return null
    if (token.name === 'select') {
      const sel = selectEntries(contents, i, name)
      if (sel === null) return null
      decls.push(...sel.entries)
      i = sel.next - 1
      continue
    }
    if (token.name === 'input') {
      const type = (htmlAttributeOf(token, 'type') ?? 'text').trim().toLowerCase()
      retargeted ||= (type === 'submit' || type === 'image') && overridesTarget(token)
      if (type === 'submit') submitter(token, type)
    }
    if (name === undefined || has(token, 'disabled')) continue
    const decl = token.kind === 'rawText' ? textareaEntry(token, name) : inputDecl(token, name)
    if (decl !== undefined) decls.push(decl)
  }
  return { decls, submitters: Object.freeze(submitters), retargeted }
}

/** The form's declared WHATWG submission target (`ambiguous` on `dialog`, an unknown method, or an inexact action). */
function declaredTarget(form: HtmlToken, retargeted: boolean): HtmlFormTarget {
  if (retargeted) return AMBIGUOUS_TARGET
  const rawMethod = htmlAttributeOf(form, 'method')
  const method = rawMethod === undefined ? 'get' : exactValue(rawMethod)?.trim().toLowerCase()
  if (method !== 'get' && method !== 'post') return AMBIGUOUS_TARGET
  const rawAction = htmlAttributeOf(form, 'action')
  const action = rawAction === undefined ? '' : exactValue(rawAction)
  if (action === null) return AMBIGUOUS_TARGET
  return Object.freeze({
    kind: 'declared',
    method: method === 'post' ? 'POST' : 'GET',
    action: action.length === 0 ? null : action,
  })
}

/** One name's reading: a lone exact entry, or a radio group with exactly one checked exact option. */
function readingOf(group: readonly Decl[]): HtmlControlReading | null {
  const ambiguous: HtmlControlReading = {
    kind: 'ambiguous',
    spelling: JSON.stringify(group.map(d => d.spelling)),
  }
  const radios = group.filter((d): d is RadioDecl => d.kind === 'radio')
  if (radios.length === 0) {
    const [only] = group
    return only?.kind === 'entry' && group.length === 1 && only.value !== null
      ? { kind: 'value', value: only.value, domain: only.domain }
      : ambiguous
  }
  const checked = radios.filter(r => r.checked)
  // An unchecked radio group submits nothing (no control); any non-radio entry under its name is ambiguous.
  if (radios.length === group.length && checked.length === 0) return null
  const options = radios.map(r => r.option)
  const [one] = checked
  if (radios.length !== group.length || checked.length !== 1 || one?.option == null)
    return ambiguous
  if (!options.every((o): o is string => o !== null)) return ambiguous
  const domain = Object.freeze({ kind: 'radio_options', options: Object.freeze(options) } as const)
  return { kind: 'value', value: one.option, domain }
}

/** The page's one exact `<base href>` (`undefined`: two or more, or an inexact spelling: undecidable). */
function baseHref(live: readonly HtmlToken[]): string | null | undefined {
  const bases = live.filter(t => t.name === 'base' && has(t, 'href'))
  if (bases.length === 0) return null
  if (bases.length > 1) return undefined
  return exactValue(htmlAttributeOf(bases[0]!, 'href')!) ?? undefined
}

/**
 * Decodes a whole HTML page into its forms' named controls (module doc): each `(form key, name)` is one control; one
 * exact entry is its `value`, two or more (or an inexact one) are `ambiguous`. A form's key is its declared WHATWG
 * submission target (`["POST", action]`); forms sharing a key, or with an undecidable target, are keyed by their
 * document index and every control under them is `ambiguous`. A page with no form is an `html_form` with no controls
 * (its text never has a codec position).
 */
export function decodeHtmlFormDocument(html: string): CodecDocument {
  const live = htmlTokens(html).filter(t => !t.inTemplate)
  if (live.some(t => FOREIGN.includes(t.name) || (LISTED.includes(t.name) && has(t, 'form'))))
    return UNDECIDABLE
  const base = baseHref(live)
  if (base === undefined) return UNDECIDABLE
  const scanned: {
    readonly target: HtmlFormTarget
    readonly decls: readonly Decl[]
    readonly submitters: readonly HtmlSubmitter[]
  }[] = []
  for (const scope of htmlFormScopes(html)) {
    const decls = formDecls(scope.contents)
    if (decls === null) return UNDECIDABLE
    const target = declaredTarget(scope.form, decls.retargeted)
    scanned.push({ target, decls: decls.decls, submitters: decls.submitters })
  }
  const keyOf = (t: HtmlFormTarget): string | null =>
    t.kind === 'declared' ? JSON.stringify([t.method, t.action]) : null
  const keyCount = new Map<string, number>()
  for (const { target } of scanned) {
    const key = keyOf(target)
    if (key !== null) keyCount.set(key, (keyCount.get(key) ?? 0) + 1)
  }
  const forms: HtmlForm[] = []
  const controls: HtmlFormControl[] = []
  for (const [index, { target, decls, submitters }] of scanned.entries()) {
    const declared = keyOf(target)
    const unique = declared !== null && keyCount.get(declared) === 1
    const key = unique ? declared : JSON.stringify(['form', index])
    forms.push(Object.freeze({ key, target: unique ? target : AMBIGUOUS_TARGET, submitters }))
    const byName = new Map<string, Decl[]>()
    for (const d of decls) byName.set(d.name, [...(byName.get(d.name) ?? []), d])
    for (const [name, group] of byName) {
      const read = readingOf(group)
      if (read === null) continue
      const reading: HtmlControlReading = unique
        ? read
        : { kind: 'ambiguous', spelling: JSON.stringify(group.map(d => d.spelling)) }
      controls.push(Object.freeze({ path: pathOf(key, name), reading: Object.freeze(reading) }))
    }
  }
  return Object.freeze({
    kind: 'html_form',
    base,
    forms: Object.freeze(forms),
    controls: Object.freeze(controls),
  })
}

function pathOf(formKey: string, name: string): CodecPath {
  return Object.freeze([
    Object.freeze({ kind: 'key', key: formKey } as const),
    Object.freeze({ kind: 'key', key: name } as const),
  ])
}
