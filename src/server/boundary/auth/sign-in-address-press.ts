/**
 * The press that sends the account's address alone (`layer: boundary`). A page may show its password field at any moment, also
 * after Kovo last looked and before the press arrives, as on a busy machine: the press would then send the form with an empty
 * password, which the app counts as a wrong try that nobody made. Kovo and the page are two processes, so no look from here is
 * late enough. The page itself looks, as the press arrives and before any script of the page has it.
 */
import type { AuthBrowserLocator } from './auth-browser-driver.ts'
import { seeing } from './sign-in-fields.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** What the page keeps while it watches, under `Symbol.for('kovo.address_press')`. */
interface PressWatch {
  heldBack: boolean
  readonly over: AbortController
}

/**
 * Runs in the page: from now on it holds back a key or click of the browser's own on a control whose form shows an empty
 * password field, and the rest of that press with it. A control without a form goes with the fields that no form owns either.
 */
function watchPress([field]: Element[], shown: (element: Element) => boolean): void {
  const view = field?.ownerDocument.defaultView
  if (!view) return
  const asksPassword = (event: Event): boolean => {
    const at = event.composedPath()[0]
    if (!(at instanceof Element)) return false
    // A click may land on what stands in the button.
    const control = at.closest('button') ?? (at as HTMLInputElement)
    if (!('form' in control)) return false
    const page = control.getRootNode() as Document | ShadowRoot
    return [...page.querySelectorAll<HTMLInputElement>('input[type="password" i]')].some(
      other => other.form === control.form && other.value === '' && shown(other),
    )
  }
  const hold = (event: Event): void => {
    if (!event.isTrusted) return
    watch.heldBack ||= asksPassword(event)
    if (!watch.heldBack) return
    event.preventDefault()
    event.stopImmediatePropagation()
  }
  const watch: PressWatch = { heldBack: false, over: new AbortController() }
  const on = (kind: keyof WindowEventMap): void =>
    view.addEventListener(kind, hold, { capture: true, signal: watch.over.signal })
  on('pointerdown')
  on('mousedown')
  on('pointerup')
  on('mouseup')
  on('click')
  on('keydown')
  on('keypress')
  Object.assign(view, { [Symbol.for('kovo.address_press')]: watch })
}

/** Runs in the page: ends the watch, and says whether it held the press back. A page that went elsewhere has none. */
function endWatch(): boolean {
  const key = Symbol.for('kovo.address_press')
  const watch = Reflect.get(globalThis, key) as PressWatch | undefined
  watch?.over.abort()
  Reflect.deleteProperty(globalThis, key)
  return watch?.heldBack ?? false
}

/**
 * Does `press`, a click or a key for the form of `filled`, unless that form asks for the password by the time the press arrives.
 * `held_back`: it does, and no script of the page got the press.
 */
export async function pressAddressAlone(
  filled: AuthBrowserLocator,
  press: () => Promise<void>,
): Promise<'pressed' | 'held_back'> {
  await filled.evaluateAll(seeing(watchPress))
  let heldBack: boolean | undefined
  try {
    await press()
  } finally {
    // A page that is just going elsewhere cannot be asked: it got the press.
    heldBack = await filled.evaluateAll(endWatch).catch(reportCustodyFailure('page_settle'))
  }
  return heldBack === true ? 'held_back' : 'pressed'
}
