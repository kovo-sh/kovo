/**
 * Compact realm lib for the round-script checker (`layer: verify`): the global TYPES `kovo.d.ts` and the script's
 * `await` / literals resolve against under `noLib` (`prove-script-scope-lint.ts` prepends it to its ambient file,
 * parsed once per process). Only shapes the checker itself needs are declared: the built-in interfaces it looks up
 * by name, `Promise` / `PromiseLike` (so `await kovo.http(...)` is a real `KovoResponse`), the utility types the
 * SDK declaration uses, and opaque binary / URL / fetch / event interfaces (with the DOM `BodyInit` / `HeadersInit` /
 * `RequestRedirect` unions the `user.fetch` init names). Built-in members are deliberately absent: a missing
 * member is an unresolved access the call-shape lint never reports, so the lib can only ever ADD precision at the
 * SDK seam, never invent a mismatch. `Function` carries its call members so a plain object type (a `string`
 * response property) is not mistaken for an untyped callable.
 * The realm `FormData` global (`prove-form-carriers.ts`, the inert `DOMParser` form entry list) is typed HERE, never in
 * `kovo.d.ts`: workers type-check `kovo.d.ts` beside the standard `lib.dom.d.ts`, whose own `FormData` a second value
 * declaration would collide with (`Cannot redeclare block-scoped variable`); the inert `DOMParser` DOM stays the
 * standard, training-native API (undeclared here, so the round checker types it as `any`).
 */
export const KOVO_REALM_LIB_DECLARATIONS = `
interface Object {}
interface Function {
  apply(this: Function, thisArg: any, args?: any): any
  call(this: Function, thisArg: any, ...args: any[]): any
  bind(this: Function, thisArg: any, ...args: any[]): any
}
interface CallableFunction extends Function {}
interface NewableFunction extends Function {}
interface IArguments { readonly length: number; [index: number]: any }
interface Boolean {}
interface Number {}
interface String { readonly length: number }
interface RegExp {}
interface Array<T> { length: number; [n: number]: T }
interface ReadonlyArray<T> { readonly length: number; readonly [n: number]: T }
interface TemplateStringsArray extends ReadonlyArray<string> { readonly raw: readonly string[] }
interface PromiseLike<T> {
  then<A = T, B = never>(
    onfulfilled?: ((value: T) => A | PromiseLike<A>) | null,
    onrejected?: ((reason: any) => B | PromiseLike<B>) | null,
  ): PromiseLike<A | B>
}
interface Promise<T> {
  then<A = T, B = never>(
    onfulfilled?: ((value: T) => A | PromiseLike<A>) | null,
    onrejected?: ((reason: any) => B | PromiseLike<B>) | null,
  ): Promise<A | B>
}
type Awaited<T> = T extends null | undefined
  ? T
  : T extends object & { then(onfulfilled: infer F, ...args: infer _): any }
    ? F extends (value: infer V, ...args: infer _) => any
      ? Awaited<V>
      : never
    : T
type Record<K extends keyof any, T> = { [P in K]: T }
type Readonly<T> = { readonly [P in keyof T]: T[P] }
type Partial<T> = { [P in keyof T]?: T[P] }
type Pick<T, K extends keyof T> = { [P in K]: T[P] }
type Exclude<T, U> = T extends U ? never : T
type Extract<T, U> = T extends U ? T : never
type Omit<T, K extends keyof any> = Pick<T, Exclude<keyof T, K>>
interface ArrayBuffer {}
interface ArrayBufferView {}
interface Uint8Array<T = ArrayBuffer> {}
interface Blob {}
interface File extends Blob {}
interface Response {}
interface URLSearchParams {}
interface Headers {}
interface HeadersIterator<T> {}
interface ReadableStream<R = any> {}
interface Event {}
interface EventListener { (evt: Event): void }
interface EventListenerObject { handleEvent(object: Event): void }
type EventListenerOrEventListenerObject = EventListener | EventListenerObject
type BodyInit = ReadableStream | Blob | ArrayBuffer | ArrayBufferView | URLSearchParams | string
type HeadersInit = Headers | [string, string][] | Record<string, string>
type RequestRedirect = 'error' | 'follow' | 'manual'
interface FormData {
  append(name: string, value: string | Blob, filename?: string): void; get(name: string): string | File | null
  set(name: string, value: string | Blob, filename?: string): void; delete(name: string): void
}
/** \`new FormData(form, submitter?)\`: the HTML entry list of a form element from the inert \`DOMParser\`. */
declare var FormData: { new (form?: object, submitter?: object | null): FormData }
`
