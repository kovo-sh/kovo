/**
 * Canary byte custody primitive (pure, sync): does a haystack carry a host-minted canary in any encoding a client or
 * server may re-spell it in? Shared by the `flow-canary` oracle and the tenancy conservation witness, so both judge
 * canary presence through one byte view (never a second, weaker substring test).
 *
 * Forms: raw, hex, utf16le/be and offset-stable base64(url) cores of the needle. Views: the haystack raw, percent /
 * `\u` / `\x` / HTML-entity decoded (3 rounds), NFKC-folded, and latin1 re-read as UTF-8, all lower-cased.
 */
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
  HEX = '0123456789abcdef'
const PCT_RE = /%([0-9a-fA-F]{2})/g,
  UESC_RE = /\\u([0-9a-fA-F]{4})/g,
  XESC_RE = /\\x([0-9a-fA-F]{2})/g
const ENT_HEX_RE = /&#x([0-9a-fA-F]{1,6});?/g,
  ENT_DEC_RE = /&#([0-9]{1,7});?/g

const cp = (h: string, radix: number): string => {
  const n = parseInt(h, radix)
  return n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''
}
const hx = (_m: string, h: string): string => cp(h, 16)
/** Percent / `\u` / `\x` / HTML-entity decode, 3 rounds. */
function decoded(s: string): string {
  let cur = s
  for (let i = 0; i < 3; i++) {
    const next = cur
      .replace(PCT_RE, hx)
      .replace(UESC_RE, hx)
      .replace(XESC_RE, hx)
      .replace(ENT_HEX_RE, hx)
      .replace(ENT_DEC_RE, (_m, h: string) => cp(h, 10))
    if (next === cur) break
    cur = next
  }
  return cur
}

function b64(b: readonly number[]): string {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!
  }
  return s
}

/** Lower-cased raw, hex, utf16le/be and offset-stable base64(url) cores of `v`. */
export function canaryByteForms(v: string): string[] {
  const codes = [...v].map(ch => ch.charCodeAt(0))
  const out = [
    v,
    codes.map(c => HEX[c >> 4]! + HEX[c & 15]!).join(''),
    codes.map(c => String.fromCharCode(c, 0)).join(''),
    codes.map(c => String.fromCharCode(0, c)).join(''),
  ]
  for (let k = 0; k < 3; k++) {
    const core = b64([...new Array<number>(k).fill(0), ...codes]).slice(
      Math.ceil((8 * k) / 6),
      Math.floor((8 * (k + codes.length)) / 6),
    )
    out.push(core, core.replaceAll('+', '-').replaceAll('/', '_'))
  }
  return out.map(f => f.toLowerCase())
}

/** Lower-cased raw, decoded and NFKC-folded (also latin1 re-read as UTF-8) views. */
export const canaryByteView = (h: string): string => {
  const d = decoded(h)
  const u = /[^\0-\xff]/.test(d)
    ? ''
    : new TextDecoder().decode(Uint8Array.from(d, ch => ch.charCodeAt(0)))
  return `${h}\0${d}\0${d.normalize('NFKC')}\0${u.normalize('NFKC')}`.toLowerCase()
}
/** `hay`'s byte view ({@link canaryByteView}) contains one of the lower-cased needle forms `set`. */
export const carriesAnyCanaryForm = (hay: string, set: readonly string[]): boolean => {
  const v = canaryByteView(hay)
  return set.some(n => v.includes(n))
}
/** `hay` carries the full canary in any recognised encoding, case-insensitively. */
export const carriesCanaryBytes = (hay: string, canary: string): boolean =>
  carriesAnyCanaryForm(hay, canaryByteForms(canary))
