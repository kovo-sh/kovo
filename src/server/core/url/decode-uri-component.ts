/** `decodeURIComponent` that keeps a malformed percent escape verbatim instead of throwing. */
export function decodeURIComponentSafe(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}
