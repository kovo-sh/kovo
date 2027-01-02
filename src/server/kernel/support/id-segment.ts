/** The path-segment shape of an object id (pure). */
/** A digit-bearing, dot- and escape-free id path segment (the `extractPrgRedirectId` id shape). */
export const isIdSegment = (s: string): boolean =>
  /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) && /\d/.test(s)
