/** The key a template field reads: an engine calls `.ID` what its JSON document calls `Id`. */
export const templateKey = (doc: object, field: string): string =>
  field === 'ID' && !Object.hasOwn(doc, field) ? 'Id' : field

/** `{{json .A.B}}` rendered over `doc`. */
export const renderGoJson = (format: string, doc: unknown): string =>
  format
    .split('{{json ')
    .map((part, i) => {
      if (i === 0) return part
      const end = part.indexOf('}}')
      let at = doc
      for (const key of part.slice(0, end).split('.'))
        if (key !== '') at = (at as Record<string, unknown>)[templateKey(at as object, key)]
      return JSON.stringify(at) + part.slice(end + 2)
    })
    .join('')
