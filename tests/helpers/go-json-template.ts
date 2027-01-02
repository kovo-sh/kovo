/** `{{json .A.B}}` rendered over `doc`. */
export const renderGoJson = (format: string, doc: unknown): string =>
  format
    .split('{{json ')
    .map((part, i) => {
      if (i === 0) return part
      const end = part.indexOf('}}')
      let at = doc
      for (const key of part.slice(0, end).split('.'))
        if (key !== '') at = (at as Record<string, unknown>)[key]
      return JSON.stringify(at) + part.slice(end + 2)
    })
    .join('')
