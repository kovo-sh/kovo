/** ASCII character classes of one character (pure, locale-free). */
export const isAsciiLetter = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
export const isAsciiDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
