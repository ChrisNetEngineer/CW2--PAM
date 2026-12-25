import { randomInt } from 'node:crypto'

const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
const lower = 'abcdefghijkmnopqrstuvwxyz'
const digits = '23456789'
const symbols = '-_'
const alphabet = `${upper}${lower}${digits}${symbols}`

function pick(source: string): string {
  return source[randomInt(source.length)] ?? source[0] ?? 'A'
}

export function generateRotatedPassword(): string {
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)]
  while (chars.length < 24) {
    chars.push(pick(alphabet))
  }
  for (let index = chars.length - 1; index > 0; index -= 1) {
    const swap = randomInt(index + 1)
    const current = chars[index]
    const other = chars[swap]
    if (current === undefined || other === undefined) {
      continue
    }
    chars[index] = other
    chars[swap] = current
  }
  return chars.join('')
}
