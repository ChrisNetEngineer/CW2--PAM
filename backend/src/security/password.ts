import { randomInt } from 'node:crypto'
import { defaultPasswordPolicy, type PasswordPolicy } from './passwordPolicy.js'

function pick(source: string): string {
  return source[randomInt(source.length)] ?? source[0] ?? 'A'
}

function characterSets(policy: PasswordPolicy): {
  upper: string
  lower: string
  digits: string
  symbols: string
} {
  return {
    upper: policy.excludeAmbiguous ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: policy.excludeAmbiguous ? 'abcdefghijkmnopqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz',
    digits: policy.excludeAmbiguous ? '23456789' : '0123456789',
    symbols: policy.symbols,
  }
}

export function generateRotatedPassword(policy: PasswordPolicy = defaultPasswordPolicy): string {
  const sets = characterSets(policy)
  const required: string[] = []
  if (policy.requireUpper) {
    required.push(sets.upper)
  }
  if (policy.requireLower) {
    required.push(sets.lower)
  }
  if (policy.requireDigit) {
    required.push(sets.digits)
  }
  if (policy.requireSymbol) {
    required.push(sets.symbols)
  }
  const alphabet = required.join('')
  if (!alphabet) {
    throw new Error('Password policy has no usable characters.')
  }

  const chars = required.map((source) => pick(source))
  while (chars.length < policy.minLength) {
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
