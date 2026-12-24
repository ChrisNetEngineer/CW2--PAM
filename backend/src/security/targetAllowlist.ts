function ipv4ToInt(address: string): number | null {
  const parts = address.split('.')
  if (parts.length !== 4) {
    return null
  }

  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null
    }
    const octet = Number(part)
    if (octet > 255) {
      return null
    }
    value = (value << 8) + octet
  }
  return value >>> 0
}

function addressAllowed(address: string, allowlist: string[]): boolean {
  const addressValue = ipv4ToInt(address)
  if (addressValue === null) {
    return false
  }

  return allowlist.some((entry) => {
    if (!entry.includes('/')) {
      return entry === address
    }

    const [network, prefixText] = entry.split('/')
    const prefix = Number(prefixText)
    const networkValue = network ? ipv4ToInt(network) : null
    if (networkValue === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false
    }

    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
    return (addressValue & mask) === (networkValue & mask)
  })
}

export function targetRegistrationError(
  address: string,
  port: number,
  protocol: 'SSH' | 'RDP',
  allowlist: string[],
  allowedPorts: number[],
): string | null {
  if (!addressAllowed(address, allowlist)) {
    return `That address is outside the lab target allowlist. Allowed addresses: ${allowlist.join(', ')}.`
  }
  if (!allowedPorts.includes(port)) {
    return 'That port is not allowed for lab targets.'
  }
  if (protocol === 'SSH' && port !== 22) {
    return 'SSH targets must use port 22.'
  }
  if (protocol === 'RDP' && port !== 3389) {
    return 'RDP targets must use port 3389.'
  }
  return null
}
