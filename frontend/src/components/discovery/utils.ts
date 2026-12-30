import type { NetworkTarget } from '../../types/api'

export function targetKey(target: NetworkTarget): string {
  return `${target.interface_name}|${target.ipv4}|${target.target_subnet}`
}
