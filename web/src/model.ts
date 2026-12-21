export interface Connection { name: string; node: string; listen: string; relay: string; port: number }
export interface Node { id: string; name: string; protocol: string; network: string; security: string; sources: string[]; missing: boolean }
export interface Source { id: string; remote: boolean; userAgent?: string; updated: string; accepted: number; rejected: number; skipped: number; result: string }
export const defaultUserAgent = 'Argus/XrayManager/github.com/MakksSh/Argus';
export const maxUserAgentLength = 256;
export function validUserAgent(value: string): boolean {
  return value.length <= maxUserAgentLength && !/[^\x20-\x7e]/.test(value);
}
export interface Guard { revision: number; generation: number }
export interface Status extends Guard {
  csrf: string; state: string; pid: number; argusVersion: string; channel: string; commit: string; version: string; binary: string;
  desired: Connection[]; confirmed: Connection[]; previous: boolean;
  nodes: Node[]; subscriptions: Source[]; lastChange: string; check: string; error: string;
}
export interface RouteRow { name: string; desired?: Connection; confirmed?: Connection; change: 'added' | 'removed' | 'changed' | 'same' }
export function compareConnections(desired: Connection[], confirmed: Connection[]): RouteRow[] {
  const next = new Map(desired.map(route => [route.name, route]));
  const current = new Map(confirmed.map(route => [route.name, route]));
  return [...new Set([...next.keys(), ...current.keys()])].sort().map(name => {
    const d = next.get(name), c = current.get(name);
    const change = !c ? 'added' : !d ? 'removed' :
      d.node !== c.node || d.port !== c.port || d.listen !== c.listen || d.relay !== c.relay ? 'changed' : 'same';
    return { name, desired: d, confirmed: c, change };
  });
}
export function validName(name: string): boolean {
  return name.length >= 1 && name.length <= 48 && !/[^a-zA-Z0-9_-]/.test(name);
}
export function endpoint(route: Connection): string {
  const address = route.listen.includes(':') && !route.listen.startsWith('[') ? `[${route.listen}]` : route.listen;
  return `${address}:${route.port}`;
}
export function portConflict(route: Connection, existing: Connection[]): string | undefined {
  const overlaps = (a: string, b: string) => a === b || a === '::' || b === '::' ||
    (a === '0.0.0.0' && !b.includes(':')) || (b === '0.0.0.0' && !a.includes(':'));
  return existing.find(other => other.name !== route.name && other.port === route.port && overlaps(other.listen, route.listen))?.name;
}
