import { Json, SchemaNode } from '../api';

/** Kind of control a schema node is edited with. */
export type Kind =
  | 'secret'
  | 'boolean'
  | 'enum'
  | 'duration'
  | 'text'
  | 'multiline'
  | 'number'
  | 'strings'
  | 'objects'
  | 'map'
  | 'object';

export function kindOf(s: SchemaNode): Kind {
  const types = Array.isArray(s.type) ? s.type : [s.type];
  if (s['x-secret']) return 'secret';
  if (types.includes('boolean')) return 'boolean';
  if (types.includes('integer') || types.includes('number')) return 'number';
  if (types.includes('array')) return s.items?.type === 'object' ? 'objects' : 'strings';
  if (types.includes('object')) return s.properties ? 'object' : 'map';
  if (s.enum) return 'enum';
  if (s.format === 'duration') return 'duration';
  if (s.format === 'multiline') return 'multiline';
  return 'text';
}

/** Property names in declaration order. */
export function ordered(s: SchemaNode): string[] {
  return s['x-order'] ?? Object.keys(s.properties ?? {});
}

/** The schema node at a dotted path. */
export function nodeAt(root: SchemaNode, path: string): SchemaNode | undefined {
  let n: SchemaNode | undefined = root;
  for (const part of path.split('.')) {
    if (!n) return undefined;
    n =
      n.properties?.[part] ??
      (typeof n.additionalProperties === 'object' ? n.additionalProperties : undefined);
  }
  return n;
}

/** "Limits › Stanza rate per connection" for "limits.c2s_stanza_rate". */
export function labelFor(root: SchemaNode, path: string): string {
  const parts = path.split('.');
  const out: string[] = [];
  let n: SchemaNode | undefined = root;
  for (const p of parts) {
    const next: SchemaNode | undefined = n?.properties?.[p];
    out.push(next?.title ?? p);
    n = next ?? (typeof n?.additionalProperties === 'object' ? n.additionalProperties : undefined);
  }
  return out.join(' › ');
}

/** Returns obj with the value at path replaced, sharing everything else. */
export function setAt(obj: Json, path: (string | number)[], value: Json): Json {
  if (path.length === 0) return value;
  const [head, ...rest] = path;
  if (Array.isArray(obj)) {
    const copy = obj.slice();
    copy[head as number] = setAt(copy[head as number] ?? null, rest, value);
    return copy;
  }
  const o = (obj && typeof obj === 'object' ? obj : {}) as { [k: string]: Json };
  return { ...o, [head]: setAt(o[head as string] ?? null, rest, value) };
}

export const DURATION = /^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$/;

/** Leaf paths whose values differ between a and b (lists compared whole; null and [] equal). */
export function changedPaths(a: Json, b: Json, prefix = ''): string[] {
  const empty = (v: Json) => v === null || v === undefined || (Array.isArray(v) && v.length === 0);
  if (empty(a) && empty(b)) return [];
  const isObj = (v: Json) => v !== null && typeof v === 'object' && !Array.isArray(v);
  if (isObj(a) || isObj(b)) {
    const ao = (isObj(a) ? a : {}) as { [k: string]: Json };
    const bo = (isObj(b) ? b : {}) as { [k: string]: Json };
    // A secret is a leaf.
    if ('set' in ao || 'set' in bo || 'plain' in bo || 'clear' in bo) {
      return JSON.stringify(ao) === JSON.stringify(bo) ? [] : [prefix];
    }
    const keys = new Set([...Object.keys(ao), ...Object.keys(bo)]);
    return [...keys].flatMap((k) =>
      changedPaths(ao[k] ?? null, bo[k] ?? null, prefix ? `${prefix}.${k}` : k),
    );
  }
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [prefix];
}

/** Display a configuration value in a diff. */
export function show(v: Json): string {
  if (v === null || v === undefined) return '(empty)';
  if (typeof v === 'string') return v === '' ? '(empty)' : v;
  if (Array.isArray(v))
    return v.length
      ? v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ')
      : '(empty)';
  if (typeof v === 'boolean') return v ? 'On' : 'Off';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}
