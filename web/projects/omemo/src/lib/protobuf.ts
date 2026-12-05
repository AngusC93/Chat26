/**
 * The few protobuf messages libsignal puts on the wire (WhisperMessage and
 * PreKeyWhisperMessage), by hand: varints and byte strings only.
 */
import { Bytes, concat } from './bytes';

type Value = number | Bytes;

function varint(n: number): Bytes {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error('protobuf: bad uint32');
  const out: number[] = [];
  while (n > 0x7f) {
    out.push((n & 0x7f) | 0x80);
    n = Math.floor(n / 128);
  }
  out.push(n);
  return Uint8Array.from(out);
}

/** Encodes fields in the order given; undefined fields are left out. */
export function encode(fields: [number, Value | undefined][]): Bytes {
  const parts: Bytes[] = [];
  for (const [no, v] of fields) {
    if (v === undefined) continue;
    if (typeof v === 'number') parts.push(varint(no << 3), varint(v));
    else parts.push(varint((no << 3) | 2), varint(v.length), v);
  }
  return concat(...parts);
}

/** Decodes into field number → last value. Unknown wire types are an error. */
export function decode(b: Bytes): Map<number, Value> {
  const out = new Map<number, Value>();
  let i = 0;
  const readVarint = (): number => {
    let n = 0;
    let mul = 1;
    for (let k = 0; k < 5; k++) {
      if (i >= b.length) throw new Error('protobuf: truncated');
      const x = b[i++]!;
      n += (x & 0x7f) * mul;
      if (!(x & 0x80)) {
        if (n > 0xffffffff) throw new Error('protobuf: varint too large');
        return n;
      }
      mul *= 128;
    }
    throw new Error('protobuf: varint too long');
  };
  while (i < b.length) {
    const key = readVarint();
    const no = key >>> 3;
    const type = key & 7;
    if (type === 0) out.set(no, readVarint());
    else if (type === 2) {
      const len = readVarint();
      if (i + len > b.length) throw new Error('protobuf: truncated');
      out.set(no, b.slice(i, i + len));
      i += len;
    } else throw new Error(`protobuf: wire type ${type}`);
  }
  return out;
}

export function getBytes(m: Map<number, Value>, no: number): Bytes | undefined {
  const v = m.get(no);
  return v instanceof Uint8Array ? v : undefined;
}

export function getUint(m: Map<number, Value>, no: number): number | undefined {
  const v = m.get(no);
  return typeof v === 'number' ? v : undefined;
}
