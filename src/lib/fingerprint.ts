/**
 * Deterministic visual fingerprint helpers (emoji signature + Drunken Bishop ASCII grid)
 * for quick human comparison of SHA-384 host & user fingerprints.
 */

const EMOJI_CHECK_SET = [
  '🔐', '🛡️', '🔑', '⚡', '🧭', '🛰️', '🌊', '🌲',
  '🦊', '🦉', '🐋', '🏔️', '💎', '🔷', '🔶', '🎯',
  '🧪', '🔭', '🪐', '⚓', '🏮', '🧲', '🧬', '🧱',
  '🐚', '🍁', '🌵', '🪨', '🔔', '⚙️', '🛸', '🧊',
];

function hashBytesFromFingerprint(fp: string): number[] {
  const clean = fp.replace(/^SHA384:/, '');
  const out: number[] = [];
  let acc = 0x811c9dc5;
  for (let i = 0; i < clean.length; i++) {
    acc ^= clean.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193) >>> 0;
    out.push((acc >>> ((i % 4) * 8)) & 0xff);
  }
  while (out.length < 16) {
    acc = Math.imul(acc ^ out.length, 0x01000193) >>> 0;
    out.push(acc & 0xff);
  }
  return out;
}

export function fingerprintEmojiCheck(fp: string): string {
  if (!fp) return '—';
  const bytes = hashBytesFromFingerprint(fp);
  const picks: string[] = [];
  for (let i = 0; i < 4; i++) {
    picks.push(EMOJI_CHECK_SET[bytes[i * 3] % EMOJI_CHECK_SET.length]);
  }
  return picks.join(' ');
}

export function fingerprintShort(fp: string, keep = 18): string {
  if (!fp) return '—';
  if (fp.length <= keep + 8) return fp;
  return `${fp.slice(0, keep)}…${fp.slice(-6)}`;
}

const BISHOP_SYMBOLS = ' .o+=*BOX@%&#/^SE';

export function fingerprintRandomart(fp: string): string {
  if (!fp) return '';
  const bytes = hashBytesFromFingerprint(fp).slice(0, 16);
  const width = 17;
  const height = 9;
  const field = Array.from({ length: height }, () => Array(width).fill(0));

  let x = 8;
  let y = 4;
  const startX = x;
  const startY = y;

  for (const b of bytes) {
    for (let step = 0; step < 4; step++) {
      const pair = (b >> (step * 2)) & 0b11;
      const dx = pair & 1 ? 1 : -1;
      const dy = pair & 2 ? 1 : -1;
      x = Math.max(0, Math.min(width - 1, x + dx));
      y = Math.max(0, Math.min(height - 1, y + dy));
      field[y][x] = Math.min(BISHOP_SYMBOLS.length - 3, field[y][x] + 1);
    }
  }

  field[startY][startX] = BISHOP_SYMBOLS.length - 2; // S
  field[y][x] = BISHOP_SYMBOLS.length - 1; // E

  const border = `+${'-'.repeat(width)}+`;
  const rows = field.map(
    (row) => `|${row.map((v) => BISHOP_SYMBOLS[v] ?? ' ').join('')}|`
  );
  return [border, ...rows, border].join('\n');
}
