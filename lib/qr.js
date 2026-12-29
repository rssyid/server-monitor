'use strict';

// Compact pure-JS ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1..10).
// Supports payloads up to 213 bytes (more than enough for otpauth://totp/... URIs).

const ECC_M_SPECS = [
  null,
  // [totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
  [16, 10, 1, 16, 0, 0],   // V1 (21x21)
  [28, 16, 1, 28, 0, 0],   // V2 (25x25)
  [44, 26, 1, 44, 0, 0],   // V3 (29x29)
  [64, 18, 2, 32, 0, 0],   // V4 (33x33)
  [86, 24, 2, 43, 0, 0],   // V5 (37x37)
  [108, 16, 4, 27, 0, 0],  // V6 (41x41)
  [124, 18, 4, 31, 0, 0],  // V7 (45x45)
  [154, 22, 2, 38, 2, 39], // V8 (49x49)
  [182, 22, 3, 36, 2, 37], // V9 (53x53)
  [216, 26, 4, 43, 1, 44], // V10 (57x57)
];

const ALIGNMENT_COORDS = [
  null,
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
];

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(data.length + ecLen);
  res.set(data, 0);
  for (let i = 0; i < data.length; i += 1) {
    const coef = res[i];
    if (coef === 0) continue;
    for (let j = 0; j < gen.length; j += 1) {
      res[i + j] ^= gfMul(gen[j], coef);
    }
  }
  return res.slice(data.length);
}

function pickVersion(byteLen) {
  for (let v = 1; v < ECC_M_SPECS.length; v += 1) {
    const countBits = v <= 9 ? 8 : 16;
    const capBytes = ECC_M_SPECS[v][0];
    const headerBits = 4 + countBits;
    const maxDataBytes = Math.floor((capBytes * 8 - headerBits) / 8);
    if (byteLen <= maxDataBytes) return v;
  }
  throw new Error('QR payload too long (max 213 bytes)');
}

function encodeDataCodewords(bytes, version) {
  const [totalData] = ECC_M_SPECS[version];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode indicator
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i += 1) pushBits(bytes[i], 8);

  const maxBits = totalData * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const out = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) b = (b << 1) | bits[i + j];
    out.push(b);
  }
  const padBytes = [0xec, 0x11];
  let pi = 0;
  while (out.length < totalData) {
    out.push(padBytes[pi % 2]);
    pi += 1;
  }
  return Uint8Array.from(out);
}

function buildCodewordStream(bytes, version) {
  const [, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = ECC_M_SPECS[version];
  const data = encodeDataCodewords(bytes, version);
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;

  for (let i = 0; i < g1Blocks; i += 1) {
    const blk = data.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsEncode(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i += 1) {
    const blk = data.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsEncode(blk, ecPerBlock));
  }

  const stream = [];
  const maxDataLen = Math.max(g1Data, g2Data);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (let b = 0; b < dataBlocks.length; b += 1) {
      if (i < dataBlocks[b].length) stream.push(dataBlocks[b][i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i += 1) {
    for (let b = 0; b < ecBlocks.length; b += 1) {
      stream.push(ecBlocks[b][i]);
    }
  }
  return stream;
}

function createEmptyGrid(size) {
  return Array.from({ length: size }, () => Array(size).fill(null));
}

function placeFinder(grid, isFunc, top, left) {
  const size = grid.length;
  for (let r = -1; r <= 7; r += 1) {
    for (let c = -1; c <= 7; c += 1) {
      const rr = top + r;
      const cc = left + c;
      if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
      const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const dark = inOuter && (
        r === 0 || r === 6 || c === 0 || c === 6
        || (r >= 2 && r <= 4 && c >= 2 && c <= 4)
      );
      grid[rr][cc] = dark;
      isFunc[rr][cc] = true;
    }
  }
}

function placeAlignment(grid, isFunc, cy, cx) {
  for (let r = -2; r <= 2; r += 1) {
    for (let c = -2; c <= 2; c += 1) {
      const dark = Math.max(Math.abs(r), Math.abs(c)) !== 1;
      grid[cy + r][cx + c] = dark;
      isFunc[cy + r][cx + c] = true;
    }
  }
}

function computeFormatBits(eccLevelBits, maskId) {
  // Level M = 0b00
  const data = (eccLevelBits << 3) | maskId;
  let rem = data << 10;
  const poly = 0b10100110111;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) rem ^= poly << (i - 10);
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function computeVersionBits(version) {
  let rem = version << 12;
  const poly = 0b1111100100101;
  for (let i = 17; i >= 12; i -= 1) {
    if ((rem >>> i) & 1) rem ^= poly << (i - 12);
  }
  return (version << 12) | rem;
}

function placeFormatBits(grid, bits) {
  const size = grid.length;
  // Top-left copy
  for (let i = 0; i <= 5; i += 1) grid[8][i] = Boolean((bits >>> (14 - i)) & 1);
  grid[8][7] = Boolean((bits >>> 8) & 1);
  grid[8][8] = Boolean((bits >>> 7) & 1);
  grid[7][8] = Boolean((bits >>> 6) & 1);
  for (let i = 0; i <= 5; i += 1) grid[5 - i][8] = Boolean((bits >>> (5 - i)) & 1);

  // Split bottom-left & top-right copy
  for (let i = 0; i <= 6; i += 1) grid[size - 1 - i][8] = Boolean((bits >>> (14 - i)) & 1);
  for (let i = 7; i <= 14; i += 1) grid[8][size - 15 + i] = Boolean((bits >>> (14 - i)) & 1);
}

function maskBit(maskId, r, c) {
  switch (maskId) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(grid) {
  const n = grid.length;
  let score = 0;

  // Rule 1: 5+ same color in a row/column
  for (let r = 0; r < n; r += 1) {
    let run = 1;
    for (let c = 1; c < n; c += 1) {
      if (grid[r][c] === grid[r][c - 1]) run += 1;
      else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  for (let c = 0; c < n; c += 1) {
    let run = 1;
    for (let r = 1; r < n; r += 1) {
      if (grid[r][c] === grid[r - 1][c]) run += 1;
      else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }

  // Rule 2: 2x2 blocks
  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) score += 3;
    }
  }

  // Rule 4: dark module balance
  let darkCount = 0;
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (grid[r][c]) darkCount += 1;
    }
  }
  const pct = (darkCount * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text || ''), 'utf8');
  const version = pickVersion(bytes.length);
  const size = 17 + version * 4;
  const baseGrid = createEmptyGrid(size);
  const isFunc = Array.from({ length: size }, () => Array(size).fill(false));

  // Finder patterns + separators
  placeFinder(baseGrid, isFunc, 0, 0);
  placeFinder(baseGrid, isFunc, 0, size - 7);
  placeFinder(baseGrid, isFunc, size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    baseGrid[6][i] = i % 2 === 0;
    isFunc[6][i] = true;
    baseGrid[i][6] = i % 2 === 0;
    isFunc[i][6] = true;
  }

  // Alignment patterns
  const coords = ALIGNMENT_COORDS[version];
  for (const r of coords) {
    for (const c of coords) {
      if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
      placeAlignment(baseGrid, isFunc, r, c);
    }
  }

  // Dark module
  baseGrid[4 * version + 9][8] = true;
  isFunc[4 * version + 9][8] = true;

  // Reserve format info cells
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      isFunc[8][i] = true;
      isFunc[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    isFunc[8][size - 1 - i] = true;
    isFunc[size - 1 - i][8] = true;
  }

  // Version info for V7+
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const bit = Boolean((vBits >>> i) & 1);
      const a = Math.floor(i / 3);
      const b = i % 3;
      baseGrid[size - 11 + b][a] = bit;
      isFunc[size - 11 + b][a] = true;
      baseGrid[a][size - 11 + b] = bit;
      isFunc[a][size - 11 + b] = true;
    }
  }

  // Place data bits in zig-zag order
  const codewords = buildCodewordStream(bytes, version);
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let goingUp = true;
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col -= 1; // skip vertical timing pattern
    for (let step = 0; step < size; step += 1) {
      const r = goingUp ? (size - 1 - step) : step;
      for (let dc = 0; dc < 2; dc += 1) {
        const c = col - dc;
        if (isFunc[r][c]) continue;
        let bit = false;
        if (bitIdx < totalBits) {
          bit = Boolean((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1);
          bitIdx += 1;
        }
        baseGrid[r][c] = bit;
      }
    }
    goingUp = !goingUp;
  }

  // Pick best mask pattern
  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid = null;
  for (let m = 0; m < 8; m += 1) {
    const trial = baseGrid.map((row, r) => row.map((cell, c) => (isFunc[r][c] ? Boolean(cell) : Boolean(cell) !== maskBit(m, r, c))));
    placeFormatBits(trial, computeFormatBits(0b00, m));
    const sc = penaltyScore(trial);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = m;
      bestGrid = trial;
    }
  }

  return bestGrid;
}

function renderQrSvg(text, { size = 180, quietZone = 4 } = {}) {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const dim = n + quietZone * 2;
  const parts = [];
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) {
      if (matrix[r][c]) {
        parts.push(`M${c + quietZone},${r + quietZone}h1v1h-1z`);
      }
    }
  }
  const safeSize = Math.max(80, Math.min(480, Math.round(Number(size) || 180)));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${safeSize}" height="${safeSize}" shape-rendering="crispEdges" role="img" aria-label="TOTP authenticator QR code"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${parts.join('')}" fill="#111418"/></svg>`;
}

module.exports = {
  encodeQrMatrix,
  renderQrSvg,
};
