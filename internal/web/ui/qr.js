"use strict";

// ISO/IEC 18004 Model 2, byte mode, error correction M. Only public service
// roots are accepted. There is deliberately no general-purpose text encoder API.
globalThis.LinkPortQR = (() => {
  // Indexed by version: data codewords, number of RS blocks, parity bytes per
  // block, and the alignment pattern centers shared by both axes.
  const layouts = [
    null,
    [16, 1, 10, []],
    [28, 1, 16, [6, 18]],
    [44, 1, 26, [6, 22]],
    [64, 2, 18, [6, 26]],
    [86, 2, 24, [6, 30]],
    [108, 4, 16, [6, 34]],
    [124, 4, 18, [6, 22, 38]],
    [154, 4, 22, [6, 24, 42]],
    [182, 5, 22, [6, 26, 46]],
    [216, 5, 26, [6, 28, 50]],
    [254, 5, 30, [6, 30, 54]],
    [290, 8, 22, [6, 32, 58]],
  ];

  function valid(text) {
    if (typeof text !== "string" || text.length > 262 || !text.endsWith("/")) return false;
    // Validate the original spelling, before any URL normalization could hide
    // credentials, dot segments, an empty query/fragment or a backslash.
    const match = /^https:\/\/([A-Za-z0-9.-]+)\/$/.exec(text);
    if (!match) return false;
    const labels = match[1].split(".");
    if (!labels.every(s => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(s))) return false;
    // Also reject malformed IDNA labels and numeric host shorthands that a
    // browser would reinterpret as a different address.
    try {
      return new URL(text).href === text.toLowerCase();
    } catch {
      return false;
    }
  }

  // GF(256), primitive element 2, modulus x^8+x^4+x^3+x^2+1.
  function multiply(a, b) {
    let product = 0;
    while (b) {
      if (b & 1) product ^= a;
      b >>>= 1;
      a = (a << 1) ^ ((a & 128) ? 0x11d : 0);
    }
    return product;
  }

  function generator(degree) {
    const poly = [1];
    let root = 1;
    for (let i = 0; i < degree; i++) {
      poly.push(0);
      for (let j = i + 1; j > 0; j--) poly[j] ^= multiply(poly[j - 1], root);
      root = multiply(root, 2);
    }
    return poly;
  }

  function codewords(text, version) {
    const [capacity, count, parity] = layouts[version];
    const data = new Uint8Array(capacity);
    let bit = 0;
    function put(value, width) {
      for (let i = width - 1; i >= 0; i--, bit++) {
        data[bit >>> 3] |= ((value >>> i) & 1) << (7 - (bit & 7));
      }
    }
    put(4, 4);
    put(text.length, version < 10 ? 8 : 16);
    for (let i = 0; i < text.length; i++) put(text.charCodeAt(i), 8);
    put(0, 4);
    for (let i = bit >>> 3, pad = 0xec; i < capacity; i++, pad ^= 0xfd) data[i] = pad;

    const divisor = generator(parity);
    const short = Math.floor(capacity / count);
    const blocks = [];
    let offset = 0;
    for (let k = 0; k < count; k++) {
      const size = short + Number(k >= count - capacity % count);
      const payload = data.subarray(offset, offset + size);
      offset += size;
      const work = new Uint8Array(size + parity);
      work.set(payload);
      for (let i = 0; i < size; i++) {
        const lead = work[i];
        for (let j = 1; j <= parity; j++) work[i + j] ^= multiply(divisor[j], lead);
      }
      blocks.push({ payload, ecc: work.subarray(size) });
    }
    const stream = [];
    for (let i = 0; i <= short; i++) {
      for (const b of blocks) if (i < b.payload.length) stream.push(b.payload[i]);
    }
    for (let i = 0; i < parity; i++) for (const b of blocks) stream.push(b.ecc[i]);
    return stream;
  }

  function bch(value, degree, polynomial) {
    let rest = value << degree;
    for (let i = 31 - Math.clz32(rest); i >= degree; i--) {
      if ((rest >>> i) & 1) rest ^= polynomial << (i - degree);
    }
    return (value << degree) | rest;
  }

  function format(grid, mask) {
    const n = grid.length;
    const bits = bch(mask, 10, 0x537) ^ 0x5412; // M has format prefix 00
    for (let i = 0; i < 15; i++) {
      const bit = (bits >>> i) & 1;
      if (i < 8) {
        grid[i < 6 ? i : i + 1][8] = bit;
        grid[8][n - 1 - i] = bit;
      } else {
        grid[8][i === 8 ? 7 : 14 - i] = bit;
        grid[n - 15 + i][8] = bit;
      }
    }
    grid[n - 8][8] = 1;
  }

  function patterns(version) {
    const n = 17 + 4 * version;
    const grid = Array.from({ length: n }, () => new Int8Array(n).fill(-1));
    for (let i = 0; i < n; i++) grid[6][i] = grid[i][6] = 1 - (i & 1);
    function square(cx, cy, radius) {
      for (let y = Math.max(0, cy - radius); y <= Math.min(n - 1, cy + radius); y++) {
        for (let x = Math.max(0, cx - radius); x <= Math.min(n - 1, cx + radius); x++) {
          const d = Math.max(Math.abs(x - cx), Math.abs(y - cy));
          grid[y][x] = Number(radius === 4 ? d !== 2 && d !== 4 : d !== 1);
        }
      }
    }
    square(3, 3, 4);
    square(n - 4, 3, 4);
    square(3, n - 4, 4);
    const centers = layouts[version][3];
    for (const y of centers) for (const x of centers) {
      if ((x === 6 && (y === 6 || y === n - 7)) || (y === 6 && x === n - 7)) continue;
      square(x, y, 2);
    }
    if (version >= 7) {
      const bits = bch(version, 12, 0x1f25);
      for (let i = 0; i < 18; i++) {
        const x = n - 11 + i % 3, y = Math.floor(i / 3);
        grid[y][x] = grid[x][y] = (bits >>> i) & 1;
      }
    }
    format(grid, 0); // reserve both copies before placing data
    return grid;
  }

  const masks = [
    (x, y) => (x + y) % 2,
    (x, y) => y % 2,
    (x) => x % 3,
    (x, y) => (x + y) % 3,
    (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2,
    (x, y) => (x * y) % 2 + (x * y) % 3,
    (x, y) => ((x * y) % 2 + (x * y) % 3) % 2,
    (x, y) => ((x + y) % 2 + (x * y) % 3) % 2,
  ];

  function linePenalty(line) {
    // Light margins at both edges also count towards finder-like patterns.
    const runs = [0];
    for (const bit of line) {
      if (bit === (runs.length - 1) % 2) runs[runs.length - 1]++;
      else runs.push(1);
    }
    let score = 0;
    for (const len of runs) if (len >= 5) score += len - 2;
    if (runs.length % 2 === 0) runs.push(0);
    runs[0] += line.length;
    runs[runs.length - 1] += line.length;
    for (let i = 1; i + 5 < runs.length; i += 2) {
      const u = runs[i];
      if (runs[i + 1] !== u || runs[i + 2] !== 3 * u || runs[i + 3] !== u || runs[i + 4] !== u) continue;
      if (runs[i - 1] >= 4 * u && runs[i + 5] >= u) score += 40;
      if (runs[i + 5] >= 4 * u && runs[i - 1] >= u) score += 40;
    }
    return score;
  }

  function penalty(grid) {
    const n = grid.length;
    let score = 0, dark = 0;
    for (let y = 0; y < n; y++) {
      score += linePenalty(grid[y]) + linePenalty(grid.map(row => row[y]));
      for (let x = 0; x < n; x++) {
        const bit = grid[y][x];
        dark += bit;
        if (x && y && bit === grid[y][x - 1] && bit === grid[y - 1][x] && bit === grid[y - 1][x - 1]) score += 3;
      }
    }
    return score + 10 * Math.floor(Math.abs(20 * dark - 10 * n * n) / (n * n));
  }

  function encode(text) {
    let version = 1;
    while (text.length + (version < 10 ? 2 : 3) > layouts[version][0]) version++;
    const bytes = codewords(text, version);
    const base = patterns(version);
    const n = base.length;
    let best, min = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      const grid = base.map(row => row.slice());
      format(grid, mask);
      let index = 0, up = true;
      for (let right = n - 1; right > 0; right -= 2, up = !up) {
        if (right === 6) right--;
        for (let i = 0; i < n; i++) {
          const y = up ? n - 1 - i : i;
          for (let x = right; x >= right - 1; x--) {
            if (base[y][x] >= 0) continue;
            const value = ((bytes[index >>> 3] ?? 0) >>> (7 - (index & 7))) & 1;
            grid[y][x] = value ^ Number(masks[mask](x, y) === 0);
            index++;
          }
        }
      }
      const score = penalty(grid);
      if (score < min) { min = score; best = grid; }
    }
    return best;
  }

  function svg(text) {
    if (!valid(text)) throw new TypeError("仅支持 HTTPS 服务根地址");
    const grid = encode(text);
    const side = grid.length + 8;
    const make = tag => document.createElementNS("http://www.w3.org/2000/svg", tag);
    const image = make("svg"), bg = make("rect"), ink = make("path");
    image.setAttribute("viewBox", `0 0 ${side} ${side}`);
    image.setAttribute("role", "img");
    image.setAttribute("aria-label", "LinkPort 服务访问二维码");
    image.setAttribute("shape-rendering", "crispEdges");
    bg.setAttribute("width", String(side));
    bg.setAttribute("height", String(side));
    bg.setAttribute("fill", "#fff");
    const runs = [];
    for (let y = 0; y < grid.length; y++) {
      for (let x = 0; x < grid.length;) {
        if (!grid[y][x]) { x++; continue; }
        const start = x;
        while (x < grid.length && grid[y][x]) x++;
        const len = x - start;
        runs.push(`M${start + 4} ${y + 4}h${len}v1h-${len}z`);
      }
    }
    ink.setAttribute("d", runs.join(""));
    ink.setAttribute("fill", "#000");
    image.append(bg, ink);
    return image;
  }

  return Object.freeze({ valid, svg });
})();
