#!/usr/bin/env node
/**
 * Terraria 3DS -> PC World (.w -> .wld) & Player (.p -> .plr) Converter
 * =====================================================================
 * Zero external dependencies! Runs on standard Node.js 16+ (Windows/macOS/Linux).
 *
 * Usage:
 *   node terraria_3ds_to_pc.js --batch ./extdata_backup --out ./pc_converted
 *   node terraria_3ds_to_pc.js --world Crimworld.w --player NinjaY54.p --out ./pc_converted
 *   node terraria_3ds_to_pc.js --world Crimworld.w --seal-edges --replace-invalid 42
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PC_FORMAT_VERSION = 102;
const MAX_TILE_SETS = 324;
const MAX_WALL_ID = 171;
const MAX_ITEM_ID = 2748;
const MIN_LEGACY_NET_ID = -48;
const MAX_PREFIX_ID = 83;
const SECTION_MARKER_3DS = 5678;

const TILE_FRAME_IMPORTANT = new Set([
  3, 4, 5, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 24, 26, 27, 28, 29,
  31, 33, 34, 35, 36, 42, 50, 55, 61, 71, 72, 73, 74, 77, 78, 79,
  81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
  100, 101, 102, 103, 104, 105, 106, 110, 113, 114, 125, 126, 128, 129,
  132, 133, 134, 135, 136, 137, 138, 139, 141, 142, 143, 144, 149, 165,
  171, 172, 173, 174, 178, 184, 185, 186, 187, 201, 207, 209, 210, 212,
  215, 216, 217, 218, 219, 220, 227, 228, 231, 233, 235, 236, 237, 238, 239,
  240, 241, 242, 243, 244, 245, 246, 247, 254, 269, 270, 271, 275, 276, 277,
  278, 279, 280, 281, 282, 283, 285, 286, 287, 288, 289, 290, 291, 292, 293,
  294, 295, 296, 297, 298, 299, 300, 301, 302, 303, 304, 305, 306, 307, 308,
  309, 310, 314, 316, 317, 318, 319, 320, 323
]);

const NPC_INFO = {
  17:  ['Merchant', 0],
  18:  ['Nurse', 1],
  19:  ['Arms Dealer', 2],
  20:  ['Dryad', 3],
  22:  ['Guide', 4],
  54:  ['Clothier', 5],
  38:  ['Demolitionist', 6],
  107: ['Goblin Tinkerer', 7],
  108: ['Wizard', 8],
  124: ['Mechanic', 9],
  160: ['Truffle', 10],
  178: ['Steampunker', 11],
  207: ['Dye Trader', 12],
  208: ['Party Girl', 13],
  209: ['Cyborg', 14],
  227: ['Painter', 15],
  228: ['Witch Doctor', 16],
  229: ['Pirate', 17],
  369: ['Angler', 18],
  142: ['Santa Claus', -1],
  353: ['Stylist', -1],
  368: ['Traveling Merchant', -1],
};

class BinWriter {
  constructor(initial = 1024 * 1024) {
    this.buf = Buffer.allocUnsafe(initial);
    this.pos = 0;
  }
  ensure(extra) {
    if (this.pos + extra > this.buf.length) {
      let n = this.buf.length * 2;
      while (n < this.pos + extra) n *= 2;
      const nb = Buffer.allocUnsafe(n);
      this.buf.copy(nb, 0, 0, this.pos);
      this.buf = nb;
    }
  }
  writeByte(v) { this.ensure(1); this.buf[this.pos++] = v & 0xff; }
  writeBool(v) { this.writeByte(v ? 1 : 0); }
  writeInt16(v) { this.ensure(2); this.buf.writeInt16LE(v, this.pos); this.pos += 2; }
  writeInt32(v) { this.ensure(4); this.buf.writeInt32LE(v, this.pos); this.pos += 4; }
  writeFloat(v) { this.ensure(4); this.buf.writeFloatLE(v, this.pos); this.pos += 4; }
  writeDouble(v) { this.ensure(8); this.buf.writeDoubleLE(v, this.pos); this.pos += 8; }
  write7BitInt(v) {
    let val = v >>> 0;
    while (val >= 0x80) { this.writeByte((val & 0x7f) | 0x80); val >>>= 7; }
    this.writeByte(val);
  }
  writeString(s) {
    const b = Buffer.from(s, 'utf8');
    this.write7BitInt(b.length);
    this.ensure(b.length);
    b.copy(this.buf, this.pos);
    this.pos += b.length;
  }
  writeBuffer(b) {
    this.ensure(b.length);
    b.copy(this.buf, this.pos);
    this.pos += b.length;
  }
  toBuffer() { return this.buf.subarray(0, this.pos); }
}

function read7Bit(buf, pos) {
  let val = 0, shift = 0, b;
  do { b = buf[pos++]; val |= (b & 0x7f) << shift; shift += 7; } while (b & 0x80);
  return [val, pos];
}

function sanitizeItem(id, stack, prefix, replaceInvalid, removedMap) {
  if (id === 0 || stack <= 0) return { id: 0, stack: 0, prefix: 0 };
  if (id < MIN_LEGACY_NET_ID || id > MAX_ITEM_ID) {
    removedMap.set(id, (removedMap.get(id) || 0) + 1);
    if (replaceInvalid > 0) return { id: replaceInvalid, stack: Math.min(stack, 999), prefix: 0 };
    return { id: 0, stack: 0, prefix: 0 };
  }
  return { id, stack, prefix: (prefix < 0 || prefix > MAX_PREFIX_ID) ? 0 : prefix };
}

function choosePCDimensions(srcW, srcH) {
  if (srcW === 4200 && srcH === 1200) return [4200, 1200, 0, 0];
  let pcW, pcH;
  if (srcW <= 4200 && srcH <= 1200) { pcW = 4200; pcH = 1200; }
  else if (srcW <= 6400 && srcH <= 1800) { pcW = 6400; pcH = 1800; }
  else { pcW = Math.max(8400, srcW); pcH = Math.max(2400, srcH); }
  const offX = Math.floor((pcW - srcW) / 2);
  const offY = (pcH - srcH) >= 100 ? 50 : Math.floor((pcH - srcH) / 2);
  return [pcW, pcH, offX, offY];
}

function tilesEqual(a, b) {
  if (a === b) return true;
  if (a.active !== b.active) return false;
  if (a.active) {
    if (a.type !== b.type) return false;
    if (TILE_FRAME_IMPORTANT.has(a.type) && (a.fx !== b.fx || a.fy !== b.fy)) return false;
    if (a.halfBrick !== b.halfBrick || a.slope !== b.slope || a.inActive !== b.inActive) return false;
  }
  if (a.wall !== b.wall) return false;
  if (a.liquid !== b.liquid) return false;
  if (a.liquid > 0 && a.liqType !== b.liqType) return false;
  if (a.wire !== b.wire || a.wire2 !== b.wire2 || a.wire3 !== b.wire3 || a.actuator !== b.actuator) return false;
  return true;
}

function convertWorld(inputPath, outputPath, opts = {}) {
  const { replaceInvalid = 0, stoneBorder = true, forceAllBosses = false } = opts;
  const src = fs.readFileSync(inputPath);
  if (src.length < 600) throw new Error(`${inputPath} is too small to be a decrypted 3DS .w world.`);

  const srcVer = src.readInt32LE(0);
  if (srcVer < 40 || srcVer > 100) {
    throw new Error(`Unexpected 3DS world version ${srcVer}. Dump decrypted ExtData with Checkpoint/JKSV first.`);
  }

  const nameLen = src.readInt32LE(8);
  let p = 12;
  const worldName = src.subarray(p, p + nameLen * 2).toString('utf16le');
  p += nameLen * 2;
  p += 1; // world flag
  const statCount = src.readInt32LE(p);
  p += 4 + statCount * 4;
  const base = p;

  const worldID = src.readInt32LE(base);
  const srcH = src.readInt16LE(base + 0x0e);
  const srcW = src.readInt16LE(base + 0x10);
  const spawnX = src.readInt16LE(base + 0x12);
  const spawnY = src.readInt16LE(base + 0x14);
  const worldSurface = src.readInt16LE(base + 0x16);
  const rockLayer = src.readInt16LE(base + 0x18);
  const tempTime = src.readFloatLE(base + 0x1c);
  const tempDayTime = src[base + 0x20] !== 0;
  const tempMoonPhase = src[base + 0x21];
  const tempBloodMoon = src[base + 0x22] !== 0;
  const dungeonX = src.readInt16LE(base + 0x27);
  const dungeonY = src.readInt16LE(base + 0x29);

  let crimsonFlag = src[base + 0x2b] !== 0;
  const tempEclipse = src[base + 0x2c] !== 0;
  let downedBoss1 = src[base + 0x39] !== 0;
  let downedBoss2 = src[base + 0x3a] !== 0;
  let downedBoss3 = src[base + 0x3b] !== 0;
  let downedQueenBee = src[base + 0x3c] !== 0;
  let downedMech1 = src[base + 0x3d] !== 0;
  let downedMech2 = src[base + 0x3e] !== 0;
  let downedMech3 = src[base + 0x3f] !== 0;
  let downedPlant = src[base + 0x40] !== 0;
  let downedGolem = src[base + 0x41] !== 0;
  let downedMechAny = downedMech1 || downedMech2 || downedMech3;
  const savedGoblin = src[base + 0x44] !== 0;
  const savedWizard = src[base + 0x45] !== 0;
  const savedMech = src[base + 0x46] !== 0;
  let downedGoblins = src[base + 0x47] !== 0;
  let downedClown = src[base + 0x48] !== 0;
  let downedFrost = src[base + 0x49] !== 0;
  let downedPirates = src[base + 0x4a] !== 0;
  let hardMode = src[base + 0x4b] !== 0;
  const shadowOrbSmashed = src[base + 0x4c] !== 0;
  const spawnMeteor = src[base + 0x4d] !== 0;
  const shadowOrbCount = src[base + 0x4e];
  const altarCount = src.readInt32LE(base + 0x4f);
  const oreTier1 = src.readInt16LE(base + 0x53);
  const oreTier2 = src.readInt16LE(base + 0x55);
  const oreTier3 = src.readInt16LE(base + 0x57);
  const treeX0 = src.readInt16LE(base + 0x6d);
  const treeStyle = [src[base + 0x73], src[base + 0x74], src[base + 0x75], src[base + 0x76]];
  const caveBackX0 = src.readInt16LE(base + 0x77);
  const caveBackStyle = [src[base + 0x7d], src[base + 0x7e], src[base + 0x7f], src[base + 0x80]];
  const savedAngler = src[base + 0x82] !== 0;

  if (forceAllBosses) {
    downedBoss1 = downedBoss2 = downedBoss3 = downedQueenBee = true;
    downedMech1 = downedMech2 = downedMech3 = downedMechAny = true;
    downedPlant = downedGolem = hardMode = true;
    downedGoblins = downedClown = downedFrost = downedPirates = true;
  }

  const markerBuf = Buffer.alloc(4);
  markerBuf.writeInt32LE(SECTION_MARKER_3DS, 0);
  const markerPos = src.indexOf(markerBuf, base);
  if (markerPos === -1 || markerPos > base + 0x200) throw new Error('Missing tile section marker (5678).');
  p = markerPos + 4 + 8;

  const totalSrc = srcW * srcH;
  const srcTiles = new Array(totalSrc);
  let idx = 0, crimsonBlocks = 0, corruptBlocks = 0, invalidTiles = 0;
  while (idx < totalSrc) {
    const flags = src[p++];
    let active = (flags & 1) !== 0;
    let type = 0, fx = 0, fy = 0;
    if (active) {
      type = src.readUInt16LE(p); p += 2;
      if (TILE_FRAME_IMPORTANT.has(type)) {
        fx = src.readInt16LE(p); p += 2;
        fy = src.readInt16LE(p); p += 2;
      }
      if (type === 199 || type === 203 || type === 234) crimsonBlocks++;
      else if (type === 23 || type === 25) corruptBlocks++;
      if (type >= MAX_TILE_SETS) { active = false; type = 0; fx = 0; fy = 0; invalidTiles++; }
    }
    let wall = src[p++];
    if (wall > MAX_WALL_ID) wall = 0;
    const liquid = src[p++];
    const liqType = liquid > 0 ? src[p++] : 0;
    const f1 = src[p++];
    p++; // f2 minimap light
    let rle;
    [rle, p] = read7Bit(src, p);
    const t = {
      active, type, fx, fy, wall, liquid, liqType,
      inActive: (flags & 0x02) !== 0,
      halfBrick: (flags & 0x04) !== 0,
      slope: (flags >> 3) & 0x07,
      actuator: (flags & 0x80) !== 0,
      wire: (f1 & 0x10) !== 0,
      wire2: (f1 & 0x20) !== 0,
      wire3: (f1 & 0x40) !== 0,
    };
    for (let k = 0; k <= rle; k++) srcTiles[idx++] = t;
  }
  if (idx !== totalSrc) throw new Error(`Tile count mismatch: ${idx} vs ${totalSrc}`);
  if (crimsonBlocks > 50 || corruptBlocks > 50) crimsonFlag = crimsonBlocks >= corruptBlocks;

  if (src.readInt32LE(p) !== SECTION_MARKER_3DS) throw new Error(`Missing Chests marker at 0x${p.toString(16)}`);
  p += 4;

  const chests = [];
  const removedItems = new Map();
  for (let s = 0; s < 500; s++) {
    if (p + 4 <= src.length && src.readInt32LE(p) === SECTION_MARKER_3DS) break;
    const active = src[p++];
    if (active === 0) continue;
    const cx = src.readInt16LE(p); p += 2;
    const cy = src.readInt16LE(p); p += 2;
    const maskLen = src[p++];
    const mask = src.subarray(p, p + maskLen); p += maskLen;
    const items = new Array(40).fill(null);
    for (let i = 0; i < maskLen * 8; i++) {
      if (mask[i >> 3] & (1 << (i & 7))) {
        const stack = src.readInt16LE(p); p += 2;
        const id = src.readInt16LE(p); p += 2;
        const prefix = src[p++];
        if (i < 40) items[i] = sanitizeItem(id, stack, prefix, replaceInvalid, removedItems);
      }
    }
    chests.push({ x: cx, y: cy, name: '', items });
  }

  if (src.readInt32LE(p) !== SECTION_MARKER_3DS) throw new Error(`Missing Signs marker at 0x${p.toString(16)}`);
  p += 4;

  const signs = [];
  for (let s = 0; s < 1000; s++) {
    if (p + 4 <= src.length && src.readInt32LE(p) === SECTION_MARKER_3DS) break;
    const active = src[p++];
    if (active === 0) continue;
    const sx = src.readInt16LE(p); p += 2;
    const sy = src.readInt16LE(p); p += 2;
    const hasText = src[p++];
    let text = '';
    if (hasText) {
      const len = src.readInt32LE(p); p += 4;
      text = src.subarray(p, p + len * 2).toString('utf16le'); p += len * 2;
    }
    signs.push({ x: sx, y: sy, text });
  }

  if (src.readInt32LE(p) !== SECTION_MARKER_3DS) throw new Error(`Missing Mannequins marker at 0x${p.toString(16)}`);
  p += 4;

  let mannequinsApplied = 0;
  for (let s = 0; s < 100; s++) {
    if (p + 4 <= src.length && src.readInt32LE(p) === SECTION_MARKER_3DS) break;
    const active = src.readUInt16LE(p);
    const mx = src.readInt16LE(p + 2);
    const my = src.readInt16LE(p + 4);
    const head = src.readUInt16LE(p + 6);
    const body = src.readUInt16LE(p + 8);
    const legs = src.readUInt16LE(p + 10);
    p += 12;
    if (!active || mx < 0 || mx >= srcW || my < 2 || my >= srcH) continue;
    const topI = mx * srcH + (my - 2), midI = mx * srcH + (my - 1), botI = mx * srcH + my;
    const tTop = srcTiles[topI], tMid = srcTiles[midI], tBot = srcTiles[botI];
    if (tBot.active && (tBot.type === 128 || tBot.type === 269) &&
        tMid.type === tBot.type && tTop.type === tBot.type &&
        tTop.fy === 0 && tMid.fy === 18 && tBot.fy === 36) {
      const baseFX = tBot.fx % 100;
      const h = (head !== 255 && head <= 165) ? head : 0;
      const b = (body !== 255 && body <= 165) ? body : 0;
      const l = (legs !== 255 && legs <= 120) ? legs : 0;
      srcTiles[topI] = { ...tTop, fx: baseFX + h * 100 };
      srcTiles[midI] = { ...tMid, fx: baseFX + b * 100 };
      srcTiles[botI] = { ...tBot, fx: baseFX + l * 100 };
      mannequinsApplied++;
    }
  }

  if (src.readInt32LE(p) !== SECTION_MARKER_3DS) throw new Error(`Missing NPCs marker at 0x${p.toString(16)}`);
  p += 4;

  const npcs = [];
  while (p < src.length) {
    const active = src[p++];
    if (active === 0) break;
    const type = src.readInt16LE(p); p += 2;
    const posX = src.readFloatLE(p); p += 4;
    const posY = src.readFloatLE(p); p += 4;
    const homeless = src[p++] !== 0;
    const homeX = src.readInt16LE(p); p += 2;
    const homeY = src.readInt16LE(p); p += 2;
    npcs.push({ type, posX, posY, homeless, homeX, homeY });
  }

  const npcNames = [];
  if (p + 4 <= src.length && src.readInt32LE(p) === SECTION_MARKER_3DS) {
    p += 4;
    while (p + 4 <= src.length) {
      const len = src.readInt32LE(p); p += 4;
      npcNames.push(src.subarray(p, p + len * 2).toString('utf16le')); p += len * 2;
    }
  }

  const [pcW, pcH, offX, offY] = choosePCDimensions(srcW, srcH);

  // ---------------- Write PC .wld (Version 102) ----------------
  const w = new BinWriter(8 * 1024 * 1024);
  w.writeInt32(PC_FORMAT_VERSION);
  const sectionCount = 10;
  w.writeInt16(sectionCount);
  const posOffset = w.pos;
  for (let i = 0; i < sectionCount; i++) w.writeInt32(0);

  w.writeInt16(MAX_TILE_SETS);
  let impByte = 0, impBit = 1;
  for (let i = 0; i < MAX_TILE_SETS; i++) {
    if (TILE_FRAME_IMPORTANT.has(i)) impByte |= impBit;
    if (impBit === 128) { w.writeByte(impByte); impByte = 0; impBit = 1; }
    else impBit <<= 1;
  }
  if (impBit !== 1) w.writeByte(impByte);

  const positions = new Array(sectionCount).fill(0);

  // Section 1: Header
  positions[0] = w.pos;
  w.writeString(worldName);
  w.writeInt32(worldID);
  w.writeInt32(0); w.writeInt32(pcW * 16); w.writeInt32(0); w.writeInt32(pcH * 16);
  w.writeInt32(pcH); w.writeInt32(pcW);
  w.writeByte(0);
  w.writeInt32(Math.min(pcW, Math.max(0, treeX0 + offX)));
  w.writeInt32(Math.min(pcW, srcW + offX));
  w.writeInt32(pcW);
  for (const st of treeStyle) w.writeInt32(st);
  w.writeInt32(Math.min(pcW, Math.max(0, caveBackX0 + offX)));
  w.writeInt32(Math.min(pcW, srcW + offX));
  w.writeInt32(pcW);
  for (const st of caveBackStyle) w.writeInt32(st);
  w.writeInt32(0); w.writeInt32(0); w.writeInt32(0);
  w.writeInt32(spawnX + offX); w.writeInt32(spawnY + offY);
  w.writeDouble(worldSurface + offY); w.writeDouble(rockLayer + offY);
  w.writeDouble(tempTime); w.writeBool(tempDayTime); w.writeInt32(tempMoonPhase);
  w.writeBool(tempBloodMoon); w.writeBool(tempEclipse);
  w.writeInt32(dungeonX + offX); w.writeInt32(dungeonY + offY);
  w.writeBool(crimsonFlag);
  w.writeBool(downedBoss1); w.writeBool(downedBoss2); w.writeBool(downedBoss3); w.writeBool(downedQueenBee);
  w.writeBool(downedMech1); w.writeBool(downedMech2); w.writeBool(downedMech3); w.writeBool(downedMechAny);
  w.writeBool(downedPlant); w.writeBool(downedGolem);
  w.writeBool(savedGoblin); w.writeBool(savedWizard); w.writeBool(savedMech);
  w.writeBool(downedGoblins); w.writeBool(downedClown); w.writeBool(downedFrost); w.writeBool(downedPirates);
  w.writeBool(shadowOrbSmashed); w.writeBool(spawnMeteor); w.writeByte(shadowOrbCount);
  w.writeInt32(altarCount); w.writeBool(hardMode);
  w.writeInt32(0); w.writeInt32(0); w.writeInt32(0); w.writeDouble(0.0);
  w.writeBool(false); w.writeInt32(0); w.writeFloat(0.0);
  w.writeInt32((oreTier1 === 107 || oreTier1 === 221) ? oreTier1 : 107);
  w.writeInt32((oreTier2 === 108 || oreTier2 === 222) ? oreTier2 : 108);
  w.writeInt32((oreTier3 === 111 || oreTier3 === 223) ? oreTier3 : 111);
  for (let i = 0; i < 8; i++) w.writeByte(0);
  w.writeInt32(0); w.writeInt16(10); w.writeFloat(0.0);
  w.writeInt32(0); w.writeBool(savedAngler); w.writeInt32(0);

  // Section 2: Tiles
  positions[1] = w.pos;
  const EMPTY = { active: false, type: 0, fx: 0, fy: 0, wall: 0, liquid: 0, liqType: 0, inActive: false, halfBrick: false, slope: 0, actuator: false, wire: false, wire2: false, wire3: false };
  const STONE = { ...EMPTY, active: true, type: 1 };
  const emptyCol = Buffer.from([0x80, (pcH - 1) & 0xff, ((pcH - 1) >> 8) & 0xff]);
  const tileBuf = new Uint8Array(16);

  // Compute U-shaped 2-tile-thick Stone border heights for floating-island worlds
  const addUBorder = stoneBorder && offX >= 2 && (offY + srcH + 2 <= pcH);
  let leftWallTop = srcH, rightWallTop = srcH;
  if (addUBorder) {
    for (let sy = 0; sy < srcH; sy++) {
      const t = srcTiles[sy];
      if (t.active || t.liquid > 0) { leftWallTop = Math.max(0, sy - 2); break; }
    }
    const rBase = (srcW - 1) * srcH;
    for (let sy = 0; sy < srcH; sy++) {
      const t = srcTiles[rBase + sy];
      if (t.active || t.liquid > 0) { rightWallTop = Math.max(0, sy - 2); break; }
    }
  }

  function writeCol(col) {
    let y = 0;
    while (y < pcH) {
      const t = col[y];
      let rle = 0;
      while (y + rle + 1 < pcH && rle < 32767 && tilesEqual(t, col[y + rle + 1])) rle++;
      let b1 = 0, b2 = 0, b3 = 0, len = 0;
      if (t.active) {
        b1 |= 0x02;
        if (t.type > 255) { b1 |= 0x20; tileBuf[len++] = t.type & 0xff; tileBuf[len++] = (t.type >> 8) & 0xff; }
        else tileBuf[len++] = t.type & 0xff;
        if (TILE_FRAME_IMPORTANT.has(t.type)) {
          tileBuf[len++] = t.fx & 0xff; tileBuf[len++] = (t.fx >> 8) & 0xff;
          tileBuf[len++] = t.fy & 0xff; tileBuf[len++] = (t.fy >> 8) & 0xff;
        }
      }
      if (t.wall > 0) { b1 |= 0x04; tileBuf[len++] = t.wall & 0xff; }
      if (t.liquid > 0) {
        b1 |= (t.liqType === 1 ? 0x10 : (t.liqType === 2 ? 0x18 : 0x08));
        tileBuf[len++] = t.liquid & 0xff;
      }
      if (t.wire) b2 |= 0x02;
      if (t.wire2) b2 |= 0x04;
      if (t.wire3) b2 |= 0x08;
      if (t.active) {
        if (t.halfBrick) b2 |= 0x10;
        else if (t.slope > 0 && t.slope <= 4) b2 |= ((t.slope + 1) << 4);
      }
      if (t.actuator) b3 |= 0x02;
      if (t.active && t.inActive) b3 |= 0x04;
      if (b3) { b2 |= 0x01; b1 |= 0x01; } else if (b2) b1 |= 0x01;
      if (rle > 0) {
        if (rle > 255) { b1 |= 0x80; tileBuf[len++] = rle & 0xff; tileBuf[len++] = (rle >> 8) & 0xff; }
        else { b1 |= 0x40; tileBuf[len++] = rle & 0xff; }
      }
      w.writeByte(b1);
      if (b1 & 0x01) w.writeByte(b2);
      if (b2 & 0x01) w.writeByte(b3);
      for (let k = 0; k < len; k++) w.writeByte(tileBuf[k]);
      y += rle + 1;
    }
  }

  const colArr = new Array(pcH);
  for (let x = 0; x < pcW; x++) {
    const sx = x - offX;
    if (sx < 0 || sx >= srcW) {
      if (addUBorder && (sx === -2 || sx === -1 || sx === srcW || sx === srcW + 1)) {
        colArr.fill(EMPTY);
        const wallTop = sx < 0 ? leftWallTop : rightWallTop;
        for (let py = wallTop + offY; py < offY + srcH + 2; py++) colArr[py] = STONE;
        writeCol(colArr);
      } else {
        w.writeBuffer(emptyCol);
      }
    } else {
      colArr.fill(EMPTY);
      const baseOff = sx * srcH;
      for (let sy = 0; sy < srcH; sy++) colArr[sy + offY] = srcTiles[baseOff + sy];
      if (addUBorder) {
        colArr[offY + srcH] = STONE;
        colArr[offY + srcH + 1] = STONE;
      }
      writeCol(colArr);
    }
  }

  // Section 3: Chests
  positions[2] = w.pos;
  w.writeInt16(chests.length); w.writeInt16(40);
  for (const c of chests) {
    w.writeInt32(c.x + offX); w.writeInt32(c.y + offY); w.writeString(c.name);
    for (let i = 0; i < 40; i++) {
      const it = c.items[i];
      if (it && it.id !== 0 && it.stack > 0) {
        w.writeInt16(it.stack); w.writeInt32(it.id); w.writeByte(it.prefix);
      } else w.writeInt16(0);
    }
  }

  // Section 4: Signs
  positions[3] = w.pos;
  w.writeInt16(signs.length);
  for (const s of signs) {
    w.writeString(s.text); w.writeInt32(s.x + offX); w.writeInt32(s.y + offY);
  }

  // Section 5: NPCs
  positions[4] = w.pos;
  let writtenNpcs = 0;
  for (const n of npcs) {
    const info = NPC_INFO[n.type];
    if (!info) continue;
    const [sprite, nameIdx] = info;
    const givenName = (nameIdx >= 0 && nameIdx < npcNames.length) ? npcNames[nameIdx] : sprite;
    w.writeBool(true); w.writeString(sprite); w.writeString(givenName);
    w.writeFloat(n.posX + offX * 16); w.writeFloat(n.posY + offY * 16);
    w.writeBool(n.homeless); w.writeInt32(n.homeX + offX); w.writeInt32(n.homeY + offY);
    writtenNpcs++;
  }
  w.writeBool(false);

  // Section 6: Footer
  positions[5] = w.pos;
  w.writeBool(true); w.writeString(worldName); w.writeInt32(worldID);

  const outBuf = w.toBuffer();
  for (let i = 0; i < sectionCount; i++) outBuf.writeInt32LE(positions[i], posOffset + i * 4);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, outBuf);

  return {
    worldName, worldID, srcSize: [srcW, srcH], pcSize: [pcW, pcH], offset: [offX, offY],
    chests: chests.length, signs: signs.length, mannequins: mannequinsApplied, npcs: writtenNpcs,
    removedItems: [...removedItems.values()].reduce((a, b) => a + b, 0),
    invalidTiles, bytes: outBuf.length
  };
}

function convertPlayer(inputPath, outputPath, worldShifts = new Map(), opts = {}) {
  const { replaceInvalid = 0 } = opts;
  const src = fs.readFileSync(inputPath);
  if (src.length < 900) throw new Error(`${inputPath} is too small to be a decrypted 3DS .p player.`);

  const nameLen = src.readInt32LE(2);
  let p = 6;
  const playerName = src.subarray(p, p + nameLen * 2).toString('utf16le'); p += nameLen * 2;
  const hair = src[p++];
  const male = src[p++] !== 0;
  const statLife = src.readInt16LE(p); p += 2;
  const statLifeMax = src.readInt16LE(p); p += 2;
  const statMana = src.readInt16LE(p); p += 2;
  const statManaMax = src.readInt16LE(p); p += 2;

  const colors = [];
  for (let i = 0; i < 7; i++) { colors.push([src[p], src[p + 1], src[p + 2]]); p += 3; }

  const removedMap = new Map();
  const armor16 = [];
  for (let i = 0; i < 8; i++) {
    const id = src.readInt16LE(p); const prefix = src[p + 2]; p += 3;
    armor16.push(sanitizeItem(id, id ? 1 : 0, prefix, replaceInvalid, removedMap));
  }
  for (let i = 0; i < 5; i++) {
    const id = src.readInt16LE(p); const prefix = src[p + 2]; p += 3;
    armor16.push(sanitizeItem(id, id ? 1 : 0, prefix, replaceInvalid, removedMap));
  }
  while (armor16.length < 16) armor16.push({ id: 0, stack: 0, prefix: 0 });

  const inventory = [];
  for (let i = 0; i < 58; i++) {
    const id = src.readInt16LE(p), stack = src.readInt16LE(p + 2), prefix = src[p + 4]; p += 5;
    inventory.push(sanitizeItem(id, stack, prefix, replaceInvalid, removedMap));
  }

  const guidLen = src.readInt32LE(p); p += 4 + guidLen;

  const bank = [], bank2 = [];
  for (let i = 0; i < 40; i++) {
    const id = src.readInt16LE(p), stack = src.readInt16LE(p + 2), prefix = src[p + 4]; p += 5;
    bank.push(sanitizeItem(id, stack, prefix, replaceInvalid, removedMap));
  }
  for (let i = 0; i < 40; i++) {
    const id = src.readInt16LE(p), stack = src.readInt16LE(p + 2), prefix = src[p + 4]; p += 5;
    bank2.push(sanitizeItem(id, stack, prefix, replaceInvalid, removedMap));
  }

  const matchedSpawns = [];
  for (const [wid, [offX, offY, wname]] of worldShifts.entries()) {
    const widBuf = Buffer.alloc(4); widBuf.writeInt32LE(wid, 0);
    const pos = src.indexOf(widBuf, p);
    if (pos >= 4) {
      const sx = src.readInt16LE(pos - 4), sy = src.readInt16LE(pos - 2);
      if (sx > 0 && sx < 8400 && sy > 0 && sy < 2400) {
        matchedSpawns.push([sx + offX, sy + offY, wid, wname]);
      }
    }
  }

  const w = new BinWriter(4096);
  w.writeInt32(PC_FORMAT_VERSION);
  w.writeString(playerName);
  w.writeByte(0); // difficulty
  w.writeInt32(hair);
  w.writeByte(0); // hairDye
  w.writeByte(0); // hideVisual
  w.writeBool(male);
  w.writeInt32(statLife); w.writeInt32(statLifeMax);
  w.writeInt32(statMana); w.writeInt32(statManaMax);
  for (const [r, g, b] of colors) { w.writeByte(r); w.writeByte(g); w.writeByte(b); }
  for (const it of armor16) { w.writeInt32(it.id); w.writeByte(it.prefix); }
  for (let i = 0; i < 8; i++) { w.writeInt32(0); w.writeByte(0); }
  for (const it of inventory) { w.writeInt32(it.id); w.writeInt32(it.stack); w.writeByte(it.prefix); }
  for (const it of bank) { w.writeInt32(it.id); w.writeInt32(it.stack); w.writeByte(it.prefix); }
  for (const it of bank2) { w.writeInt32(it.id); w.writeInt32(it.stack); w.writeByte(it.prefix); }
  for (let i = 0; i < 22; i++) { w.writeInt32(0); w.writeInt32(0); }
  for (const [sx, sy, wid, wname] of matchedSpawns) {
    w.writeInt32(sx); w.writeInt32(sy); w.writeInt32(wid); w.writeString(wname);
  }
  w.writeInt32(-1);
  w.writeBool(false);
  w.writeInt32(0);

  const key = Buffer.from('h3y_gUyZ', 'utf16le');
  const cipher = crypto.createCipheriv('aes-128-cbc', key, key);
  const enc = Buffer.concat([cipher.update(w.toBuffer()), cipher.final()]);

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, enc);

  return {
    playerName, life: `${statLife}/${statLifeMax}`, mana: `${statMana}/${statManaMax}`,
    equipped: armor16.filter(x => x.id !== 0).length,
    inventory: inventory.filter(x => x.id !== 0).length,
    piggyBank: bank.filter(x => x.id !== 0).length,
    safe: bank2.filter(x => x.id !== 0).length,
    spawns: matchedSpawns.length,
    removedItems: [...removedMap.values()].reduce((a, b) => a + b, 0),
    bytes: enc.length
  };
}

function walkFiles(dir, ext, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkFiles(full, ext, out);
    else if (ent.name.toLowerCase().endsWith(ext)) out.push(full);
  }
  return out;
}

function main() {
  const args = process.argv.slice(2);
  let world = null, player = null, batch = null, outDir = './pc_converted';
  let replaceInvalid = 0, stoneBorder = true, forceAllBosses = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if ((a === '--world' || a === '-w') && args[i + 1]) world = args[++i];
    else if ((a === '--player' || a === '-p') && args[i + 1]) player = args[++i];
    else if ((a === '--batch' || a === '-b') && args[i + 1]) batch = args[++i];
    else if ((a === '--out' || a === '-o') && args[i + 1]) outDir = args[++i];
    else if (a === '--replace-invalid' && args[i + 1]) replaceInvalid = parseInt(args[++i], 10) || 0;
    else if (a === '--no-border') stoneBorder = false;
    else if (a === '--all-bosses') forceAllBosses = true;
    else if (a === '--help' || a === '-h') {
      console.log('Usage: node terraria_3ds_to_pc.js [--batch DIR] [--world FILE.w] [--player FILE.p] [--out DIR] [--no-border] [--replace-invalid ITEM_ID] [--all-bosses]');
      process.exit(0);
    }
  }

  if (!world && !player && !batch) {
    console.log('Usage: node terraria_3ds_to_pc.js [--batch DIR] [--world FILE.w] [--player FILE.p] [--out DIR] [--no-border] [--replace-invalid ITEM_ID] [--all-bosses]');
    process.exit(1);
  }

  const worldFiles = [];
  const playerFiles = [];
  if (batch) {
    worldFiles.push(...walkFiles(batch, '.w').sort());
    playerFiles.push(...walkFiles(batch, '.p').sort());
  }
  if (world) worldFiles.push(world);
  if (player) playerFiles.push(player);

  const worldShifts = new Map();
  for (const wf of worldFiles) {
    const outW = path.join(outDir, 'Worlds', path.basename(wf, path.extname(wf)) + '.wld');
    console.log(`[World] Converting ${wf} -> ${outW} ...`);
    const info = convertWorld(wf, outW, { replaceInvalid, stoneBorder, forceAllBosses });
    worldShifts.set(info.worldID, [info.offset[0], info.offset[1], info.worldName]);
    console.log(`  OK! '${info.worldName}' ${info.srcSize[0]}x${info.srcSize[1]} -> ${info.pcSize[0]}x${info.pcSize[1]} (offset +${info.offset[0]},+${info.offset[1]}) | ${info.chests} chests, ${info.signs} signs, ${info.mannequins} mannequins, ${info.npcs} NPCs | ${info.removedItems} 3DS-exclusive stacks handled | ${info.bytes.toLocaleString()} bytes`);
  }

  for (const pf of playerFiles) {
    const outP = path.join(outDir, 'Players', path.basename(pf, path.extname(pf)) + '.plr');
    console.log(`[Player] Converting ${pf} -> ${outP} ...`);
    const info = convertPlayer(pf, outP, worldShifts, { replaceInvalid });
    console.log(`  OK! '${info.playerName}' HP ${info.life} MP ${info.mana} | equip:${info.equipped} inv:${info.inventory} piggy:${info.piggyBank} safe:${info.safe} | ${info.spawns} bed spawn(s) linked | ${info.removedItems} 3DS-exclusive stacks handled | ${info.bytes.toLocaleString()} bytes`);
  }

  console.log('\nDone! Copy Worlds/*.wld and Players/*.plr into Documents/My Games/Terraria/ (keep backups!).');
}

main();
