// Deterministic release packaging for Fire Hive Login.
//
// Packs dist/chromium and dist/firefox into release/<name>-v<version>-{chromium,firefox}.zip
// and writes release/SHA256SUMS.txt so users can verify release zips against local
// builds (sha256sum -c SHA256SUMS.txt).
//
// Determinism: entries sorted by path, fixed DOS timestamp, fixed deflate level, no
// extra fields, no external zip tool. Same input tree + same Node zlib -> same bytes.
import { createHash } from 'node:crypto'
import { deflateRawSync } from 'node:zlib'
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptsDir = path.dirname(fileURLToPath(import.meta.url))
const root = path.dirname(scriptsDir)
const pkg = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'))
const version = pkg.version

// ---- CRC-32 (IEEE 802.3, standard zip polynomial) ----
const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
    t[n] = c >>> 0
  }
  return t
})()

function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

// Fixed DOS timestamp: 2026-01-01 00:00:00 (never derived from wall clock).
const DOS_TIME = 0 // hhhh hmmm mmss ssss -> 00:00:00
const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1 // yyyyyyyymmmmddddd -> 2026-01-01

async function walkFiles(dir, prefix = '') {
  const out = []
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name
    if (entry.isDirectory()) out.push(...(await walkFiles(path.join(dir, entry.name), rel)))
    else out.push({ rel, abs: path.join(dir, entry.name) })
  }
  return out
}

function zipOne(entries) {
  // entries: [{ name, data }] — caller sorts. Returns a single Buffer.
  const locals = []
  const centrals = []
  let offset = 0
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8')
    const crc = crc32(data)
    let method = 8
    let payload = deflateRawSync(data, { level: 9 })
    if (payload.length >= data.length) {
      method = 0
      payload = data
    }

    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0) // local file header signature
    local.writeUInt16LE(20, 4) // version needed to extract
    local.writeUInt16LE(0, 6) // general purpose flags
    local.writeUInt16LE(method, 8)
    local.writeUInt16LE(DOS_TIME, 10)
    local.writeUInt16LE(DOS_DATE, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(payload.length, 18) // compressed size
    local.writeUInt32LE(data.length, 22) // uncompressed size
    local.writeUInt16LE(nameBuf.length, 26)
    local.writeUInt16LE(0, 28) // extra field length
    locals.push(local, nameBuf, payload)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0) // central directory header signature
    central.writeUInt16LE(20, 4) // version made by
    central.writeUInt16LE(20, 6) // version needed
    central.writeUInt16LE(0, 8) // flags
    central.writeUInt16LE(method, 10)
    central.writeUInt16LE(DOS_TIME, 12)
    central.writeUInt16LE(DOS_DATE, 14)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(payload.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(nameBuf.length, 28)
    central.writeUInt16LE(0, 30) // extra
    central.writeUInt16LE(0, 32) // comment
    central.writeUInt16LE(0, 34) // disk number start
    central.writeUInt16LE(0, 36) // internal attrs
    central.writeUInt32LE(0, 38) // external attrs
    central.writeUInt32LE(offset, 42) // local header offset
    centrals.push(central, nameBuf)

    offset += local.length + nameBuf.length + payload.length
  }

  const centralBuf = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0) // EOCD signature
  eocd.writeUInt16LE(0, 4) // disk number
  eocd.writeUInt16LE(0, 6) // disk with central dir
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16) // central dir offset
  eocd.writeUInt16LE(0, 20) // comment length
  return Buffer.concat([...locals, centralBuf, eocd])
}

async function packDist(distDir, zipName) {
  const files = (await walkFiles(distDir)).sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  const entries = []
  for (const f of files) entries.push({ name: f.rel, data: await readFile(f.abs) })
  const zip = zipOne(entries)
  await writeFile(path.join(root, 'release', zipName), zip)
  return { name: zipName, bytes: zip.length, files: entries.length }
}

await mkdir(path.join(root, 'release'), { recursive: true })
const built = []
built.push(await packDist(path.join(root, 'dist', 'chromium'), `fire-hive-login-v${version}-chromium.zip`))
built.push(await packDist(path.join(root, 'dist', 'firefox'), `fire-hive-login-v${version}-firefox.zip`))

const sums = []
for (const b of built) {
  const bytes = await readFile(path.join(root, 'release', b.name))
  const h = createHash('sha256').update(bytes).digest('hex')
  sums.push(`${h}  ${b.name}`)
}
await writeFile(path.join(root, 'release', 'SHA256SUMS.txt'), sums.join('\n') + '\n')
for (const b of built) console.log(`packed release/${b.name} (${b.files} files, ${b.bytes} bytes)`)
console.log(`wrote release/SHA256SUMS.txt`)
