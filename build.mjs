// Builds Fire Hive Login into dist/<target>.
//
// Layout decision: our own source (ES modules) is bundled by esbuild into ONE classic
// script per context. The service worker is a CLASSIC worker (not type:module) so it can
// use importScripts() to load the prebuilt hive-tx browser bundle (global `hiveTx`) —
// the same artifact Hive Keychain ships. hive-tx's Node source is never imported.
import { build } from 'esbuild'
import { cp, mkdir, rm, writeFile, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(fileURLToPath(import.meta.url))
const pkg = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'))

// Compiled build identity. Injected into BOTH the worker and the UI pages so the
// import page can refuse to talk to a stale worker (senior review: a v0.1.4 page
// paired with a still-running v0.1.3 worker reproduced the CryptoKey save error).
const PROTOCOL = 2
const gitRev = (await import('node:child_process')).execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], { cwd: root }).toString().trim()
const BUILD_ID = `${pkg.version}+${gitRev}`
const DEFINE = { __FHL_BUILD_ID__: JSON.stringify(BUILD_ID), __FHL_PROTOCOL__: JSON.stringify(String(PROTOCOL)) }

const COMMON = {
  manifest_version: 3,
  name: 'Fire Hive Login',
  short_name: 'FireHive',
  version: pkg.version,
  author: '@mypathtofire',
  description: pkg.description,
  permissions: ['storage'],
  host_permissions: ['https://api.hive.blog/*', 'https://api.deathwing.me/*', 'https://api.hive-api.arcange.eu/*'],
  action: {
    default_popup: 'public/popup.html',
    default_title: 'Fire Hive Login',
    default_icon: {
      16: 'icons/icon16.png',
      24: 'icons/icon24.png',
      32: 'icons/icon32.png',
      48: 'icons/icon48.png',
      128: 'icons/icon128.png',
    },
  },
  // classic service worker — importScripts() is required for the hive-tx bundle
  background: { service_worker: 'background/sw.js' },
  content_scripts: [
    {
      matches: ['https://*/*'],
      js: ['content/hive_keychain.js'],
      run_at: 'document_start',
      world: 'MAIN',
    },
    {
      matches: ['https://*/*'],
      js: ['content/content-script.js'],
      run_at: 'document_start',
      world: 'ISOLATED',
    },
  ],
  icons: {
    16: 'icons/icon16.png',
    24: 'icons/icon24.png',
    32: 'icons/icon32.png',
    48: 'icons/icon48.png',
    64: 'icons/icon64.png',
    96: 'icons/icon96.png',
    128: 'icons/icon128.png',
  },
}

const TARGETS = {
  chromium: {
    ...COMMON,
    permissions: ['storage', 'windows'],
    minimum_chrome_version: '111',
  },
  // Firefox MV3: event page. `importScripts` is unavailable there, so the vendor bundles
  // are declared as ordered background scripts BEFORE our worker (same global scope).
  firefox: {
    ...COMMON,
    background: { scripts: ['vendor/buffer.js', 'vendor/hive-tx.min.js', 'background/sw.js'] },
    browser_specific_settings: {
      gecko: {
        id: 'fire-hive-login@mypathtofire.hive',
        strict_min_version: '140.0',
        data_collection_permissions: { required: ['none'] },
      },
      gecko_android: {
        strict_min_version: '142.0',
      },
    },
  },
}

const HIVE_TX_BUNDLE = path.join(root, 'node_modules/hive-tx/dist/hive-tx.min.js')
// hive-tx's bundle references the Node `Buffer` global without providing it.
// We bundle the `buffer` npm package into a classic script that defines globalThis.Buffer
// (the package's own index.js is CommonJS and can't be loaded via importScripts).
const BUFFER_POLYFILL_SRC = path.join(root, 'src/lib/buffer-polyfill.mjs')

async function buildTarget(target, manifest) {
  const out = path.join(root, 'dist', target)
  await rm(out, { recursive: true, force: true })
  for (const d of ['background', 'content', 'public', 'icons', 'vendor']) {
    await mkdir(path.join(out, d), { recursive: true })
  }

  await build({
    entryPoints: [path.join(root, 'src/background/sw.mjs')],
    bundle: true, format: 'iife', platform: 'browser', target: 'es2022',
    outfile: path.join(out, 'background/sw.js'), legalComments: 'none',
    define: DEFINE,
  })
  await build({
    entryPoints: [path.join(root, 'src/content/content-script.mjs')],
    bundle: true, format: 'iife', platform: 'browser', target: 'es2022',
    outfile: path.join(out, 'content/content-script.js'), legalComments: 'none',
  })
  // UI pages are plain scripts; give them the same compiled build identity via a tiny shim
  // loaded before each page script.
  await writeFile(path.join(out, 'public/build.js'),
    `window.__FHL_BUILD_ID__=${JSON.stringify(BUILD_ID)};window.__FHL_PROTOCOL__=${JSON.stringify(String(PROTOCOL))};\n`)
  await cp(path.join(root, 'src/content/hive_keychain.js'), path.join(out, 'content/hive_keychain.js'))
  await cp(HIVE_TX_BUNDLE, path.join(out, 'vendor/hive-tx.min.js'))
  await cp(path.join(root, 'node_modules/hive-tx/dist/hive-tx.min.js.LICENSE.txt'), path.join(out, 'vendor/hive-tx.min.js.LICENSE.txt'))
  await build({
    entryPoints: [BUFFER_POLYFILL_SRC],
    bundle: true, format: 'iife', platform: 'browser', target: 'es2022',
    outfile: path.join(out, 'vendor/buffer.js'), legalComments: 'none',
  })
  await cp(path.join(root, 'public'), path.join(out, 'public'), { recursive: true })
  await cp(path.join(root, 'icons'), path.join(out, 'icons'), { recursive: true })

  const clean = JSON.parse(JSON.stringify(manifest, (k, v) => (v === undefined ? undefined : v)))
  await writeFile(path.join(out, 'manifest.json'), JSON.stringify(clean, null, 2))
  console.log(`built dist/${target}`)
}

const which = process.argv.slice(2)
const targets = which.length ? which : Object.keys(TARGETS)
for (const t of targets) await buildTarget(t, TARGETS[t])
