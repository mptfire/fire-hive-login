// Buffer polyfill for the hive-tx bundle, which expects the Node `Buffer` global.
// Bundled by esbuild into a classic script; loaded via importScripts BEFORE hive-tx.
import { Buffer } from 'buffer'
globalThis.Buffer = Buffer
