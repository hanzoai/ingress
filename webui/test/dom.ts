import { Window } from 'happy-dom'

const domWindow = new Window({ url: 'http://localhost/' })

// Match the production API mount point before any module imports `BASE_PATH`.
;(domWindow as unknown as { APIUrl: string }).APIUrl = '/v1/ingress'

// Preserve Bun's native networking/crypto/timers so MSW intercepts `fetch` reliably.
const preserveGlobals = new Set([
  'fetch',
  'Request',
  'Response',
  'Headers',
  'FormData',
  'URL',
  'URLSearchParams',
  'AbortController',
  'AbortSignal',
  'crypto',
  'Crypto',
  'SubtleCrypto',
  'TextEncoder',
  'TextDecoder',
  'ReadableStream',
  'WritableStream',
  'TransformStream',
  'setTimeout',
  'clearTimeout',
  'setInterval',
  'clearInterval',
  'queueMicrotask',
  'structuredClone',
  'console',
  'process',
  'Buffer',
  'Bun',
  'Promise',
  'Object',
  'Array',
  'Function',
  'String',
  'Number',
  'Boolean',
  'Symbol',
  'Map',
  'Set',
  'WeakMap',
  'WeakSet',
  'Date',
  'RegExp',
  'Error',
  'TypeError',
  'RangeError',
  'SyntaxError',
  'ReferenceError',
  'ArrayBuffer',
  'Uint8Array',
  'Int8Array',
  'Uint16Array',
  'Int16Array',
  'Uint32Array',
  'Int32Array',
  'Float32Array',
  'Float64Array',
  'DataView',
  'JSON',
  'Math',
  'Reflect',
  'Proxy',
  'Intl',
  'globalThis',
])

const g = globalThis as Record<string, unknown>
g.window = domWindow
g.self = domWindow
g.document = domWindow.document
g.navigator = domWindow.navigator
g.location = domWindow.location
g.history = domWindow.history
g.localStorage = domWindow.localStorage
g.sessionStorage = domWindow.sessionStorage

for (const key of Object.getOwnPropertyNames(domWindow)) {
  if (key.startsWith('_') || preserveGlobals.has(key)) continue
  if (!(key in g) || key === 'HTMLElement' || key === 'Element' || key === 'Node' || key === 'Event') {
    try {
      const desc = Object.getOwnPropertyDescriptor(domWindow, key)
      if (desc && 'value' in desc) {
        g[key] = desc.value
      }
    } catch {
      // Ignore read-only globals
    }
  }
}

// Keep window.fetch aligned with globalThis.fetch for MSW.
Object.defineProperty(domWindow, 'fetch', {
  configurable: true,
  get: () => globalThis.fetch,
})

// Minimal 2D canvas context stub for Chart.js components under happy-dom.
const createCanvasContextStub = (canvas: unknown) => ({
  canvas,
  save: () => {},
  restore: () => {},
  scale: () => {},
  rotate: () => {},
  translate: () => {},
  transform: () => {},
  setTransform: () => {},
  resetTransform: () => {},
  createLinearGradient: () => ({ addColorStop: () => {} }),
  createRadialGradient: () => ({ addColorStop: () => {} }),
  createPattern: () => null,
  clearRect: () => {},
  fillRect: () => {},
  strokeRect: () => {},
  beginPath: () => {},
  closePath: () => {},
  moveTo: () => {},
  lineTo: () => {},
  bezierCurveTo: () => {},
  quadraticCurveTo: () => {},
  arc: () => {},
  arcTo: () => {},
  ellipse: () => {},
  rect: () => {},
  fill: () => {},
  stroke: () => {},
  clip: () => {},
  isPointInPath: () => false,
  fillText: () => {},
  strokeText: () => {},
  measureText: () => ({ width: 0 }),
  drawImage: () => {},
  getImageData: () => ({ data: new Uint8ClampedArray(4) }),
  putImageData: () => {},
  setLineDash: () => {},
  getLineDash: () => [],
})

if (domWindow.HTMLCanvasElement) {
  Object.defineProperty(domWindow.HTMLCanvasElement.prototype, 'getContext', {
    configurable: true,
    writable: true,
    value: function (this: unknown) {
      return createCanvasContextStub(this)
    },
  })
}
