import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'

const ROOT_DIR = resolve(import.meta.dir, '..')
const PUBLIC_DIR = join(ROOT_DIR, 'public')
const STATIC_DIR = join(ROOT_DIR, 'static')
const ASSETS_DIR = join(STATIC_DIR, 'assets')

const rawBaseUrl = process.env.APP_BASE_URL || ''
const rawBaseApiUrl = process.env.APP_BASE_API_URL || ''
const assetPrefix = rawBaseUrl ? (rawBaseUrl.endsWith('/') ? rawBaseUrl : `${rawBaseUrl}/`) : './'

const startedAt = performance.now()

rmSync(STATIC_DIR, { recursive: true, force: true })
mkdirSync(ASSETS_DIR, { recursive: true })

if (existsSync(PUBLIC_DIR)) {
  cpSync(PUBLIC_DIR, STATIC_DIR, {
    recursive: true,
    filter: (src) => !src.endsWith('/mockServiceWorker.js'),
  })
}

// Build dedicated script verification worker bundle so `new Worker(...)` resolves cleanly.
const workerBuild = await Bun.build({
  entrypoints: [join(ROOT_DIR, 'src/utils/workers/scriptVerificationWorker.ts')],
  outdir: ASSETS_DIR,
  target: 'browser',
  format: 'esm',
  minify: true,
  sourcemap: 'none',
  naming: '[name]-[hash].[ext]',
  define: {
    'process.env.NODE_ENV': JSON.stringify('production'),
  },
})

if (!workerBuild.success) {
  for (const log of workerBuild.logs) {
    console.error(log)
  }
  process.exit(1)
}

const workerEntry = workerBuild.outputs.find((o) => o.kind === 'entry-point')
const workerRelPath = workerEntry ? relative(ASSETS_DIR, workerEntry.path).replaceAll('\\', '/') : ''

const appBuild = await Bun.build({
  entrypoints: [join(ROOT_DIR, 'src/index.tsx')],
  outdir: STATIC_DIR,
  target: 'browser',
  format: 'esm',
  splitting: true,
  minify: true,
  sourcemap: 'none',
  publicPath: assetPrefix,
  naming: {
    entry: 'assets/[name]-[hash].[ext]',
    chunk: 'assets/[name]-[hash].[ext]',
    asset: 'assets/[name]-[hash].[ext]',
  },
  plugins: [
    {
      name: 'exclude-dev-mocks',
      setup(build) {
        build.onResolve({ filter: /^\.\/mocks\/browser$/ }, () => ({
          path: 'dev-mocks-stub',
          namespace: 'stub',
        }))
        build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
          contents: 'export const worker = { start: () => Promise.resolve() }',
          loader: 'js',
        }))
      },
    },
  ],
  define: {
    'import.meta.env.MODE': JSON.stringify('production'),
    'import.meta.env.NODE_ENV': JSON.stringify('production'),
    'import.meta.env.APP_BASE_URL': JSON.stringify(rawBaseUrl),
    'import.meta.env.APP_BASE_API_URL': JSON.stringify(rawBaseApiUrl),
    'process.env.NODE_ENV': JSON.stringify('production'),
    __SCRIPT_VERIFICATION_WORKER_FILE__: JSON.stringify(workerRelPath),
  },
})

if (!appBuild.success) {
  for (const log of appBuild.logs) {
    console.error(log)
  }
  process.exit(1)
}

const entryOutput = appBuild.outputs.find((o) => o.kind === 'entry-point')
if (!entryOutput) {
  console.error('Bun.build produced no entry-point output')
  process.exit(1)
}

const entryRel = relative(STATIC_DIR, entryOutput.path).replaceAll('\\', '/')
const cssLinks = appBuild.outputs
  .filter((o) => o.path.endsWith('.css'))
  .map((o) => {
    const cssRel = relative(STATIC_DIR, o.path).replaceAll('\\', '/')
    return `    <link rel="stylesheet" crossorigin href="${assetPrefix}${cssRel}" />`
  })
  .join('\n')

let indexHtml = await Bun.file(join(ROOT_DIR, 'index.html')).text()
indexHtml = indexHtml
  .replace('href="/favicon.ico"', `href="${assetPrefix}favicon.ico"`)
  .replace('href="/manifest.json"', `href="${assetPrefix}manifest.json"`)
  .replace(
    '<script type="module" src="/src/index.tsx"></script>',
    `<script type="module" crossorigin src="${assetPrefix}${entryRel}"></script>`,
  )

if (cssLinks) {
  indexHtml = indexHtml.replace('</head>', `${cssLinks}\n  </head>`)
}

await Bun.write(join(STATIC_DIR, 'index.html'), indexHtml)
await Bun.write(
  join(STATIC_DIR, 'DONT-EDIT-FILES-IN-THIS-DIRECTORY.md'),
  'For more information see `webui/readme.md`',
)

const elapsedMs = (performance.now() - startedAt).toFixed(1)
console.log(
  `Built webui -> static/ (${appBuild.outputs.length + workerBuild.outputs.length} assets, entry=${entryRel}) in ${elapsedMs}ms`,
)
