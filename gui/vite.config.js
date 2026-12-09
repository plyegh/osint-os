// OSINT Studio frontend build. Output goes into the Python package so the ISO needs no Node.
import { resolve } from 'node:path';
import { defineConfig } from 'vite';

const here = import.meta.dirname;

export default defineConfig({
  root: here,
  base: '/',
  publicDir: false,
  oxc: { jsx: { runtime: 'automatic' } },
  build: {
    outDir: resolve(here, '../tools/osint_os/studio/static'),
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },   // no inline script (CSP script-src 'self')
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    target: 'es2022',
    chunkSizeWarningLimit: 1000,
    rollupOptions: {
      input: { main: resolve(here, 'index.html'), auth: resolve(here, 'auth.html') },
    },
  },
  server: { host: '127.0.0.1', fs: { allow: [resolve(here, '..')] } },
  test: {
    environment: 'jsdom',
    include: ['test/**/*.test.{js,jsx}'],
  },
});
