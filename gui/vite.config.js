// OSINT Studio frontend build. Output goes into the Python package so the ISO needs no Node.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { defineConfig } from 'vite';

const here = import.meta.dirname;

/** static/third-party.txt: name, version and licence text of every package that ended up in the bundle (contract U7).
 *  A package without a licence text stops the build. */
function thirdParty() {
  const homeOf = (id) => {
    for (let d = dirname(id); d !== dirname(d); d = dirname(d)) {
      if (existsSync(join(d, 'package.json')) && JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')).name) return d;
    }
    throw new Error(`no package of ${id}`);
  };
  return {
    name: 'third-party-notices',
    generateBundle(_, bundle) {
      const ids = Object.values(bundle).flatMap((c) => Object.entries(c.modules || {})).filter(([, m]) => m.renderedLength > 0).map(([id]) => id.split('?')[0]);
      const homes = new Set(ids.filter((id) => id.includes('/node_modules/') && !id.startsWith('\0')).map(homeOf));
      if (ids.some((id) => id.startsWith('\0vite/'))) homes.add(resolve(here, 'node_modules/vite'));       // its small loader for the lazy pages
      const texts = [...homes].sort().map((dir) => {
        const p = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
        const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
        if (!file) throw new Error(`${p.name} has no licence text`);
        const text = readFileSync(join(dir, file), 'utf8').split('\n# Licenses of bundled dependencies')[0].trim();      // what vite itself is made of is not in here
        return `${p.name} ${p.version} (${p.license})\n${'-'.repeat(60)}\n${text}\n`;
      });
      this.emitFile({ type: 'asset', fileName: 'third-party.txt', source: `Programs in the window of OSINT Studio, and their licences\n\n${texts.join('\n\n')}` });
    },
  };
}

export default defineConfig({
  root: here,
  base: '/',
  publicDir: false,
  plugins: [thirdParty()],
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
