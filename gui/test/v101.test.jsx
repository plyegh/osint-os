// 1.0.1: responsible use and privacy, the trademark note, the source of map data.
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AboutSection } from '../src/components/About.jsx';
import { ModuleList } from '../src/components/Modules.jsx';
import { WatchDialog } from '../src/components/Watch.jsx';
import { facts } from '../src/lib/attrs.js';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

const none = () => {};
let view;
afterEach(async () => { await view?.done(); view = null; document.body.innerHTML = ''; });

const LIST = [{ name: 'person.maigret', available: true, level: 'passive' }, { name: 'person.bluesky', available: true, level: 'passive' }];
function Pick({ start }) {
  const [checked, setChecked] = useState(new Set(start));
  return <ModuleList type="username" list={LIST} ceiling="passive" checked={checked} setChecked={setChecked} />;
}

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];
  describe(`notices (${lang})`, () => {
    it('the username search says that it asks many sites, only when it is chosen', async () => {
      view = await mount(<Pick start={['person.maigret']} />, lang);
      expect(view.host.textContent).toContain(s['sugg.manySites']);
      await click(view.host.querySelector('input'));
      expect(view.host.textContent).not.toContain(s['sugg.manySites']);
    });
    it('repeated checks of a person come with a warning, those of a domain do not', async () => {
      globalThis.fetch = vi.fn(async (u) => json(String(u).includes('/auto') ? { enabled: true, available: true } : []));
      for (const [id, there] of [['username:kim', true], ['domain:a.example', false]]) {
        view = await mount(<WatchDialog caseName="c" entityId={id} onClose={none} onAdded={none} />, lang);
        await tick();
        expect(document.body.textContent.includes(s['watch.people'])).toBe(there);
        await view.done();
      }
      view = null;
    });
    it('About has both pages and says whose names these are', async () => {
      globalThis.fetch = vi.fn(async () => json(['GUIDE', 'INSTALL', 'RESPONSIBLE_USE', 'PRIVACY']));
      view = await mount(<AboutSection version="1.0.1" onOpenExternal={none} onKeys={none} />, lang);
      await tick();
      for (const k of ['about.doc.RESPONSIBLE_USE', 'about.doc.PRIVACY', 'about.use', 'about.marks']) expect(view.host.textContent).toContain(s[k]);
      await click(document.getElementById('doc-PRIVACY'));
      expect(view.host.querySelector('iframe').getAttribute('src')).toContain('PRIVACY');
    });
    it('a place names the source of its data', () => {
      const t = (k, v) => translate(lang, k, v);
      const got = facts({ type: 'geo', value: '1,2', attrs: { attribution: '© OpenStreetMap contributors, ODbL 1.0' } }, t, lang);
      expect(got.some((x) => x.value === '© OpenStreetMap contributors, ODbL 1.0')).toBe(true);
    });
  });
}
