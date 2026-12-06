import { $, esc, fail, get, icon, start, toast } from '../common';

interface Param { name: string; in: string; type: string; required?: boolean; desc: string }
interface Route {
  method: string; path: string; group: string; title: string; desc?: string; auth: string;
  params?: Param[]; body?: string; returns?: string; file?: string; upload?: boolean;
}
interface Docs { version: string; base: string; enabled: boolean; routes: Route[] }

const AUTH: Record<string, string> = { public: 'no token', node: 'node install token' };

// sh quotes a value for a POSIX shell
const sh = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";

function curl(base: string, r: Route): string {
  const parts = ['curl -s'];
  if (r.auth === 'admin') parts.push('-H "Authorization: Bearer $TOKEN"');
  if (r.method !== 'GET' && !(r.method === 'POST' && (r.body || r.upload))) parts.push('-X ' + r.method);
  const q = (r.params || []).filter(p => p.in === 'query').map(p => p.name + '=…');
  let url = base + r.path + (q.length ? '?' + q.join('&') : '');
  if (r.upload) {
    (r.params || []).filter(p => p.in === 'form').forEach(p => parts.push('-F ' + sh(p.name + (p.type === 'file' ? '=@udns-backup.tar.zst' : '=…'))));
  } else if (r.body) {
    parts.push("-H 'Content-Type: application/json'", '-d ' + sh(JSON.stringify(JSON.parse(r.body))));
  }
  if (r.file) parts.push('-OJ');
  return parts.join(' ') + ' \\\n  ' + sh(url);
}

function codeBlock(text: string, copy = true): string {
  return '<div class="code">' + (copy ? '<button class="copy" data-copy aria-label="Copy">' + icon('i-copy', 'icon-14') + '</button>' : '') + esc(text) + '</div>';
}

function details(base: string, r: Route): string {
  let h = '';
  if (r.desc) h += '<div>' + esc(r.desc) + '</div>';
  h += '<div><h3>Access</h3>' + (r.auth === 'admin' ? 'A token or a signed-in session' : 'Open: ' + esc(AUTH[r.auth] || r.auth)) + '</div>';
  if (r.params && r.params.length) {
    h += '<div><h3>Parameters</h3><table class="prm"><tbody>' + r.params.map(p =>
      '<tr><td>' + esc(p.name) + (p.required ? '<span class="req" title="required"> *</span>' : '') + '</td><td>' + esc(p.in) + '</td><td>' + esc(p.type) + '</td><td>' + esc(p.desc) + '</td></tr>').join('') + '</tbody></table></div>';
  }
  if (r.auth !== 'node') h += '<div><h3>Example</h3>' + codeBlock(curl(base, r)) + '</div>';
  if (r.returns) h += '<div><h3>Answer</h3>' + codeBlock(r.returns, false) + '</div>';
  else if (r.file) h += '<div><h3>Answer</h3>A file (' + esc(r.file) + ').</div>';
  // safe to run from here: reads without parameters in the path
  if (r.method === 'GET' && !r.file && !r.path.includes('{')) {
    h += '<div><button class="btn" data-try>' + icon('i-terminal', 'icon-14') + 'Try it</button><div class="try-out"></div></div>';
  }
  return h;
}

start(async () => {
  let docs: Docs;
  try { docs = await get<Docs>('docs'); } catch (e) { fail(e); return; }
  // the address this browser uses (right behind a proxy too), not the one the panel guesses
  const base = new URL('api/v1', location.href).href;
  $<HTMLInputElement>('base').value = base;
  $('off').hidden = docs.enabled;

  const groups: string[] = [];
  docs.routes.forEach(r => { if (groups.indexOf(r.group) < 0) groups.push(r.group); });
  const gid = (g: string) => 'g-' + g.toLowerCase().replace(/[^a-z0-9]+/g, '-');

  function draw() {
    const q = $<HTMLInputElement>('q').value.trim().toLowerCase();
    const hit = (r: Route) => !q || (r.method + ' ' + r.path + ' ' + r.title + ' ' + (r.desc || '') + ' ' + r.group).toLowerCase().includes(q);
    let toc = '', list = '';
    groups.forEach(g => {
      const rs = docs.routes.map((r, i) => [r, i] as [Route, number]).filter(([r]) => r.group === g && hit(r));
      if (!rs.length) return;
      toc += '<a href="#' + gid(g) + '">' + esc(g) + '<span>' + rs.length + '</span></a>';
      list += '<section class="c-card flush grp" id="' + gid(g) + '"><h2>' + esc(g) + '</h2>' + rs.map(([r, i]) =>
        '<div class="call" data-i="' + i + '"><button aria-expanded="false"><span class="verb ' + r.method + '">' + r.method + '</span>'
        + '<span class="path">' + esc(r.path) + '</span><span class="ttl">' + esc(r.title) + (r.auth !== 'admin' ? ' <span class="badge">' + esc(AUTH[r.auth] || r.auth) + '</span>' : '') + '</span></button>'
        + '<div class="more" hidden></div></div>').join('') + '</section>';
    });
    $('toc').innerHTML = toc;
    $('list').innerHTML = list || '<div class="c-card empty-q">No API call matches “' + esc(q) + '”</div>';
  }

  $('q').addEventListener('input', draw);
  $('base-copy').addEventListener('click', () => navigator.clipboard.writeText(base).then(() => toast('Base URL copied'), () => toast('Select it and copy it', 'err')));
  $('list').addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const call = t.closest<HTMLElement>('.call');
    if (!call) return;
    const r = docs.routes[+call.getAttribute('data-i')!];
    const more = call.querySelector<HTMLElement>('.more')!;
    const cp = t.closest<HTMLElement>('[data-copy]');
    if (cp) {
      const text = cp.parentElement!.textContent || '';
      navigator.clipboard.writeText(text).then(() => toast('Copied'), () => toast('Select it and copy it', 'err'));
      return;
    }
    const tr = t.closest<HTMLButtonElement>('[data-try]');
    if (tr) {
      const out = tr.parentElement!.querySelector<HTMLElement>('.try-out')!;
      tr.disabled = true;
      try {
        const res = await get(r.path.replace(/^\//, ''));
        let s = JSON.stringify(res, null, 2);
        if (s.length > 20000) s = s.slice(0, 20000) + '\n…';
        out.innerHTML = codeBlock(s, false);
      } catch (err) { out.innerHTML = codeBlock(err instanceof Error ? err.message : String(err), false); }
      tr.disabled = false;
      return;
    }
    if (t.closest('.call > button')) {
      const open = more.hidden;
      if (open && !more.innerHTML) more.innerHTML = details(base, r);
      more.hidden = !open;
      call.querySelector('button')!.setAttribute('aria-expanded', String(open));
    }
  });
  draw();
  if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
});
