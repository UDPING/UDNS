import { $, bytes, clock, country, dateTime, downloadPost, esc, fail, fmt, get, pager, post, short, start, toast, download } from '../common';
import { filters, Cond } from '../filters';

interface Q { id: number; ts: number; client: string; cc: string; name: string; type_name: string; group_id: number; node_id: number; layer_name: string; rcode_name: string; cache: boolean; answer: string; ms: number; proto: string }
interface C { id: number; ts: number; end: number; layer: number; client: string; cc: string; dest: string; port: number; proto: string; node_id: number; group_id: number; pool: string; up: number; down: number; result: string }
interface ListRes<T> { rows: T[]; next: number; total?: number; capped?: boolean }

const RANGES: [string, number][] = [['Live', 0], ['Last 15 min', 15 * 60e3], ['Last 1 h', 3600e3], ['Last 24 h', 86400e3], ['Last 7 days', 7 * 86400e3], ['Last 30 days', 30 * 86400e3], ['Everything kept', -1]];

start(async () => {
  const [groups, nodes] = await Promise.all([get<{ id: number; name: string }[]>('groups'), get<{ id: number; name: string; local: boolean }[]>('nodes')]);
  const gName = (id: number | string) => { const g = groups.find(x => x.id === +id); return g ? g.name : (+id ? '#' + id : 'none'); };
  const nName = (id: number | string) => { const n = nodes.find(x => x.id === +id); return n ? (n.local ? 'panel' : n.name) : (+id ? '#' + id : 'none'); };
  const up = (s: string) => s.toUpperCase();
  const groupNorm = (s: string) => { const g = groups.find(x => x.name.toLowerCase().replace(/\s+/g, '').indexOf(s.toLowerCase().replace(/\s+/g, '')) === 0); return g ? String(g.id) : s; };
  const nodeNorm = (s: string) => { const n = nodes.find(x => x.name.toLowerCase() === s.toLowerCase() || (x.local && s.toLowerCase() === 'panel')); return n ? String(n.id) : s; };

  // tabs
  const tabs = $('tabs');
  const shown: Record<string, boolean> = {};
  const loaders: Record<string, () => void> = {};
  function show(t: string) {
    tabs.querySelectorAll('.tab').forEach(x => x.classList.toggle('on', x.getAttribute('data-t') === t));
    document.querySelectorAll('.content > .pane').forEach(p => p.classList.toggle('on', p.getAttribute('data-p') === t));
    if (!shown[t]) { shown[t] = true; loaders[t] && loaders[t](); }
    history.replaceState(null, '', '#' + t);
  }
  tabs.addEventListener('click', e => { const t = (e.target as HTMLElement).closest('.tab'); if (t) show(t.getAttribute('data-t')!); });

  // header numbers
  async function info() {
    try {
      const i = await get('logs/info');
      $('ret-t').textContent = (i.retention ? 'Last 1 month kept' : 'All history kept') + ' · ' + bytes(i.size);
      $('n-dns').textContent = short(i.dns); $('n-conn').textContent = short(i.conn); $('n-audit').textContent = short(i.audit);
      $('n-sys').textContent = i.sys_warn ? i.sys_warn + ' warn' : '';
    } catch { /* ignore */ }
  }
  info(); setInterval(info, 30000);

  // ---------- a server-paged log with filters ----------
  function serverLog<T extends { id: number }>(o: {
    kind: 'dns' | 'conn'; body: HTMLElement; bar: HTMLElement; froot: HTMLElement; render: (r: T) => string; empty: string;
    filterCfg: Omit<Parameters<typeof filters>[1], 'values' | 'apply' | 'cells'>; live: boolean;
    summary: (s: any, n: number, capped: boolean, on: boolean) => string; sizes?: number[];
  }) {
    let conds: Cond[] = [], text = '', page = 1, size = 20, anchor = 0, total = 0, capped = false, from = 0, rows: T[] = [], seq = 0;
    let rangeMs = 0;
    const filter = () => ({ f: conds, text, from: from });
    async function load(count: boolean) {
      const my = ++seq;
      from = rangeMs > 0 ? Date.now() - rangeMs : 0;
      try {
        const r = await post<ListRes<T>>('logs/' + o.kind + '/list', { filter: filter(), before: page > 1 ? anchor : 0, offset: (page - 1) * size, limit: size, count });
        if (my !== seq) return;
        rows = r.rows || [];
        if (r.total !== undefined) { total = r.total; capped = !!r.capped; }
        if (page === 1 && rows.length) total = Math.max(total, rows.length);
        o.body.innerHTML = rows.length ? rows.map(o.render).join('') : o.empty;
        pager(o.bar, {
          total, page, size, sizes: o.sizes || [10, 20, 50, 100], approx: capped, live: page === 1, onLive: () => { page = 1; load(true); },
          onChange: (p, s) => { if (s !== size) { size = s as number; p = 1; } if (p > 1 && page === 1) anchor = rows.length ? rows[0].id + 1 : 0; page = p; load(false); },
        });
        if (count) summary();
      } catch (e) { fail(e); }
    }
    async function summary() {
      try {
        const s = await post('logs/' + o.kind + '/summary', { filter: filter() });
        f.summary(o.summary(s, total, capped, f.active()));
      } catch { /* ignore */ }
    }
    const f = filters(o.froot, Object.assign({}, o.filterCfg, {
      cells: o.body,
      values: (k: string, c: Cond[], t: string) => post<{ v: string; n: number }[]>('logs/' + o.kind + '/values', { field: k, filter: { f: c, text: t, from: rangeMs > 0 ? Date.now() - rangeMs : 0 } }),
      apply: (c: Cond[], t: string) => { conds = c; text = t; page = 1; load(true); },
    }));
    const rs = o.froot.querySelector<HTMLSelectElement>('[data-range]');
    if (rs) rs.addEventListener('change', () => { rangeMs = RANGES[+rs.value][1]; page = 1; f.apply(); });
    // page 1 follows new rows
    let tick = 0;
    setInterval(() => {
      if (document.hidden || page !== 1 || !o.froot.closest('.pane')!.classList.contains('on')) return;
      if (document.querySelector('.fpop:not([hidden]), .menu:not([hidden])')) return;
      tick++;
      load(tick % 5 === 0);
    }, o.live ? 2000 : 5000);
    return { rows: () => rows, filter, total: () => total };
  }

  // ---------- DNS queries ----------
  const rangeSel = '<select class="select" style="width:auto" aria-label="Time range" data-range>' + RANGES.map((r, i) => '<option value="' + i + '">' + r[0] + '</option>').join('') + '</select>';
  function dnsRow(q: Q): string {
    const cls = q.layer_name === 'L7' ? 'l7' : q.layer_name === 'L4' ? 'l4' : 'direct';
    const ans = q.rcode_name !== 'NOERROR' ? '<span class="fv rc" data-f="rcode" data-v="' + q.rcode_name + '">' + q.rcode_name + '</span>'
      : q.layer_name === 'DIRECT' ? '<span class="fv" data-f="mode" data-v="DIRECT" title="' + esc(q.answer) + '">' + (q.cache ? 'direct · cache' : 'direct') + '</span>'
        : '<span class="fv" data-f="mode" data-v="' + q.layer_name + '" title="' + esc(q.answer) + '">' + q.layer_name + '</span> <span class="fv" data-f="node" data-v="' + q.node_id + '">' + esc(nName(q.node_id)) + '</span>';
    return '<div class="log-row"><span class="t" title="' + dateTime(q.ts) + '">' + clock(q.ts) + '</span>'
      + '<span><span class="fv" data-f="cc" data-v="' + esc(q.cc) + '">' + country(q.cc) + '</span></span>'
      + '<span><span class="fv" data-f="client" data-v="' + esc(q.client) + '">' + esc(q.client) + '</span></span>'
      + '<span class="q"><span class="fv" data-f="qname" data-v="' + esc(q.name) + '">' + esc(q.name) + '</span>' + (q.type_name !== 'A' ? ' <span class="dim">' + esc(q.type_name) + '</span>' : '') + '</span>'
      + '<span class="svc">' + (q.group_id ? '<span class="fv" data-f="group" data-v="' + q.group_id + '">' + esc(gName(q.group_id)) + '</span>' : '') + '</span>'
      + '<span class="ans ' + cls + '">' + ans + '</span><span class="t' + (q.ms > 100 ? ' slow' : '') + '">' + q.ms + '</span></div>';
  }
  const dns = serverLog<Q>({
    kind: 'dns', body: $('log'), bar: $('log-pg'), froot: $('dns-f'), render: dnsRow, live: true,
    empty: '<div class="log-empty">No queries match these filters yet. New ones appear here as they arrive.</div>',
    filterCfg: {
      store: 'udns-views-dns', placeholder: 'Search, or spotify country:IR layer:l4 ms>100 -group:steam', ms: true, extra: rangeSel,
      alias: { country: 'cc', ip: 'client', domain: 'qname', q: 'qname', layer: 'mode', result: 'rcode' },
      fields: [
        { k: 'cc', label: 'Country', icon: 'i-pin', fmt: v => country(v), norm: up },
        { k: 'client', label: 'Client', icon: 'i-users', fmt: v => '<span class="mono">' + esc(v) + '</span>', text: true },
        { k: 'qname', label: 'Domain', icon: 'i-globe', fmt: v => '<span class="mono">' + esc(v) + '</span>', text: true },
        { k: 'group', label: 'DNS group', icon: 'i-route', fmt: v => esc(gName(v)), norm: groupNorm },
        { k: 'mode', label: 'Layer', icon: 'i-layers', fmt: v => v === 'DIRECT' ? 'Direct' : esc(v), norm: up },
        { k: 'node', label: 'Node', icon: 'i-server', fmt: v => '<span class="mono">' + esc(nName(v)) + '</span>', norm: nodeNorm },
        { k: 'type', label: 'Record type', icon: 'i-file', fmt: v => '<span class="mono">' + esc(v) + '</span>', norm: up },
        { k: 'rcode', label: 'Result', icon: 'i-check', fmt: v => '<span class="mono">' + esc(v) + '</span>', norm: up },
        { k: 'cache', label: 'Cache', icon: 'i-db', fmt: v => esc(v), norm: s => s.toLowerCase() },
        { k: 'proto', label: 'Protocol', icon: 'i-link', fmt: v => '<span class="mono">' + esc(v) + '</span>', norm: s => s.toLowerCase() },
      ],
      seg: { k: 'mode', options: [['L7', 'L7'], ['L4', 'L4'], ['DIRECT', 'Direct']] },
      views: [
        { name: 'Proxied only', f: [{ k: 'mode', not: false, vals: ['L7', 'L4'], text: '' }] },
        { name: 'Iran on Layer 4', f: [{ k: 'cc', not: false, vals: ['IR'], text: '' }], seg: 'L4' },
        { name: 'Slow answers (over 100 ms)', f: [{ k: 'ms', op: '>', n: 100 }] },
        { name: 'Errors (NXDOMAIN, REFUSED, SERVFAIL)', f: [{ k: 'rcode', not: false, vals: ['NXDOMAIN', 'REFUSED', 'SERVFAIL'], text: '' }] },
        { name: 'Outside Iran', f: [{ k: 'cc', not: true, vals: ['IR'], text: '' }] },
      ],
    },
    summary: (s, n, capped, on) => '<span><b>' + fmt(n) + (capped ? '+' : '') + '</b>' + (on ? ' matching' : '') + ' queries · ' + (s.n ? Math.round(s.proxied / s.n * 100) : 0) + '% proxied · p95 ' + s.p95 + ' ms · ' + s.countries + ' countries' + (s.capped ? ' (newest ' + fmt(s.n) + ')' : '') + '</span>'
      + '<span class="fhint">Click a value in the table to filter by it, Alt+click to exclude it</span>',
  });

  // ---------- Connections ----------
  function connRow(c: C): string {
    const l = c.layer === 1 ? 'L7' : 'L4', dur = c.end ? Math.round((c.end - c.ts) / 1000) : 0;
    return '<tr><td class="m dim" title="' + dateTime(c.ts) + '">' + clock(c.ts) + '</td>'
      + '<td><span class="tag ' + (l === 'L7' ? 'tag--l7' : 'tag--l4') + ' fv" data-f="layer" data-v="' + l + '">' + l + '</span></td>'
      + '<td><span class="fv" data-f="cc" data-v="' + esc(c.cc) + '">' + country(c.cc) + '</span></td>'
      + '<td class="m"><span class="fv" data-f="client" data-v="' + esc(c.client) + '">' + esc(c.client) + '</span></td>'
      + '<td class="m"><span class="fv" data-f="dest" data-v="' + esc(c.dest) + '">' + esc(c.dest) + '</span> <span class="dim">' + esc(String(c.proto).toUpperCase()) + ' ' + esc(String(c.port)) + '</span></td>'
      + '<td class="m dim"><span class="fv" data-f="node" data-v="' + c.node_id + '">' + esc(nName(c.node_id)) + '</span>' + (c.pool ? ' · ' + esc(c.pool) : '') + '</td>'
      + '<td class="m r">' + (c.result === 'refused' ? '0 s' : Math.floor(dur / 60) + 'm ' + (dur % 60) + 's') + '</td>'
      + '<td class="m r">' + bytes(c.up) + ' / ' + bytes(c.down) + '</td>'
      + '<td><span class="pill ' + (c.result === 'refused' || c.result === 'failed' ? 'pill--error' : c.result === 'open' ? 'pill--info' : 'pill--off') + ' fv" data-f="result" data-v="' + esc(c.result) + '">' + esc(c.result) + '</span></td></tr>';
  }
  let conn: ReturnType<typeof serverLog<C>> | null = null;
  loaders.conn = () => {
    conn = serverLog<C>({
      kind: 'conn', body: $('conn-rows'), bar: $('conn-pg'), froot: $('conn-f'), render: connRow, live: false,
      empty: '<tr><td colspan="9" class="log-empty">No connections match these filters</td></tr>',
      filterCfg: {
        store: 'udns-views-conn', placeholder: 'Search, or country:IR node:panel result:refused', extra: rangeSel,
        alias: { country: 'cc', ip: 'client' },
        fields: [
          { k: 'cc', label: 'Country', icon: 'i-pin', fmt: v => country(v), norm: up },
          { k: 'client', label: 'Client', icon: 'i-users', fmt: v => '<span class="mono">' + esc(v) + '</span>', text: true },
          { k: 'dest', label: 'Destination', icon: 'i-globe', fmt: v => '<span class="mono">' + esc(v) + '</span>', text: true },
          { k: 'layer', label: 'Layer', icon: 'i-layers', fmt: v => esc(v), norm: up },
          { k: 'node', label: 'Node', icon: 'i-server', fmt: v => '<span class="mono">' + esc(nName(v)) + '</span>', norm: nodeNorm },
          { k: 'group', label: 'DNS group', icon: 'i-route', fmt: v => esc(gName(v)), norm: groupNorm },
          { k: 'result', label: 'Result', icon: 'i-check', fmt: v => esc(v), norm: s => s.toLowerCase() },
        ],
        seg: { k: 'layer', options: [['L7', 'L7 SNI'], ['L4', 'L4 flows']] },
        views: [{ name: 'Refused', f: [{ k: 'result', not: false, vals: ['refused'], text: '' }] }, { name: 'Failed', f: [{ k: 'result', not: false, vals: ['failed'], text: '' }] }, { name: 'Outside Iran', f: [{ k: 'cc', not: true, vals: ['IR'], text: '' }] }],
      },
      summary: (s, n, capped, on) => '<span><b>' + fmt(n) + (capped ? '+' : '') + '</b>' + (on ? ' matching' : '') + ' connections · ' + bytes(s.bytes) + ' moved' + (s.capped ? ' (newest ' + fmt(s.n) + ')' : '') + '</span>'
        + '<span class="fhint">Click a value in the table to filter by it, Alt+click to exclude it</span>',
    });
  };

  // ---------- audit and system ----------
  function simpleList(o: { path: string; body: HTMLElement; bar: HTMLElement; q: HTMLInputElement; chips: HTMLElement; chipKey: string; chipNames: [string, string][]; render: (r: any) => string; empty: string; extra?: () => Record<string, string>; onCounts?: (r: any) => void }) {
    let page = 1, size = 20, chip = '', cursors: number[] = [0], rows: any[] = [];
    async function load() {
      const p = new URLSearchParams({ limit: String(size), before: String(cursors[page - 1] || 0), q: o.q.value.trim() });
      if (chip) p.set(o.chipKey, chip);
      const ex = o.extra ? o.extra() : {};
      Object.keys(ex).forEach(k => { if (ex[k]) p.set(k, ex[k]); });
      try {
        const r = await get(o.path + '?' + p.toString());
        rows = r.rows;
        cursors[page] = r.next;
        o.body.innerHTML = rows.length ? rows.map(o.render).join('') : o.empty;
        const counts: Record<string, number> = r.counts || {};
        const all = Object.values(counts).reduce((a, b) => a + b, 0);
        o.chips.innerHTML = [['', 'All'] as [string, string]].concat(o.chipNames).map(c => '<button class="chip-f' + (chip === c[0] ? ' on' : '') + '" data-chip="' + c[0] + '">' + c[1] + ' <b>' + fmt(c[0] ? counts[c[0]] || 0 : all) + '</b></button>').join('');
        const known = (page - 1) * size + rows.length + (r.next ? 1 : 0);
        pager(o.bar, { total: known, page, size, sizes: [10, 20, 50, 100], more: !!r.next, onChange: (pg, s) => { if (s !== size) { size = s as number; pg = 1; cursors = [0]; } if (pg > cursors.length) pg = cursors.length; page = pg; load(); } });
        if (o.onCounts) o.onCounts(r);
      } catch (e) { fail(e); }
    }
    o.chips.addEventListener('click', e => { const b = (e.target as HTMLElement).closest('[data-chip]'); if (b) { chip = b.getAttribute('data-chip')!; page = 1; cursors = [0]; load(); } });
    let t = 0;
    o.q.addEventListener('input', () => { clearTimeout(t); t = window.setTimeout(() => { page = 1; cursors = [0]; load(); }, 300); });
    load();
    return { reload: () => { page = 1; cursors = [0]; load(); }, rows: () => rows };
  }
  const RESULT: Record<string, string> = { ok: 'pill--ok', saved: 'pill--ok', sent: 'pill--ok', failed: 'pill--error', blocked: 'pill--error', retry: 'pill--warn' };
  let audit: ReturnType<typeof simpleList> | null = null, sys: ReturnType<typeof simpleList> | null = null;
  loaders.audit = () => {
    audit = simpleList({
      path: 'logs/audit', body: $('audit-rows'), bar: $('audit-pg'), q: $<HTMLInputElement>('au-q'), chips: $('au-chips'), chipKey: 'kind',
      chipNames: [['login', 'Logins'], ['change', 'Changes'], ['backup', 'Backups'], ['node', 'Nodes'], ['system', 'System']],
      empty: '<tr><td colspan="6" class="log-empty">No events</td></tr>',
      render: (e: any) => '<tr><td class="m dim">' + dateTime(e.ts * 1000) + '</td><td><b>' + esc(e.event) + '</b></td><td class="wrap dim">' + esc(e.details) + '</td>'
        + '<td>' + (e.ip ? country(e.cc) : '<span class="dim">-</span>') + '</td><td>' + (e.ip ? '<span class="m">' + esc(e.ip) + '</span>' : '<span class="dim">scheduler</span>') + '</td>'
        + '<td><span class="pill ' + (RESULT[e.result] || 'pill--off') + '">' + esc(e.result) + '</span></td></tr>',
    });
  };
  const LV: [string, string][] = [['error', 'Error'], ['warn', 'Warn'], ['info', 'Info'], ['debug', 'Debug']];
  loaders.sys = () => {
    const comp = $<HTMLSelectElement>('sy-comp');
    sys = simpleList({
      path: 'logs/sys', body: $('sys-rows'), bar: $('sys-pg'), q: $<HTMLInputElement>('sy-q'), chips: $('sy-chips'), chipKey: 'level', chipNames: LV,
      empty: '<div class="log-empty">No messages</div>', extra: () => ({ comp: comp.value }),
      render: (e: any) => '<div class="ln"><span class="ts">' + dateTime(e.ts) + ':' + String(new Date(e.ts).getSeconds()).padStart(2, '0') + '</span><span><span class="lvl ' + esc(e.level) + '">' + esc(e.level.toUpperCase()) + '</span></span><span class="cmp">' + esc(e.comp) + '</span><span class="msg">' + esc(e.msg) + '</span></div>',
      onCounts: r => { const cur = comp.value; comp.innerHTML = '<option value="">All components</option>' + (r.comps || []).map((c: string) => '<option' + (c === cur ? ' selected' : '') + '>' + esc(c) + '</option>').join(''); },
    });
    comp.addEventListener('change', () => sys!.reload());
  };

  // ---------- export ----------
  const NAMES: Record<string, string> = { dns: 'DNS queries', conn: 'Connections', audit: 'Panel audit', sys: 'System' };
  const activeTab = () => { const t = document.querySelector('#tabs .tab.on'); return t ? t.getAttribute('data-t')! : 'dns'; };
  const btn = $('exp-btn'), menu = $('exp-menu');
  btn.addEventListener('click', e => {
    e.stopPropagation(); const open = menu.hidden; menu.hidden = !open; btn.setAttribute('aria-expanded', String(open));
    if (open) {
      const tab = activeTab(); $('exp-lbl').textContent = NAMES[tab];
      const n = tab === 'dns' ? dns.total() : tab === 'conn' && conn ? conn.total() : 0;
      $('exp-n1').textContent = $('exp-n2').textContent = n ? fmt(n) + ' rows' : '';
    }
  });
  document.addEventListener('click', e => { if (!(e.target as HTMLElement).closest('.menu-wrap')) { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); } });
  menu.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest('[data-exp]'); if (!b) return;
    const tab = activeTab(), format = b.getAttribute('data-exp')!;
    menu.hidden = true;
    try {
      if (tab === 'dns' || tab === 'conn') {
        const f = tab === 'dns' ? dns.filter() : conn!.filter();
        toast('Preparing the file…');
        await downloadPost('logs/' + tab + '/export', { filter: f, format }, 'udns-' + tab + '.' + format);
      } else {
        const r = await get('logs/' + tab + '?limit=5000');
        const rows = (r.rows as any[]).map(x => tab === 'audit'
          ? { time: dateTime(x.ts * 1000), event: x.event, details: x.details, country: x.cc, from: x.ip, result: x.result }
          : { time: dateTime(x.ts), level: x.level, component: x.comp, message: x.msg });
        const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
        if (format === 'csv') {
          const cols = rows.length ? Object.keys(rows[0]) : [];
          const q = (v: unknown) => { const s = v == null ? '' : String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
          download('udns-' + tab + '-' + stamp + '.csv', cols.join(',') + '\n' + rows.map(rw => cols.map(c => q((rw as any)[c])).join(',')).join('\n') + '\n', 'text/csv');
        } else download('udns-' + tab + '-' + stamp + '.json', JSON.stringify(rows, null, 2), 'application/json');
      }
    } catch (er) { fail(er); }
  });

  const h0 = location.hash.slice(1);
  show(h0 && tabs.querySelector('[data-t="' + h0 + '"]') ? h0 : 'dns');
  void audit;
});
