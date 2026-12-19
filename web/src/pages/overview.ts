import { $, bytesShort, clock, country, dateTime, esc, fmt, get, pager, post, short, spark, start } from '../common';
import { bindSvc, setDnsStatus } from '../svc';

interface Server { id: number; name: string; cc: string; local: boolean; status: string; late: number; latency_ms: number; traffic_24h: number; spark: number[] }
interface Kpi { by: Record<string, number>; spark: Record<string, number[]> }
interface Overview {
  servers: Server[]; kpi: Record<string, Kpi>; throttled: number; unique_ips: number | null; hist: [number, number, number][];
  mix: { l7: number; l4: number; direct: number; total: number; nx: number; p50: number; p95: number };
  dns: { running: boolean; since: number; listeners: { proto: string; ip: string; port: number; path?: string; enabled: boolean; up: boolean; error?: string }[] };
  host: { name: string; os: string; arch: string; cpu: number; cpus: number; ram_used: number; ram_total: number; disk_used: number; disk_total: number; net_bps: number };
  top_sni: { v: string; n: number }[]; local: number;
}
interface Q { id: number; ts: number; client: string; cc: string; name: string; type_name: string; group_id: number; node_id: number; layer_name: string; rcode_name: string; cache: boolean; answer: string; ms: number }

interface ClientRow {
  ip: string; client_name: string; country: string; kind: string; first_seen: number; last_seen: number; queries: number; lookup_url?: string; asn?: number; organization?: string;
}
interface ClientPage { rows: ClientRow[] | null; total: number; limit: number; offset: number }

function bindClients() {
  const dialog = $('clients-dialog') as HTMLDialogElement;
  const period = $('clients-window') as HTMLSelectElement;
  const prev = $('clients-prev') as HTMLButtonElement, next = $('clients-next') as HTMLButtonElement;
  const status = $('clients-status'), wrap = $('clients-table-wrap'), rows = $('clients-rows');
  const lookupNote = $('clients-lookup-note');
  let offset = 0, limit = 0, request = 0;
  const formatTime = (ms: number) => Number.isFinite(ms) && ms > 0 && ms <= 8.64e15
    ? '<time datetime="' + new Date(ms).toISOString() + '">' + esc(dateTime(ms)) + '</time>' : '—';
  function lookup(row: ClientRow) {
    if (row.kind !== 'public' || !row.lookup_url) return '';
    try {
      const url = new URL(row.lookup_url);
      return url.protocol === 'https:' && url.origin === 'https://stat.ripe.net' && !url.username && !url.password ? url.href : '';
    } catch { return ''; }
  }
  async function load(at: number) {
    const id = ++request;
    const windowParam = period.value;
    offset = at;
    status.textContent = 'Loading DNS clients…';
    wrap.hidden = true;
    lookupNote.hidden = true;
    prev.disabled = next.disabled = true;
    try {
      const data = await get<ClientPage>('overview/clients?window=' + encodeURIComponent(windowParam) + '&offset=' + at);
      if (id !== request || !dialog.open) return;
      offset = data.offset;
      limit = data.limit;
      // The window rolls between requests; the last page may have disappeared.
      if (data.total > 0 && offset >= data.total && limit > 0) {
        void load(Math.floor((data.total - 1) / limit) * limit);
        return;
      }
      const page = data.rows || [];
      let showLookupNote = false;
      rows.innerHTML = page.map(row => {
        const cc = /^[A-Z]{2}$/.test(row.country) ? row.country : '';
        const url = lookup(row);
        showLookupNote ||= !!url;
        const asn = typeof row.asn === 'number' && Number.isSafeInteger(row.asn) && row.asn > 0 ? 'AS' + row.asn : '';
        const network = [asn, row.organization].filter(Boolean).map(esc).join(' · ') || '—';
        const kind = row.kind === 'public' ? 'Public' : row.kind === 'private' ? 'Private' : row.kind === 'special' ? 'Special' : '—';
        const link = url ? '<a href="' + esc(url) + '" target="_blank" rel="noopener noreferrer" aria-label="Look up ' + esc(row.ip) + ' on RIPEstat (opens in a new tab)">RIPEstat ↗</a>' : '—';
        return '<tr><td class="mono">' + esc(row.ip) + '</td><td>' + (row.client_name ? esc(row.client_name) : '—')
          + '</td><td>' + (cc || '—') + '</td><td>' + kind + '</td><td>' + network + '</td><td>' + formatTime(row.first_seen)
          + '</td><td>' + formatTime(row.last_seen) + '</td><td class="mono">' + esc(fmt(row.queries)) + '</td><td>' + link + '</td></tr>';
      }).join('');
      lookupNote.hidden = !showLookupNote;
      wrap.hidden = !page.length;
      wrap.scrollLeft = 0;
      prev.disabled = offset <= 0;
      next.disabled = limit <= 0 || !page.length || offset + page.length >= data.total;
      status.textContent = page.length ? fmt(offset + 1) + '–' + fmt(offset + page.length) + ' of ' + fmt(data.total) + ' unique IPs'
        : 'No DNS client IPs observed in this period.';
    } catch {
      if (id !== request || !dialog.open) return;
      status.textContent = 'Could not load DNS clients. Choose Refresh to retry.';
    }
  }
  $('ribbon').addEventListener('click', e => {
    if (!(e.target instanceof Element) || !e.target.closest('#clients-open') || dialog.open) return;
    period.value = '5m';
    dialog.showModal();
    void load(0);
  });
  dialog.addEventListener('close', () => {
    ++request;
    rows.replaceChildren();
    document.getElementById('clients-open')?.focus({ preventScroll: true });
  });
  period.addEventListener('change', () => { void load(0); });
  $('clients-refresh').addEventListener('click', () => { void load(offset); });
  prev.addEventListener('click', () => { void load(Math.max(0, offset - limit)); });
  next.addEventListener('click', () => { void load(offset + limit); });
}

const COLORS = ['#f59e0b', '#5b8def', '#c084fc', '#d16ba5', '#34d399', '#f87171', '#8e8e94', '#22d3ee'];
const LNAME: Record<string, string> = { udp: 'UDP', tcp: 'TCP', dot: 'DoT', doh: 'DoH', doq: 'DoQ' };

start(async () => {
  bindSvc();
  bindClients();
  let groups: { id: number; name: string }[] = [], nodes: { id: number; name: string; local: boolean }[] = [];
  const gName = (id: number) => (groups.find(g => g.id === id) || { name: '' }).name;
  const nName = (id: number) => { const n = nodes.find(x => x.id === id); return n ? (n.local ? 'panel' : n.name) : ''; };

  // ---------- KPI ribbon ----------
  let scope = 'all', ov: Overview | null = null;
  const KPIS: { k: string; label: string; unit?: string; color: string; pct?: boolean; sub?: string; global?: boolean; warn?: boolean; dec?: number }[] = [
    { k: 'dns', label: 'DNS', unit: 'q/s', color: 's1', sub: 'answered by this server', dec: 1 },
    { k: 'px', label: 'Proxied', unit: '%', color: 's1', pct: true, sub: 'of DNS answers' },
    { k: 'l7', label: 'L7 conns', color: 's2' },
    { k: 'l4', label: 'L4 clients', color: 's3' },
    { k: 'tp', label: 'Throughput', unit: 'Mbps', color: 's2', dec: 1 },
    { k: 'unique_ips', label: 'Unique IPs', color: 's1', global: true, sub: 'All servers · last 5 min' },
    { k: 'th', label: 'Throttled', color: 'warn', warn: true, global: true, sub: 'over their limit' },
  ];
  const num = (v: number, dec = 0) => v >= 100 || !dec ? fmt(v) : v.toFixed(dec);
  function drawRibbon() {
    if (!ov) return;
    const S = ov.servers, col = (i: number) => COLORS[i % COLORS.length];
    $('scope').innerHTML = '<span>Totals of</span><button type="button" class="sc' + (scope === 'all' ? ' on' : '') + '" data-scope="all">All servers <b class="mono" style="font-weight:600;opacity:.7">' + S.length + '</b></button>'
      + S.map((x, i) => '<button type="button" class="sc' + (scope === String(x.id) ? ' on' : '') + '" data-scope="' + x.id + '"><i style="background:' + col(i) + '"></i>' + esc(x.local ? 'This server' : x.name) + (x.late ? ' <span class="late">late ' + x.late + ' s</span>' : x.status === 'down' ? ' <span class="late">down</span>' : '') + '</button>').join('');
    const restoreClientsFocus = document.activeElement?.id === 'clients-open';
    $('ribbon').innerHTML = KPIS.map(m => {
      if (m.k === 'unique_ips') {
        // Distinct addresses cannot be added per server; keep the panel-wide count when scope changes.
        const count = ov!.unique_ips;
        return '<button type="button" class="rb rb--unique" id="clients-open" aria-haspopup="dialog" aria-controls="clients-dialog"><span class="kpi-l">' + m.label + '</span><span class="kpi-v">'
          + (typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? fmt(count) : '—') + '</span>'
          + '<span class="rb-sub">' + esc(m.sub || '') + '</span><span class="rb-action">View clients ›</span></button>';
      }
      let vals: number[], total: number, v: number, sp: number[];
      if (m.k === 'th') { vals = []; total = ov!.throttled; v = total; sp = []; }
      else {
        const K = ov!.kpi[m.k] || { by: {}, spark: {} };
        vals = S.map(x => K.by[x.id] || 0); total = vals.reduce((a, b) => a + b, 0);
        v = scope === 'all' ? total : (K.by[scope] || 0);
        const ids = scope === 'all' ? Object.keys(K.spark) : [scope];
        const len = Math.max(0, ...ids.map(id => (K.spark[id] || []).length));
        sp = Array.from({ length: len }, (_, i) => ids.reduce((a, id) => { const s = K.spark[id] || []; return a + (s[i - (len - s.length)] || 0); }, 0));
      }
      const K2 = m.k === 'th' ? null : ov!.kpi[m.k];
      const owners = K2 ? Object.keys(K2.by).length : 0, only = m.global || owners <= 1;
      const sub = m.global ? m.sub : scope !== 'all' ? (v ? Math.round(v / (total || 1) * 100) + '% of all servers' : (owners === 1 && K2 && !(scope in K2.by) ? 'not on this server' : 'nothing on this server')) : (only ? (m.sub || '') : vals.filter(Boolean).length + ' servers');
      const share = only ? '' : '<div class="share">' + S.map((x, i) => vals[i] ? '<i style="flex:' + vals[i] + ';background:' + col(i) + '"' + (scope !== 'all' && scope !== String(x.id) ? ' class="dim"' : '') + '></i>' : '').join('') + '</div>';
      const tip = only ? '' : '<div class="rb-tip">' + S.map((x, i) => '<div><i style="background:' + col(i) + '"></i><span>' + esc(x.local ? 'This server' : x.name) + '</span><b>' + num(vals[i], m.dec) + (m.unit && !m.pct ? ' ' + m.unit : '') + '</b></div>').join('')
        + '<div class="tot"><i></i><span>Total</span><b>' + num(total, m.dec) + (m.unit && !m.pct ? ' ' + m.unit : '') + '</b></div>' + (S.some(x => x.late) ? '<small>Late servers show their last numbers</small>' : '') + '</div>';
      return '<div class="rb"><div class="kpi-l">' + m.label + '</div><div class="kpi-v"' + (m.warn && v ? ' style="color:var(--warn)"' : '') + '>' + num(v, m.dec) + (m.unit ? '<small>' + m.unit + '</small>' : '') + '</div>'
        + '<div class="rb-sub">' + esc(sub || '') + '</div>' + share + '<svg data-k="' + m.k + '"></svg>' + tip + '</div>';
    }).join('');
    if (restoreClientsFocus) document.getElementById('clients-open')?.focus({ preventScroll: true });
    KPIS.forEach(m => {
      const el = document.querySelector<SVGElement>('#ribbon svg[data-k="' + m.k + '"]'); if (!el) return;
      const K = ov!.kpi[m.k];
      if (m.k === 'th' || !K) { spark(el, [0, 0], m.color); return; }
      const ids = scope === 'all' ? Object.keys(K.spark) : [scope];
      const len = Math.max(0, ...ids.map(id => (K.spark[id] || []).length));
      spark(el, Array.from({ length: len }, (_, i) => ids.reduce((a, id) => { const s = K.spark[id] || []; return a + (s[i - (len - s.length)] || 0); }, 0)), m.color);
    });
  }
  document.addEventListener('click', e => { const b = (e.target as HTMLElement).closest('[data-scope]'); if (b) { scope = b.getAttribute('data-scope')!; drawRibbon(); } });

  // ---------- right column ----------
  function drawRight() {
    if (!ov) return;
    setDnsStatus({ running: ov.dns.running, since: ov.dns.since, stopped: !ov.dns.running, listeners: ov.dns.listeners });
    $('lsn').innerHTML = ov.dns.listeners.map(l => {
      if (!l.enabled) return '<div class="ls off"><span class="dot"></span><b>' + LNAME[l.proto] + '</b><span>off</span></div>';
      const dot = !ov!.dns.running ? 'dot--error' : l.up ? 'dot--ok' : 'dot--warn';
      return '<div class="ls"' + (l.error ? ' title="' + esc(l.error) + '"' : '') + '><span class="dot ' + dot + '"></span><b>' + LNAME[l.proto] + '</b><span class="mono">' + esc(l.ip || '0.0.0.0') + '</span><span class="mono port">' + l.port + '</span>' + (l.proto === 'doh' ? '<span class="mono path">' + esc(l.path || '/dns-query') + '</span>' : '') + '</div>';
    }).join('');
    const h = ov.host;
    $('host-t').innerHTML = 'Host · ' + esc(h.name) + ' <span>' + esc(h.os) + ' · ' + esc(h.arch) + '</span>';
    const row = (label: string, pct: number, val: string, cls = '') => '<div class="m-row"><b>' + label + '</b><div class="meter ' + cls + (pct > 85 ? ' meter--warn' : '') + '"><i style="width:' + Math.min(100, Math.max(0, pct)).toFixed(0) + '%"></i></div><span>' + val + '</span></div>';
    $('host').innerHTML = row('CPU', h.cpu, Math.round(h.cpu) + '%')
      + row('RAM', h.ram_total ? h.ram_used / h.ram_total * 100 : 0, bytesShort(h.ram_used))
      + row('Disk', h.disk_total ? h.disk_used / h.disk_total * 100 : 0, bytesShort(h.disk_used))
      + row('Net', Math.min(100, h.net_bps * 8 / 1e9 * 100), bytesShort(h.net_bps * 8).replace(/B$/, '') + 'bps', 'meter--l7');
    const remote = ov.servers.filter(x => !x.local);
    $('nodes-t').textContent = remote.length ? 'mTLS · ' + remote.filter(x => x.status === 'ok').length + '/' + remote.length : '';
    $('nodes').innerHTML = remote.length ? remote.map((x, i) => {
      const dot = x.status === 'ok' ? 'dot--ok' : x.status === 'warn' ? 'dot--warn' : 'dot--error';
      return '<div class="n-row"><span class="dot ' + dot + '"></span><b>' + esc(x.name) + '</b><svg data-ns="' + i + '"></svg><span>' + (x.status === 'ok' ? Math.round(x.latency_ms) + 'ms · ' + bytesShort(x.traffic_24h) : x.late ? 'late ' + x.late + 's' : 'down') + '</span></div>';
    }).join('') : '<div class="empty" style="padding:12px 0">No nodes yet. <a href="nodes">Add one</a> to forward from more servers.</div>';
    document.querySelectorAll<SVGElement>('[data-ns]').forEach(el => { const x = remote[+el.getAttribute('data-ns')!]; spark(el, x.spark, x.status === 'ok' ? ['s1', 's2', 's3'][+el.getAttribute('data-ns')! % 3] : 'warn'); });
    const m = ov.mix, t = m.total || 1, mix = $('mix').children as HTMLCollectionOf<HTMLElement>;
    const pc = [m.l7, m.l4, m.direct].map(v => Math.round(v / t * 100));
    if (!m.total) { pc[0] = pc[1] = 0; pc[2] = 100; }
    pc.forEach((v, i) => { mix[i].style.width = v + '%'; mix[i].textContent = v >= 8 && m.total ? v + '%' : ''; });
    $('mix-t').textContent = short(m.total) + ' answers';
    $('mix-up').textContent = m.p50 + ' / ' + m.p95 + ' ms';
    $('mix-nx').textContent = (m.total ? (m.nx / m.total * 100).toFixed(1) : '0') + '%';
    const top = ov.top_sni, max = top.length ? top[0].n : 1;
    $('sni').innerHTML = top.length ? top.map(x => '<div class="sni-row"><span class="mono" title="' + esc(x.v) + '">' + esc(x.v) + '</span><div class="meter meter--l7"><i style="width:' + Math.max(4, x.n / max * 100) + '%"></i></div><b>' + short(x.n) + '</b></div>').join('') : '<div class="empty" style="padding:12px 0">No Layer 7 connections in the last hour</div>';
  }
  function drawHist() {
    if (!ov) return;
    const H = ov.hist, max = Math.max(1, ...H.map(c => c[0] + c[1] + c[2])), sc = 64 / max;
    $('hist').innerHTML = H.map(c => '<div class="col"><i style="height:' + (c[1] * sc) + 'px;background:var(--s2)"></i><i style="height:' + (c[2] * sc) + 'px;background:var(--s3)"></i><i style="height:' + (c[0] * sc) + 'px;background:var(--off);opacity:.55"></i></div>').join('');
  }
  async function loadOverview() {
    try {
      ov = await get<Overview>('overview');
      drawRibbon(); drawRight(); drawHist();
    } catch { /* retry */ }
  }
  void loadOverview();
  setInterval(() => { if (!document.hidden) loadOverview(); }, 3000);
  setInterval(async () => { try { nodes = await get('nodes'); } catch { /* ignore */ } }, 30000);

  // ---------- live log ----------
  const body = $('log'), bar = $('log-pg'), notice = $('log-status');
  const initialSize = 50, batchSize = 500;
  let buf: Q[] = [], last = 0, mode: number | 'fit' = 50, size = 50, seg = '';
  let extra: Q[] = [], filling = false, first = true, liveFailed = false, filterRequest = 0;
  let page = 1, fresh = 0, busy = false, historyFailed = false;
  let history: { pages: Q[][]; next: number } | null = null;
  let lastRendered = '';
  const keep = (q: Q) => !seg || (seg === 'px' ? q.layer_name !== 'DIRECT' : q.layer_name === seg);

  function render(q: Q): string {
    const cls = q.layer_name === 'L7' ? 'l7' : q.layer_name === 'L4' ? 'l4' : 'direct';
    const ans = q.rcode_name !== 'NOERROR' ? '<span style="color:var(--error)">' + esc(q.rcode_name) + '</span>' : q.layer_name === 'DIRECT' ? 'direct' : esc(q.layer_name) + ' ' + esc(nName(q.node_id));
    const g = gName(q.group_id);
    return '<div class="log-row" data-query-id="' + q.id + '"><span class="mk ' + cls + '"></span><span class="t" title="' + dateTime(q.ts) + '">' + clock(q.ts) + '</span>' + country(q.cc) + '<span>' + esc(q.client) + '</span><span class="q" title="' + esc(q.answer) + '">' + esc(q.name) + (g ? '<span class="svc">' + esc(g) + '</span>' : '') + '</span><span class="t">' + esc(q.type_name) + '</span><span class="ans ' + cls + '">' + ans + '</span><span class="t">' + q.ms + '</span></div>';
  }
  function fit(): number {
    const row = body.querySelector('.log-row');
    const height = row?.getBoundingClientRect().height || (window.matchMedia('(max-width:760px)').matches ? 50 : 30);
    return Math.max(5, Math.min(initialSize, Math.floor(body.clientHeight / height)));
  }
  function liveRows(): Q[] {
    const recent = buf.filter(keep), seen = new Set(recent.map(q => q.id));
    return recent.concat(extra.filter(q => keep(q) && !seen.has(q.id))).sort((a, b) => b.id - a.id).slice(0, size);
  }
  function older(before: number, limit: number) {
    const filter = seg ? { f: [{ k: 'mode', vals: seg === 'px' ? ['L4', 'L7'] : [seg] }] } : {};
    return post<{ rows: Q[]; next: number }>('logs/dns/list', { before, limit, filter, live: true });
  }
  function draw() {
    const rows = history ? history.pages[page - 1] : liveRows();
    const html = rows.length ? rows.map(render).join('') : '<div class="log-empty">' +
      (first || filling ? 'Loading DNS queries…' : liveFailed ? 'Could not load DNS queries. Retrying…' :
        seg ? 'No matching queries.' : 'No queries yet. Point a device’s DNS at this server and they appear here.') + '</div>';
    if (html !== lastRendered) {
      body.innerHTML = html;
      lastRendered = html;
    }
    body.classList.toggle('frozen', !!history);
    const loading = String(busy || first || filling);
    if (body.getAttribute('aria-busy') !== loading) body.setAttribute('aria-busy', loading);
    const total = history ? history.pages.reduce((n, p) => n + p.length, 0) : rows.length;
    const more = history ? history.next > 0 : rows.length > 0;
    const status = busy ? 'Loading older queries…' :
      historyFailed ? 'Could not load older queries. Use Next page to retry.' :
      more && (!history || page === history.pages.length) ? 'Scroll to the end or choose Next page for older queries.' :
      history && page === history.pages.length ? 'End of available history.' : '';
    if (notice.textContent !== status) notice.textContent = status;
    pager(bar, {
      total, page, size, mode, sizes: ['fit', 10, 20, 50, 100], live: !history, fresh, more: more && (!history || page === history.pages.length),
      approx: more, onChange: change, onLive: reset,
    });
  }
  async function fill() {
    if (first || (!seg && size <= initialSize) || liveRows().length >= size) return;
    const request = ++filterRequest;
    filling = true;
    draw();
    try {
      const oldest = buf[buf.length - 1]?.id || 0;
      const data = await older(oldest, size);
      if (request === filterRequest) extra = data.rows;
    } catch { /* the live feed still works */ }
    finally {
      if (request === filterRequest) {
        filling = false;
        draw();
      }
    }
  }
  function reset() {
    ++filterRequest;
    filling = busy = historyFailed = false;
    history = null;
    extra = [];
    page = 1;
    fresh = 0;
    size = mode === 'fit' ? fit() : mode;
    body.scrollTop = 0;
    draw();
    void fill();
  }
  async function change(p: number, s: number | 'fit') {
    if (s !== mode) { mode = s; reset(); return; }
    if (p === page || busy) return;
    if (!history) {
      const rows = liveRows();
      if (p !== 2 || !rows.length) return;
      history = { pages: [rows], next: rows[rows.length - 1].id };
      ++filterRequest;
      filling = false;
    }
    if (p <= history.pages.length) { page = p; draw(); body.scrollTop = 0; return; }
    if (p !== history.pages.length + 1 || !history.next) return;
    const frozen = history;
    busy = true;
    historyFailed = false;
    draw();
    try {
      // If the filtered first page was short, complete it before starting page two.
      const current = frozen.pages[frozen.pages.length - 1];
      const deficit = frozen.pages.length === 1 ? size - current.length : 0;
      const data = await older(frozen.next, size + deficit);
      if (history !== frozen) return;
      const fillCount = Math.min(deficit, data.rows.length);
      current.push(...data.rows.slice(0, fillCount));
      const rows = data.rows.slice(fillCount);
      frozen.next = data.next;
      if (rows.length) { frozen.pages.push(rows); page = p; }
      if (rows.length) body.scrollTop = 0;
    } catch {
      if (history === frozen) historyFailed = true;
    } finally {
      if (history === frozen) {
        busy = false;
        draw();
      }
    }
  }
  async function poll() {
    let delay = 1000;
    try {
      if (!document.hidden) {
        const rows = await get<Q[]>('logs/live?after=' + last + '&n=' + (last ? batchSize : initialSize) + '&ordered=1');
        const init = first;
        first = liveFailed = false;
        if (rows.length) {
          delay = last && rows.length === batchSize ? 100 : 1000;
          last = rows[rows.length - 1].id;
          buf = rows.reverse().concat(buf).slice(0, 100);
          if (history) fresh += rows.filter(keep).length;
        }
        draw();
        if (init) void fill();
      }
    } catch {
      first = false;
      liveFailed = true;
      draw();
    } finally { window.setTimeout(poll, delay); }
  }
  draw();
  void poll();
  void Promise.all([get<typeof groups>('groups'), get<typeof nodes>('nodes')]).then(([g, n]) => {
    groups = g; nodes = n; draw();
  }).catch(() => { /* names can be unavailable while the log is live */ });
  body.addEventListener('scroll', () => {
    if ((history && page === history.pages.length && !history.next) || busy || historyFailed || body.scrollTop <= 0 || body.scrollHeight - body.scrollTop - body.clientHeight > 8) return;
    void change(page + 1, mode);
  });
  let rt = 0;
  window.addEventListener('resize', () => {
    if (mode !== 'fit' || history) return;
    clearTimeout(rt);
    rt = window.setTimeout(() => { size = fit(); draw(); }, 150);
  });
  $('lseg').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest('button'); if (!b) return;
    seg = b.getAttribute('data-v') || '';
    $('lseg').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    reset();
  });
});
