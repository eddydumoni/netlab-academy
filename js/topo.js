// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Affichage de la topologie : équipements déplaçables, câbles avec voyants, paquets animés.
import { cp, opTrunk } from './moteur.js'; import { n2ip } from './ip.js';
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const ICO = {
  router: '<circle class="face" r="27"/><path class="gl" d="M-17 0h11m-4-4 4 4-4 4M17 0H6m4-4L6 0l4 4M0-6v-11m-4 4 4-4 4 4M0 6v11m-4-4 4 4 4-4"/>',
  switch: '<rect class="face" x="-34" y="-18" width="68" height="36" rx="4"/><path class="gl" d="M-24-6H4m-5-5 5 5-5 5M24 6H-4m5-5-5 5 5 5"/>',
  firewall: '<rect class="face" x="-29" y="-23" width="58" height="46" rx="3"/><path class="gl" d="M-29-8h58M-29 8h58M-10-23v15M12-23v15M0-8V8M-19-8V8M19-8V8M-10 8v15M12 8v15"/>',
  linux: '<rect class="face" x="-25" y="-21" width="50" height="34" rx="3"/><path class="gl" d="M-13 23h26M0 13v10M-16-11l6 6-6 6M-5 3h11"/>',
  windows: '<rect class="face" x="-25" y="-21" width="50" height="34" rx="3"/><path class="gl" d="M-13 23h26M0 13v10M-12-13h10v8h-10zM3-13h10v8H3zM-12-1h10v7h-10zM3-1h10v7H3z"/>',
  server: '<rect class="face" x="-19" y="-28" width="38" height="54" rx="3"/><path class="gl" d="M-19-10h38M-19 8h38M-11-19h12M-11-1h12M-11 17h12M11-19h.1M11-1h.1M11 17h.1"/>',
};
const pn = n => n.replace('GigabitEthernet', 'Gi').replace('Ethernet0', 'Eth0');
export class Topo {
  constructor(host, o) {
    this.o = o; this.host = host; this.sel = null; host.insertAdjacentHTML('afterbegin', '<svg class="net" role="group" aria-label="Topologie du réseau"><g class="ls"></g><g class="ds"></g><g class="ps" pointer-events="none"></g></svg>'); this.svg = host.querySelector('svg.net');
    this.ro = new ResizeObserver(() => this.draw()); this.ro.observe(host);
    const s = this.svg; s.addEventListener('pointerdown', e => this.down(e)); s.addEventListener('pointermove', e => this.move(e)); s.addEventListener('pointerup', e => this.upp(e)); s.addEventListener('pointercancel', () => { this.g = null; });
    s.addEventListener('dblclick', e => { const d = e.target.closest('.dev'); if (d) o.open?.(d.dataset.id); });
    s.addEventListener('keydown', e => { if (e.key !== 'Enter' && e.key !== ' ') return; const d = e.target.closest('.dev'), l = e.target.closest('.lk'); if (d || l) { e.preventDefault(); d ? o.pick(d.dataset.id, true) : o.link(l.dataset.id); } });
  }
  dead() { this.ro.disconnect(); cancelAnimationFrame(this.raf); }
  fit() {
    const D = Object.values(this.net.devs), w = this.host.clientWidth || 600, h = this.host.clientHeight || 400; if (!D.length) return this.vb = [0, 0, 1000, 1000 * h / w];
    const t = this.o.pad || 0, bot = this.o.bot ? (w < 560 ? 52 : 30) : 0, uh = h - t - bot, X = D.map(d => d.x), Y = D.map(d => d.y); let k = 1;
    for (let i = 0; i < 6; i++) k = Math.max((Math.max(...X) - Math.min(...X) + 44 + 116 * k) / w, (Math.max(...Y) - Math.min(...Y) + 78 + 38 * k) / uh, .72); // les textes gardent leur taille à l'écran
    const y0 = Math.min(...Y) - 40 - 6 * k, y1 = Math.max(...Y) + 38 + 32 * k; this.vb = [(Math.min(...X) + Math.max(...X)) / 2 - w * k / 2, (y0 + y1) / 2 - (uh / 2 + t) * k, w * k, h * k];
  }
  set(net) { this.net = net; this.g = null; this.draw(); }
  draw() {
    if (!this.net) return; if (!this.g) this.fit(); const n = this.net, c = cp(n), k = this.vb[2] / (this.host.clientWidth || 600); this.k = k; this.svg.setAttribute('viewBox', this.vb.join(' '));
    const f = (13 * k).toFixed(1), small = this.host.clientWidth < 560, act = document.activeElement?.closest?.('.dev,.lk')?.dataset.id, pair = {};
    this.path = {};
    this.svg.querySelector('.ls').innerHTML = n.links.map(l => {
      const a = n.devs[l.a.d], b = n.devs[l.b.d], key = [a.id, b.id].sort().join('|'), m = pair[key] = (pair[key] ?? -1) + 1, dx = b.x - a.x, dy = b.y - a.y, L = Math.hypot(dx, dy) || 1, tot = n.links.filter(z => [z.a.d, z.b.d].sort().join('|') === key).length, off = (m - (tot - 1) / 2) * 24 * (a.id < b.id ? 1 : -1), ox = -dy / L * off, oy = dx / L * off;
      const P = t => [a.x + dx * t + ox, a.y + dy * t + oy]; this.path[l.id] = { P, a: a.id };
      const led = (d, i, o) => { if (!c.up[d.id + '|' + i]) return 'down'; const ifc = d.ifs[c.lag[d.id + '|' + i] || i]; return ifc.sw && Object.values(c.stp[d.id] || {}).some(v => v.ports[ifc.n]?.st === 'BLK') ? 'blk' : 'up'; };
      const t = Math.min(.36, 47 / L), [x1, y1] = P(t), [x2, y2] = P(1 - t), la = led(a, l.a.i), lb = led(b, l.b.i), tl = Math.min(.42, (54 + 24 * k) / L), [u1, v1] = P(tl), [u2, v2] = P(1 - tl), q = P(0), r = P(1), s = { up: 'actif', blk: 'bloqué par le spanning tree', down: 'coupé' };
      const lab = !small && this.o.ports !== false && L > 130 * k;
      return `<g class="lk" data-id="${l.id}"><path class="hit" tabindex="0" role="button" aria-label="Câble ${esc(a.id)} ${pn(l.a.i)} vers ${esc(b.id)} ${pn(l.b.i)}, ${s[la]}" d="M${q}L${r}"/><path class="cab ${l.wan ? 'wan' : ''} ${l.down ? 'off' : ''}" d="M${q}L${r}" pointer-events="none"/><circle class="led ${la}" cx="${x1}" cy="${y1}" r="${5 * k}"/><circle class="led ${lb}" cx="${x2}" cy="${y2}" r="${5 * k}"/>${lab ? `<text x="${u1}" y="${v1 + 4 * k}" font-size="${f}">${pn(l.a.i)}</text><text x="${u2}" y="${v2 + 4 * k}" font-size="${f}">${pn(l.b.i)}</text>` : ''}</g>`;
    }).join('');
    this.svg.querySelector('.ds').innerHTML = Object.values(n.devs).map(d => {
      const i = ['linux', 'windows', 'server'].includes(d.kind) && Object.values(d.ifs)[0], sansIp = small && this.o.ports === false, ip = i && (i.ip != null ? n2ip(i.ip) + '/' + i.len : 'sans adresse');
      return `<g class="dev ${this.sel === d.id ? 'sel' : ''} ${d.power ? '' : 'off'}" data-id="${esc(d.id)}" tabindex="0" role="button" aria-label="${esc(d.id)}${ip ? ', ' + ip : ''}" transform="translate(${d.x} ${d.y})"><rect x="-34" y="-30" width="68" height="${ip ? 92 : 60}" fill="transparent"/>${ICO[d.kind]}<text ${ip ? `y="${32 + 13 * k}"` : `class="nm" x="${{ router: 22, switch: 30, firewall: 25 }[d.kind]}" y="${-24 - 2 * k}"`} font-size="${(15 * k).toFixed(1)}">${esc(d.id)}</text>${ip && !sansIp ? `<text class="ip" y="${32 + 28 * k}" font-size="${f}">${ip}</text>` : ''}</g>`;
    }).join('');
    if (act) { const z = this.svg.querySelector(`[data-id="${CSS.escape(act)}"]`); (z?.querySelector('.hit') || z)?.focus({ preventScroll: true }); }
  }
  pt(e) { const r = this.svg.getBoundingClientRect(); return [this.vb[0] + (e.clientX - r.left) * this.vb[2] / r.width, this.vb[1] + (e.clientY - r.top) * this.vb[3] / r.height]; }
  down(e) { const d = e.target.closest('.dev'), l = e.target.closest('.lk'); if (d) { const v = this.net.devs[d.dataset.id], [x, y] = this.pt(e); this.g = { id: d.dataset.id, dx: v.x - x, dy: v.y - y, sx: e.clientX, sy: e.clientY }; this.svg.setPointerCapture(e.pointerId); } else if (l) this.o.link(l.dataset.id); else this.o.bg?.(this.pt(e)); }
  move(e) { const g = this.g; if (!g) return; if (!g.on && Math.hypot(e.clientX - g.sx, e.clientY - g.sy) < 5) return; if (this.o.fixe) return; if (!g.on) this.o.before?.(); g.on = true; const [x, y] = this.pt(e), d = this.net.devs[g.id]; d.x = Math.round(x + g.dx); d.y = Math.round(y + g.dy); this.draw(); }
  upp() { const g = this.g; this.g = null; if (!g) return; if (g.on) { this.draw(); this.o.moved?.(); } else this.o.pick(g.id); }
  // Rejoue les trames de la dernière commande, regroupées par instant.
  play(trace) {
    cancelAnimationFrame(this.raf); const ps = this.svg.querySelector('.ps'); ps.innerHTML = ''; if (!trace?.length || matchMedia('(prefers-reduced-motion:reduce)').matches) return;
    const ts = [...new Set(trace.map(t => t.t.toFixed(3)))].slice(0, 26), ev = trace.filter(t => ts.includes(t.t.toFixed(3))).map(t => ({ ...t, s: ts.indexOf(t.t.toFixed(3)) })), H = Math.min(240, 3800 / ts.length), t0 = performance.now(), C = { arp: 'var(--mut)', esp: 'var(--blk)' };
    const tick = now => { const T = (now - t0) / H; ps.innerHTML = ev.filter(e => T >= e.s && T < e.s + 1 && this.path[e.l]).map(e => { const q = this.path[e.l], u = T - e.s, [x, y] = q.P(q.a === e.from ? u : 1 - u); return `<circle cx="${x}" cy="${y}" r="${6.5 * this.k}" fill="${C[e.k] || 'var(--acc)'}"/>`; }).join(''); if (T < ts.length + 1) this.raf = requestAnimationFrame(tick); else ps.innerHTML = ''; };
    this.raf = requestAnimationFrame(tick);
  }
}
