// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Outils d'adressage IPv4. Une adresse est un entier non signé sur 32 bits.
export const ip2n = s => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s || '');
  if (!m || m.slice(1).some(o => +o > 255)) return null;
  return ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0;
};
export const n2ip = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
export const mask = l => l ? (0xffffffff << (32 - l)) >>> 0 : 0;
export const maskStr = l => n2ip(mask(l));
export const wildStr = l => n2ip(~mask(l) >>> 0);
export const netOf = (n, l) => (n & mask(l)) >>> 0;
export const inNet = (n, net, l) => netOf(n, l) === netOf(net, l);
export const bcast = (n, l) => (netOf(n, l) | ~mask(l)) >>> 0;
export const cidr = (n, l) => n2ip(n) + '/' + l;
export const wmatch = (n, base, wc) => ((n ^ base) & ~wc) === 0;
export const maskLen = s => {
  const n = ip2n(s); if (n === null) return null;
  for (let l = 0; l <= 32; l++) if (mask(l) === n) return l;
  return null;
};
export const parseCidr = s => {
  const [a, l] = String(s).split('/'); const n = ip2n(a);
  return n === null || l === undefined || !/^\d+$/.test(l) || +l > 32 ? null : { ip: n, len: +l };
};
export const macDot = m => m.slice(0, 4) + '.' + m.slice(4, 8) + '.' + m.slice(8);
export const macColon = m => m.match(/../g).join(':');
export const macDash = m => m.toUpperCase().match(/../g).join('-');
// "1,10,20-22" -> [1,10,20,21,22] ; null si invalide
export const vlanList = s => {
  const out = new Set();
  for (const p of String(s).split(',')) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(p); if (!m) return null;
    const a = +m[1], b = +(m[2] || a); if (a < 1 || b > 4094 || b < a) return null;
    for (let i = a; i <= b; i++) out.add(i);
  }
  return [...out].sort((a, b) => a - b);
};
export const vlanStr = l => {
  const o = [];
  for (let i = 0; i < l.length; i++) {
    let j = i; while (l[j + 1] === l[j] + 1) j++;
    o.push(j > i + 1 ? l[i] + '-' + l[j] : j > i ? l[i] + ',' + l[j] : '' + l[i]); i = j;
  }
  return o.join(',');
};
