// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Terraform en laboratoire : lecture d'un sous-ensemble de HCL, contrôles, plan, application et historique.
// Rien n'est envoyé à un fournisseur Cloud : l'état est gardé dans le navigateur.
import { parseCidr, inNet } from '../ip.js';
function lexer(s) {
  const T = []; let i = 0, n = 1; const err = m => { throw new Error(`Ligne ${n} : ${m}`); };
  while (i < s.length) { const c = s[i]; if (c === '\n') { T.push({ k: 'nl', n: n++ }); i++; } else if (/\s/.test(c)) i++; else if (c === '#' || s.startsWith('//', i)) { while (i < s.length && s[i] !== '\n') i++; } else if (s.startsWith('/*', i)) { const j = s.indexOf('*/', i); if (j < 0) err('commentaire non fermé'); n += s.slice(i, j).split('\n').length - 1; i = j + 2; }
    else if (c === '"') { let j = i + 1, v = ''; while (s[j] !== '"') { if (j >= s.length || s[j] === '\n') err('guillemet fermant manquant'); if (s[j] === '\\') { v += { n: '\n', t: '\t' }[s[j + 1]] ?? s[j + 1]; j += 2; } else v += s[j++]; } if (v.includes('${')) err('interpolation ${…} non prise en charge ici'); T.push({ k: 'str', v, n }); i = j + 1; }
    else if (/[\d-]/.test(c)) { const m = /^-?\d+(\.\d+)?/.exec(s.slice(i)); if (!m) err(`caractère inattendu « ${c} »`); T.push({ k: 'num', v: +m[0], n }); i += m[0].length; } else if (/[A-Za-z_]/.test(c)) { const m = /^[\w.-]+/.exec(s.slice(i)); T.push({ k: 'id', v: m[0], n }); i += m[0].length; } else if ('{}[]=,'.includes(c)) { T.push({ k: c, n }); i++; } else err(`caractère inattendu « ${c} »`); } return T;
}
export function hcl(txt) {
  const T = lexer(String(txt)); let i = 0; const err = (m, t = T[i]) => { throw new Error(`Ligne ${t?.n ?? T.at(-1)?.n ?? 1} : ${m}`); }, nl = () => { while (T[i]?.k === 'nl') i++; };
  const val = () => { nl(); const t = T[i++]; if (!t) err('valeur attendue'); if (t.k === 'str' || t.k === 'num') return t.v; if (t.k === 'id') return t.v === 'true' ? true : t.v === 'false' ? false : t.v === 'null' ? null : { ref: t.v }; if (t.k === '[') { const o = []; for (nl(); T[i]?.k !== ']'; nl()) { o.push(val()); nl(); if (T[i]?.k === ',') i++; else if (T[i]?.k !== ']') err('virgule ou ] attendu'); } i++; return o; } if (t.k === '{') return corps(true); err('valeur attendue', t); };
  function corps(objet) { const o = {}, b = []; for (nl(); T[i]?.k !== '}'; nl()) { const t = T[i++]; if (!t) err('accolade fermante manquante'); if (t.k !== 'id' && !(objet && t.k === 'str')) err('nom d\'argument attendu', t); if (T[i]?.k === '=') { i++; if (Object.hasOwn(o, t.v)) err(`argument « ${t.v} » en double`, t); o[t.v] = val(); if (!['nl', '}', ','].includes(T[i]?.k)) err('fin de ligne attendue'); if (T[i].k === ',') i++; } else if (T[i]?.k === '{') { i++; b.push([t.v, corps()]); } else err(`= ou { attendu après « ${t.v} »`); } i++; for (const [k, v] of b) (o[k] ??= []).push(v); return o; }
  const R = {}, autres = []; for (nl(); i < T.length; nl()) { const t = T[i++]; if (t.k !== 'id') err('bloc attendu', t); const L = []; while (T[i]?.k === 'str') L.push(T[i++].v); if (T[i]?.k !== '{') err('{ attendu'); i++; const c = corps(); if (t.v === 'resource') { if (L.length !== 2) err('resource attend un type et un nom', t); const k = L.join('.'); if (R[k]) err(`ressource ${k} déclarée deux fois`, t); R[k] = c; } else if (['terraform', 'provider', 'output', 'variable', 'locals'].includes(t.v)) autres.push(t.v); else err(`bloc « ${t.v} » non pris en charge`, t); } return { R, autres };
}
// Arguments obligatoires et arguments dont le changement impose de recréer la ressource.
export const TYPES = {
  aws_vpc: { req: ['cidr_block'], neuf: ['cidr_block'], opt: ['enable_dns_hostnames'] }, aws_subnet: { req: ['vpc_id', 'cidr_block'], neuf: ['vpc_id', 'cidr_block', 'availability_zone'], opt: ['map_public_ip_on_launch', 'availability_zone'] }, aws_internet_gateway: { req: [], neuf: [], opt: ['vpc_id'] }, aws_eip: { req: [], neuf: ['domain'], opt: ['domain'] }, aws_nat_gateway: { req: ['subnet_id'], neuf: ['subnet_id', 'allocation_id'], opt: ['allocation_id'] },
  aws_route_table: { req: ['vpc_id'], neuf: ['vpc_id'], opt: ['route'] }, aws_route_table_association: { req: ['subnet_id', 'route_table_id'], neuf: ['subnet_id'], opt: [] }, aws_security_group: { req: [], neuf: ['vpc_id', 'name', 'description'], opt: ['vpc_id', 'name', 'description', 'ingress', 'egress'] }, aws_instance: { req: ['ami', 'instance_type'], neuf: ['ami', 'subnet_id'], opt: ['subnet_id', 'vpc_security_group_ids'] },
};
const refs = v => v == null ? [] : v.ref ? [v.ref] : typeof v === 'object' ? Object.values(v).flatMap(refs) : [];
export function valider(txt) {
  let P; try { P = hcl(txt); } catch (e) { return { ok: false, erreurs: [e.message], alertes: [], R: {} }; } const e = [], w = [], R = P.R;
  for (const [k, a] of Object.entries(R)) { const [t] = k.split('.'), D = TYPES[t]; if (!D) { e.push(`${k} : type non pris en charge par ce laboratoire.`); continue; } for (const q of D.req) if (a[q] === undefined) e.push(`${k} : argument obligatoire manquant « ${q} ».`); for (const q of Object.keys(a)) if (![...D.req, ...D.opt, 'tags', 'depends_on'].includes(q)) e.push(`${k} : argument inconnu « ${q} ».`); for (const f of refs(a)) { const c = f.split('.'); if (c[0] === 'var' || c[0] === 'local' || c[0] === 'data') e.push(`${k} : « ${f} » n'est pas pris en charge ici.`); else if (!R[c.slice(0, 2).join('.')]) e.push(`${k} : référence à une ressource absente, « ${f} ».`); } }
  const net = v => { const p = typeof v === 'string' && parseCidr(v); return p && (p.len === 0 || p.len === 32 || p.ip % 2 ** (32 - p.len) === 0) ? p : null; }, S = Object.entries(R).filter(([k]) => k.startsWith('aws_subnet.'));
  for (const [k, a] of Object.entries(R)) if (/^aws_(vpc|subnet)\./.test(k) && a.cidr_block !== undefined) { const p = net(a.cidr_block); if (!p) e.push(`${k} : « ${a.cidr_block} » n'est pas un réseau CIDR valide.`); else if (p.len < 16 || p.len > 28) e.push(`${k} : AWS accepte un masque de /16 à /28.`); }
  S.forEach(([k, a], i) => { const p = net(a.cidr_block), V = a.vpc_id?.ref && R[a.vpc_id.ref.split('.').slice(0, 2).join('.')], q = V && net(V.cidr_block); if (p && q && !(p.len >= q.len && inNet(p.ip, q.ip, q.len))) e.push(`${k} : ${a.cidr_block} est hors du VPC ${V.cidr_block}.`); for (const [k2, b] of S.slice(0, i)) { const z = net(b.cidr_block); if (p && z && a.vpc_id?.ref === b.vpc_id?.ref && inNet(p.ip, z.ip, Math.min(p.len, z.len))) e.push(`${k} : chevauche ${k2}.`); } });
  for (const [k, a] of Object.entries(R)) if (k.startsWith('aws_security_group.')) for (const g of [].concat(a.ingress ?? [])) if ([].concat(g.cidr_blocks ?? []).includes('0.0.0.0/0')) for (const [p, n] of [[22, 'SSH'], [3389, 'RDP']]) if (g.protocol === '-1' || (g.from_port <= p && g.to_port >= p)) w.push(`${k} : ${n} ouvert à tout Internet.`);
  if (!e.length) { try { ordre(R); } catch (x) { e.push(x.message); } } return { ok: !e.length, erreurs: e, alertes: w, R };
}
export function ordre(R) { const o = [], vu = {}, v = (k, ch) => { if (vu[k] === 2) return; if (vu[k] === 1) throw new Error(`Dépendance circulaire : ${[...ch, k].join(' → ')}`); vu[k] = 1; for (const f of refs(R[k])) v(f.split('.').slice(0, 2).join('.'), [...ch, k]); vu[k] = 2; o.push(k); }; Object.keys(R).forEach(k => v(k, [])); return o; }
const J = v => v === undefined ? '' : v?.ref ?? JSON.stringify(v, (k, x) => x?.ref ? x.ref : x);
export function plan(etat, R) {
  const o = []; for (const k of ordre(R)) { const a = etat[k], b = R[k], D = TYPES[k.split('.')[0]]; if (!a) { o.push({ k, act: 'create', ch: Object.keys(b).map(q => [q, '', J(b[q])]) }); continue; } const ch = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(q => J(a[q]) !== J(b[q])).map(q => [q, J(a[q]), J(b[q])]); const touche = refs(b).some(f => o.some(x => x.act === 'replace' && x.k === f.split('.').slice(0, 2).join('.')) && D.neuf.some(q => refs(b[q]).includes(f))); if (ch.length || touche) o.push({ k, act: touche || ch.some(([q]) => D.neuf.includes(q)) ? 'replace' : 'update', ch }); }
  for (const k of Object.keys(etat).filter(k => !R[k]).reverse()) o.push({ k, act: 'destroy', ch: [] }); const n = a => o.filter(x => x.act === a).length; return { l: o, add: n('create') + n('replace'), change: n('update'), destroy: n('destroy') + n('replace') };
}
// Chaîne d'intégration : chaque étape dépend du résultat de la précédente.
export function pipeline(txt, etat, { principal = false } = {}) {
  const E = [], add = (nom, etat_, log) => (E.push({ nom, etat: etat_, log }), etat_ === 'ok'), mal = String(txt).split('\n').map((l, i) => /\t|\s+$/.test(l) || (/^ */.exec(l)[0].length % 2) ? i + 1 : 0).filter(Boolean); let bon = add('terraform fmt -check', mal.length ? 'ko' : 'ok', mal.length ? `Mise en forme à revoir, ligne${mal.length > 1 ? 's' : ''} ${mal.slice(0, 8).join(', ')}.` : 'Mise en forme correcte.'); const v = valider(txt); let p = null;
  bon = bon ? add('terraform validate', v.ok ? 'ok' : 'ko', v.ok ? 'Success! The configuration is valid.' : v.erreurs.join('\n')) : (add('terraform validate', 'saute', 'Étape non lancée.'), false); bon = bon ? add('Contrôle de sécurité', v.alertes.length ? 'ko' : 'ok', v.alertes.join('\n') || 'Aucune exposition détectée.') : (add('Contrôle de sécurité', 'saute', 'Étape non lancée.'), false);
  if (bon) { p = plan(etat, v.R); add('terraform plan', 'ok', p.l.length ? `Plan: ${p.add} to add, ${p.change} to change, ${p.destroy} to destroy.` : 'No changes. Your infrastructure matches the configuration.'); } else add('terraform plan', 'saute', 'Étape non lancée.'); add('terraform apply', bon && principal ? 'ok' : 'saute', bon ? principal ? 'Apply complete!' : 'Réservé à la branche main, après relecture de la pull request.' : 'Étape non lancée.'); return { E, ok: bon, plan: p, R: v.R };
}
// Écrit l'architecture du module Cloud (AWS) en HCL.
export function depuisCloud(C) {
  const n = s => s.replace(/[^\w]/g, '_'), sg = Object.entries(C.sg), b = x => `    from_port   = ${x.proto === 'tout' ? 0 : x.a}\n    to_port     = ${x.proto === 'tout' ? 0 : x.b}\n    protocol    = "${x.proto === 'tout' ? '-1' : x.proto}"\n    cidr_blocks = ["${x.cidr}"]\n`;
  return `# Architecture ${C.nom}, générée depuis le module Cloud\nresource "aws_vpc" "main" {\n  cidr_block           = "${C.cidr}"\n  enable_dns_hostnames = true\n}\n\n${C.igw ? 'resource "aws_internet_gateway" "igw" {\n  vpc_id = aws_vpc.main.id\n}\n\n' : ''}${C.subnets.map(s => `resource "aws_subnet" "${n(s.nom)}" {\n  vpc_id     = aws_vpc.main.id\n  cidr_block = "${s.cidr}"\n}\n`).join('\n')}\nresource "aws_eip" "nat" {\n  domain = "vpc"\n}\n\nresource "aws_nat_gateway" "nat" {\n  allocation_id = aws_eip.nat.id\n  subnet_id     = aws_subnet.${n(C.nat.subnet)}.id\n}\n\n${C.subnets.map(s => { const r = (C.routes[s.rt] || []).filter(x => (x.via === 'igw' && C.igw) || x.via === 'nat'); return `resource "aws_route_table" "${n(s.nom)}" {\n  vpc_id = aws_vpc.main.id\n${r.map(x => `\n  route {\n    cidr_block = "${x.dst}"\n    ${x.via === 'igw' ? 'gateway_id = aws_internet_gateway.igw.id' : 'nat_gateway_id = aws_nat_gateway.nat.id'}\n  }\n`).join('')}}\n\nresource "aws_route_table_association" "${n(s.nom)}" {\n  subnet_id      = aws_subnet.${n(s.nom)}.id\n  route_table_id = aws_route_table.${n(s.nom)}.id\n}\n`; }).join('\n')}\n${sg.map(([k, l]) => `resource "aws_security_group" "${n(k.replace(/^sg-/, ''))}" {\n  name   = "${k.replace(/^sg-/, '')}"\n  vpc_id = aws_vpc.main.id\n${l.in.map(x => `\n  ingress {\n${b(x)}  }\n`).join('')}${l.out.map(x => `\n  egress {\n${b(x)}  }\n`).join('')}}\n`).join('\n')}`;
}
export const WORKFLOW = `name: Terraform
on:
  pull_request:
    paths: ["infra/**"]
  push:
    branches: [main]
    paths: ["infra/**"]
permissions:
  contents: read
  id-token: write # connexion à AWS par OIDC, sans clé stockée dans GitHub
concurrency:
  group: terraform
jobs:
  controle:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: infra
    steps:
      - uses: actions/checkout@v5
      - uses: hashicorp/setup-terraform@v3
      - run: terraform fmt -check -recursive
      - run: terraform init -backend=false
      - run: terraform validate
  application:
    needs: controle
    if: github.ref == 'refs/heads/main' && github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: production # demande une approbation manuelle si elle est configurée
    defaults:
      run:
        working-directory: infra
    steps:
      - uses: actions/checkout@v5
      - uses: hashicorp/setup-terraform@v3
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: \${{ vars.AWS_ROLE_ARN }}
          aws-region: eu-west-3
      - run: terraform init
      - run: terraform plan -out=tfplan
      - run: terraform apply tfplan
`;
