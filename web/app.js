// Dashboard. No framework; all text is inserted with textContent (report content is untrusted).
// The board at the top is read-only and public; signing in with a program token unlocks decisions.
const $ = (id) => document.getElementById(id);
const tx = (h) => `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${h}`;
const TOKEN_PREFIX = 'Bea' + 'rer';
let session = JSON.parse(sessionStorage.getItem('bg-session') ?? 'null');

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { 'content-type': 'application/json', authorization: `${TOKEN_PREFIX} ${session.token}` },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.message ?? `HTTP ${res.status}`);
  return body;
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function link(text, href) {
  const a = el('a', text);
  a.href = href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}

function chainCell(r) {
  const chain = el('td');
  if (r.auditTx) chain.append(link('audit', tx(r.auditTx)));
  if (r.payoutTx) chain.append(' · ', link('payout', tx(r.payoutTx)));
  return chain;
}

// ---------------------------------------------------------------- public board

function publicRow(r) {
  const tr = document.createElement('tr');
  tr.append(el('td', new Date(r.createdAt).toLocaleString()));
  tr.append(el('td', r.title), el('td', r.severity, `sev ${r.severity}`), el('td', r.agentToken),
    el('td', r.pseudonymPrefix, 'mono'), el('td', r.status, `status ${r.status}`), chainCell(r));
  return tr;
}

async function loadPublic(programId) {
  const { programs } = await (await fetch('/board')).json();
  if (!programs.length) {
    $('publicName').textContent = 'No programs yet';
    $('publicCounts').textContent = '';
    return;
  }
  const p = programs.find((x) => x.programId === programId) ?? programs[0];
  const board = await (await fetch(`/programs/${encodeURIComponent(p.programId)}/board`)).json();
  $('publicName').textContent = board.name;
  const paid = board.reports.filter((r) => r.status === 'paid').length;
  const banned = board.reports.filter((r) => r.status === 'banned').length;
  $('publicCounts').textContent = `${board.reports.length} reports · ${paid} paid · ${banned} banned`;

  const facts = (node, rows) => {
    node.replaceChildren(...rows.flatMap(([k, v]) => {
      const dt = el('dt', k);
      const dd = el('dd');
      if (v instanceof Node) dd.append(v); else dd.textContent = v;
      return [dt, dd];
    }));
  };
  const ccd = (m) => `${(Number(m) / 1e6).toFixed(Number(m) % 1e6 ? 6 : 2)} CCD`;
  facts($('programFacts'), [
    ['Repo', board.repo ?? '—'],
    ['Program id', board.programId],
    ['Max open per human', String(board.maxOpenPerHuman)],
  ]);
  const bounties = board.bountiesMicroCcd ?? {};
  $('bountyRows').replaceChildren(...['low', 'medium', 'high', 'critical'].map((sev) => {
    const tr = el('tr');
    tr.append(el('td', sev, `sev ${sev}`), el('td', ccd(bounties[sev] ?? '0')));
    return tr;
  }));

  const [health, wk] = await Promise.all([
    (await fetch('/health')).json(),
    (await fetch('/.well-known/bounty-gate.json')).json(),
  ]);
  const acct = health.gateAccount ?? '';
  facts($('gateFacts'), [
    ['Network', 'Concordium testnet'],
    ['Gate account', link(`${acct.slice(0, 6)}…${acct.slice(-6)}`, `https://testnet.ccdscan.io/?dcount=1&dentity=account&daddress=${acct}`)],
    ['Attestation key', el('span', `${(wk.attestationKey?.publicKey ?? '').slice(0, 12)}…`, 'mono')],
    ['Protocol', wk.protocol ?? 'bounty-gate/v1'],
  ]);
  $('publicRows').replaceChildren(...board.reports.map(publicRow));
}

// ---------------------------------------------------------------- maintainer board

function decisionButton(r, decision, label) {
  const b = el('button', label, `act ${decision}`);
  b.type = 'button';
  b.onclick = async () => {
    if (decision === 'ban' && !confirm('Ban the human behind this report from this program? This applies to all their accounts and agents.')) return;
    try {
      await api(`/reports/${r.reportId}/decision`, { method: 'POST', body: JSON.stringify({ decision }) });
      await load();
      await loadPublic(r.programId);
    } catch (e) {
      $('error').textContent = e.message;
    }
  };
  return b;
}

function row(r) {
  const tr = document.createElement('tr');
  tr.append(el('td', new Date(r.createdAt).toLocaleString()));
  const title = el('td');
  const open = el('button', r.title, 'linkish');
  open.type = 'button';
  open.onclick = () => {
    $('dTitle').textContent = `${r.title} (${r.reportId})`;
    $('dBody').textContent = r.body;
    $('detail').showModal();
  };
  title.append(open);
  tr.append(title, el('td', r.severity, `sev ${r.severity}`), el('td', r.agentToken), el('td', r.pseudonymPrefix, 'mono'), el('td', r.status, `status ${r.status}`));
  tr.append(chainCell(r));
  const actions = el('td', undefined, 'actions');
  if (r.status === 'pending') actions.append(decisionButton(r, 'valid', 'Valid'), decisionButton(r, 'invalid', 'Invalid'));
  if (r.status === 'pending' || r.status === 'invalid') actions.append(decisionButton(r, 'ban', 'Ban human'));
  if (r.status === 'valid') actions.append(el('span', 'ready to pay', 'hint'));
  tr.append(actions);
  return tr;
}

async function load() {
  $('error').textContent = '';
  const prog = await (await fetch(`/programs/${encodeURIComponent(session.programId)}`)).json();
  const { reports } = await api(`/programs/${encodeURIComponent(session.programId)}/reports`);
  $('programName').textContent = prog.name ?? session.programId;
  const pending = reports.filter((r) => r.status === 'pending').length;
  $('counts').textContent = `${reports.length} reports, ${pending} waiting for a decision`;
  $('rows').replaceChildren(...reports.map(row));
  $('board').hidden = false;
  $('public').hidden = true;
  $('signin').hidden = true;
}

$('login').onsubmit = async (ev) => {
  ev.preventDefault();
  session = { programId: $('programId').value.trim(), token: $('token').value.trim() };
  try {
    await load();
    sessionStorage.setItem('bg-session', JSON.stringify(session));
  } catch (e) {
    $('error').textContent = e.message;
  }
};
$('refresh').onclick = () => load().catch((e) => { $('error').textContent = e.message; });
$('publicRefresh').onclick = () => loadPublic().catch((e) => { $('error').textContent = e.message; });
$('signout').onclick = () => {
  sessionStorage.removeItem('bg-session');
  session = null;
  $('board').hidden = true;
  $('public').hidden = false;
  $('signin').hidden = false;
  loadPublic().catch((e) => { $('error').textContent = e.message; });
};
loadPublic().catch((e) => { $('error').textContent = e.message; });
if (session) load().catch(() => { sessionStorage.removeItem('bg-session'); session = null; });
