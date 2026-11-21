// Maintainer dashboard. No framework; all text is inserted with textContent (report content is untrusted).
const $ = (id) => document.getElementById(id);
const tx = (h) => `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${h}`;
let session = JSON.parse(sessionStorage.getItem('bg-session') ?? 'null');

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${session.token}` },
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

function decisionButton(r, decision, label) {
  const b = el('button', label, `act ${decision}`);
  b.type = 'button';
  b.onclick = async () => {
    if (decision === 'ban' && !confirm('Ban the human behind this report from this program? This applies to all their accounts and agents.')) return;
    try {
      await api(`/reports/${r.reportId}/decision`, { method: 'POST', body: JSON.stringify({ decision }) });
      await load();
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
  const chain = el('td');
  chain.append(link('audit', tx(r.auditTx)));
  if (r.payoutTx) chain.append(' · ', link('payout', tx(r.payoutTx)));
  tr.append(chain);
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
  $('login').hidden = true;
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
if (session) load().catch(() => sessionStorage.removeItem('bg-session'));
