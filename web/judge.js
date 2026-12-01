// Judge page. Renders /judge.json; all text goes in through textContent.
const $ = (id) => document.getElementById(id);
const REPO = 'https://github.com/itsolaph/bounty-gate/blob/main/';

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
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

const ccd = (micro) => (micro === null || micro === undefined ? '—' : `${(Number(micro) / 1e6).toFixed(6)} CCD`);

function evidenceCell(list) {
  const td = el('td');
  (list ?? []).forEach((e, i) => {
    if (i) td.append(el('br'));
    td.append(link(e.label, e.url));
  });
  if (!list?.length) td.textContent = '—';
  return td;
}

function costRow(c) {
  const tr = el('tr');
  const what = el('td');
  what.append(el('div', c.scenario), el('div', c.note, 'hint small'));
  tr.append(what, el('td', String(c.transactions)), el('td', ccd(c.gateFeeMicroCcd)), el('td', ccd(c.maintainerMicroCcd)), evidenceCell(c.evidence));
  return tr;
}

function attackRow(a) {
  const tr = el('tr');
  const what = el('td');
  what.append(el('div', a.name, 'strong'), el('div', a.attempt, 'hint small'));
  const resp = el('td');
  a.responses.forEach((r, i) => {
    if (i) resp.append(el('br'));
    resp.append(el('span', r.status ? `${r.status} ${r.code}` : r.code, 'mono'));
  });
  const proof = el('td');
  a.tests.forEach((t, i) => {
    if (i) proof.append(el('br'));
    proof.append(link(t.name, `${REPO}${t.file}`));
  });
  if (a.recorded) {
    proof.append(el('div', `testnet run, step ${a.recorded.step}${a.recorded.note ? `: ${a.recorded.note}` : ''}`, 'hint small'));
    for (const e of a.recorded.evidence) {
      proof.append(link(e.label, e.url), el('br'));
    }
  }
  tr.append(what, resp, el('td', a.stoppedBy, 'small'), el('td', a.chainCost, 'small'), proof);
  return tr;
}

async function load() {
  const j = await (await fetch('/judge.json')).json();
  if (j.run) {
    $('runLine').textContent = `recorded run ${j.run.startedAt.slice(0, 10)} · program ${j.run.programId} · ${j.run.checksPassed}/${j.run.checksTotal} checks passed`;
  }
  $('costRows').replaceChildren(...j.costs.map(costRow));
  $('attackCount').textContent = `${j.attacks.length} attacks`;
  $('attackRows').replaceChildren(...j.attacks.map(attackRow));
}

load().catch((e) => { $('error').textContent = e.message; });
