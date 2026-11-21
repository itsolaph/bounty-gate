// SQLite storage (node:sqlite). Holds no raw identity attributes, no presentations, no audit records:
// only pseudonyms (HMACs), report content, statuses and transaction hashes.
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS programs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, repo TEXT, token_hash TEXT NOT NULL,
  bounties TEXT NOT NULL, max_open INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (
  nonce TEXT PRIMARY KEY, program_id TEXT NOT NULL, agent_token TEXT NOT NULL,
  request_json TEXT NOT NULL, request_tx TEXT NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS challenges_agent_time ON challenges(agent_token, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY, program_id TEXT NOT NULL, agent_token TEXT NOT NULL, agent_wallet TEXT NOT NULL,
  pseudonym TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, body TEXT NOT NULL,
  body_sha256 TEXT NOT NULL, status TEXT NOT NULL, request_tx TEXT NOT NULL, audit_tx TEXT NOT NULL,
  attestation_ts INTEGER NOT NULL, created_at INTEGER NOT NULL, decided_at INTEGER,
  payout_requirements TEXT, payout_tx TEXT, payout_payer TEXT);
CREATE INDEX IF NOT EXISTS reports_program ON reports(program_id, created_at);
CREATE TABLE IF NOT EXISTS bans (
  program_id TEXT NOT NULL, pseudonym TEXT NOT NULL, report_id TEXT, created_at INTEGER NOT NULL,
  PRIMARY KEY (program_id, pseudonym));
`;

export function openStore(file = ':memory:') {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode=WAL;');
  db.exec(SCHEMA);
  const q = (sql) => db.prepare(sql);
  const s = {
    insertProgram: q('INSERT INTO programs (id,name,repo,token_hash,bounties,max_open,created_at) VALUES (?,?,?,?,?,?,?)'),
    getProgram: q('SELECT * FROM programs WHERE id=?'),
    insertChallenge: q('INSERT INTO challenges (nonce,program_id,agent_token,request_json,request_tx,expires_at,created_at) VALUES (?,?,?,?,?,?,?)'),
    getChallenge: q('SELECT * FROM challenges WHERE nonce=?'),
    consumeChallenge: q('UPDATE challenges SET used_at=? WHERE nonce=? AND used_at IS NULL AND expires_at>?'),
    recentChallenges: q('SELECT COUNT(*) AS n FROM challenges WHERE agent_token=? AND created_at>?'),
    insertReport: q(`INSERT INTO reports (id,program_id,agent_token,agent_wallet,pseudonym,title,severity,body,body_sha256,status,
      request_tx,audit_tx,attestation_ts,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
    getReport: q('SELECT * FROM reports WHERE id=?'),
    listReports: q('SELECT * FROM reports WHERE program_id=? ORDER BY created_at DESC'),
    openCount: q("SELECT COUNT(*) AS n FROM reports WHERE program_id=? AND pseudonym=? AND status='pending'"),
    setStatus: q('UPDATE reports SET status=?, decided_at=? WHERE id=?'),
    casStatus: q('UPDATE reports SET status=? WHERE id=? AND status=?'),
    setRequirements: q('UPDATE reports SET payout_requirements=? WHERE id=?'),
    setPaid: q("UPDATE reports SET status='paid', payout_tx=?, payout_payer=? WHERE id=?"),
    setPayingTx: q("UPDATE reports SET payout_tx=?, payout_payer=? WHERE id=? AND status='paying'"),
    clearPayingTx: q("UPDATE reports SET status='valid', payout_tx=NULL, payout_payer=NULL WHERE id=? AND status='paying'"),
    ban: q('INSERT OR IGNORE INTO bans (program_id,pseudonym,report_id,created_at) VALUES (?,?,?,?)'),
    isBanned: q('SELECT 1 AS b FROM bans WHERE program_id=? AND pseudonym=?'),
  };
  return {
    db,
    close: () => db.close(),
    insertProgram: (p) => s.insertProgram.run(p.id, p.name, p.repo ?? null, p.tokenHash, JSON.stringify(p.bounties), p.maxOpen, p.createdAt),
    getProgram: (id) => {
      const r = s.getProgram.get(id);
      return r && { ...r, bounties: JSON.parse(r.bounties) };
    },
    insertChallenge: (c) => s.insertChallenge.run(c.nonce, c.programId, String(c.agentToken), c.requestJson, c.requestTx, c.expiresAt, c.createdAt),
    getChallenge: (nonce) => s.getChallenge.get(nonce),
    /** Atomically mark a challenge used; returns true only for the first, unexpired use. */
    consumeChallenge: (nonce, now) => s.consumeChallenge.run(now, nonce, now).changes === 1,
    /** Challenges issued to an agent token across all programs (program creation is open, so per-program limits are bypassable). */
    recentChallenges: (agentToken, since) => s.recentChallenges.get(String(agentToken), since).n,
    insertReport: (r) => s.insertReport.run(r.id, r.programId, String(r.agentToken), r.agentWallet, r.pseudonym, r.title, r.severity,
      r.body, r.bodySha256, r.status, r.requestTx, r.auditTx, r.attestationTs, r.createdAt),
    getReport: (id) => s.getReport.get(id),
    listReports: (programId) => s.listReports.all(programId),
    openCount: (programId, pseudonym) => s.openCount.get(programId, pseudonym).n,
    setStatus: (id, status, now) => s.setStatus.run(status, now, id),
    casStatus: (id, from, to) => s.casStatus.run(to, id, from).changes === 1,
    setRequirements: (id, req) => s.setRequirements.run(JSON.stringify(req), id),
    setPaid: (id, tx, payer) => s.setPaid.run(tx, payer, id),
    setPayingTx: (id, tx, payer) => s.setPayingTx.run(tx, payer, id),
    clearPayingTx: (id) => s.clearPayingTx.run(id),
    ban: (programId, pseudonym, reportId, now) => s.ban.run(programId, pseudonym, reportId, now),
    isBanned: (programId, pseudonym) => Boolean(s.isBanned.get(programId, pseudonym)),
  };
}
