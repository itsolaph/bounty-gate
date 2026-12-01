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
CREATE INDEX IF NOT EXISTS challenges_time ON challenges(created_at);
CREATE TABLE IF NOT EXISTS challenge_requests (
  agent_token TEXT NOT NULL, ts INTEGER NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (agent_token, ts));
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

// Columns added after the first release; ALTER TABLE keeps existing databases usable.
const ADDED_COLUMNS = {
  reports: {
    github_login: 'TEXT',
    payee_override: 'TEXT', // maintainer-approved payee after a registry wallet change
    payout_signed: 'TEXT', // sponsored, fully signed transaction JSON of the current attempt
    payout_sender: 'TEXT',
    payout_nonce: 'TEXT',
    payout_expiry: 'INTEGER', // seconds since epoch (transaction header expiry)
    payout_started_at: 'INTEGER',
  },
};

function migrate(db) {
  for (const [table, cols] of Object.entries(ADDED_COLUMNS)) {
    const have = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name));
    for (const [name, type] of Object.entries(cols)) if (!have.has(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${type}`);
  }
}

export function openStore(file = ':memory:') {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode=WAL;');
  db.exec(SCHEMA);
  migrate(db);
  const q = (sql) => db.prepare(sql);
  const s = {
    insertProgram: q('INSERT INTO programs (id,name,repo,token_hash,bounties,max_open,created_at) VALUES (?,?,?,?,?,?,?)'),
    getProgram: q('SELECT * FROM programs WHERE id=?'),
    listPrograms: q('SELECT * FROM programs ORDER BY created_at DESC LIMIT 50'),
    insertChallenge: q('INSERT INTO challenges (nonce,program_id,agent_token,request_json,request_tx,expires_at,created_at) VALUES (?,?,?,?,?,?,?)'),
    getChallenge: q('SELECT * FROM challenges WHERE nonce=?'),
    consumeChallenge: q('UPDATE challenges SET used_at=? WHERE nonce=? AND used_at IS NULL AND expires_at>?'),
    releaseChallenge: q('UPDATE challenges SET used_at=NULL WHERE nonce=? AND used_at=?'),
    recentChallenges: q('SELECT COUNT(*) AS n FROM challenges WHERE agent_token=? AND created_at>?'),
    challengesSince: q('SELECT COUNT(*) AS n FROM challenges WHERE created_at>?'),
    claimChallengeRequest: q('INSERT OR IGNORE INTO challenge_requests (agent_token,ts,created_at) VALUES (?,?,?)'),
    releaseChallengeRequest: q('DELETE FROM challenge_requests WHERE agent_token=? AND ts=?'),
    pruneChallengeRequests: q('DELETE FROM challenge_requests WHERE created_at<?'),
    insertReport: q(`INSERT INTO reports (id,program_id,agent_token,agent_wallet,pseudonym,title,severity,body,body_sha256,status,
      request_tx,audit_tx,attestation_ts,created_at,github_login) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
    getReport: q('SELECT * FROM reports WHERE id=?'),
    listReports: q('SELECT * FROM reports WHERE program_id=? ORDER BY created_at DESC'),
    openCount: q("SELECT COUNT(*) AS n FROM reports WHERE program_id=? AND pseudonym=? AND status='pending'"),
    agentBanned: q("SELECT 1 AS b FROM reports WHERE program_id=? AND agent_token=? AND status='banned' LIMIT 1"),
    setStatus: q('UPDATE reports SET status=?, decided_at=? WHERE id=? AND status=?'),
    setRequirements: q("UPDATE reports SET payout_requirements=? WHERE id=? AND status='valid'"),
    setPayeeOverride: q("UPDATE reports SET payee_override=?, payout_requirements=NULL WHERE id=? AND status='valid'"),
    beginPayout: q(`UPDATE reports SET status='paying', payout_tx=?, payout_signed=?, payout_sender=?, payout_nonce=?, payout_expiry=?,
      payout_payer=?, payout_started_at=? WHERE id=? AND status='valid' AND payout_requirements=?`),
    markPaid: q("UPDATE reports SET status='paid' WHERE id=? AND status='paying' AND payout_tx=?"),
    releasePayout: q(`UPDATE reports SET status='valid', payout_tx=NULL, payout_signed=NULL, payout_sender=NULL, payout_nonce=NULL,
      payout_expiry=NULL, payout_payer=NULL, payout_started_at=NULL WHERE id=? AND status='paying' AND payout_tx=?`),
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
    /** Undo consumeChallenge after a server-side failure (only the use that consumed it). */
    releaseChallenge: (nonce, usedAt) => s.releaseChallenge.run(nonce, usedAt).changes === 1,
    /** Challenges issued to an agent token across all programs (program creation is open, so per-program limits are bypassable). */
    recentChallenges: (agentToken, since) => s.recentChallenges.get(String(agentToken), since).n,
    challengesSince: (since) => s.challengesSince.get(since).n,
    /** A signed challenge request (agent token, ts) can be used once. */
    claimChallengeRequest: (agentToken, ts, now) => s.claimChallengeRequest.run(String(agentToken), ts, now).changes === 1,
    releaseChallengeRequest: (agentToken, ts) => s.releaseChallengeRequest.run(String(agentToken), ts),
    pruneChallengeRequests: (before) => s.pruneChallengeRequests.run(before),
    insertReport: (r) => s.insertReport.run(r.id, r.programId, String(r.agentToken), r.agentWallet, r.pseudonym, r.title, r.severity,
      r.body, r.bodySha256, r.status, r.requestTx, r.auditTx, r.attestationTs, r.createdAt, r.githubLogin ?? null),
    getReport: (id) => s.getReport.get(id),
    listPrograms: () => s.listPrograms.all().map((r) => ({ ...r, bounties: JSON.parse(r.bounties) })),
    listReports: (programId) => s.listReports.all(programId),
    openCount: (programId, pseudonym) => s.openCount.get(programId, pseudonym).n,
    agentBanned: (programId, agentToken) => Boolean(s.agentBanned.get(programId, String(agentToken))),
    /** Compare-and-set status change; returns true if this call made the change. */
    setStatus: (id, from, to, now) => s.setStatus.run(to, now, id, from).changes === 1,
    setRequirements: (id, req) => s.setRequirements.run(JSON.stringify(req), id).changes === 1,
    setPayeeOverride: (id, payTo) => s.setPayeeOverride.run(payTo, id).changes === 1,
    /**
     * valid -> paying, recording the attempt (hash, signed bytes, sender nonce, expiry) in the same statement.
     * Only if the stored requirements are still the ones the payment was verified against (a concurrent payee
     * change resets them).
     */
    beginPayout: (id, a, requirements, now) => s.beginPayout.run(a.hash, a.signedJson, a.sender, String(a.nonce), a.expiry, a.payer ?? null, now, id,
      JSON.stringify(requirements)).changes === 1,
    /** Settlement writes are conditioned on the attempt's tx hash, so a stale result cannot touch a newer attempt. */
    markPaid: (id, hash) => s.markPaid.run(id, hash).changes === 1,
    releasePayout: (id, hash) => s.releasePayout.run(id, hash).changes === 1,
    ban: (programId, pseudonym, reportId, now) => s.ban.run(programId, pseudonym, reportId, now),
    isBanned: (programId, pseudonym) => Boolean(s.isBanned.get(programId, pseudonym)),
    transaction: (fn) => {
      db.exec('BEGIN IMMEDIATE');
      try {
        const r = fn();
        db.exec('COMMIT');
        return r;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
  };
}
