import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export class RelayStore {
  constructor(options = {}) {
    const dbPath = options.sqlitePath || "./data/relay.db";
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.ttlMs = options.messageTtlMs ?? 14 * 24 * 60 * 60 * 1000;
    this.maxInboxPerUser = options.maxInboxPerUser ?? 500;
    this.maxPoeDbCache = options.maxPoeDbCache ?? 1_000_000;
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA journal_size_limit = 67108864;
      PRAGMA cache_size = -16000;
      CREATE TABLE IF NOT EXISTS messages (
        id TEXT NOT NULL,
        sender_pk TEXT NOT NULL,
        recipient_pk TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (recipient_pk, sender_pk, id)
      );
      CREATE INDEX IF NOT EXISTS idx_messages_recipient_created
        ON messages (recipient_pk, created_at ASC);
      CREATE INDEX IF NOT EXISTS idx_messages_expires
        ON messages (expires_at);
      CREATE TABLE IF NOT EXISTS verified_poe (
        process_id TEXT NOT NULL,
        match_key TEXT NOT NULL,
        verified_at INTEGER NOT NULL,
        PRIMARY KEY (process_id, match_key)
      );
      CREATE INDEX IF NOT EXISTS idx_verified_poe_verified_at
        ON verified_poe (verified_at ASC);
    `);

    this._stmtCountRecipient = this.db.prepare(
      "SELECT COUNT(*) AS cnt FROM messages WHERE recipient_pk = ?"
    );
    this._stmtDeleteOldest = this.db.prepare(`
      DELETE FROM messages
      WHERE rowid IN (
        SELECT rowid FROM messages
        WHERE recipient_pk = ?
        ORDER BY created_at ASC
        LIMIT ?
      )
    `);
    this._stmtInsert = this.db.prepare(`
      INSERT OR IGNORE INTO messages (id, sender_pk, recipient_pk, payload_json, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    this._stmtPending = this.db.prepare(`
      SELECT id, sender_pk, recipient_pk, payload_json, created_at, expires_at
      FROM messages
      WHERE recipient_pk = ? AND expires_at > ?
      ORDER BY created_at ASC
      LIMIT ?
    `);
    this._stmtDeleteById = this.db.prepare(
      "DELETE FROM messages WHERE recipient_pk = ? AND id = ?"
    );
    this._stmtPruneExpired = this.db.prepare(
      "DELETE FROM messages WHERE expires_at <= ?"
    );
    this._stmtCountAll = this.db.prepare(
      "SELECT COUNT(*) AS cnt FROM messages"
    );

    this._stmtHasPoe = this.db.prepare(
      "SELECT 1 AS ok FROM verified_poe WHERE process_id = ? AND match_key = ? LIMIT 1"
    );
    this._stmtInsertPoe = this.db.prepare(`
      INSERT OR IGNORE INTO verified_poe (process_id, match_key, verified_at)
      VALUES (?, ?, ?)
    `);
    this._stmtCountPoe = this.db.prepare(
      "SELECT COUNT(*) AS cnt FROM verified_poe"
    );
    this._stmtPruneOldestPoe = this.db.prepare(`
      DELETE FROM verified_poe
      WHERE rowid IN (
        SELECT rowid FROM verified_poe
        ORDER BY verified_at ASC
        LIMIT ?
      )
    `);

    this._poeDbCount = Number(this._stmtCountPoe.get()?.cnt ?? 0);
  }

  enqueue({ id, senderPk, recipientPk, payloadJson, createdAt = Date.now() }) {
    const expiresAt = createdAt + this.ttlMs;
    const countRow = this._stmtCountRecipient.get(recipientPk);
    const currentCount = Number(countRow?.cnt ?? 0);
    if (currentCount >= this.maxInboxPerUser) {
      const overflow = currentCount - this.maxInboxPerUser + 1;
      this._stmtDeleteOldest.run(recipientPk, overflow);
    }

    const res = this._stmtInsert.run(
      id,
      senderPk,
      recipientPk,
      payloadJson,
      createdAt,
      expiresAt
    );
    const inserted = Number(res.changes ?? 0) > 0;
    return { inserted, duplicate: !inserted };
  }

  getPendingForRecipient(recipientPk, now = Date.now(), limit = 200) {
    const rows = this._stmtPending.all(recipientPk, now, limit);
    return rows.map((row) => ({
      id: row.id,
      senderPk: row.sender_pk,
      recipientPk: row.recipient_pk,
      payload: JSON.parse(row.payload_json),
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at)
    }));
  }

  ackMessages(recipientPk, ids) {
    if (!Array.isArray(ids) || ids.length === 0) return 0;
    let deleted = 0;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const rawId of ids) {
        const id = typeof rawId === "string" ? rawId.trim() : "";
        if (!id) continue;
        const res = this._stmtDeleteById.run(recipientPk, id);
        deleted += Number(res.changes ?? 0);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return deleted;
  }

  hasVerifiedPoe(processId, matchKey) {
    if (!processId || !matchKey) return false;
    return Boolean(this._stmtHasPoe.get(processId, matchKey));
  }

  saveVerifiedPoe(processId, matchKey, verifiedAt = Date.now()) {
    if (!processId || !matchKey) return false;
    const res = this._stmtInsertPoe.run(processId, matchKey, verifiedAt);
    const inserted = Number(res.changes ?? 0) > 0;
    if (inserted) {
      this._poeDbCount++;
      if (this._poeDbCount > this.maxPoeDbCache) {
        const overflow = this._poeDbCount - this.maxPoeDbCache + Math.min(1000, Math.floor(this.maxPoeDbCache * 0.05));
        const pruned = this._stmtPruneOldestPoe.run(overflow);
        this._poeDbCount = Math.max(0, this._poeDbCount - Number(pruned.changes ?? 0));
      }
    }
    return inserted;
  }

  pruneExpired(now = Date.now()) {
    const res = this._stmtPruneExpired.run(now);
    return Number(res.changes ?? 0);
  }

  checkpointWal() {
    try {
      this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    } catch {
      // Non-fatal if another reader briefly holds a snapshot lock
    }
  }

  getStats() {
    const row = this._stmtCountAll.get();
    return {
      queuedMessages: Number(row?.cnt ?? 0),
      poeDbCacheSize: this._poeDbCount
    };
  }

  close() {
    this.checkpointWal();
    this.db.close();
  }
}
