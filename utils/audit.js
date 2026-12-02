const { pool } = require("../config/db");

async function writeAudit(userId, role, action, targetCollection, targetId, details = {}) {
  await pool.execute(
    `INSERT INTO audit_logs (user_id, user_role, action, target_collection, target_id, details)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [userId || null, role || null, action, targetCollection || null,
     targetId == null ? null : String(targetId), JSON.stringify(details)]
  );
}

module.exports = { writeAudit };
