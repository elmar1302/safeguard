const express = require("express");
const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const { classifyText } = require("../services/aiService");
const { writeAudit } = require("../utils/audit");
const upload = require("../middleware/upload");
const router = express.Router();

router.post("/", authenticate, upload.single("image"), async (req, res, next) => {
  try {
    const { incident_type, description, latitude, longitude, address } = req.body;
    if (!incident_type || !description || latitude === undefined || longitude === undefined) {
      return res.status(400).json({ message: "Incident type, description, latitude, and longitude are required." });
    }
    const lat = Number(latitude), lng = Number(longitude);
    if (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lng) || lng < -180 || lng > 180) {
      return res.status(400).json({ message: "Invalid GPS coordinates." });
    }

    const ai = classifyText(description, incident_type);
    const imageUrl = req.file ? `/uploads/${req.file.filename}` : (req.body.image_url || null);
    const reportCode = `SAR-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

    const [result] = await pool.execute(
      `INSERT INTO reports
       (report_code, reporter_id, incident_type, description, image_url, latitude, longitude, address, severity, ai_confidence)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [reportCode, req.user.user_id, incident_type, description, imageUrl, lat, lng, address || null, ai.severity, ai.confidence]
    );

    await writeAudit(req.user.user_id, req.user.role, "CREATE_REPORT", "reports", result.insertId, { reportCode });
    res.status(201).json({
      message: "Emergency report submitted.",
      reportId: result.insertId,
      reportCode,
      aiRecommendation: ai
    });
  } catch (error) { next(error); }
});



router.get("/:id", authenticate, async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      `SELECT r.*, u.first_name AS reporter_first_name, u.last_name AS reporter_last_name
       FROM reports r JOIN users u ON u.user_id = r.reporter_id
       WHERE r.report_id = ? LIMIT 1`, [req.params.id]
    );
    if (!rows.length) return res.status(404).json({ message: "Report not found." });
    const report = rows[0];
    if (req.user.role === "Citizen" && report.reporter_id !== req.user.user_id) {
      return res.status(403).json({ message: "You cannot access this report." });
    }
    if (req.user.role === "Responder" &&
        report.assigned_responder_id !== req.user.user_id && report.status !== "Pending") {
      return res.status(403).json({ message: "You cannot access this report." });
    }
    res.json(report);
  } catch (error) { next(error); }
});

router.put("/:id/status", authenticate, allowRoles("Responder", "Administrator"), async (req, res, next) => {
  try {
    const { status, severity, human_verified } = req.body;
    const allowedStatus = ["Pending", "Assigned", "Responding", "Resolved", "Rejected"];
    if (status && !allowedStatus.includes(status)) return res.status(400).json({ message: "Invalid report status." });
    if (severity && !["Critical", "High", "Moderate", "Low"].includes(severity)) {
      return res.status(400).json({ message: "Invalid severity." });
    }

    const [existing] = await pool.execute("SELECT * FROM reports WHERE report_id = ? LIMIT 1", [req.params.id]);
    if (!existing.length) return res.status(404).json({ message: "Report not found." });
    const old = existing[0];

    if (req.user.role === "Responder" && old.assigned_responder_id &&
        old.assigned_responder_id !== req.user.user_id) {
      return res.status(403).json({ message: "This report is assigned to another responder." });
    }

    const newStatus = status || old.status;
    const newSeverity = severity || old.severity;
    const verified = human_verified === true || human_verified === 1;
    const assignedResponder = req.user.role === "Responder" ? req.user.user_id : old.assigned_responder_id;

    await pool.execute(
      `UPDATE reports SET status = ?, severity = ?, assigned_responder_id = ?,
       human_verified = ?, human_verified_by = ?, human_verified_at = ?,
       resolved_at = ? WHERE report_id = ?`,
      [newStatus, newSeverity, assignedResponder, verified,
       verified ? req.user.user_id : old.human_verified_by,
       verified ? new Date() : old.human_verified_at,
       newStatus === "Resolved" ? new Date() : old.resolved_at,
       req.params.id]
    );

    await writeAudit(req.user.user_id, req.user.role, "UPDATE_REPORT", "reports", req.params.id,
      { oldStatus: old.status, newStatus, oldSeverity: old.severity, newSeverity });
    res.json({ message: "Report updated successfully." });
  } catch (error) { next(error); }
});

/* =========================================
   LIST REPORTS
   GET /api/reports

   Query parameters (all optional):
     status, severity, priority, source, barangay_id
     from, to      dates as YYYY-MM-DD (matched on created_at)
     q             report code / SOS reference, or words from the
                   incident type, description and address
     page, limit   pagination (limit 1 to 100, default 20)
     order         asc | desc (by created_at, default desc)

   Compatibility: if neither "page" nor "limit" is sent, the response is the
   same plain array as before, so existing apps keep working. When "page" or
   "limit" is sent the response is:
     { success, data: [...], pagination: { page, limit, total, total_pages } }
========================================= */

const REPORT_STATUSES = ["Pending", "Assigned", "Responding", "Resolved", "Rejected"];
const REPORT_SEVERITIES = ["Critical", "High", "Moderate", "Low"];

// Words InnoDB full-text ignores. A required (+) stop word would match nothing.
const SEARCH_STOPWORDS = new Set([
  "about", "are", "com", "for", "from", "how", "that", "the", "this",
  "was", "what", "when", "where", "who", "will", "with", "und", "www"
]);

function isRealDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;

  const date = new Date(value + "T00:00:00Z");

  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

// Adds the search condition and its parameters
function addSearch(q, conditions, params) {
  if (!q) return;

  // Exact lookup for report codes and SOS references
  if (/^(SAR|SOS)-/i.test(q)) {
    const code = q.toUpperCase();

    conditions.push("(r.report_code = ? OR r.sos_reference = ?)");
    params.push(code, code);
    return;
  }

  // InnoDB full-text ignores words under 3 letters, so only use longer ones
  const terms = q
    .replace(/[^\p{L}\p{N}\s]/gu, " ")
    .split(/\s+/)
    .filter(term => term.length >= 3 && !SEARCH_STOPWORDS.has(term.toLowerCase()))
    .slice(0, 8);

  if (terms.length) {
    conditions.push("MATCH(r.incident_type, r.description, r.address) AGAINST (? IN BOOLEAN MODE)");
    params.push(terms.map(term => `+${term}*`).join(" "));
    return;
  }

  // Very short searches fall back to LIKE
  const like = `%${q}%`;

  conditions.push("(r.incident_type LIKE ? OR r.description LIKE ? OR r.address LIKE ?)");
  params.push(like, like, like);
}

router.get("/", authenticate, async (req, res, next) => {
  try {
    const { status, severity, priority, source, from, to } = req.query;
    const q = String(req.query.q || "").trim().slice(0, 100);

    const conditions = [];
    const params = [];

    /* ---- who may see what (unchanged) ---- */

    if (req.user.role === "Citizen") {
      conditions.push("r.reporter_id = ?");
      params.push(req.user.user_id);
    } else if (req.user.role === "Responder") {
      conditions.push("(r.assigned_responder_id = ? OR r.status = 'Pending')");
      params.push(req.user.user_id);
    }

    /* ---- filters ---- */

    if (status) {
      if (!REPORT_STATUSES.includes(status)) {
        return res.status(400).json({ message: "Invalid status." });
      }

      conditions.push("r.status = ?");
      params.push(status);
    }

    if (severity) {
      if (!REPORT_SEVERITIES.includes(severity)) {
        return res.status(400).json({ message: "Invalid severity." });
      }

      conditions.push("r.severity = ?");
      params.push(severity);
    }

    if (priority) {
      conditions.push("r.report_priority = ?");
      params.push(String(priority));
    }

    if (source) {
      conditions.push("r.report_source = ?");
      params.push(String(source));
    }

    if (req.query.barangay_id !== undefined && req.query.barangay_id !== "") {
      const barangayId = Number(req.query.barangay_id);

      if (!Number.isInteger(barangayId) || barangayId <= 0) {
        return res.status(400).json({ message: "Invalid barangay." });
      }

      conditions.push("r.barangay_id = ?");
      params.push(barangayId);
    }

    if (from) {
      if (!isRealDate(String(from))) {
        return res.status(400).json({ message: "Invalid start date." });
      }

      conditions.push("r.created_at >= ?");
      params.push(from + " 00:00:00");
    }

    if (to) {
      if (!isRealDate(String(to))) {
        return res.status(400).json({ message: "Invalid end date." });
      }

      conditions.push("r.created_at < DATE_ADD(?, INTERVAL 1 DAY)");
      params.push(to);
    }

    if (from && to && from > to) {
      return res.status(400).json({ message: "Start date cannot be after end date." });
    }

    addSearch(q, conditions, params);

    const where = conditions.length ? " WHERE " + conditions.join(" AND ") : "";
    const order = String(req.query.order || "desc").toLowerCase() === "asc" ? "ASC" : "DESC";

    const baseSql =
      `SELECT r.*, u.first_name AS reporter_first_name, u.last_name AS reporter_last_name
       FROM reports r JOIN users u ON u.user_id = r.reporter_id${where}
       ORDER BY r.created_at ${order}, r.report_id ${order}`;

    /* ---- old behaviour: plain array, no paging ---- */

    const paginated = req.query.page !== undefined || req.query.limit !== undefined;

    if (!paginated) {
      const [rows] = await pool.execute(baseSql, params);

      return res.json(rows);
    }

    /* ---- paginated ---- */

    const page = Math.min(100000, Math.max(1, parseInt(req.query.page, 10) || 1));
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 20));
    const offset = (page - 1) * limit;

    // page, limit and offset are validated integers, so they are safe to inline
    // (prepared statements reject numeric LIMIT/OFFSET placeholders on newer MySQL)
    const [rows] = await pool.execute(`${baseSql} LIMIT ${limit} OFFSET ${offset}`, params);

    const [[count]] = await pool.execute(
      `SELECT COUNT(*) AS total FROM reports r${where}`,
      params
    );

    const total = Number(count.total);

    res.json({
      success: true,
      data: rows,
      pagination: {
        page,
        limit,
        total,
        total_pages: Math.max(1, Math.ceil(total / limit))
      }
    });
  } catch (error) { next(error); }
});

module.exports = router;