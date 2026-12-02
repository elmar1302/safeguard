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

router.get("/", authenticate, async (req, res, next) => {
  try {
    const { status, severity } = req.query;
    let sql = `SELECT r.*, u.first_name AS reporter_first_name, u.last_name AS reporter_last_name
               FROM reports r JOIN users u ON u.user_id = r.reporter_id`;
    const conditions = [], params = [];

    if (req.user.role === "Citizen") {
      conditions.push("r.reporter_id = ?");
      params.push(req.user.user_id);
    } else if (req.user.role === "Responder") {
      conditions.push("(r.assigned_responder_id = ? OR r.status = 'Pending')");
      params.push(req.user.user_id);
    }
    if (status) { conditions.push("r.status = ?"); params.push(status); }
    if (severity) { conditions.push("r.severity = ?"); params.push(severity); }
    if (conditions.length) sql += " WHERE " + conditions.join(" AND ");
    sql += " ORDER BY r.created_at DESC";

    const [rows] = await pool.execute(sql, params);
    res.json(rows);
  } catch (error) { next(error); }
});

module.exports = router;
