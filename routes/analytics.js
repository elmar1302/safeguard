const express = require("express");
const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const router = express.Router();

router.get("/", authenticate, allowRoles("Administrator", "Responder"), async (req, res, next) => {
  try {
    const [[total]] = await pool.execute("SELECT COUNT(*) AS totalReports FROM reports");
    const [byStatus] = await pool.execute("SELECT status, COUNT(*) AS total FROM reports GROUP BY status");
    const [bySeverity] = await pool.execute("SELECT severity, COUNT(*) AS total FROM reports GROUP BY severity");
    const [byIncidentType] = await pool.execute("SELECT incident_type, COUNT(*) AS total FROM reports GROUP BY incident_type ORDER BY total DESC");
    res.json({ totalReports: total.totalReports, byStatus, bySeverity, byIncidentType });
  } catch (error) { next(error); }
});

module.exports = router;
