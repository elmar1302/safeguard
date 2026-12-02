const express = require("express");
const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const { writeAudit } = require("../utils/audit");
const router = express.Router();

router.put("/status", authenticate, allowRoles("Responder"), async (req, res, next) => {
  try {
    const { availability, latitude, longitude, current_report_id } = req.body;
    if (!["Available", "Busy", "Offline"].includes(availability)) {
      return res.status(400).json({ message: "Invalid availability status." });
    }
    if (latitude === undefined || longitude === undefined) {
      return res.status(400).json({ message: "Latitude and longitude are required." });
    }
    const lat = Number(latitude), lng = Number(longitude);
    if (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lng) || lng < -180 || lng > 180) {
      return res.status(400).json({ message: "Invalid GPS coordinates." });
    }

    const [result] = await pool.execute(
      `INSERT INTO responder_locations
       (responder_id, latitude, longitude, availability, current_report_id)
       VALUES (?, ?, ?, ?, ?)`,
      [req.user.user_id, lat, lng, availability, current_report_id || null]
    );
    await writeAudit(req.user.user_id, req.user.role, "UPDATE_RESPONDER_LOCATION", "responder_locations", result.insertId);
    res.json({ message: "Responder status and location updated." });
  } catch (error) { next(error); }
});

router.get("/locations", authenticate, allowRoles("Responder", "Administrator"), async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      `SELECT rl.*,
       u.first_name, u.last_name
       FROM responder_locations rl
       JOIN users u ON u.user_id = rl.responder_id
       JOIN (
         SELECT responder_id, MAX(location_id) AS latest_id
         FROM responder_locations GROUP BY responder_id
       ) latest ON latest.latest_id = rl.location_id
       WHERE rl.availability <> 'Offline'
       ORDER BY rl.last_updated DESC`
    );
    res.json(rows);
  } catch (error) { next(error); }
});

module.exports = router;
