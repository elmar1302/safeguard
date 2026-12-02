const express = require("express");
const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const router = express.Router();

router.get("/", authenticate, allowRoles("Administrator"), async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      `SELECT user_id, first_name, last_name, email, phone_number, address, role, account_status, created_at
       FROM users ORDER BY created_at DESC`
    );
    res.json(rows);
  } catch (error) { next(error); }
});

router.patch("/:id/status", authenticate, allowRoles("Administrator"), async (req, res, next) => {
  try {
    const { account_status } = req.body;
    if (!["Active", "Inactive", "Suspended"].includes(account_status)) {
      return res.status(400).json({ message: "Invalid account status." });
    }
    const [result] = await pool.execute("UPDATE users SET account_status = ? WHERE user_id = ?", [account_status, req.params.id]);
    if (!result.affectedRows) return res.status(404).json({ message: "User not found." });
    res.json({ message: "User status updated." });
  } catch (error) { next(error); }
});

module.exports = router;
