const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { pool } = require("../config/db");
const { authenticate } = require("../middleware/auth");
const { writeAudit } = require("../utils/audit");
const router = express.Router();

router.post("/register", async (req, res, next) => {
  try {
    const { first_name, last_name, email, phone_number, address, password } = req.body;
    if (!first_name || !last_name || !email || !password) {
      return res.status(400).json({ message: "First name, last name, email, and password are required." });
    }
    if (String(password).length < 8) return res.status(400).json({ message: "Password must be at least 8 characters." });

    const [existing] = await pool.execute("SELECT user_id FROM users WHERE email = ? LIMIT 1", [email]);
    if (existing.length) return res.status(409).json({ message: "Email is already registered." });

    const passwordHash = await bcrypt.hash(password, 12);
    const [result] = await pool.execute(
      `INSERT INTO users (first_name, last_name, email, phone_number, address, password_hash, role)
       VALUES (?, ?, ?, ?, ?, ?, 'Citizen')`,
      [first_name, last_name, email, phone_number || null, address || null, passwordHash]
    );

    await writeAudit(result.insertId, "Citizen", "REGISTER_ACCOUNT", "users", result.insertId);
    res.status(201).json({ message: "Account registered successfully.", userId: result.insertId });
  } catch (error) { next(error); }
});

router.post("/login", async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: "Email and password are required." });

    const [rows] = await pool.execute(
      `SELECT user_id, first_name, last_name, email, password_hash, role, account_status
       FROM users WHERE email = ? LIMIT 1`, [email]
    );
    if (!rows.length) return res.status(401).json({ message: "Invalid email or password." });

    const user = rows[0];
    if (user.account_status !== "Active") return res.status(403).json({ message: "Your account is not active." });
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ message: "Invalid email or password." });

    const token = jwt.sign(
      { user_id: user.user_id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || "8h" }
    );

    await writeAudit(user.user_id, user.role, "LOGIN", "users", user.user_id);
    res.json({
      message: "Login successful.",
      token,
      user: {
        user_id: user.user_id,
        first_name: user.first_name,
        last_name: user.last_name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) { next(error); }
});

router.post("/logout", authenticate, async (req, res, next) => {
  try {
    await writeAudit(req.user.user_id, req.user.role, "LOGOUT", "users", req.user.user_id);
    // JWT is stateless; client must discard its token. Add a token blacklist if immediate revocation is required.
    res.json({ message: "Logout successful. Please discard your access token." });
  } catch (error) { next(error); }
});

router.get("/me", authenticate, (req, res) => res.json({ user: req.user }));

module.exports = router;
