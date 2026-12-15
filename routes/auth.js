const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const { pool } = require("../config/db");
const { authenticate } = require("../middleware/auth");
const { authLimiter, otpLimiter } = require("../middleware/rateLimit");
const { writeAudit } = require("../utils/audit");
const {
    intEnv,
    generateCode,
    hashCode,
    codesMatch,
    isValidCodeFormat
} = require("../utils/otpHelper");
const { sendOtp } = require("../services/otpDelivery");

const router = express.Router();

/* =========================================
   SETTINGS (override in .env)
========================================= */

const LOGIN_MAX_FAILURES = intEnv("LOGIN_MAX_FAILURES", 5);          // per email
const LOGIN_MAX_FAILURES_IP = intEnv("LOGIN_MAX_FAILURES_IP", 25);   // per IP (shared networks)
const LOGIN_LOCK_MINUTES = intEnv("LOGIN_LOCK_MINUTES", 15);

const OTP_PURPOSE = "VERIFY_CONTACT";
const OTP_TTL_MINUTES = intEnv("OTP_TTL_MINUTES", 10);
const OTP_MAX_ATTEMPTS = intEnv("OTP_MAX_ATTEMPTS", 5);
const OTP_COOLDOWN_SECONDS = intEnv("OTP_RESEND_COOLDOWN_SECONDS", 60);
const OTP_MAX_PER_HOUR = intEnv("OTP_MAX_PER_HOUR", 5);

// Compared against when the email does not exist, so a wrong email and a
// wrong password take the same time (prevents account enumeration).
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", 12);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Columns changed by a successful verification (whitelist, never user input)
const VERIFY_COLUMNS = {
    EMAIL: { flag: "email_verified", at: "email_verified_at" },
    PHONE: { flag: "phone_verified", at: "phone_verified_at" }
};

/* =========================================
   HELPERS
========================================= */

function normalizeEmail(value) {
    return String(value || "").trim().toLowerCase();
}

// Returns null (empty), false (invalid) or a +E.164 number.
// Accepts 09XXXXXXXXX, 639XXXXXXXXX and +639XXXXXXXXX (Philippines) and
// any other international number that starts with +.
function normalizePhone(value) {
    const raw = String(value ?? "").trim();

    if (!raw) return null;

    let phone = raw.replace(/[\s().-]/g, "");

    if (/^09\d{9}$/.test(phone)) phone = "+63" + phone.slice(1);
    else if (/^639\d{9}$/.test(phone)) phone = "+" + phone;

    return /^\+[1-9]\d{7,14}$/.test(phone) ? phone : false;
}

function maskDestination(channel, destination) {
    const text = String(destination || "");

    if (channel === "EMAIL") {
        const [name, domain] = text.split("@");

        return (name ? name[0] : "") + "***@" + (domain || "");
    }

    return text.slice(0, 3) + "*".repeat(Math.max(0, text.length - 7)) + text.slice(-4);
}

function clientInfo(req) {
    return {
        ip: String(req.ip || "unknown").slice(0, 45),
        userAgent: String(req.get("user-agent") || "").slice(0, 255)
    };
}

// Never lets a logging problem break the login itself
async function recordAttempt({ userId = null, email, ip, userAgent, ok, reason = null }) {
    try {
        await pool.execute(
            `INSERT INTO login_attempts (
                user_id, email, ip_address, user_agent,
                was_successful, failure_reason
             )
             VALUES (?, ?, ?, ?, ?, ?)`,
            [userId, email.slice(0, 255), ip, userAgent, ok ? 1 : 0, reason]
        );
    } catch (error) {
        console.error("Unable to record login attempt:", error.message);
    }
}

// Failures since the last successful login, inside the lock window.
// Only real credential failures count (not LOCKED / INACTIVE rows).
async function countEmailFailures(email) {
    const [[row]] = await pool.execute(
        `SELECT COUNT(*) AS failures
         FROM login_attempts
         WHERE email = ?
           AND was_successful = 0
           AND failure_reason IN ('BAD_PASSWORD', 'UNKNOWN_EMAIL')
           AND attempted_at > NOW() - INTERVAL ${LOGIN_LOCK_MINUTES} MINUTE
           AND attempted_at > COALESCE(
                (SELECT MAX(attempted_at)
                 FROM login_attempts
                 WHERE email = ? AND was_successful = 1),
                '1970-01-01 00:00:00')`,
        [email, email]
    );

    return Number(row.failures);
}

async function countIpFailures(ip) {
    const [[row]] = await pool.execute(
        `SELECT COUNT(*) AS failures
         FROM login_attempts
         WHERE ip_address = ?
           AND was_successful = 0
           AND failure_reason IN ('BAD_PASSWORD', 'UNKNOWN_EMAIL')
           AND attempted_at > NOW() - INTERVAL ${LOGIN_LOCK_MINUTES} MINUTE`,
        [ip]
    );

    return Number(row.failures);
}

/* =========================================
   REGISTER
========================================= */

router.post("/register", authLimiter, async (req, res, next) => {
    try {
        const first_name = String(req.body.first_name || "").trim();
        const last_name = String(req.body.last_name || "").trim();
        const email = normalizeEmail(req.body.email);
        const address = String(req.body.address || "").trim();
        const password = String(req.body.password ?? "");
        const phone = normalizePhone(req.body.phone_number);

        if (!first_name || !last_name || !email || !password) {
            return res.status(400).json({ message: "First name, last name, email, and password are required." });
        }

        if (first_name.length > 100 || last_name.length > 100 || address.length > 255) {
            return res.status(400).json({ message: "One or more fields are too long." });
        }

        if (!EMAIL_RE.test(email) || email.length > 150) {
            return res.status(400).json({ message: "Enter a valid email address." });
        }

        if (phone === false) {
            return res.status(400).json({ message: "Enter a valid phone number, for example 09171234567." });
        }

        if (password.length < 8) {
            return res.status(400).json({ message: "Password must be at least 8 characters." });
        }

        // bcrypt silently ignores everything after 72 bytes
        if (Buffer.byteLength(password) > 72) {
            return res.status(400).json({ message: "Password must be 72 bytes or fewer." });
        }

        const [existing] = await pool.execute(
            "SELECT user_id FROM users WHERE email = ? LIMIT 1",
            [email]
        );

        if (existing.length) {
            return res.status(409).json({ message: "Email is already registered." });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        let result;

        try {
            [result] = await pool.execute(
                `INSERT INTO users (first_name, last_name, email, phone_number, address, password_hash, role)
                 VALUES (?, ?, ?, ?, ?, ?, 'Citizen')`,
                [first_name, last_name, email, phone, address || null, passwordHash]
            );
        } catch (error) {
            // Two people registering the same email at the same moment
            if (error.code === "ER_DUP_ENTRY") {
                return res.status(409).json({ message: "Email is already registered." });
            }

            throw error;
        }

        await writeAudit(result.insertId, "Citizen", "REGISTER_ACCOUNT", "users", result.insertId);

        res.status(201).json({
            message: "Account registered successfully.",
            userId: result.insertId
        });
    } catch (error) { next(error); }
});

/* =========================================
   LOGIN
========================================= */

router.post("/login", authLimiter, async (req, res, next) => {
    try {
        const email = normalizeEmail(req.body.email);
        const password = String(req.body.password ?? "");

        if (!email || !password) {
            return res.status(400).json({ message: "Email and password are required." });
        }

        if (email.length > 150 || password.length > 200) {
            return res.status(400).json({ message: "Invalid email or password." });
        }

        const { ip, userAgent } = clientInfo(req);

        /* ---- lockout check (before any password work) ---- */

        const emailFailures = await countEmailFailures(email);
        const ipFailures = await countIpFailures(ip);

        if (emailFailures >= LOGIN_MAX_FAILURES || ipFailures >= LOGIN_MAX_FAILURES_IP) {
            await recordAttempt({ email, ip, userAgent, ok: false, reason: "LOCKED" });

            return res.status(429).json({
                message: `Too many failed login attempts. Try again in about ${LOGIN_LOCK_MINUTES} minutes.`,
                retry_after_minutes: LOGIN_LOCK_MINUTES
            });
        }

        /* ---- credentials ---- */

        const [rows] = await pool.execute(
            `SELECT user_id, first_name, last_name, email, password_hash,
                    role, account_status, email_verified, phone_verified
             FROM users WHERE email = ? LIMIT 1`,
            [email]
        );

        const user = rows[0] || null;

        const valid = await bcrypt.compare(
            password,
            user ? user.password_hash : DUMMY_HASH
        );

        if (!user || !valid) {
            await recordAttempt({
                userId: user ? user.user_id : null,
                email,
                ip,
                userAgent,
                ok: false,
                reason: user ? "BAD_PASSWORD" : "UNKNOWN_EMAIL"
            });

            // audit_logs.user_id needs a real user, so unknown emails are
            // only kept in login_attempts
            if (user) {
                await writeAudit(user.user_id, user.role, "LOGIN_FAILED", "users", user.user_id, { ip });

                if (emailFailures + 1 >= LOGIN_MAX_FAILURES) {
                    await writeAudit(user.user_id, user.role, "ACCOUNT_LOCKED", "users", user.user_id, {
                        ip,
                        lockMinutes: LOGIN_LOCK_MINUTES
                    });
                }
            }

            return res.status(401).json({ message: "Invalid email or password." });
        }

        // Checked AFTER the password so the status of an account is never
        // revealed to someone who does not know its password
        if (user.account_status !== "Active") {
            await recordAttempt({ userId: user.user_id, email, ip, userAgent, ok: false, reason: "INACTIVE" });

            return res.status(403).json({ message: "Your account is not active." });
        }

        await recordAttempt({ userId: user.user_id, email, ip, userAgent, ok: true });

        const token = jwt.sign(
            { user_id: user.user_id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN || "8h" }
        );

        await writeAudit(user.user_id, user.role, "LOGIN", "users", user.user_id, { ip });

        res.json({
            message: "Login successful.",
            token,
            user: {
                user_id: user.user_id,
                first_name: user.first_name,
                last_name: user.last_name,
                email: user.email,
                role: user.role,
                email_verified: !!user.email_verified,
                phone_verified: !!user.phone_verified
            }
        });
    } catch (error) { next(error); }
});

/* =========================================
   LOGOUT / ME
========================================= */

router.post("/logout", authenticate, async (req, res, next) => {
    try {
        await writeAudit(req.user.user_id, req.user.role, "LOGOUT", "users", req.user.user_id);
        // JWT is stateless; client must discard its token. Add a token blacklist if immediate revocation is required.
        res.json({ message: "Logout successful. Please discard your access token." });
    } catch (error) { next(error); }
});

router.get("/me", authenticate, async (req, res, next) => {
    try {
        const [rows] = await pool.execute(
            `SELECT user_id, first_name, last_name, email, phone_number, role,
                    account_status, email_verified, phone_verified
             FROM users WHERE user_id = ? LIMIT 1`,
            [req.user.user_id]
        );

        if (!rows.length) {
            return res.status(404).json({ message: "User not found." });
        }

        const user = rows[0];

        res.json({
            user: {
                ...user,
                email_verified: !!user.email_verified,
                phone_verified: !!user.phone_verified
            }
        });
    } catch (error) { next(error); }
});

/* =========================================
   OTP: REQUEST A CODE
   POST /api/auth/otp/request   { "channel": "EMAIL" | "PHONE" }
   The code is always sent to the contact saved on the account,
   never to an address supplied in the request.
========================================= */

router.post("/otp/request", authenticate, otpLimiter, async (req, res, next) => {
    let connection;

    try {
        const channel = String(req.body.channel || "").toUpperCase();

        if (!VERIFY_COLUMNS[channel]) {
            return res.status(400).json({ success: false, message: 'Channel must be "EMAIL" or "PHONE".' });
        }

        const userId = req.user.user_id;

        const [users] = await pool.execute(
            `SELECT email, phone_number, email_verified, phone_verified
             FROM users
             WHERE user_id = ? AND account_status = 'Active'
             LIMIT 1`,
            [userId]
        );

        if (!users.length) {
            return res.status(404).json({ success: false, message: "Account not found." });
        }

        const user = users[0];
        const destination = channel === "EMAIL" ? user.email : user.phone_number;
        const alreadyVerified = channel === "EMAIL" ? user.email_verified : user.phone_verified;

        if (!destination) {
            return res.status(400).json({ success: false, message: "There is no phone number on your account." });
        }

        if (alreadyVerified) {
            return res.status(409).json({ success: false, message: "This contact is already verified." });
        }

        /* ---- resend cooldown ---- */

        const [latest] = await pool.execute(
            `SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age
             FROM otp_verifications
             WHERE user_id = ? AND channel = ? AND purpose = ?
             ORDER BY created_at DESC, otp_id DESC
             LIMIT 1`,
            [userId, channel, OTP_PURPOSE]
        );

        if (latest.length && Number(latest[0].age) < OTP_COOLDOWN_SECONDS) {
            const wait = OTP_COOLDOWN_SECONDS - Number(latest[0].age);

            return res.status(429).json({
                success: false,
                message: `Please wait ${wait} seconds before requesting another code.`,
                retry_after_seconds: wait
            });
        }

        /* ---- hourly cap per destination (stops SMS/email bombing) ---- */

        const [[hourly]] = await pool.execute(
            `SELECT COUNT(*) AS total
             FROM otp_verifications
             WHERE destination = ?
               AND created_at > NOW() - INTERVAL 1 HOUR`,
            [destination]
        );

        if (Number(hourly.total) >= OTP_MAX_PER_HOUR) {
            return res.status(429).json({
                success: false,
                message: "Too many codes were requested for this contact. Please try again later."
            });
        }

        /* ---- create the code ---- */

        const code = generateCode();
        const otpHash = hashCode({ userId, channel, purpose: OTP_PURPOSE, destination, code });
        const { ip } = clientInfo(req);

        connection = await pool.getConnection();
        await connection.beginTransaction();

        // Only one active code per user and channel
        await connection.execute(
            `UPDATE otp_verifications
             SET status = 'CANCELLED'
             WHERE user_id = ? AND channel = ? AND purpose = ? AND status = 'PENDING'`,
            [userId, channel, OTP_PURPOSE]
        );

        const [inserted] = await connection.execute(
            `INSERT INTO otp_verifications (
                user_id, channel, purpose, destination, otp_hash,
                max_attempts, expires_at, request_ip
             )
             VALUES (?, ?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ${OTP_TTL_MINUTES} MINUTE), ?)`,
            [userId, channel, OTP_PURPOSE, destination, otpHash, OTP_MAX_ATTEMPTS, ip]
        );

        await connection.commit();

        /* ---- send it ---- */

        try {
            await sendOtp({ channel, destination, code, ttlMinutes: OTP_TTL_MINUTES });
        } catch (sendError) {
            console.error("OTP delivery failed:", sendError.message);

            await pool.execute(
                `UPDATE otp_verifications SET status = 'CANCELLED' WHERE otp_id = ?`,
                [inserted.insertId]
            );

            return res.status(502).json({
                success: false,
                message: "We could not send the code. Please try again later."
            });
        }

        await writeAudit(userId, req.user.role, "OTP_REQUESTED", "otp_verifications", inserted.insertId, { channel });

        res.json({
            success: true,
            message: "Verification code sent.",
            channel,
            sent_to: maskDestination(channel, destination),
            expires_in_minutes: OTP_TTL_MINUTES
        });
    } catch (error) {
        if (connection) {
            await connection.rollback();
        }

        next(error);
    } finally {
        if (connection) {
            connection.release();
        }
    }
});

/* =========================================
   OTP: VERIFY A CODE
   POST /api/auth/otp/verify   { "channel": "EMAIL" | "PHONE", "code": "123456" }
========================================= */

router.post("/otp/verify", authenticate, otpLimiter, async (req, res, next) => {
    let connection;

    try {
        const channel = String(req.body.channel || "").toUpperCase();
        const code = String(req.body.code ?? "").trim();

        if (!VERIFY_COLUMNS[channel]) {
            return res.status(400).json({ success: false, message: 'Channel must be "EMAIL" or "PHONE".' });
        }

        if (!isValidCodeFormat(code)) {
            return res.status(400).json({ success: false, message: "Enter the 6-digit code." });
        }

        const userId = req.user.user_id;
        const columns = VERIFY_COLUMNS[channel];

        connection = await pool.getConnection();
        await connection.beginTransaction();

        // FOR UPDATE locks the row, so parallel guesses cannot skip the attempt limit
        const [rows] = await connection.execute(
            `SELECT otp_id, destination, otp_hash, attempts, max_attempts,
                    (expires_at <= NOW()) AS is_expired
             FROM otp_verifications
             WHERE user_id = ? AND channel = ? AND purpose = ? AND status = 'PENDING'
             ORDER BY created_at DESC, otp_id DESC
             LIMIT 1
             FOR UPDATE`,
            [userId, channel, OTP_PURPOSE]
        );

        if (!rows.length) {
            await connection.rollback();

            return res.status(400).json({
                success: false,
                message: "There is no active code. Please request a new one."
            });
        }

        const otp = rows[0];

        if (otp.is_expired) {
            await connection.execute(`UPDATE otp_verifications SET status = 'EXPIRED' WHERE otp_id = ?`, [otp.otp_id]);
            await connection.commit();

            return res.status(400).json({
                success: false,
                message: "This code has expired. Please request a new one."
            });
        }

        if (otp.attempts >= otp.max_attempts) {
            await connection.execute(`UPDATE otp_verifications SET status = 'LOCKED' WHERE otp_id = ?`, [otp.otp_id]);
            await connection.commit();

            return res.status(429).json({
                success: false,
                message: "Too many incorrect codes. Please request a new one."
            });
        }

        // The contact must still be the one the code was sent to
        const [users] = await connection.execute(
            `SELECT email, phone_number FROM users WHERE user_id = ? LIMIT 1 FOR UPDATE`,
            [userId]
        );

        const current = users.length
            ? (channel === "EMAIL" ? users[0].email : users[0].phone_number)
            : null;

        if (!current || current !== otp.destination) {
            await connection.execute(`UPDATE otp_verifications SET status = 'CANCELLED' WHERE otp_id = ?`, [otp.otp_id]);
            await connection.commit();

            return res.status(400).json({
                success: false,
                message: "Your contact details changed. Please request a new code."
            });
        }

        const actualHash = hashCode({
            userId,
            channel,
            purpose: OTP_PURPOSE,
            destination: otp.destination,
            code
        });

        if (!codesMatch(otp.otp_hash, actualHash)) {
            const attempts = otp.attempts + 1;
            const locked = attempts >= otp.max_attempts;

            await connection.execute(
                `UPDATE otp_verifications SET attempts = ?, status = ? WHERE otp_id = ?`,
                [attempts, locked ? "LOCKED" : "PENDING", otp.otp_id]
            );
            await connection.commit();

            await writeAudit(userId, req.user.role, "OTP_FAILED", "otp_verifications", otp.otp_id, { channel, locked });

            return res.status(locked ? 429 : 400).json({
                success: false,
                message: locked
                    ? "Too many incorrect codes. Please request a new one."
                    : "Incorrect code.",
                attempts_remaining: Math.max(0, otp.max_attempts - attempts)
            });
        }

        await connection.execute(
            `UPDATE otp_verifications
             SET status = 'VERIFIED', verified_at = NOW()
             WHERE otp_id = ?`,
            [otp.otp_id]
        );

        await connection.execute(
            `UPDATE users
             SET ${columns.flag} = 1, ${columns.at} = NOW()
             WHERE user_id = ?`,
            [userId]
        );

        await connection.commit();

        await writeAudit(userId, req.user.role, "OTP_VERIFIED", "users", userId, { channel });

        res.json({
            success: true,
            message: channel === "EMAIL" ? "Email verified." : "Phone number verified."
        });
    } catch (error) {
        if (connection) {
            await connection.rollback();
        }

        next(error);
    } finally {
        if (connection) {
            connection.release();
        }
    }
});

module.exports = router;