const { pool } = require("../config/db");

/*
 * Optional. Put it AFTER authenticate on routes that need a verified contact:
 *
 *   router.post("/something", authenticate, requireVerified("email"), handler);
 *
 * Do NOT use it on emergency routes (POST /api/reports/sos, POST /api/reports).
 * Someone in an emergency must never be blocked because of a code.
 */

const COLUMNS = {
    email: "email_verified",
    phone: "phone_verified"
};

function requireVerified(channel = "email") {
    const column = COLUMNS[channel];

    if (!column) {
        throw new Error('requireVerified channel must be "email" or "phone".');
    }

    return async function (req, res, next) {
        try {
            const [rows] = await pool.execute(
                `SELECT ${column} AS verified
                 FROM users
                 WHERE user_id = ?
                 LIMIT 1`,
                [req.user.user_id]
            );

            if (!rows.length || !rows[0].verified) {
                return res.status(403).json({
                    success: false,
                    code: "CONTACT_NOT_VERIFIED",
                    message: `Please verify your ${channel} first.`
                });
            }

            next();
        } catch (error) {
            next(error);
        }
    };
}

module.exports = { requireVerified };