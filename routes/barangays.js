
const express = require("express");
const { pool } = require("../config/db");
const { authenticate } = require("../middleware/auth");

const router = express.Router();

// GET /api/barangays
// Retrieves active barangays.

router.get("/", authenticate, async (req, res, next) => {
    try {
        const { city, search } = req.query;

        let sql = `
            SELECT
                barangay_id,
                barangay_name,
                city,
                province
            FROM barangays
            WHERE is_active = 1
        `;

        const params = [];

        if (city) {
            sql += " AND city = ?";
            params.push(city);
        }

        if (search) {
            sql += " AND barangay_name LIKE ?";
            params.push(`%${search}%`);
        }

        sql += " ORDER BY barangay_name ASC";

        const [barangays] = await pool.execute(sql, params);

        return res.status(200).json({
            success: true,
            count: barangays.length,
            data: barangays
        });

    } catch (error) {
        next(error);
    }
});

module.exports = router;
