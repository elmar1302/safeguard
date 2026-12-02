
const express = require("express");
const { pool } = require("../config/db");
const { authenticate } = require("../middleware/auth");

const router = express.Router();

// GET /api/categories
// Retrieves active incident categories.

router.get("/", authenticate, async (req, res, next) => {
    try {
        const { group } = req.query;

        const allowedGroups = ["NON_URGENT", "URGENT"];

        if (group && !allowedGroups.includes(group)) {
            return res.status(400).json({
                success: false,
                message: "Invalid category group."
            });
        }

        let sql = `
            SELECT
                category_id,
                category_name,
                category_group,
                description
            FROM categories
            WHERE is_active = 1
        `;

        const params = [];

        if (group) {
            sql += " AND category_group = ?";
            params.push(group);
        }

        sql += " ORDER BY sort_order ASC, category_name ASC";

        const [categories] = await pool.execute(sql, params);

        return res.status(200).json({
            success: true,
            count: categories.length,
            data: categories
        });

    } catch (error) {
        next(error);
    }
});

module.exports = router;
