
const express = require("express");
const crypto = require("crypto");

const { pool } = require("../config/db");
const { authenticate } = require("../middleware/auth");
const { classifyText } = require("../services/aiService");
const { writeAudit } = require("../utils/audit");

const router = express.Router();

// POST /api/reports/sos
// Creates a critical SOS report and in-app responder notifications.

router.post("/", authenticate, async (req, res, next) => {
    let connection;

    try {
        const {
            incident_type,
            description,
            latitude,
            longitude,
            address,
            barangay_id
        } = req.body;

        if (!description || latitude === undefined || longitude === undefined) {
            return res.status(400).json({
                success: false,
                message: "Description, latitude, and longitude are required."
            });
        }

        const lat = Number(latitude);
        const lng = Number(longitude);

        if (
            !Number.isFinite(lat) || lat < -90 || lat > 90 ||
            !Number.isFinite(lng) || lng < -180 || lng > 180
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid GPS coordinates."
            });
        }

        if (barangay_id !== undefined && barangay_id !== null && barangay_id !== "") {
            const [barangays] = await pool.execute(
                `SELECT barangay_id
                 FROM barangays
                 WHERE barangay_id = ?
                 AND is_active = 1`,
                [barangay_id]
            );

            if (!barangays.length) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid or inactive barangay."
                });
            }
        }

        const incidentType = incident_type || "SOS Emergency";
        const ai = classifyText(description, incidentType);

        const reportCode =
            `SAR-SOS-${Date.now()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

        const sosReference =
            `SOS-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;

        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [result] = await connection.execute(
            `INSERT INTO reports (
                report_code,
                reporter_id,
                incident_type,
                description,
                image_url,
                latitude,
                longitude,
                address,
                severity,
                ai_confidence,
                report_priority,
                report_source,
                barangay_id,
                sos_reference
            )
            VALUES (
                ?, ?, ?, ?, NULL, ?, ?, ?, 'Critical', ?,
                'SOS', 'SOS', ?, ?
            )`,
            [
                reportCode,
                req.user.user_id,
                incidentType,
                description,
                lat,
                lng,
                address || null,
                ai.confidence,
                barangay_id || null,
                sosReference
            ]
        );

        const [responders] = await connection.execute(
            `SELECT user_id
             FROM users
             WHERE role = 'Responder'
             AND account_status = 'Active'`
        );

        for (const responder of responders) {
            await connection.execute(
                `INSERT INTO notifications (
                    recipient_id,
                    report_id,
                    title,
                    message,
                    notification_type
                )
                VALUES (?, ?, ?, ?, ?)`,
                [
                    responder.user_id,
                    result.insertId,
                    "NEW SOS EMERGENCY",
                    `A critical SOS report has been submitted. Reference: ${sosReference}`,
                    "SOS"
                ]
            );
        }

        await connection.commit();

        await writeAudit(
            req.user.user_id,
            req.user.role,
            "CREATE_SOS_REPORT",
            "reports",
            result.insertId,
            {
                reportCode,
                sosReference,
                notificationRecipients: responders.length
            }
        );

        return res.status(201).json({
            success: true,
            message: "SOS emergency report submitted successfully.",
            data: {
                report_id: result.insertId,
                report_code: reportCode,
                sos_reference: sosReference,
                incident_type: incidentType,
                priority: "SOS",
                severity: "Critical",
                status: "Pending",
                latitude: lat,
                longitude: lng,
                notification_recipients: responders.length
            }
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
