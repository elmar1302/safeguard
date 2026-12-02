
const express = require("express");

const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const { writeAudit } = require("../utils/audit");

const router = express.Router();

// POST /api/reports/:id/assign
// Administrator assigns a report to an active responder.

router.post(
    "/:id/assign",
    authenticate,
    allowRoles("Administrator"),
    async (req, res, next) => {
        let connection;

        try {
            const reportId = Number(req.params.id);
            const responderId = Number(req.body.responder_id);

            if (!Number.isInteger(reportId) || reportId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid report ID."
                });
            }

            if (!Number.isInteger(responderId) || responderId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "A valid responder ID is required."
                });
            }

            const [reports] = await pool.execute(
                `SELECT report_id, status
                 FROM reports
                 WHERE report_id = ?
                 LIMIT 1`,
                [reportId]
            );

            if (!reports.length) {
                return res.status(404).json({
                    success: false,
                    message: "Report not found."
                });
            }

            const [responders] = await pool.execute(
                `SELECT user_id, first_name, last_name
                 FROM users
                 WHERE user_id = ?
                 AND role = 'Responder'
                 AND account_status = 'Active'
                 LIMIT 1`,
                [responderId]
            );

            if (!responders.length) {
                return res.status(404).json({
                    success: false,
                    message: "Active responder not found."
                });
            }

            connection = await pool.getConnection();
            await connection.beginTransaction();

            await connection.execute(
                `UPDATE reports
                 SET assigned_responder_id = ?,
                     status = 'Assigned'
                 WHERE report_id = ?`,
                [responderId, reportId]
            );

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
                    responderId,
                    reportId,
                    "NEW REPORT ASSIGNED",
                    `You have been assigned report #${reportId}.`,
                    "REPORT_ASSIGNMENT"
                ]
            );

            await connection.commit();

            await writeAudit(
                req.user.user_id,
                req.user.role,
                "ASSIGN_REPORT",
                "reports",
                reportId,
                { responderId }
            );

            return res.status(200).json({
                success: true,
                message: "Report assigned successfully.",
                data: {
                    report_id: reportId,
                    responder_id: responderId,
                    responder_name:
                        `${responders[0].first_name} ${responders[0].last_name}`,
                    status: "Assigned"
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
    }
);

module.exports = router;
