
const express = require("express");

const { pool } = require("../config/db");
const { authenticate, allowRoles } = require("../middleware/auth");
const { writeAudit } = require("../utils/audit");

const router = express.Router();

// GET /api/notifications
// Retrieves notifications belonging to the logged-in user.

router.get("/", authenticate, async (req, res, next) => {
    try {
        const [rows] = await pool.execute(
            `SELECT *
             FROM notifications
             WHERE recipient_id = ?
             ORDER BY created_at DESC`,
            [req.user.user_id]
        );

        return res.status(200).json({
            success: true,
            count: rows.length,
            data: rows
        });

    } catch (error) {
        next(error);
    }
});

// POST /api/notifications
// Creates an in-app notification for one recipient.

router.post(
    "/",
    authenticate,
    allowRoles("Administrator"),
    async (req, res, next) => {
        try {
            const {
                recipient_id,
                report_id,
                title,
                message,
                notification_type
            } = req.body;

            if (!recipient_id || !title || !message || !notification_type) {
                return res.status(400).json({
                    success: false,
                    message: "Recipient, title, message, and notification type are required."
                });
            }

            const [users] = await pool.execute(
                `SELECT user_id
                 FROM users
                 WHERE user_id = ?
                 AND account_status = 'Active'
                 LIMIT 1`,
                [recipient_id]
            );

            if (!users.length) {
                return res.status(404).json({
                    success: false,
                    message: "Active recipient not found."
                });
            }

            const [result] = await pool.execute(
                `INSERT INTO notifications (
                    recipient_id,
                    report_id,
                    title,
                    message,
                    notification_type
                )
                VALUES (?, ?, ?, ?, ?)`,
                [
                    recipient_id,
                    report_id || null,
                    title,
                    message,
                    notification_type
                ]
            );

            await writeAudit(
                req.user.user_id,
                req.user.role,
                "CREATE_NOTIFICATION",
                "notifications",
                result.insertId,
                { recipient_id }
            );

            return res.status(201).json({
                success: true,
                message: "Notification created successfully.",
                notification_id: result.insertId
            });

        } catch (error) {
            next(error);
        }
    }
);

// POST /api/notifications/send
// Creates in-app notifications for one or multiple users.
// This does NOT send an actual push notification or SMS.

router.post(
    "/send",
    authenticate,
    allowRoles("Administrator"),
    async (req, res, next) => {
        let connection;

        try {
            const {
                recipient_id,
                recipient_ids,
                report_id,
                title,
                message,
                notification_type
            } = req.body;

            if (!title || !message || !notification_type) {
                return res.status(400).json({
                    success: false,
                    message: "Title, message, and notification type are required."
                });
            }

            let ids = [];

            if (Array.isArray(recipient_ids)) {
                ids = recipient_ids;
            } else if (recipient_id !== undefined) {
                ids = [recipient_id];
            }

            ids = [...new Set(ids.map(Number))];

            if (
                ids.length === 0 ||
                ids.length > 100 ||
                ids.some(id => !Number.isInteger(id) || id <= 0)
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Provide between 1 and 100 valid recipient IDs."
                });
            }

            connection = await pool.getConnection();
            await connection.beginTransaction();

            const placeholders = ids.map(() => "?").join(",");

            const [users] = await connection.execute(
                `SELECT user_id
                 FROM users
                 WHERE user_id IN (${placeholders})
                 AND account_status = 'Active'`,
                ids
            );

            const validIds = users.map(user => Number(user.user_id));

            if (validIds.length !== ids.length) {
                await connection.rollback();

                return res.status(400).json({
                    success: false,
                    message: "One or more recipients do not exist or are inactive."
                });
            }

            const createdNotifications = [];

            for (const id of validIds) {
                const [result] = await connection.execute(
                    `INSERT INTO notifications (
                        recipient_id,
                        report_id,
                        title,
                        message,
                        notification_type
                    )
                    VALUES (?, ?, ?, ?, ?)`,
                    [
                        id,
                        report_id || null,
                        title,
                        message,
                        notification_type
                    ]
                );

                createdNotifications.push({
                    recipient_id: id,
                    notification_id: result.insertId
                });
            }

            await connection.commit();

            await writeAudit(
                req.user.user_id,
                req.user.role,
                "SEND_IN_APP_NOTIFICATION",
                "notifications",
                null,
                {
                    recipientIds: validIds,
                    notificationType: notification_type
                }
            );

            return res.status(201).json({
                success: true,
                message: "In-app notifications created successfully.",
                total_recipients: createdNotifications.length,
                data: createdNotifications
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

// PATCH /api/notifications/:id/read
// Marks the logged-in user's notification as read.

router.patch("/:id/read", authenticate, async (req, res, next) => {
    try {
        const notificationId = Number(req.params.id);

        if (!Number.isInteger(notificationId) || notificationId <= 0) {
            return res.status(400).json({
                success: false,
                message: "Invalid notification ID."
            });
        }

        const [result] = await pool.execute(
            `UPDATE notifications
             SET is_read = 1,
                 read_at = NOW()
             WHERE notification_id = ?
             AND recipient_id = ?`,
            [notificationId, req.user.user_id]
        );

        if (!result.affectedRows) {
            return res.status(404).json({
                success: false,
                message: "Notification not found."
            });
        }

        return res.status(200).json({
            success: true,
            message: "Notification marked as read."
        });

    } catch (error) {
        next(error);
    }
});

module.exports = router;
