/*
 * Delivers one-time codes.
 *
 * EMAIL  -> nodemailer (npm install nodemailer). Set in .env:
 *             SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS, MAIL_FROM
 * PHONE  -> you must connect an SMS provider in sendSms() below
 *           (for example a Philippine SMS gateway or Twilio).
 *
 * Codes are NEVER logged in production. For local testing only you may set
 * OTP_DEV_LOG=true (ignored when NODE_ENV=production).
 */

async function sendEmail({ to, code, ttlMinutes }) {
    const nodemailer = require("nodemailer");

    const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT || 587),
        secure: process.env.SMTP_SECURE === "true",
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS
        }
    });

    await transporter.sendMail({
        from: process.env.MAIL_FROM || process.env.SMTP_USER,
        to,
        subject: "Your verification code",
        text:
            `Your verification code is ${code}.\n\n` +
            `It expires in ${ttlMinutes} minutes. ` +
            `If you did not request this code, you can ignore this message. ` +
            `Never share this code with anyone.`
    });
}

async function sendSms({ to, code, ttlMinutes }) {
    // TODO: call your SMS provider here, for example:
    //   await fetch(PROVIDER_URL, { method: "POST", body: ... })
    // The message should read like:
    //   `Your verification code is ${code}. It expires in ${ttlMinutes} minutes.`
    throw new Error("SMS provider is not configured. Implement sendSms() in services/otpDelivery.js.");
}

async function sendOtp({ channel, destination, code, ttlMinutes }) {
    const devLog =
        process.env.OTP_DEV_LOG === "true" &&
        process.env.NODE_ENV !== "production";

    if (devLog) {
        console.log(`[DEV OTP] ${channel} ${destination}: ${code}`);
        return;
    }

    if (channel === "EMAIL") {
        return sendEmail({ to: destination, code, ttlMinutes });
    }

    if (channel === "PHONE") {
        return sendSms({ to: destination, code, ttlMinutes });
    }

    throw new Error("Unsupported OTP channel.");
}

module.exports = { sendOtp };