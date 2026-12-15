// npm install express-rate-limit   (version 7 or newer)
//
// Behind a proxy or load balancer (Nginx, Render, Railway, Heroku...) add
//   app.set("trust proxy", 1);
// in app.js, otherwise every user appears to have the proxy's IP address.

const rateLimit = require("express-rate-limit");

function limiter({ windowMinutes, limit, message }) {
    return rateLimit({
        windowMs: windowMinutes * 60 * 1000,
        limit,
        standardHeaders: "draft-7",
        legacyHeaders: false,
        handler: function (req, res) {
            res.status(429).json({ success: false, message });
        }
    });
}

// Register and login: a general ceiling per IP
// (the login_attempts table handles per-account lockout)
const authLimiter = limiter({
    windowMinutes: 15,
    limit: 40,
    message: "Too many requests. Please try again in a few minutes."
});

// Sending and checking one-time codes
const otpLimiter = limiter({
    windowMinutes: 10,
    limit: 15,
    message: "Too many verification requests. Please try again later."
});

module.exports = { authLimiter, otpLimiter };