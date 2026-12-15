const crypto = require("crypto");

const CODE_LENGTH = 6;

// Reads a positive integer from the environment, or uses the fallback
function intEnv(name, fallback) {
    const value = parseInt(process.env[name], 10);

    return Number.isInteger(value) && value > 0 ? value : fallback;
}

function getSecret() {
    const secret = process.env.OTP_SECRET;

    if (!secret || secret.length < 32) {
        throw new Error(
            "OTP_SECRET must be set to a random string of at least 32 characters."
        );
    }

    return secret;
}

// Cryptographically secure 6-digit code (keeps leading zeros)
function generateCode() {
    return String(crypto.randomInt(0, 10 ** CODE_LENGTH)).padStart(
        CODE_LENGTH,
        "0"
    );
}

// HMAC of the code, bound to the user, channel, purpose and destination.
// A plain SHA-256 of a 6-digit code could be brute-forced instantly if the
// table leaked; the server-side secret prevents that.
function hashCode({ userId, channel, purpose, destination, code }) {
    return crypto
        .createHmac("sha256", getSecret())
        .update([userId, channel, purpose, destination, code].join("|"))
        .digest("hex");
}

// Constant-time comparison of two hex hashes
function codesMatch(expectedHex, actualHex) {
    const expected = Buffer.from(String(expectedHex), "hex");
    const actual = Buffer.from(String(actualHex), "hex");

    return (
        expected.length === actual.length &&
        crypto.timingSafeEqual(expected, actual)
    );
}

function isValidCodeFormat(code) {
    return new RegExp("^\\d{" + CODE_LENGTH + "}$").test(String(code ?? ""));
}

module.exports = {
    intEnv,
    generateCode,
    hashCode,
    codesMatch,
    isValidCodeFormat
};