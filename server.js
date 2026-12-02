require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const { testConnection } = require("./config/db");

const app = express();
const PORT = process.env.PORT || 3000;

// CHANGE 1: Railway and similar hosts put a proxy in front of the app.
// Without this, the rate limiter sees every user as the same IP.
app.set("trust proxy", 1);

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("Set JWT_SECRET in .env to a random value of at least 32 characters.");
}

app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({
  origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",") : true
}));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use("/uploads", express.static(path.resolve(process.env.UPLOAD_DIR || "uploads")));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

app.get("/", (req, res) => res.json({ name: "Safeguard Alert Report API", status: "running" }));

app.use("/api/auth", require("./routes/auth"));
app.use("/api/users", require("./routes/users"));
app.use("/api/classify", require("./routes/classify"));

// CHANGE 2: specific /api/reports/... routes now come BEFORE the general
// /api/reports router, so a route like "/:id" inside reports.js cannot
// swallow "/sos" or "/analytics".
app.use("/api/reports/analytics", require("./routes/analytics"));
app.use("/api/reports/sos", require("./routes/sos"));

// General report APIs
app.use("/api/reports", require("./routes/reports"));
app.use("/api/reports", require("./routes/reportAssignments"));

// Responder APIs
app.use("/api/responder", require("./routes/responder"));

// Category and barangay APIs
app.use("/api/categories", require("./routes/categories"));
app.use("/api/barangays", require("./routes/barangays"));

// Notification APIs
app.use("/api/notifications", require("./routes/notifications"));

app.use((req, res) => res.status(404).json({ message: "API endpoint not found." }));

app.use((err, req, res, next) => {
  console.error(err);
  if (err.code === "ER_DUP_ENTRY") return res.status(409).json({ message: "A record with that unique value already exists." });
  if (err.code === "ER_NO_REFERENCED_ROW_2") return res.status(400).json({ message: "Referenced record does not exist." });
  if (err.message && err.message.includes("Only JPG")) return res.status(400).json({ message: err.message });
  if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ message: "Image must not exceed 5 MB." });
  res.status(500).json({ message: "Internal server error." });
});

// CHANGE 3: listen on 0.0.0.0 so the host (and your LAN) can reach it,
// not only localhost.
testConnection()
  .then(() => app.listen(PORT, "0.0.0.0", () => console.log(`Safeguard API running on port ${PORT}`)))
  .catch(error => {
    console.error("Unable to start API because database connection failed:", error.message);
    process.exit(1);
  });