const express = require("express");
const { authenticate } = require("../middleware/auth");
const { classifyText } = require("../services/aiService");
const router = express.Router();

router.post("/", authenticate, async (req, res) => {
  const { description, incidentType } = req.body;
  if (!description && !incidentType) return res.status(400).json({ message: "Description or incident type is required." });
  res.json({
    message: "Prototype classification completed. Human verification is required.",
    result: classifyText(description, incidentType)
  });
});

module.exports = router;
