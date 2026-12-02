// Prototype keyword classifier only. Replace with your trained Python/TensorFlow model
// before presenting this as validated AI hazard detection.
const rules = [
  { severity: "Critical", words: ["trapped", "explosion", "collapsed", "unconscious", "large fire", "building on fire"] },
  { severity: "High", words: ["fire", "smoke", "injured", "flood", "accident", "electrocuted"] },
  { severity: "Moderate", words: ["fallen tree", "road blocked", "minor injury", "water rising"] },
  { severity: "Low", words: ["stranded", "debris", "small leak"] }
];

function classifyText(description = "", incidentType = "") {
  const text = `${incidentType} ${description}`.toLowerCase();
  for (const rule of rules) {
    if (rule.words.some(word => text.includes(word))) {
      return { severity: rule.severity, confidence: 0.60, modelVersion: "keyword-baseline-v1", requiresHumanReview: true };
    }
  }
  return { severity: "Low", confidence: 0.40, modelVersion: "keyword-baseline-v1", requiresHumanReview: true };
}

module.exports = { classifyText };
