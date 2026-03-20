// ============================================================
// routes/api.js — Protected API endpoints
// These routes require a valid JWT token to access.
// ============================================================

const express = require("express");
const { verifyToken } = require("../middleware/auth");

const router = express.Router();

// ─────────────────────────────────────────────
// GET /api/data — Returns a message + who you are
// Protected: requires JWT
// ─────────────────────────────────────────────
router.get("/data", verifyToken, (req, res) => {
  // req.user was attached by verifyToken middleware
  res.json({
    message: "🎉 You accessed protected data successfully!",
    user: req.user,
    timestamp: new Date().toISOString(),
    data: {
      items: ["apple", "banana", "cherry"],
      count: 3,
      note: "This is example data. Replace with your real data!",
    },
  });
});

// ─────────────────────────────────────────────
// GET /api/me — Returns info about the logged-in user
// Protected: requires JWT
// ─────────────────────────────────────────────
router.get("/me", verifyToken, (req, res) => {
  res.json({
    message: "Here's your profile info.",
    user: {
      id: req.user.id,
      username: req.user.username,
      role: req.user.role,
    },
  });
});

// ─────────────────────────────────────────────
// GET /api/admin — Only accessible to admins
// Protected: requires JWT + admin role
// ─────────────────────────────────────────────
router.get("/admin", verifyToken, (req, res) => {
  // Check the role from the token
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Access denied. Admins only." });
  }

  res.json({
    message: "Welcome, admin! Here is the secret admin panel data.",
    secretData: "🔑 This is only visible to admins.",
  });
});

module.exports = router;