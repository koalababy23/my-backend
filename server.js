// ============================================================
// server.js — The heart of your backend
// This file starts your Express server and connects everything
// ============================================================

const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const morgan = require("morgan");
require("dotenv").config(); // Loads .env file into process.env

const app = express();
const PORT = process.env.PORT || 3000;

// ─────────────────────────────────────────────
// MIDDLEWARE (global settings that apply to ALL routes)
// ─────────────────────────────────────────────

// Allow cross-origin requests (so your frontend can talk to this backend)
app.use(
  cors({
    origin: process.env.ALLOWED_ORIGINS
      ? process.env.ALLOWED_ORIGINS.split(",")
      : "*", // In production, set ALLOWED_ORIGINS=https://yoursite.com
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization", "x-api-key"],
  })
);

// Parse incoming JSON bodies (so req.body works)
app.use(express.json());

// Log every request to the console (great for debugging)
// Format: GET /api/data 200 12ms
app.use(morgan("dev"));

// Global rate limiting: 100 requests per 15 minutes per IP
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: { error: "Too many requests. Please wait and try again." },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(globalLimiter);

// ─────────────────────────────────────────────
// ROUTES — Import and mount route files
// ─────────────────────────────────────────────

const authRoutes = require("./routes/auth");
const apiRoutes = require("./routes/api");
const proxyRoutes = require("./routes/proxy");

app.use("/auth", authRoutes);   // /auth/login, /auth/signup
app.use("/api", apiRoutes);     // /api/data, /api/me
app.use("/proxy", proxyRoutes); // /proxy?url=...

// ─────────────────────────────────────────────
// ROOT ROUTE — Health check
// ─────────────────────────────────────────────
app.get("/", (req, res) => {
  res.json({
    status: "✅ Server is running",
    version: "1.0.0",
    endpoints: {
      login: "POST /auth/login",
      signup: "POST /auth/signup",
      api: "GET /api/data (requires JWT)",
      proxy: "GET /proxy?url=... (requires JWT + x-api-key)",
    },
  });
});

// Serve frontend files
app.use(express.static("frontend"));

// ─────────────────────────────────────────────
// 404 HANDLER — catches unknown routes
// ─────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: `Route ${req.path} not found` });
});

// ─────────────────────────────────────────────
// GLOBAL ERROR HANDLER — catches any unhandled errors
// ─────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error("💥 Unhandled error:", err.message);
  res.status(500).json({ error: "Internal server error" });
});

// ─────────────────────────────────────────────
// START SERVER
// ─────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🚀 Server running at http://localhost:${PORT}`);
  console.log(`📋 Endpoints:`);
  console.log(`   POST http://localhost:${PORT}/auth/login`);
  console.log(`   POST http://localhost:${PORT}/auth/signup`);
  console.log(`   GET  http://localhost:${PORT}/api/data`);
  console.log(`   GET  http://localhost:${PORT}/proxy?url=...`);
  console.log(`\n✅ Ready to accept requests!\n`);
});