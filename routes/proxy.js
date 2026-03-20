// ============================================================
// routes/proxy.js — Secure, cached proxy server
// Fetches external URLs on behalf of your frontend.
// Requires: JWT token + API key
// ============================================================

const express = require("express");
const axios = require("axios");
const { verifyToken, verifyApiKey } = require("../middleware/auth");

const router = express.Router();

// ─────────────────────────────────────────────
// DOMAIN WHITELIST
// Only allow fetching from these domains.
// This prevents people from using your proxy to attack other sites.
// ─────────────────────────────────────────────
const ALLOWED_HOSTS = [
  "api.github.com",
  "jsonplaceholder.typicode.com",
  "api.openweathermap.org",
  "httpbin.org",
  // Add your approved domains here:
  // "api.yourservice.com",
];

// ─────────────────────────────────────────────
// SIMPLE IN-MEMORY CACHE
// Stores { responseData, timestamp } by URL.
// Avoids hammering the same external API repeatedly.
// ─────────────────────────────────────────────
const cache = new Map();
const CACHE_TTL_MS = 60 * 1000; // 60 seconds

function getCached(url) {
  const entry = cache.get(url);
  if (!entry) return null;
  const isExpired = Date.now() - entry.timestamp > CACHE_TTL_MS;
  if (isExpired) {
    cache.delete(url);
    return null;
  }
  return entry.data;
}

function setCache(url, data) {
  cache.set(url, { data, timestamp: Date.now() });
}

// ─────────────────────────────────────────────
// URL VALIDATOR
// Makes sure the URL is real and on the whitelist.
// ─────────────────────────────────────────────
function validateUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl); // Built-in Node.js URL parser
  } catch {
    return { valid: false, reason: "URL is malformed or invalid." };
  }

  // Only allow http and https (not file://, ftp://, etc.)
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { valid: false, reason: "Only http and https URLs are allowed." };
  }

  // Check if the host is on our whitelist
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
    return {
      valid: false,
      reason: `Domain "${parsed.hostname}" is not on the allowed list.`,
      allowedDomains: ALLOWED_HOSTS,
    };
  }

  return { valid: true, parsed };
}

// ─────────────────────────────────────────────
// GET /proxy?url=https://...
// Protected: requires JWT + API key
// ─────────────────────────────────────────────
router.get("/", verifyToken, verifyApiKey, async (req, res) => {
  const rawUrl = req.query.url;

  // 1. Make sure the url parameter was provided
  if (!rawUrl) {
    return res.status(400).json({
      error: "Missing ?url= parameter.",
      example: "/proxy?url=https://jsonplaceholder.typicode.com/posts/1",
    });
  }

  // 2. Validate the URL
  const { valid, reason, parsed, allowedDomains } = validateUrl(rawUrl);
  if (!valid) {
    return res.status(400).json({ error: reason, allowedDomains });
  }

  const targetUrl = parsed.href;

  // 3. Check cache first (MISS → fetch, HIT → return cached)
  const cached = getCached(targetUrl);
  if (cached) {
    console.log(`📦 Cache HIT: ${targetUrl}`);
    return res
      .set("X-Cache", "HIT")
      .set("X-Cache-Age", `${Math.floor((Date.now() - cached.cacheTime) / 1000)}s`)
      .json(cached);
  }

  // 4. Fetch from the external URL
  try {
    console.log(`🌐 Fetching: ${targetUrl} (user: ${req.user.username})`);

    const response = await axios.get(targetUrl, {
      timeout: 8000, // 8 second timeout
      headers: {
        "User-Agent": "MyProxy/1.0",
        Accept: "application/json, text/plain, */*",
      },
      // Limit response size to 5MB
      maxContentLength: 5 * 1024 * 1024,
    });

    const payload = {
      data: response.data,
      meta: {
        source: targetUrl,
        fetchedAt: new Date().toISOString(),
        fetchedBy: req.user.username,
        status: response.status,
      },
    };

    // 5. Store in cache
    setCache(targetUrl, { ...payload, cacheTime: Date.now() });

    // 6. Return to client
    res
      .set("X-Cache", "MISS")
      .set("Content-Type", response.headers["content-type"] || "application/json")
      .json(payload);
  } catch (err) {
    // Handle different kinds of errors
    if (err.code === "ECONNABORTED") {
      return res.status(504).json({ error: "Request timed out (8s limit exceeded)." });
    }
    if (err.response) {
      return res.status(err.response.status).json({
        error: `External server returned ${err.response.status}`,
        message: err.response.statusText,
      });
    }
    console.error("Proxy fetch error:", err.message);
    res.status(500).json({ error: "Failed to fetch the requested URL." });
  }
});

module.exports = router;