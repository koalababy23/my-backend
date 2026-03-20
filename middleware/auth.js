// ============================================================
// middleware/auth.js — JWT verification middleware
//
// "Middleware" = a function that runs BETWEEN the request
// arriving and your route handler running. Think of it as
// a security guard at the door.
// ============================================================

const jwt = require("jsonwebtoken");

/**
 * verifyToken — protects any route it's attached to.
 *
 * How to use it on a route:
 *   router.get("/secret", verifyToken, (req, res) => { ... })
 *
 * The client must send:
 *   Authorization: Bearer <token>
 */
function verifyToken(req, res, next) {
  // 1. Read the Authorization header
  const authHeader = req.headers["authorization"];

  // 2. Check it exists and starts with "Bearer "
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      error: "Access denied. No token provided.",
      hint: 'Send header: Authorization: Bearer <your_token>',
    });
  }

  // 3. Extract just the token part (after "Bearer ")
  const token = authHeader.split(" ")[1];

  try {
    // 4. Verify the token using our secret key
    //    If the token is fake, expired, or tampered → this throws an error
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // 5. Attach the decoded user info to the request
    //    Now any route after this can use req.user
    req.user = decoded;

    // 6. Call next() to move to the actual route handler
    next();
  } catch (err) {
    // Token was invalid or expired
    if (err.name === "TokenExpiredError") {
      return res.status(401).json({ error: "Token expired. Please log in again." });
    }
    return res.status(401).json({ error: "Invalid token." });
  }
}

/**
 * verifyApiKey — checks for the x-api-key header.
 * Used together with verifyToken on the proxy route.
 */
function verifyApiKey(req, res, next) {
  const clientKey = req.headers["x-api-key"];

  if (!clientKey || clientKey !== process.env.API_KEY) {
    return res.status(403).json({
      error: "Forbidden. Invalid or missing API key.",
      hint: 'Send header: x-api-key: <your_api_key>',
    });
  }

  next();
}

module.exports = { verifyToken, verifyApiKey };