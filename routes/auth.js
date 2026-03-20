// ============================================================
// routes/auth.js — Login and Signup endpoints
// ============================================================

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const router = express.Router();

// ─────────────────────────────────────────────
// IN-MEMORY USER STORE
// (Replace with a real database later — see BONUS section)
// This is just a simple array for learning purposes.
// ─────────────────────────────────────────────
const users = [
  {
    id: 1,
    username: "admin",
    // This is the bcrypt hash of the password "password123"
    // Generate your own with: bcrypt.hashSync("yourpassword", 10)
    passwordHash: "$2a$10$VFiRccM6JU0vzW1/br2Ly.zDWvvUQndwkz4F/6ZG7/HGdGyotxyIy",
    role: "admin",
  },
];

// ─────────────────────────────────────────────
// POST /auth/login
// Body: { username, password }
// Returns: { token, user }
// ─────────────────────────────────────────────
router.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    // 1. Validate input exists
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required." });
    }

    // 2. Find the user in our store
    const user = users.find((u) => u.username === username);
    if (!user) {
      // Don't reveal if username exists — security best practice
      return res.status(401).json({ error: "Invalid username or password." });
    }

    // 3. Compare submitted password to stored hash
    const passwordMatch = await bcrypt.compare(password, user.passwordHash);
    if (!passwordMatch) {
      return res.status(401).json({ error: "Invalid username or password." });
    }

    // 4. Create the JWT token
    //    We encode { id, username, role } into the token
    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1h" } // Token expires in 1 hour
    );

    // 5. Send back the token and user info
    res.json({
      message: "Login successful!",
      token,
      user: { id: user.id, username: user.username, role: user.role },
      expiresIn: "1 hour",
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "Login failed. Please try again." });
  }
});

// ─────────────────────────────────────────────
// POST /auth/signup
// Body: { username, password }
// Returns: { message, user }
// ─────────────────────────────────────────────
router.post("/signup", async (req, res) => {
  try {
    const { username, password } = req.body;

    // 1. Validate input
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required." });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters." });
    }

    if (username.length < 3) {
      return res.status(400).json({ error: "Username must be at least 3 characters." });
    }

    // 2. Check if username already exists
    const existing = users.find((u) => u.username === username);
    if (existing) {
      return res.status(409).json({ error: "Username already taken." });
    }

    // 3. Hash the password (never store plain text passwords!)
    //    The "10" is the "salt rounds" — higher = more secure but slower
    const passwordHash = await bcrypt.hash(password, 10);

    // 4. Create new user
    const newUser = {
      id: users.length + 1,
      username,
      passwordHash,
      role: "user",
    };
    users.push(newUser);

    console.log(`✅ New user signed up: ${username}`);

    // 5. Respond (don't send the hash!)
    res.status(201).json({
      message: "Account created successfully! You can now log in.",
      user: { id: newUser.id, username: newUser.username, role: newUser.role },
    });
  } catch (err) {
    console.error("Signup error:", err);
    res.status(500).json({ error: "Signup failed. Please try again." });
  }
});

module.exports = router;