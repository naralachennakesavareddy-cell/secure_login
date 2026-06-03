require('dotenv').config();
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const path = require('path');
const { dbGet, dbRun } = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;

// Security Middlewares
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"], // Allow inline JS for the SPA architecture
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'"],
    },
  },
}));

// Rate Limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per windowMs
  message: { error: 'Too many requests from this IP, please try again after 15 minutes.' }
});
app.use(limiter);

// Specific rate limiting for login/registration to deter brute-force attacks
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15, // Limit each IP to 15 login/register attempts per 15 minutes
  message: { error: 'Too many auth attempts. Please try again after 15 minutes.' }
});

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Session Configuration
app.use(session({
  name: 'secure_auth_sid',
  secret: process.env.SESSION_SECRET || 'fallback-insecure-secret-key-321',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, // Prevents client-side JS from reading the cookie (protects against XSS session theft)
    secure: process.env.NODE_ENV === 'production', // true requires HTTPS (only in prod)
    sameSite: 'lax', // Protects against Cross-Site Request Forgery (CSRF)
    maxAge: 24 * 60 * 60 * 1000 // 1 day
  }
}));

// Input Validation Helpers
const isValidUsername = (username) => {
  // Alphanumeric, 3-20 characters
  return /^[a-zA-Z0-9_]{3,20}$/.test(username);
};

const isValidEmail = (email) => {
  // Simple email regex validation
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 100;
};

const validatePassword = (password) => {
  // Min 8 characters, at least 1 uppercase, 1 lowercase, 1 number, 1 special character
  const hasMinLength = password.length >= 8;
  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);

  return {
    valid: hasMinLength && hasUppercase && hasLowercase && hasNumber && hasSpecial,
    errors: {
      minLength: hasMinLength,
      uppercase: hasUppercase,
      lowercase: hasLowercase,
      number: hasNumber,
      special: hasSpecial
    }
  };
};

// Route: Get current user info (checks if session is active)
app.get('/api/me', async (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ loggedIn: false });
  }

  try {
    const user = await dbGet(
      'SELECT id, username, email FROM users WHERE id = ?',
      [req.session.userId]
    );

    if (!user) {
      req.session.destroy();
      return res.status(401).json({ loggedIn: false });
    }

    res.json({
      loggedIn: true,
      user: {
        username: user.username,
        email: user.email
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error check status failed.' });
  }
});

// Route: User Registration
app.post('/api/register', authLimiter, async (req, res) => {
  const { username, email, password } = req.body;

  // 1. Validation checks
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required.' });
  }

  if (!isValidUsername(username)) {
    return res.status(400).json({ error: 'Username must be alphanumeric and between 3-20 characters long.' });
  }

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }

  const pwdValidation = validatePassword(password);
  if (!pwdValidation.valid) {
    return res.status(400).json({
      error: 'Password does not meet safety requirements.',
      details: pwdValidation.errors
    });
  }

  try {
    // 2. Check for duplicate users (using parameterized queries)
    const existingUser = await dbGet(
      'SELECT id FROM users WHERE username = ? OR email = ?',
      [username.toLowerCase(), email.toLowerCase()]
    );

    if (existingUser) {
      return res.status(400).json({ error: 'Username or email already exists.' });
    }

    // 3. Hash password using bcryptjs (cost factor 12)
    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);

    // 4. Save user (using parameterized query to prevent SQL Injection)
    await dbRun(
      'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
      [username, email.toLowerCase(), passwordHash]
    );

    res.status(201).json({ message: 'User registered successfully. You can now log in.' });
  } catch (err) {
    console.error('Registration error:', err);
    res.status(500).json({ error: 'Failed to register user. Please try again later.' });
  }
});

// Route: User Login
app.post('/api/login', authLimiter, async (req, res) => {
  const { identifier, password } = req.body; // identifier can be username or email

  if (!identifier || !password) {
    return res.status(400).json({ error: 'Username/email and password are required.' });
  }

  try {
    // 1. Fetch user (supports email or username using safe parameterization)
    const user = await dbGet(
      'SELECT * FROM users WHERE username = ? OR email = ?',
      [identifier, identifier.toLowerCase()]
    );

    if (!user) {
      // Return generic message to prevent username enumeration enumeration attacks
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    // 2. Verify hashed password
    const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    // 3. Initiate full logged in session
    req.session.userId = user.id;
    res.json({
      message: 'Login successful.',
      user: {
        username: user.username,
        email: user.email
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error during login.' });
  }
});



// Route: User Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error('Logout error:', err);
      return res.status(500).json({ error: 'Could not log out. Please try again.' });
    }
    res.clearCookie('secure_auth_sid');
    res.json({ message: 'Logged out successfully.' });
  });
});

// Start Server
app.listen(PORT, () => {
  console.log(`Server running in ${process.env.NODE_ENV || 'development'} mode on http://localhost:${PORT}`);
});
