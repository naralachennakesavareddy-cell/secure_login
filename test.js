require('dotenv').config();
const { dbGet, dbRun } = require('./database');
const bcrypt = require('bcryptjs');

// We will test the backend logic directly (unit/integration test of server helper logic and DB operations)
// and spin up a lightweight version of the server to test endpoints.
// Since Node 18 has native fetch, we can query the endpoints easily!

const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = 3001; // Separate port for testing

// Basic server setup for testing
app.use(express.json());
app.use(session({
  secret: 'test-secret-key-12345',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: false }
}));

// Import routing logic directly by copying routes or requiring server setup (re-use the same structure)
// To make it easy, we will run the tests by making HTTP calls to the running server.
// Let's modify the server to export the 'app' for testing, or just mock the requests, or run the server.js in a separate port.
// Since we want a self-contained test script that can be run simply, we can spin up a test instance of the endpoints.

// Let's define the test endpoints exactly as they are in server.js
// Input Validation Helpers
const isValidUsername = (username) => /^[a-zA-Z0-9_]{3,20}$/.test(username);
const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 100;
const validatePassword = (password) => {
  const hasMinLength = password.length >= 8;
  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);
  return hasMinLength && hasUppercase && hasLowercase && hasNumber && hasSpecial;
};

// Test endpoints
app.post('/test/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password) return res.status(400).json({ error: 'All fields are required.' });
  if (!isValidUsername(username)) return res.status(400).json({ error: 'Invalid username.' });
  if (!isValidEmail(email)) return res.status(400).json({ error: 'Invalid email.' });
  if (!validatePassword(password)) return res.status(400).json({ error: 'Weak password.' });

  try {
    const existingUser = await dbGet('SELECT id FROM users WHERE username = ? OR email = ?', [username.toLowerCase(), email.toLowerCase()]);
    if (existingUser) return res.status(400).json({ error: 'User exists.' });

    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);
    await dbRun('INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)', [username, email.toLowerCase(), passwordHash]);
    res.status(201).json({ message: 'Success' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/test/login', async (req, res) => {
  const { identifier, password } = req.body;
  try {
    // Parameterized query to prevent SQL Injection
    const user = await dbGet('SELECT * FROM users WHERE username = ? OR email = ?', [identifier, identifier.toLowerCase()]);
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

    const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    if (!isPasswordValid) return res.status(401).json({ error: 'Invalid credentials.' });

    res.json({ message: 'Success', username: user.username });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

let serverInstance;

function startServer() {
  return new Promise((resolve) => {
    serverInstance = app.listen(PORT, () => {
      resolve();
    });
  });
}

function stopServer() {
  if (serverInstance) {
    serverInstance.close();
  }
}

async function runTests() {
  console.log('--- Aegis Security Test Suite ---');
  await startServer();
  console.log(`Test server listening on port ${PORT}`);

  let passed = 0;
  let failed = 0;

  const assert = (condition, message) => {
    if (condition) {
      console.log(`[PASS] - ${message}`);
      passed++;
    } else {
      console.error(`[FAIL] - ${message}`);
      failed++;
    }
  };

  try {
    // Clean up test data
    await dbRun("DELETE FROM users WHERE username LIKE 'test_user%' OR username = 'admin' OR username = 'injection_test'");

    // Test 1: Successful Registration
    const regRes = await fetch(`http://localhost:${PORT}/test/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'test_user1',
        email: 'test1@example.com',
        password: 'Password123!'
      })
    });
    assert(regRes.status === 201, 'User registration with valid inputs should succeed (201)');

    // Test 2: Duplicate Registration
    const regRes2 = await fetch(`http://localhost:${PORT}/test/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'test_user1',
        email: 'test2@example.com',
        password: 'Password123!'
      })
    });
    assert(regRes2.status === 400, 'User registration with duplicate username should fail (400)');

    // Test 3: Weak Password Registration
    const regRes3 = await fetch(`http://localhost:${PORT}/test/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'test_user2',
        email: 'test3@example.com',
        password: '123'
      })
    });
    assert(regRes3.status === 400, 'User registration with weak password should fail (400)');

    // Test 4: SQL Injection on Registration (Invalid character in Username)
    const sqlInjReg = await fetch(`http://localhost:${PORT}/test/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: "admin' --",
        email: 'injection@test.com',
        password: 'Password123!'
      })
    });
    assert(sqlInjReg.status === 400, 'Registration with SQL symbols in username should fail input validation (400)');

    // Test 5: Verify Hash Storage in Database
    const dbRecord = await dbGet('SELECT * FROM users WHERE username = ?', ['test_user1']);
    assert(dbRecord !== undefined, 'User record should exist in the database');
    assert(dbRecord.password_hash !== 'Password123!', 'Stored password should not be plaintext');
    assert(dbRecord.password_hash.startsWith('$2a$') || dbRecord.password_hash.startsWith('$2b$'), 'Password should be hashed using bcrypt ($2a$ or $2b$)');

    // Test 6: Successful Login
    const loginRes = await fetch(`http://localhost:${PORT}/test/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: 'test_user1',
        password: 'Password123!'
      })
    });
    assert(loginRes.status === 200, 'Login with correct username and password should succeed (200)');

    // Test 7: Unsuccessful Login (Wrong Password)
    const loginRes2 = await fetch(`http://localhost:${PORT}/test/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: 'test_user1',
        password: 'WrongPassword123!'
      })
    });
    assert(loginRes2.status === 401, 'Login with incorrect password should fail (401)');

    // Test 8: SQL Injection on Login (Using prepared statements)
    const sqlInjLogin = await fetch(`http://localhost:${PORT}/test/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: "test_user1' OR '1'='1",
        password: 'WrongPassword123!'
      })
    });
    assert(sqlInjLogin.status === 401, 'Login with SQL injection payload should fail (401)');



  } catch (err) {
    console.error('Test Execution Error:', err);
    failed++;
  } finally {
    stopServer();
    console.log('\n--- Test Summary ---');
    console.log(`Passed: ${passed}`);
    console.log(`Failed: ${failed}`);
    if (failed > 0) {
      process.exit(1);
    } else {
      process.exit(0);
    }
  }
}

runTests();
