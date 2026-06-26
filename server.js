const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const app = express();

// OWASP Security Best Practices Demo

// 1. Helmet - sets various HTTP security headers
app.use(helmet());

// 2. Rate limiting - prevent brute force attacks
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// 3. Strict login rate limit
const loginLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5,
  message: 'Too many login attempts, please try again after a minute.'
});

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// 4. Prevent sensitive data exposure - never expose passwords
app.get('/api/users', (req, res) => {
  const safeUsers = [
    { id: 1, username: 'alice', role: 'admin' },
    { id: 2, username: 'bob', role: 'user' }
  ];
  res.json(safeUsers); // No passwords returned
});

// 5. Input validation - prevent injection
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  // Sanitize inputs
  if (!username || typeof username !== 'string' || username.length > 50) {
    return res.status(400).json({ error: 'Invalid username' });
  }
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ error: 'Invalid password' });
  }
  // Demo: always return success for illustration
  res.json({ message: `Login attempt for ${username} received` });
});

// 6. Security headers check endpoint
app.get('/security-check', (req, res) => {
  res.json({
    message: 'OWASP Security Best Practices Active',
    protections: [
      'Helmet HTTP headers',
      'Rate limiting (100 req/15min global)',
      'Login rate limiting (5 req/min)',
      'Input validation',
      'Safe data exposure (no passwords in API)'
    ]
  });
});

app.listen(3000, () => console.log('OWASP security demo running on http://localhost:3000'));
