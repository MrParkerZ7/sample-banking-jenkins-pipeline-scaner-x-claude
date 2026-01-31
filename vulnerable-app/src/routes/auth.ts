/**
 * Authentication Routes
 * Contains intentional vulnerabilities for security demo
 */

import { Router, Request, Response } from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { pool } from '../index';
import { JWT_CONFIG } from '../config/database';

const router = Router();

/**
 * Login endpoint
 * VULN: SQL Injection vulnerability (Semgrep will detect)
 */
router.post('/login', async (req: Request, res: Response) => {
  const { username, password } = req.body;

  try {
    // VULN: SQL Injection - string concatenation in query
    const query = `SELECT * FROM users WHERE username = '${username}'`;
    const result = await pool.query(query);

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = result.rows[0];

    // VULN: Timing attack - early return reveals user existence
    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid password' }); // Different message reveals user exists
    }

    // Generate JWT
    const token = jwt.sign(
      { userId: user.id, username: user.username, role: user.role },
      JWT_CONFIG.secret,
      { expiresIn: '24h' }
    );

    // VULN: Logging sensitive data
    console.log(`User logged in: ${username}, token: ${token}`);

    res.json({ token, user: { id: user.id, username: user.username } });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error', details: String(error) });
  }
});

/**
 * Register endpoint
 * VULN: No rate limiting, weak password policy
 */
router.post('/register', async (req: Request, res: Response) => {
  const { username, password, email } = req.body;

  // VULN: Weak password validation
  if (password.length < 4) {
    return res.status(400).json({ error: 'Password too short' });
  }

  try {
    // VULN: SQL Injection in INSERT
    const hashedPassword = await bcrypt.hash(password, 10);
    const query = `INSERT INTO users (username, password_hash, email) VALUES ('${username}', '${hashedPassword}', '${email}') RETURNING id`;

    const result = await pool.query(query);

    res.status(201).json({
      message: 'User created',
      userId: result.rows[0].id
    });
  } catch (error: any) {
    // VULN: Error message reveals database structure
    res.status(500).json({ error: error.message });
  }
});

/**
 * Password reset - insecure implementation
 */
router.post('/reset-password', async (req: Request, res: Response) => {
  const { email, newPassword } = req.body;

  try {
    // VULN: No token verification, direct password reset
    const hashedPassword = await bcrypt.hash(newPassword, 10);

    // VULN: SQL Injection
    const query = `UPDATE users SET password_hash = '${hashedPassword}' WHERE email = '${email}'`;
    await pool.query(query);

    res.json({ message: 'Password reset successful' });
  } catch (error) {
    res.status(500).json({ error: 'Reset failed' });
  }
});

/**
 * Get user profile
 * VULN: IDOR - No authorization check
 */
router.get('/user/:id', async (req: Request, res: Response) => {
  const userId = req.params.id;

  try {
    // VULN: SQL Injection + IDOR
    const query = `SELECT id, username, email, balance, ssn FROM users WHERE id = ${userId}`;
    const result = await pool.query(query);

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    // VULN: Exposes sensitive data (SSN)
    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

export default router;
