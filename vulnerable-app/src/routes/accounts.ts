/**
 * Account Management Routes
 * Contains intentional vulnerabilities for security demo
 */

import { Router, Request, Response } from 'express';
import { pool } from '../index';
import _ from 'lodash';

const router = Router();

/**
 * Get all accounts (admin)
 * VULN: No authentication check
 */
router.get('/', async (req: Request, res: Response) => {
  try {
    // VULN: Exposes all user data without auth
    const result = await pool.query('SELECT * FROM accounts');
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * Get account by ID
 * VULN: SQL Injection + IDOR
 */
router.get('/:id', async (req: Request, res: Response) => {
  const accountId = req.params.id;

  try {
    // VULN: SQL Injection - direct parameter interpolation
    const query = `SELECT * FROM accounts WHERE id = ${accountId}`;
    const result = await pool.query(query);

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Account not found' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * Search accounts
 * VULN: SQL Injection via search parameter
 */
router.get('/search', async (req: Request, res: Response) => {
  const searchTerm = req.query.q;

  try {
    // VULN: SQL Injection in LIKE clause
    const query = `SELECT * FROM accounts WHERE account_holder LIKE '%${searchTerm}%'`;
    const result = await pool.query(query);

    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'Search failed' });
  }
});

/**
 * Update account
 * VULN: Mass assignment vulnerability
 */
router.put('/:id', async (req: Request, res: Response) => {
  const accountId = req.params.id;
  const updates = req.body;

  try {
    // VULN: Mass assignment - allows updating any field including balance, role
    const fields = Object.keys(updates)
      .map((key, i) => `${key} = $${i + 1}`)
      .join(', ');
    const values = Object.values(updates);

    const query = `UPDATE accounts SET ${fields} WHERE id = $${values.length + 1} RETURNING *`;
    const result = await pool.query(query, [...values, accountId]);

    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: 'Update failed' });
  }
});

/**
 * Delete account
 * VULN: No authorization, SQL Injection
 */
router.delete('/:id', async (req: Request, res: Response) => {
  const accountId = req.params.id;

  try {
    // VULN: SQL Injection + No authorization check
    const query = `DELETE FROM accounts WHERE id = ${accountId}`;
    await pool.query(query);

    res.json({ message: 'Account deleted' });
  } catch (error) {
    res.status(500).json({ error: 'Delete failed' });
  }
});

/**
 * Merge account data
 * VULN: Prototype pollution via lodash merge
 */
router.post('/merge', async (req: Request, res: Response) => {
  const { source, target } = req.body;

  try {
    // VULN: Prototype pollution vulnerability
    const merged = _.merge({}, target, source);

    res.json({ result: merged });
  } catch (error) {
    res.status(500).json({ error: 'Merge failed' });
  }
});

/**
 * Export account data
 * VULN: Path traversal
 */
router.get('/export/:filename', async (req: Request, res: Response) => {
  const filename = req.params.filename;

  try {
    // VULN: Path traversal - no sanitization of filename
    const fs = require('fs');
    const path = require('path');

    // VULN: Allows reading arbitrary files
    const filePath = path.join('/data/exports', filename);
    const data = fs.readFileSync(filePath, 'utf8');

    res.send(data);
  } catch (error) {
    res.status(500).json({ error: 'Export failed' });
  }
});

/**
 * Run report query
 * VULN: Command injection
 */
router.post('/report', async (req: Request, res: Response) => {
  const { reportType } = req.body;

  try {
    // VULN: Command injection
    const { exec } = require('child_process');

    exec(`generate-report.sh ${reportType}`, (error: any, stdout: string, stderr: string) => {
      if (error) {
        return res.status(500).json({ error: stderr });
      }
      res.json({ output: stdout });
    });
  } catch (error) {
    res.status(500).json({ error: 'Report failed' });
  }
});

export default router;
