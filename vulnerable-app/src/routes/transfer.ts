/**
 * Fund Transfer Routes
 * Contains intentional vulnerabilities for security demo
 */

import { Router, Request, Response } from 'express';
import { pool } from '../index';
import axios from 'axios';

const router = Router();

/**
 * Transfer funds between accounts
 * VULN: Race condition, no transaction isolation
 */
router.post('/', async (req: Request, res: Response) => {
  const { fromAccount, toAccount, amount } = req.body;

  try {
    // VULN: SQL Injection
    const checkBalance = `SELECT balance FROM accounts WHERE id = ${fromAccount}`;
    const balanceResult = await pool.query(checkBalance);

    if (balanceResult.rows.length === 0) {
      return res.status(404).json({ error: 'Source account not found' });
    }

    const currentBalance = balanceResult.rows[0].balance;

    // VULN: No proper validation of amount
    if (currentBalance < amount) {
      return res.status(400).json({ error: 'Insufficient funds' });
    }

    // VULN: Race condition - not using transactions
    // Deduct from source
    await pool.query(`UPDATE accounts SET balance = balance - ${amount} WHERE id = ${fromAccount}`);

    // Add to destination
    await pool.query(`UPDATE accounts SET balance = balance + ${amount} WHERE id = ${toAccount}`);

    // VULN: Logging sensitive transaction data
    console.log(`Transfer: ${amount} from ${fromAccount} to ${toAccount}`);

    res.json({
      message: 'Transfer successful',
      amount,
      from: fromAccount,
      to: toAccount
    });
  } catch (error) {
    // VULN: No rollback on error
    res.status(500).json({ error: 'Transfer failed' });
  }
});

/**
 * Get transfer history
 * VULN: SQL Injection + No auth
 */
router.get('/history/:accountId', async (req: Request, res: Response) => {
  const accountId = req.params.accountId;
  const { startDate, endDate } = req.query;

  try {
    // VULN: SQL Injection via multiple parameters
    let query = `SELECT * FROM transfers WHERE from_account = ${accountId} OR to_account = ${accountId}`;

    if (startDate) {
      query += ` AND created_at >= '${startDate}'`;
    }
    if (endDate) {
      query += ` AND created_at <= '${endDate}'`;
    }

    const result = await pool.query(query);
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch history' });
  }
});

/**
 * Process external payment
 * VULN: SSRF vulnerability
 */
router.post('/external', async (req: Request, res: Response) => {
  const { webhookUrl, paymentData } = req.body;

  try {
    // VULN: Server-Side Request Forgery (SSRF)
    // Allows attacker to make requests to internal services
    const response = await axios.post(webhookUrl, paymentData);

    res.json({
      message: 'External payment processed',
      response: response.data
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

/**
 * Fetch exchange rates
 * VULN: SSRF via URL parameter
 */
router.get('/rates', async (req: Request, res: Response) => {
  const apiUrl = req.query.api as string || 'https://api.exchangerate.host/latest';

  try {
    // VULN: SSRF - user-controlled URL
    const response = await axios.get(apiUrl);
    res.json(response.data);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch rates' });
  }
});

/**
 * Scheduled transfer
 * VULN: Insecure deserialization concept
 */
router.post('/schedule', async (req: Request, res: Response) => {
  const { serializedTask } = req.body;

  try {
    // VULN: eval() usage - code injection
    const task = eval('(' + serializedTask + ')');

    // Store scheduled task
    const query = `INSERT INTO scheduled_transfers (task_data) VALUES ($1) RETURNING id`;
    const result = await pool.query(query, [JSON.stringify(task)]);

    res.json({
      message: 'Transfer scheduled',
      taskId: result.rows[0].id
    });
  } catch (error) {
    res.status(500).json({ error: 'Scheduling failed' });
  }
});

/**
 * Bulk transfer
 * VULN: XXE if parsing XML, no rate limiting
 */
router.post('/bulk', async (req: Request, res: Response) => {
  const { transfers } = req.body;

  try {
    // VULN: No rate limiting, no max batch size
    const results = [];

    for (const transfer of transfers) {
      // VULN: SQL Injection in loop
      await pool.query(`
        UPDATE accounts SET balance = balance - ${transfer.amount} WHERE id = ${transfer.from};
        UPDATE accounts SET balance = balance + ${transfer.amount} WHERE id = ${transfer.to};
      `);
      results.push({ status: 'success', ...transfer });
    }

    res.json({ results });
  } catch (error) {
    res.status(500).json({ error: 'Bulk transfer failed' });
  }
});

export default router;
