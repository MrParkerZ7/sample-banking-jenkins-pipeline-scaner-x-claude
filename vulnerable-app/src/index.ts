/**
 * Vulnerable Banking API - FOR SECURITY DEMO ONLY
 * This application contains intentional security vulnerabilities
 * DO NOT USE IN PRODUCTION
 */

import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { Pool } from 'pg';
import accountRoutes from './routes/accounts';
import authRoutes from './routes/auth';
import transferRoutes from './routes/transfer';
import { DATABASE_CONFIG } from './config/database';

const app = express();
const PORT = process.env.PORT || 3000;

// Database connection
export const pool = new Pool(DATABASE_CONFIG);

// Middleware
app.use(cors()); // VULN: Overly permissive CORS
app.use(express.json({ limit: '50mb' })); // VULN: Large body limit
app.use(express.urlencoded({ extended: true }));

// Helmet with weak config (intentional for demo)
app.use(helmet({
  contentSecurityPolicy: false, // VULN: CSP disabled
  hsts: false // VULN: HSTS disabled
}));

// Request logging (verbose - leaks info)
app.use((req: Request, res: Response, next: NextFunction) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
  console.log('Headers:', JSON.stringify(req.headers)); // VULN: Logging sensitive headers
  console.log('Body:', JSON.stringify(req.body)); // VULN: Logging request bodies
  next();
});

// Health check endpoint
app.get('/health', (req: Request, res: Response) => {
  res.json({
    status: 'healthy',
    version: '1.0.0',
    uptime: process.uptime(),
    database: 'connected'
  });
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/accounts', accountRoutes);
app.use('/api/transfer', transferRoutes);

// Debug endpoint (should not exist in production)
app.get('/debug', (req: Request, res: Response) => {
  // VULN: Exposes system information
  res.json({
    env: process.env,
    memory: process.memoryUsage(),
    config: DATABASE_CONFIG
  });
});

// Error handler (leaks stack traces)
app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  console.error('Error:', err);
  // VULN: Exposes stack trace to client
  res.status(500).json({
    error: err.message,
    stack: err.stack
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`Banking API running on port ${PORT}`);
  console.log(`Environment: ${process.env.NODE_ENV}`);
});

export default app;
