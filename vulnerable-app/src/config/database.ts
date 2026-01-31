/**
 * Database Configuration
 * WARNING: Contains hardcoded credentials for demo purposes
 * These will be detected by Gitleaks
 */

// VULN: Hardcoded database credentials (Gitleaks will detect)
export const DATABASE_CONFIG = {
  host: process.env.DB_HOST || 'db',
  port: parseInt(process.env.DB_PORT || '5432'),
  database: process.env.DB_NAME || 'bankingdb',
  user: process.env.DB_USER || 'admin',
  password: process.env.DB_PASSWORD || 'password123', // VULN: Default password
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 2000,
};

// VULN: Hardcoded API keys (Gitleaks will detect these)
// Note: Using test/example keys that won't trigger GitHub push protection
export const API_KEYS = {
  stripe_secret_key: 'sk_test_FAKE_KEY_FOR_DEMO_ONLY_1234567890abcdef',
  aws_access_key_id: 'AKIAIOSFODNN7EXAMPLE',  // AWS example key from docs
  aws_secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',  // AWS example
  github_token: 'github_pat_FAKE_TOKEN_FOR_DEMO_PURPOSES_ONLY',
  sendgrid_api_key: 'SG.FAKE_SENDGRID_KEY_FOR_DEMO.PLACEHOLDER',
  slack_webhook: 'https://hooks.slack.com/services/FAKE/DEMO/WEBHOOK',
};

// VULN: Hardcoded JWT secret (should be in environment)
export const JWT_CONFIG = {
  secret: 'super-secret-jwt-key-that-should-not-be-here-12345',
  algorithm: 'HS256' as const
};

// VULN: Encryption key hardcoded
export const ENCRYPTION_KEY = 'aes-256-encryption-key-1234567890abcdef';

// VULN: Private key hardcoded (fake but will trigger scanner)
export const PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MvFSzeWDStmPqDYP
FAKE_KEY_FOR_DEMO_PURPOSES_ONLY_DO_NOT_USE_IN_PRODUCTION_12345
abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
-----END RSA PRIVATE KEY-----`;
