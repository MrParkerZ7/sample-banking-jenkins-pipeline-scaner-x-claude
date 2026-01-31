-- Database initialization script for vulnerable banking app
-- FOR DEMO PURPOSES ONLY

-- Create users table
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    role VARCHAR(50) DEFAULT 'user',
    ssn VARCHAR(20),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create accounts table
CREATE TABLE IF NOT EXISTS accounts (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    account_number VARCHAR(20) UNIQUE NOT NULL,
    account_holder VARCHAR(255) NOT NULL,
    account_type VARCHAR(50) DEFAULT 'checking',
    balance DECIMAL(15, 2) DEFAULT 0.00,
    currency VARCHAR(3) DEFAULT 'USD',
    status VARCHAR(20) DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create transfers table
CREATE TABLE IF NOT EXISTS transfers (
    id SERIAL PRIMARY KEY,
    from_account INTEGER REFERENCES accounts(id),
    to_account INTEGER REFERENCES accounts(id),
    amount DECIMAL(15, 2) NOT NULL,
    currency VARCHAR(3) DEFAULT 'USD',
    status VARCHAR(20) DEFAULT 'completed',
    reference VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create scheduled_transfers table
CREATE TABLE IF NOT EXISTS scheduled_transfers (
    id SERIAL PRIMARY KEY,
    task_data JSONB NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    execute_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create audit_log table
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    user_id INTEGER,
    action VARCHAR(100),
    details JSONB,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Insert demo data
-- Password is 'password123' hashed with bcrypt
INSERT INTO users (username, password_hash, email, role, ssn) VALUES
    ('admin', '$2b$10$rQZ9Y3PkD7xLmMhF0qnKu.YX7zL7c5tQhVnP2MkD9s3K3kZ8fL6Hy', 'admin@bank.local', 'admin', '123-45-6789'),
    ('john_doe', '$2b$10$rQZ9Y3PkD7xLmMhF0qnKu.YX7zL7c5tQhVnP2MkD9s3K3kZ8fL6Hy', 'john@example.com', 'user', '987-65-4321'),
    ('jane_smith', '$2b$10$rQZ9Y3PkD7xLmMhF0qnKu.YX7zL7c5tQhVnP2MkD9s3K3kZ8fL6Hy', 'jane@example.com', 'user', '456-78-9012')
ON CONFLICT (username) DO NOTHING;

INSERT INTO accounts (user_id, account_number, account_holder, account_type, balance) VALUES
    (1, 'ACC-001-ADMIN', 'Administrator', 'admin', 1000000.00),
    (2, 'ACC-002-CHK', 'John Doe', 'checking', 5000.00),
    (2, 'ACC-002-SAV', 'John Doe', 'savings', 15000.00),
    (3, 'ACC-003-CHK', 'Jane Smith', 'checking', 7500.00)
ON CONFLICT (account_number) DO NOTHING;

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_accounts_user_id ON accounts(user_id);
CREATE INDEX IF NOT EXISTS idx_transfers_from_account ON transfers(from_account);
CREATE INDEX IF NOT EXISTS idx_transfers_to_account ON transfers(to_account);
CREATE INDEX IF NOT EXISTS idx_transfers_created_at ON transfers(created_at);

-- Grant permissions (overly permissive for demo)
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO admin;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO admin;
