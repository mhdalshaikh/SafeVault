-- SafeVault Database Schema
-- This schema uses proper constraints and is designed for use with parameterized queries

-- Users table for storing user credentials
CREATE TABLE IF NOT EXISTS Users (
    UserId INTEGER PRIMARY KEY AUTOINCREMENT,
    Username VARCHAR(100) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL UNIQUE,
    CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for faster lookups (used in parameterized queries)
CREATE INDEX IF NOT EXISTS idx_users_username ON Users(Username);
CREATE INDEX IF NOT EXISTS idx_users_email ON Users(Email);

-- Example of secure parameterized queries (DO NOT concatenate user input!)
-- CORRECT: SELECT * FROM Users WHERE Username = @Username
-- WRONG:   SELECT * FROM Users WHERE Username = '" + userInput + "'"
