# Chirpy API

A backend REST API written in Go for managing users, authentication (JWT & Refresh Tokens), chirps, and webhook integrations.

## Features

- **User Management**: Secure registration, login, and profile updates using Argon2id password hashing.
- **Authentication**: JWT access tokens (1-hour expiration) and database-backed refresh tokens (60-day expiration with rotation/revocation).
- **Chirps**: Create, list (with author filtering and sorting), retrieve, and delete chirps with automatic profanity filtering.
- **Chirpy Red**: Membership upgrade tracking via authenticated Polka webhooks.
- **Admin Utilities**: Visit tracking metrics and database reset endpoints (dev environment only).

## Tech Stack

- **Language**: Go
- **Database**: PostgreSQL
- **Query Builder/ORM**: `sqlc` (Type-safe SQL)
- **Migrations**: `goose`
- **Authentication**: `golang-jwt/jwt/v5`, `argon2id`, `crypto/rand`

## Getting Started

### 1. Prerequisites
- Go (v1.22+)
- PostgreSQL installed and running

### 2. Environment Variables
Create a `.env` file in the root directory with the following variables:

```env
DB_URL="postgres://postgres:postgres@localhost:5432/chirpy?sslmode=disable"
PLATFORM="dev"
JWT_SECRET="your_generated_jwt_secret"
POLKA_KEY="your_generated_polka_key"