# SafeVault - Secure Web Application

A secure ASP.NET Core web application demonstrating best practices for:
- **Secure Coding** - Input validation, XSS prevention
- **SQL Injection Prevention** - Parameterized queries
- **Authentication** - BCrypt password hashing, JWT tokens
- **Authorization** - Role-based access control (RBAC)

## Features

### Security Features
- Input validation and sanitization (XSS prevention)
- Parameterized SQL queries (SQL injection prevention)
- BCrypt password hashing with work factor 12
- JWT token-based authentication
- Role-based authorization (Admin, Manager, User)

### API Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/register` | POST | No | Register new user |
| `/api/auth/login` | POST | No | Login and get JWT token |
| `/api/auth/validate` | GET | Yes | Validate JWT token |
| `/api/admin/dashboard` | GET | Admin | Admin dashboard |
| `/api/admin/users` | GET | Admin/Manager | List all users |
| `/api/admin/users/{id}/role` | PUT | Admin | Assign role |

## Getting Started

### Prerequisites
- .NET 9.0 SDK
- SQLite

### Run the Application
```bash
cd SafeVault.Web
dotnet run
```

### Run Tests
```bash
dotnet test
```

### Run Security Tests Only
```bash
dotnet test --filter "Category=Security"
```

## Project Structure

```
SafeVault/
├── SafeVault.Web/
│   ├── Controllers/
│   │   ├── AuthController.cs      # Authentication endpoints
│   │   ├── AdminController.cs     # Admin endpoints (RBAC)
│   │   └── UsersController.cs     # User management
│   ├── Services/
│   │   ├── InputValidationService.cs   # XSS prevention
│   │   ├── AuthenticationService.cs    # Password hashing
│   │   ├── AuthorizationService.cs     # RBAC
│   │   └── JwtTokenService.cs          # JWT tokens
│   ├── Data/
│   │   └── UserRepository.cs      # Parameterized queries
│   └── Models/
│       └── User.cs
├── SafeVault.Tests/
│   ├── TestInputValidation.cs     # XSS tests
│   ├── TestSqlInjectionPrevention.cs  # SQL injection tests
│   ├── TestAuthentication.cs      # Auth tests
│   ├── TestAuthorization.cs       # RBAC tests
│   ├── TestJwtAuthentication.cs   # JWT tests
│   └── TestSecurityAudit.cs       # Security audit tests
└── SECURITY_AUDIT_REPORT.md       # Full security report
```

## Test Results

**Total: 116 tests | Passed: 116 | Failed: 0**

| Category | Tests |
|----------|-------|
| Input Validation | 22 |
| SQL Injection Prevention | 17 |
| Authentication | 22 |
| Authorization | 24 |
| JWT Security | 16 |
| Security Audit | 21 |

## API Usage Example

```bash
# Register a user
curl -X POST http://localhost:5250/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","email":"admin@test.com","password":"SecurePass123!","role":"Admin"}'

# Login to get JWT token
curl -X POST http://localhost:5250/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"SecurePass123!"}'

# Access protected endpoint with token
curl http://localhost:5250/api/admin/dashboard \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

## Security Measures

1. **SQL Injection Prevention**: All database queries use parameterized statements
2. **XSS Prevention**: All user inputs are HTML-encoded using `HttpUtility.HtmlEncode`
3. **Password Security**: BCrypt hashing with configurable work factor
4. **JWT Security**: Signed tokens with expiration, issuer, and audience validation
5. **RBAC**: Fine-grained permissions based on user roles

## License

MIT License
