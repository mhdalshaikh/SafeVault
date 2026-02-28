using BCrypt.Net;
using SafeVault.Web.Data;
using SafeVault.Web.Models;

namespace SafeVault.Web.Services;

/// <summary>
/// Service for user authentication with secure password hashing.
/// </summary>
public interface IAuthenticationService
{
    Task<AuthResult> RegisterAsync(string username, string email, string password, string role = "User");
    Task<AuthResult> LoginAsync(string username, string password);
    string HashPassword(string password);
    bool VerifyPassword(string password, string hashedPassword);
}

public class AuthenticationService : IAuthenticationService
{
    private readonly IUserRepository _userRepository;
    private readonly IInputValidationService _validationService;

    // BCrypt work factor - higher = more secure but slower (12 is recommended)
    private const int WorkFactor = 12;

    public AuthenticationService(
        IUserRepository userRepository,
        IInputValidationService validationService)
    {
        _userRepository = userRepository;
        _validationService = validationService;
    }

    /// <summary>
    /// Registers a new user with a securely hashed password.
    /// </summary>
    public async Task<AuthResult> RegisterAsync(string username, string email, string password, string role = "User")
    {
        // Validate inputs
        var validation = _validationService.ValidateUserInput(username, email);
        if (!validation.IsValid)
        {
            return AuthResult.Failure(validation.Errors);
        }

        // Validate password strength
        var passwordValidation = ValidatePassword(password);
        if (!passwordValidation.IsValid)
        {
            return AuthResult.Failure(passwordValidation.Errors);
        }

        // Validate role
        if (!IsValidRole(role))
        {
            return AuthResult.Failure(["Invalid role specified."]);
        }

        // Check if user already exists
        var existingUser = await _userRepository.GetUserByUsernameAsync(username);
        if (existingUser != null)
        {
            return AuthResult.Failure(["Username already exists."]);
        }

        var existingEmail = await _userRepository.GetUserByEmailAsync(email);
        if (existingEmail != null)
        {
            return AuthResult.Failure(["Email already registered."]);
        }

        // Hash password securely using BCrypt
        var hashedPassword = HashPassword(password);

        // Create user with hashed password
        var user = new User
        {
            Username = _validationService.SanitizeInput(username),
            Email = _validationService.SanitizeInput(email),
            PasswordHash = hashedPassword,
            Role = role
        };

        var userId = await _userRepository.CreateUserAsync(user);

        return AuthResult.Success(new AuthenticatedUser
        {
            UserId = userId,
            Username = user.Username,
            Email = user.Email,
            Role = user.Role
        });
    }

    /// <summary>
    /// Authenticates a user by verifying username and password.
    /// </summary>
    public async Task<AuthResult> LoginAsync(string username, string password)
    {
        // Validate inputs exist
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            return AuthResult.Failure(["Username and password are required."]);
        }

        // Get user from database (uses parameterized query)
        var user = await _userRepository.GetUserByUsernameAsync(username);

        // SECURITY: Use constant-time comparison to prevent timing attacks
        // Always hash and compare even if user doesn't exist
        if (user == null)
        {
            // Perform dummy hash to prevent timing attacks
            _ = HashPassword("dummy_password_for_timing");
            return AuthResult.Failure(["Invalid username or password."]);
        }

        // Verify password against stored hash
        if (!VerifyPassword(password, user.PasswordHash ?? ""))
        {
            return AuthResult.Failure(["Invalid username or password."]);
        }

        return AuthResult.Success(new AuthenticatedUser
        {
            UserId = user.UserId,
            Username = user.Username,
            Email = user.Email,
            Role = user.Role ?? "User"
        });
    }

    /// <summary>
    /// Hashes a password using BCrypt with a secure work factor.
    /// </summary>
    public string HashPassword(string password)
    {
        // BCrypt automatically generates a secure random salt
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    /// <summary>
    /// Verifies a password against its BCrypt hash.
    /// </summary>
    public bool VerifyPassword(string password, string hashedPassword)
    {
        try
        {
            return BCrypt.Net.BCrypt.Verify(password, hashedPassword);
        }
        catch
        {
            // Invalid hash format
            return false;
        }
    }

    /// <summary>
    /// Validates password meets security requirements.
    /// </summary>
    private static ValidationResult ValidatePassword(string password)
    {
        var result = new ValidationResult();
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(password))
        {
            errors.Add("Password is required.");
        }
        else
        {
            if (password.Length < 8)
                errors.Add("Password must be at least 8 characters.");

            if (password.Length > 128)
                errors.Add("Password must not exceed 128 characters.");

            if (!password.Any(char.IsUpper))
                errors.Add("Password must contain at least one uppercase letter.");

            if (!password.Any(char.IsLower))
                errors.Add("Password must contain at least one lowercase letter.");

            if (!password.Any(char.IsDigit))
                errors.Add("Password must contain at least one number.");

            if (!password.Any(c => !char.IsLetterOrDigit(c)))
                errors.Add("Password must contain at least one special character.");
        }

        if (errors.Count > 0)
        {
            result.IsValid = false;
            result.Errors = errors;
        }

        return result;
    }

    /// <summary>
    /// Validates that the role is one of the allowed roles.
    /// </summary>
    private static bool IsValidRole(string role)
    {
        return Roles.AllRoles.Contains(role, StringComparer.OrdinalIgnoreCase);
    }
}

/// <summary>
/// Result of an authentication operation.
/// </summary>
public class AuthResult
{
    public bool IsSuccess { get; set; }
    public AuthenticatedUser? User { get; set; }
    public List<string> Errors { get; set; } = [];

    public static AuthResult Success(AuthenticatedUser user) =>
        new() { IsSuccess = true, User = user };

    public static AuthResult Failure(List<string> errors) =>
        new() { IsSuccess = false, Errors = errors };
}

/// <summary>
/// Represents an authenticated user.
/// </summary>
public class AuthenticatedUser
{
    public int UserId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Role { get; set; } = "User";
}
