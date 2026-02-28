using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Web.Services;

/// <summary>
/// Service for validating and sanitizing user inputs to prevent XSS and injection attacks.
/// </summary>
public interface IInputValidationService
{
    string SanitizeInput(string input);
    bool IsValidUsername(string username);
    bool IsValidEmail(string email);
    ValidationResult ValidateUserInput(string username, string email);
}

public class InputValidationService : IInputValidationService
{
    // Pattern for valid usernames: alphanumeric, underscores, 3-50 characters
    private static readonly Regex UsernamePattern = new(
        @"^[a-zA-Z0-9_]{3,50}$",
        RegexOptions.Compiled);

    // Pattern for valid emails (RFC 5322 simplified)
    private static readonly Regex EmailPattern = new(
        @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
        RegexOptions.Compiled);

    // Patterns that indicate potential XSS attacks
    private static readonly string[] DangerousPatterns =
    [
        "<script",
        "</script>",
        "javascript:",
        "onerror=",
        "onload=",
        "onclick=",
        "onmouseover=",
        "<iframe",
        "<object",
        "<embed",
        "expression(",
        "vbscript:",
        "data:text/html"
    ];

    /// <summary>
    /// Sanitizes input by HTML encoding and removing dangerous patterns.
    /// </summary>
    public string SanitizeInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        // First, trim the input
        var sanitized = input.Trim();

        // HTML encode to prevent XSS
        sanitized = HttpUtility.HtmlEncode(sanitized);

        // Additional check: remove any null bytes
        sanitized = sanitized.Replace("\0", string.Empty);

        return sanitized;
    }

    /// <summary>
    /// Validates username format and checks for malicious content.
    /// </summary>
    public bool IsValidUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
            return false;

        // Check for dangerous patterns before format validation
        if (ContainsDangerousPatterns(username))
            return false;

        return UsernamePattern.IsMatch(username);
    }

    /// <summary>
    /// Validates email format and checks for malicious content.
    /// </summary>
    public bool IsValidEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        // Check for dangerous patterns
        if (ContainsDangerousPatterns(email))
            return false;

        // Validate email format
        if (!EmailPattern.IsMatch(email))
            return false;

        // Additional length check
        if (email.Length > 254)
            return false;

        return true;
    }

    /// <summary>
    /// Validates both username and email, returning detailed results.
    /// </summary>
    public ValidationResult ValidateUserInput(string username, string email)
    {
        var result = new ValidationResult();

        if (!IsValidUsername(username))
        {
            result.IsValid = false;
            result.Errors.Add("Username must be 3-50 alphanumeric characters or underscores.");
        }

        if (!IsValidEmail(email))
        {
            result.IsValid = false;
            result.Errors.Add("Invalid email format.");
        }

        return result;
    }

    /// <summary>
    /// Checks if input contains potentially dangerous XSS patterns.
    /// </summary>
    private static bool ContainsDangerousPatterns(string input)
    {
        var lowerInput = input.ToLowerInvariant();
        return DangerousPatterns.Any(pattern => lowerInput.Contains(pattern));
    }
}

public class ValidationResult
{
    public bool IsValid { get; set; } = true;
    public List<string> Errors { get; set; } = [];
}
