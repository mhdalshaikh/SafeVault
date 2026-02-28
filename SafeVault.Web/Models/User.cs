using System.ComponentModel.DataAnnotations;

namespace SafeVault.Web.Models;

public class User
{
    public int UserId { get; set; }

    [Required]
    [StringLength(100, MinimumLength = 3)]
    public string Username { get; set; } = string.Empty;

    [Required]
    [EmailAddress]
    [StringLength(100)]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// BCrypt hashed password - never store plain text passwords!
    /// </summary>
    public string? PasswordHash { get; set; }

    /// <summary>
    /// User role for authorization (Admin, Manager, User)
    /// </summary>
    [StringLength(50)]
    public string? Role { get; set; } = "User";

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class UserDto
{
    [Required]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string Email { get; set; } = string.Empty;
}

/// <summary>
/// DTO for user registration.
/// </summary>
public class RegisterDto
{
    [Required]
    public string Username { get; set; } = string.Empty;

    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    [MinLength(8)]
    public string Password { get; set; } = string.Empty;

    public string Role { get; set; } = "User";
}

/// <summary>
/// DTO for user login.
/// </summary>
public class LoginDto
{
    [Required]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string Password { get; set; } = string.Empty;
}
