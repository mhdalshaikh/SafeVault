using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Web.Data;
using SafeVault.Web.Services;

namespace SafeVault.Web.Controllers;

/// <summary>
/// Admin controller with JWT-based role authorization (RBAC).
/// </summary>
[ApiController]
[Route("api/[controller]")]
[Authorize] // Require authentication for all endpoints
public class AdminController : ControllerBase
{
    private readonly IUserRepository _userRepository;

    public AdminController(IUserRepository userRepository)
    {
        _userRepository = userRepository;
    }

    /// <summary>
    /// Admin Dashboard - Only accessible by Admin role.
    /// </summary>
    [HttpGet("dashboard")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> Dashboard()
    {
        var allUsers = await _userRepository.SearchUsersAsync("");
        var adminUsers = await _userRepository.GetUsersByRoleAsync(Roles.Admin);

        return Ok(new
        {
            Message = "Welcome to Admin Dashboard",
            Statistics = new
            {
                TotalUsers = allUsers.Count(),
                AdminCount = adminUsers.Count()
            },
            CurrentUser = GetCurrentUser()
        });
    }

    /// <summary>
    /// Manage Users - Accessible by Admin or Manager roles.
    /// </summary>
    [HttpGet("users")]
    [Authorize(Roles = "Admin,Manager")]
    public async Task<IActionResult> GetAllUsers()
    {
        var users = await _userRepository.SearchUsersAsync("");

        return Ok(users.Select(u => new
        {
            u.UserId,
            u.Username,
            u.Email,
            u.Role,
            u.CreatedAt
        }));
    }

    /// <summary>
    /// Get user by ID - Accessible by Admin or Manager roles.
    /// </summary>
    [HttpGet("users/{userId}")]
    [Authorize(Roles = "Admin,Manager")]
    public async Task<IActionResult> GetUserById(int userId)
    {
        var user = await _userRepository.GetUserByIdAsync(userId);
        if (user == null)
        {
            return NotFound(new { Error = "User not found." });
        }

        return Ok(new
        {
            user.UserId,
            user.Username,
            user.Email,
            user.Role,
            user.CreatedAt
        });
    }

    /// <summary>
    /// Assign Role - Only accessible by Admin role.
    /// </summary>
    [HttpPut("users/{targetUserId}/role")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> AssignRole(int targetUserId, [FromBody] AssignRoleRequest request)
    {
        // Validate role
        if (!Roles.AllRoles.Contains(request.Role, StringComparer.OrdinalIgnoreCase))
        {
            return BadRequest(new { Error = $"Invalid role. Allowed roles: {string.Join(", ", Roles.AllRoles)}" });
        }

        var targetUser = await _userRepository.GetUserByIdAsync(targetUserId);
        if (targetUser == null)
        {
            return NotFound(new { Error = "User not found." });
        }

        var success = await _userRepository.UpdateUserRoleAsync(targetUserId, request.Role);
        if (!success)
        {
            return StatusCode(500, new { Error = "Failed to update role." });
        }

        return Ok(new
        {
            Message = $"Role updated to {request.Role} for user {targetUser.Username}",
            UserId = targetUserId,
            NewRole = request.Role
        });
    }

    /// <summary>
    /// Delete User - Only accessible by Admin role.
    /// </summary>
    [HttpDelete("users/{targetUserId}")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> DeleteUser(int targetUserId)
    {
        var currentUserId = GetCurrentUserId();

        // Prevent self-deletion
        if (currentUserId == targetUserId)
        {
            return BadRequest(new { Error = "Cannot delete your own account." });
        }

        var success = await _userRepository.DeleteUserAsync(targetUserId);
        if (!success)
        {
            return NotFound(new { Error = "User not found." });
        }

        return Ok(new { Message = "User deleted successfully." });
    }

    /// <summary>
    /// View Audit Logs - Accessible by Admin or Manager roles.
    /// </summary>
    [HttpGet("audit-logs")]
    [Authorize(Roles = "Admin,Manager")]
    public IActionResult GetAuditLogs()
    {
        // In a real app, this would fetch from an audit log table
        return Ok(new
        {
            Message = "Audit logs retrieved",
            Logs = new[]
            {
                new { Action = "User Login", User = GetCurrentUser().Username, Timestamp = DateTime.UtcNow.AddHours(-1) },
                new { Action = "User Created", User = "System", Timestamp = DateTime.UtcNow.AddHours(-2) }
            }
        });
    }

    /// <summary>
    /// Get users by role - Only accessible by Admin role.
    /// </summary>
    [HttpGet("users/by-role/{role}")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> GetUsersByRole(string role)
    {
        if (!Roles.AllRoles.Contains(role, StringComparer.OrdinalIgnoreCase))
        {
            return BadRequest(new { Error = $"Invalid role. Allowed roles: {string.Join(", ", Roles.AllRoles)}" });
        }

        var users = await _userRepository.GetUsersByRoleAsync(role);

        return Ok(users.Select(u => new
        {
            u.UserId,
            u.Username,
            u.Email,
            u.Role,
            u.CreatedAt
        }));
    }

    #region Helper Methods

    private int? GetCurrentUserId()
    {
        var userIdClaim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? User.FindFirst("sub")?.Value;

        return int.TryParse(userIdClaim, out var userId) ? userId : null;
    }

    private CurrentUserInfo GetCurrentUser()
    {
        return new CurrentUserInfo
        {
            UserId = GetCurrentUserId(),
            Username = User.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value
                ?? User.FindFirst("unique_name")?.Value,
            Email = User.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value,
            Role = User.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value
        };
    }

    #endregion
}

public class AssignRoleRequest
{
    public string Role { get; set; } = string.Empty;
}

public class CurrentUserInfo
{
    public int? UserId { get; set; }
    public string? Username { get; set; }
    public string? Email { get; set; }
    public string? Role { get; set; }
}
