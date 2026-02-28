namespace SafeVault.Web.Services;

/// <summary>
/// Defines available roles in the system.
/// </summary>
public static class Roles
{
    public const string Admin = "Admin";
    public const string User = "User";
    public const string Manager = "Manager";

    public static readonly string[] AllRoles = [Admin, Manager, User];
}

/// <summary>
/// Service for role-based authorization (RBAC).
/// </summary>
public interface IAuthorizationService
{
    bool IsInRole(AuthenticatedUser user, string role);
    bool IsInAnyRole(AuthenticatedUser user, params string[] roles);
    bool HasPermission(AuthenticatedUser user, string permission);
    AuthorizationResult Authorize(AuthenticatedUser? user, string requiredRole);
    AuthorizationResult AuthorizeAny(AuthenticatedUser? user, params string[] allowedRoles);
}

public class AuthorizationService : IAuthorizationService
{
    // Define permissions for each role
    private static readonly Dictionary<string, HashSet<string>> RolePermissions = new()
    {
        [Roles.Admin] =
        [
            Permissions.ViewDashboard,
            Permissions.ManageUsers,
            Permissions.ViewReports,
            Permissions.ManageSettings,
            Permissions.ViewAuditLogs,
            Permissions.DeleteUsers,
            Permissions.AssignRoles
        ],
        [Roles.Manager] =
        [
            Permissions.ViewDashboard,
            Permissions.ViewReports,
            Permissions.ManageUsers,
            Permissions.ViewAuditLogs
        ],
        [Roles.User] =
        [
            Permissions.ViewDashboard,
            Permissions.ViewOwnProfile
        ]
    };

    /// <summary>
    /// Checks if a user has a specific role.
    /// </summary>
    public bool IsInRole(AuthenticatedUser user, string role)
    {
        if (user == null || string.IsNullOrEmpty(user.Role))
            return false;

        return user.Role.Equals(role, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Checks if a user has any of the specified roles.
    /// </summary>
    public bool IsInAnyRole(AuthenticatedUser user, params string[] roles)
    {
        if (user == null || string.IsNullOrEmpty(user.Role))
            return false;

        return roles.Any(role => user.Role.Equals(role, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Checks if a user has a specific permission based on their role.
    /// </summary>
    public bool HasPermission(AuthenticatedUser user, string permission)
    {
        if (user == null || string.IsNullOrEmpty(user.Role))
            return false;

        if (!RolePermissions.TryGetValue(user.Role, out var permissions))
            return false;

        return permissions.Contains(permission);
    }

    /// <summary>
    /// Authorizes a user for a required role.
    /// </summary>
    public AuthorizationResult Authorize(AuthenticatedUser? user, string requiredRole)
    {
        if (user == null)
        {
            return AuthorizationResult.Unauthorized("Authentication required.");
        }

        if (!IsInRole(user, requiredRole))
        {
            return AuthorizationResult.Forbidden(
                $"Access denied. Required role: {requiredRole}");
        }

        return AuthorizationResult.Allowed();
    }

    /// <summary>
    /// Authorizes a user for any of the allowed roles.
    /// </summary>
    public AuthorizationResult AuthorizeAny(AuthenticatedUser? user, params string[] allowedRoles)
    {
        if (user == null)
        {
            return AuthorizationResult.Unauthorized("Authentication required.");
        }

        if (!IsInAnyRole(user, allowedRoles))
        {
            return AuthorizationResult.Forbidden(
                $"Access denied. Required roles: {string.Join(" or ", allowedRoles)}");
        }

        return AuthorizationResult.Allowed();
    }
}

/// <summary>
/// Defines available permissions in the system.
/// </summary>
public static class Permissions
{
    public const string ViewDashboard = "view:dashboard";
    public const string ManageUsers = "manage:users";
    public const string ViewReports = "view:reports";
    public const string ManageSettings = "manage:settings";
    public const string ViewAuditLogs = "view:audit_logs";
    public const string DeleteUsers = "delete:users";
    public const string AssignRoles = "assign:roles";
    public const string ViewOwnProfile = "view:own_profile";
}

/// <summary>
/// Result of an authorization check.
/// </summary>
public class AuthorizationResult
{
    public bool IsAllowed { get; set; }
    public bool IsAuthenticated { get; set; }
    public string? Message { get; set; }

    public static AuthorizationResult Allowed() =>
        new() { IsAllowed = true, IsAuthenticated = true };

    public static AuthorizationResult Unauthorized(string message) =>
        new() { IsAllowed = false, IsAuthenticated = false, Message = message };

    public static AuthorizationResult Forbidden(string message) =>
        new() { IsAllowed = false, IsAuthenticated = true, Message = message };
}
