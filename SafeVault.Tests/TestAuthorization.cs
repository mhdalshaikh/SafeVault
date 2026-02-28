using NUnit.Framework;
using SafeVault.Web.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthorization
{
    private IAuthorizationService _authorizationService = null!;

    [SetUp]
    public void Setup()
    {
        _authorizationService = new AuthorizationService();
    }

    #region Role Check Tests

    [Test]
    public void IsInRole_UserHasRole_ShouldReturnTrue()
    {
        var user = CreateUser("Admin");

        var result = _authorizationService.IsInRole(user, Roles.Admin);

        Assert.That(result, Is.True);
    }

    [Test]
    public void IsInRole_UserDoesNotHaveRole_ShouldReturnFalse()
    {
        var user = CreateUser("User");

        var result = _authorizationService.IsInRole(user, Roles.Admin);

        Assert.That(result, Is.False);
    }

    [Test]
    public void IsInRole_CaseInsensitive_ShouldReturnTrue()
    {
        var user = CreateUser("ADMIN");

        var result = _authorizationService.IsInRole(user, "admin");

        Assert.That(result, Is.True);
    }

    [Test]
    public void IsInRole_NullUser_ShouldReturnFalse()
    {
        var result = _authorizationService.IsInRole(null!, Roles.Admin);

        Assert.That(result, Is.False);
    }

    [Test]
    public void IsInRole_EmptyRole_ShouldReturnFalse()
    {
        var user = new AuthenticatedUser { Role = "" };

        var result = _authorizationService.IsInRole(user, Roles.Admin);

        Assert.That(result, Is.False);
    }

    #endregion

    #region Multiple Roles Tests

    [Test]
    public void IsInAnyRole_UserHasOneOfRoles_ShouldReturnTrue()
    {
        var user = CreateUser("Manager");

        var result = _authorizationService.IsInAnyRole(user, Roles.Admin, Roles.Manager);

        Assert.That(result, Is.True);
    }

    [Test]
    public void IsInAnyRole_UserHasNoMatchingRole_ShouldReturnFalse()
    {
        var user = CreateUser("User");

        var result = _authorizationService.IsInAnyRole(user, Roles.Admin, Roles.Manager);

        Assert.That(result, Is.False);
    }

    [Test]
    public void IsInAnyRole_NullUser_ShouldReturnFalse()
    {
        var result = _authorizationService.IsInAnyRole(null!, Roles.Admin);

        Assert.That(result, Is.False);
    }

    #endregion

    #region Permission Tests

    [Test]
    public void HasPermission_AdminHasManageUsers_ShouldReturnTrue()
    {
        var user = CreateUser("Admin");

        var result = _authorizationService.HasPermission(user, Permissions.ManageUsers);

        Assert.That(result, Is.True);
    }

    [Test]
    public void HasPermission_UserDoesNotHaveManageUsers_ShouldReturnFalse()
    {
        var user = CreateUser("User");

        var result = _authorizationService.HasPermission(user, Permissions.ManageUsers);

        Assert.That(result, Is.False);
    }

    [Test]
    public void HasPermission_AdminHasDeleteUsers_ShouldReturnTrue()
    {
        var user = CreateUser("Admin");

        var result = _authorizationService.HasPermission(user, Permissions.DeleteUsers);

        Assert.That(result, Is.True);
    }

    [Test]
    public void HasPermission_ManagerCannotDeleteUsers_ShouldReturnFalse()
    {
        var user = CreateUser("Manager");

        var result = _authorizationService.HasPermission(user, Permissions.DeleteUsers);

        Assert.That(result, Is.False);
    }

    [Test]
    public void HasPermission_ManagerCanViewReports_ShouldReturnTrue()
    {
        var user = CreateUser("Manager");

        var result = _authorizationService.HasPermission(user, Permissions.ViewReports);

        Assert.That(result, Is.True);
    }

    [Test]
    public void HasPermission_UserCanViewOwnProfile_ShouldReturnTrue()
    {
        var user = CreateUser("User");

        var result = _authorizationService.HasPermission(user, Permissions.ViewOwnProfile);

        Assert.That(result, Is.True);
    }

    [Test]
    public void HasPermission_AllRolesCanViewDashboard()
    {
        var admin = CreateUser("Admin");
        var manager = CreateUser("Manager");
        var user = CreateUser("User");

        Assert.That(_authorizationService.HasPermission(admin, Permissions.ViewDashboard), Is.True);
        Assert.That(_authorizationService.HasPermission(manager, Permissions.ViewDashboard), Is.True);
        Assert.That(_authorizationService.HasPermission(user, Permissions.ViewDashboard), Is.True);
    }

    [Test]
    public void HasPermission_OnlyAdminCanAssignRoles()
    {
        var admin = CreateUser("Admin");
        var manager = CreateUser("Manager");
        var user = CreateUser("User");

        Assert.That(_authorizationService.HasPermission(admin, Permissions.AssignRoles), Is.True);
        Assert.That(_authorizationService.HasPermission(manager, Permissions.AssignRoles), Is.False);
        Assert.That(_authorizationService.HasPermission(user, Permissions.AssignRoles), Is.False);
    }

    #endregion

    #region Authorization Result Tests

    [Test]
    public void Authorize_AdminAccessingAdminRoute_ShouldAllow()
    {
        var user = CreateUser("Admin");

        var result = _authorizationService.Authorize(user, Roles.Admin);

        Assert.That(result.IsAllowed, Is.True);
        Assert.That(result.IsAuthenticated, Is.True);
    }

    [Test]
    public void Authorize_UserAccessingAdminRoute_ShouldDeny()
    {
        var user = CreateUser("User");

        var result = _authorizationService.Authorize(user, Roles.Admin);

        Assert.That(result.IsAllowed, Is.False);
        Assert.That(result.IsAuthenticated, Is.True);
        Assert.That(result.Message, Does.Contain("Access denied"));
    }

    [Test]
    public void Authorize_NullUser_ShouldReturnUnauthorized()
    {
        var result = _authorizationService.Authorize(null, Roles.Admin);

        Assert.That(result.IsAllowed, Is.False);
        Assert.That(result.IsAuthenticated, Is.False);
        Assert.That(result.Message, Does.Contain("Authentication required"));
    }

    [Test]
    public void AuthorizeAny_ManagerAccessingAdminOrManagerRoute_ShouldAllow()
    {
        var user = CreateUser("Manager");

        var result = _authorizationService.AuthorizeAny(user, Roles.Admin, Roles.Manager);

        Assert.That(result.IsAllowed, Is.True);
    }

    [Test]
    public void AuthorizeAny_UserAccessingAdminOrManagerRoute_ShouldDeny()
    {
        var user = CreateUser("User");

        var result = _authorizationService.AuthorizeAny(user, Roles.Admin, Roles.Manager);

        Assert.That(result.IsAllowed, Is.False);
        Assert.That(result.Message, Does.Contain("Admin or Manager"));
    }

    #endregion

    #region Admin Dashboard Access Tests (Simulated)

    [Test]
    public void AdminDashboard_AdminUser_ShouldHaveAccess()
    {
        var admin = CreateUser("Admin");

        var canAccessDashboard = _authorizationService.Authorize(admin, Roles.Admin);
        var canManageUsers = _authorizationService.HasPermission(admin, Permissions.ManageUsers);
        var canViewAuditLogs = _authorizationService.HasPermission(admin, Permissions.ViewAuditLogs);

        Assert.That(canAccessDashboard.IsAllowed, Is.True, "Admin should access dashboard");
        Assert.That(canManageUsers, Is.True, "Admin should manage users");
        Assert.That(canViewAuditLogs, Is.True, "Admin should view audit logs");
    }

    [Test]
    public void AdminDashboard_RegularUser_ShouldNotHaveAccess()
    {
        var user = CreateUser("User");

        var canAccessDashboard = _authorizationService.Authorize(user, Roles.Admin);
        var canManageUsers = _authorizationService.HasPermission(user, Permissions.ManageUsers);

        Assert.That(canAccessDashboard.IsAllowed, Is.False, "User should NOT access admin dashboard");
        Assert.That(canManageUsers, Is.False, "User should NOT manage users");
    }

    [Test]
    public void ManagerRoute_ManagerUser_ShouldHaveAccess()
    {
        var manager = CreateUser("Manager");

        var canAccessManagerRoute = _authorizationService.AuthorizeAny(manager, Roles.Admin, Roles.Manager);
        var canViewReports = _authorizationService.HasPermission(manager, Permissions.ViewReports);

        Assert.That(canAccessManagerRoute.IsAllowed, Is.True);
        Assert.That(canViewReports, Is.True);
    }

    #endregion

    #region Helper Methods

    private static AuthenticatedUser CreateUser(string role)
    {
        return new AuthenticatedUser
        {
            UserId = 1,
            Username = "testuser",
            Email = "test@example.com",
            Role = role
        };
    }

    #endregion
}
