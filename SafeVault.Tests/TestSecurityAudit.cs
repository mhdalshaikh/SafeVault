using Microsoft.Data.Sqlite;
using NUnit.Framework;
using SafeVault.Web.Data;
using SafeVault.Web.Services;

namespace SafeVault.Tests;

/// <summary>
/// Security Audit Test Suite
/// Tests for SQL Injection, XSS, and other OWASP Top 10 vulnerabilities
/// </summary>
[TestFixture]
public class TestSecurityAudit
{
    private IInputValidationService _validationService = null!;
    private IUserRepository _repository = null!;
    private IAuthenticationService _authService = null!;
    private SqliteConnection _keepAliveConnection = null!;

    [SetUp]
    public async Task Setup()
    {
        _validationService = new InputValidationService();

        var connectionString = "Data Source=SecurityAuditDb;Mode=Memory;Cache=Shared";
        _keepAliveConnection = new SqliteConnection(connectionString);
        await _keepAliveConnection.OpenAsync();

        _repository = new UserRepository(connectionString);
        await _repository.InitializeDatabaseAsync();

        _authService = new AuthenticationService(_repository, _validationService);
    }

    [TearDown]
    public async Task TearDown()
    {
        if (_keepAliveConnection?.State == System.Data.ConnectionState.Open)
        {
            var cmd = _keepAliveConnection.CreateCommand();
            cmd.CommandText = "DROP TABLE IF EXISTS Users";
            await cmd.ExecuteNonQueryAsync();
            await _keepAliveConnection.CloseAsync();
        }
        _keepAliveConnection?.Dispose();
    }

    #region SQL Injection Attack Vectors

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_ClassicDropTable_ShouldBeBlocked()
    {
        // Arrange: Classic SQL injection to drop table
        var maliciousUsername = "admin'; DROP TABLE Users;--";

        // Act: Try to register with malicious input
        var result = await _authService.RegisterAsync(
            maliciousUsername,
            "test@test.com",
            "SecurePass123!");

        // Assert: Registration should fail due to validation
        Assert.That(result.IsSuccess, Is.False, "SQL injection attempt should be rejected");
    }

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_UnionSelect_ShouldBeBlocked()
    {
        // Arrange: UNION-based SQL injection
        var maliciousInput = "' UNION SELECT * FROM Users--";

        // Act
        var user = await _repository.GetUserByUsernameAsync(maliciousInput);

        // Assert: Should return null, not data from other tables
        Assert.That(user, Is.Null);
    }

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_BooleanBased_ShouldBeBlocked()
    {
        // Arrange: Boolean-based blind SQL injection
        await _authService.RegisterAsync("validuser", "valid@test.com", "SecurePass123!");
        var maliciousUsername = "' OR '1'='1";

        // Act
        var user = await _repository.GetUserByUsernameAsync(maliciousUsername);

        // Assert: Should not return all users
        Assert.That(user, Is.Null);
    }

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_TimeBased_ShouldBeBlocked()
    {
        // Arrange: Time-based blind SQL injection
        var maliciousInput = "'; WAITFOR DELAY '0:0:5'--";

        // Act & Assert: Should complete quickly (not wait 5 seconds)
        var startTime = DateTime.UtcNow;
        await _repository.GetUserByUsernameAsync(maliciousInput);
        var elapsed = DateTime.UtcNow - startTime;

        Assert.That(elapsed.TotalSeconds, Is.LessThan(1), "Query should not be delayed by injection");
    }

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_StackedQueries_ShouldBeBlocked()
    {
        // Arrange: Stacked queries injection
        await _authService.RegisterAsync("victim", "victim@test.com", "SecurePass123!");
        var maliciousSearch = "test'; INSERT INTO Users VALUES(999,'hacker','hack@evil.com',NULL,NULL,datetime());--";

        // Act
        await _repository.SearchUsersAsync(maliciousSearch);

        // Assert: Malicious insert should not have executed
        var hackerUser = await _repository.GetUserByUsernameAsync("hacker");
        Assert.That(hackerUser, Is.Null, "Stacked query injection should be blocked");
    }

    [Test]
    [Category("Security")]
    [Category("SQLInjection")]
    public async Task SQLInjection_SecondOrder_ShouldBeBlocked()
    {
        // Arrange: Store malicious payload that could be executed later
        var maliciousPayload = "test'--";

        // Act: Even if stored, parameterized queries prevent execution
        await _authService.RegisterAsync("normaluser", "normal@test.com", "SecurePass123!");
        var result = await _repository.SearchUsersAsync(maliciousPayload);

        // Assert: Search should work safely
        Assert.That(result, Is.Not.Null);
    }

    #endregion

    #region XSS Attack Vectors

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_ScriptTag_ShouldBeSanitized()
    {
        // Arrange: Classic XSS with script tag
        var maliciousInput = "<script>alert('XSS')</script>";

        // Act
        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // Assert: Script tag should be HTML encoded
        Assert.That(sanitized, Does.Not.Contain("<script>"));
        Assert.That(sanitized, Does.Contain("&lt;script&gt;"));
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_ImgOnerror_ShouldBeSanitized()
    {
        // Arrange: XSS via img onerror
        var maliciousInput = "<img src=x onerror=alert('XSS')>";

        // Act
        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // Assert: Should be HTML encoded
        Assert.That(sanitized, Does.Not.Contain("<img"));
        Assert.That(sanitized, Does.Contain("&lt;img"));
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_SVGOnload_ShouldBeSanitized()
    {
        // Arrange: XSS via SVG
        var maliciousInput = "<svg onload=alert('XSS')>";

        // Act
        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // Assert
        Assert.That(sanitized, Does.Not.Contain("<svg"));
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_JavascriptProtocol_ShouldBeRejected()
    {
        // Arrange: XSS via javascript: protocol
        var maliciousInput = "javascript:alert('XSS')";

        // Act
        var isValid = _validationService.IsValidUsername(maliciousInput);

        // Assert
        Assert.That(isValid, Is.False);
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_EncodedPayload_ShouldBeSanitized()
    {
        // Arrange: HTML entity encoded XSS
        var maliciousInput = "&#60;script&#62;alert('XSS')&#60;/script&#62;";

        // Act
        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // Assert: Should encode the & characters
        Assert.That(sanitized, Does.Not.Contain("<script>"));
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_DataUri_ShouldBeRejected()
    {
        // Arrange: XSS via data: URI
        var maliciousInput = "data:text/html,<script>alert('XSS')</script>";

        // Act
        var isValid = _validationService.IsValidUsername(maliciousInput);

        // Assert
        Assert.That(isValid, Is.False);
    }

    [Test]
    [Category("Security")]
    [Category("XSS")]
    public void XSS_EventHandlers_ShouldBeRejected()
    {
        // Arrange: Various event handlers
        var eventHandlers = new[]
        {
            "onclick=alert('XSS')",
            "onmouseover=alert('XSS')",
            "onerror=alert('XSS')",
            "onload=alert('XSS')"
        };

        foreach (var handler in eventHandlers)
        {
            // Act
            var isValid = _validationService.IsValidUsername(handler);

            // Assert
            Assert.That(isValid, Is.False, $"Event handler '{handler}' should be rejected");
        }
    }

    #endregion

    #region Authentication Security

    [Test]
    [Category("Security")]
    [Category("Authentication")]
    public async Task Auth_BruteForceProtection_WeakPasswordRejected()
    {
        // Arrange: Weak passwords that could be brute-forced
        var weakPasswords = new[] { "123456", "password", "admin", "qwerty" };

        foreach (var password in weakPasswords)
        {
            // Act
            var result = await _authService.RegisterAsync(
                $"user_{Guid.NewGuid():N}".Substring(0, 20),
                $"test{Guid.NewGuid():N}@test.com".Substring(0, 30),
                password);

            // Assert
            Assert.That(result.IsSuccess, Is.False, $"Weak password '{password}' should be rejected");
        }
    }

    [Test]
    [Category("Security")]
    [Category("Authentication")]
    public async Task Auth_PasswordHashing_StoredSecurely()
    {
        // Arrange
        var plainPassword = "SecurePass123!";

        // Act
        await _authService.RegisterAsync("hashtest", "hash@test.com", plainPassword);
        var user = await _repository.GetUserByUsernameAsync("hashtest");

        // Assert: Password should be hashed, not stored in plain text
        Assert.That(user, Is.Not.Null);
        Assert.That(user!.PasswordHash, Is.Not.EqualTo(plainPassword));
        Assert.That(user.PasswordHash, Does.StartWith("$2")); // BCrypt hash prefix
    }

    [Test]
    [Category("Security")]
    [Category("Authentication")]
    public async Task Auth_TimingAttackPrevention_ConsistentResponseTime()
    {
        // Arrange
        await _authService.RegisterAsync("realuser", "real@test.com", "SecurePass123!");

        // Act: Login with non-existent user vs wrong password
        var start1 = DateTime.UtcNow;
        await _authService.LoginAsync("nonexistent", "anypassword");
        var time1 = DateTime.UtcNow - start1;

        var start2 = DateTime.UtcNow;
        await _authService.LoginAsync("realuser", "wrongpassword");
        var time2 = DateTime.UtcNow - start2;

        // Assert: Response times should be similar (within 500ms)
        var timeDiff = Math.Abs(time1.TotalMilliseconds - time2.TotalMilliseconds);
        Assert.That(timeDiff, Is.LessThan(500), "Login should have consistent timing to prevent enumeration");
    }

    #endregion

    #region Authorization Security

    [Test]
    [Category("Security")]
    [Category("Authorization")]
    public void Auth_RoleValidation_InvalidRoleRejected()
    {
        // Arrange
        var invalidRoles = new[] { "SuperAdmin", "Root", "God", "'; DROP TABLE--" };

        foreach (var role in invalidRoles)
        {
            // Act
            var isValid = Roles.AllRoles.Contains(role, StringComparer.OrdinalIgnoreCase);

            // Assert
            Assert.That(isValid, Is.False, $"Invalid role '{role}' should not be accepted");
        }
    }

    [Test]
    [Category("Security")]
    [Category("Authorization")]
    public void Auth_AdminOnlyPermissions_ProperlyRestricted()
    {
        // Arrange
        var authService = new AuthorizationService();
        var adminUser = new AuthenticatedUser { UserId = 1, Role = "Admin" };
        var regularUser = new AuthenticatedUser { UserId = 2, Role = "User" };

        // Act & Assert: Admin-only permissions
        Assert.That(authService.HasPermission(adminUser, Permissions.DeleteUsers), Is.True);
        Assert.That(authService.HasPermission(regularUser, Permissions.DeleteUsers), Is.False);

        Assert.That(authService.HasPermission(adminUser, Permissions.AssignRoles), Is.True);
        Assert.That(authService.HasPermission(regularUser, Permissions.AssignRoles), Is.False);
    }

    #endregion

    #region Input Validation Security

    [Test]
    [Category("Security")]
    [Category("InputValidation")]
    public void Input_NullByteInjection_ShouldBeRemoved()
    {
        // Arrange: Null byte injection attempt
        var maliciousInput = "normal\0malicious";

        // Act
        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // Assert: Null bytes should be removed, content preserved
        Assert.That(sanitized, Is.EqualTo("normalmalicious"));
        Assert.That(sanitized.Contains('\0'), Is.False, "Null byte should be removed");
    }

    [Test]
    [Category("Security")]
    [Category("InputValidation")]
    public void Input_OverlongInput_ShouldBeRejected()
    {
        // Arrange: Username longer than allowed
        var longUsername = new string('a', 100);

        // Act
        var isValid = _validationService.IsValidUsername(longUsername);

        // Assert
        Assert.That(isValid, Is.False, "Overlong username should be rejected");
    }

    [Test]
    [Category("Security")]
    [Category("InputValidation")]
    public void Input_SpecialCharacters_ShouldBeHandled()
    {
        // Arrange: Special characters that could cause issues
        var specialInputs = new[] { "test<>test", "test\"test", "test'test", "test&test" };

        foreach (var input in specialInputs)
        {
            // Act
            var sanitized = _validationService.SanitizeInput(input);

            // Assert: Should be HTML encoded
            Assert.That(sanitized, Does.Not.Contain("<"));
            Assert.That(sanitized, Does.Not.Contain(">"));
        }
    }

    #endregion
}
