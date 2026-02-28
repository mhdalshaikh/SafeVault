using NUnit.Framework;
using SafeVault.Web.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestJwtAuthentication
{
    private IJwtTokenService _jwtService = null!;
    private JwtSettings _settings = null!;

    [SetUp]
    public void Setup()
    {
        _settings = new JwtSettings
        {
            SecretKey = "TestSecretKeyForJWTAuthenticationTesting123!",
            Issuer = "TestIssuer",
            Audience = "TestAudience",
            ExpirationMinutes = 60
        };

        _jwtService = new JwtTokenService(_settings);
    }

    #region Token Generation Tests

    [Test]
    public void GenerateToken_ValidUser_ReturnsToken()
    {
        var user = CreateTestUser();

        var token = _jwtService.GenerateToken(user);

        Assert.That(token, Is.Not.Null);
        Assert.That(token, Is.Not.Empty);
        Assert.That(token.Split('.').Length, Is.EqualTo(3), "JWT should have 3 parts");
    }

    [Test]
    public void GenerateToken_DifferentUsers_ReturnsDifferentTokens()
    {
        var user1 = CreateTestUser(1, "user1");
        var user2 = CreateTestUser(2, "user2");

        var token1 = _jwtService.GenerateToken(user1);
        var token2 = _jwtService.GenerateToken(user2);

        Assert.That(token1, Is.Not.EqualTo(token2));
    }

    [Test]
    public void GenerateToken_SameUser_ReturnsDifferentTokensEachTime()
    {
        var user = CreateTestUser();

        var token1 = _jwtService.GenerateToken(user);
        var token2 = _jwtService.GenerateToken(user);

        // Tokens differ due to different JTI (JWT ID) and IAT (issued at)
        Assert.That(token1, Is.Not.EqualTo(token2));
    }

    #endregion

    #region Token Validation Tests

    [Test]
    public void ValidateToken_ValidToken_ReturnsPrincipal()
    {
        var user = CreateTestUser();
        var token = _jwtService.GenerateToken(user);

        var principal = _jwtService.ValidateToken(token);

        Assert.That(principal, Is.Not.Null);
    }

    [Test]
    public void ValidateToken_InvalidToken_ReturnsNull()
    {
        var principal = _jwtService.ValidateToken("invalid.token.here");

        Assert.That(principal, Is.Null);
    }

    [Test]
    public void ValidateToken_EmptyToken_ReturnsNull()
    {
        var principal = _jwtService.ValidateToken("");

        Assert.That(principal, Is.Null);
    }

    [Test]
    public void ValidateToken_NullToken_ReturnsNull()
    {
        var principal = _jwtService.ValidateToken(null!);

        Assert.That(principal, Is.Null);
    }

    [Test]
    public void ValidateToken_TamperedToken_ReturnsNull()
    {
        var user = CreateTestUser();
        var token = _jwtService.GenerateToken(user);

        // Tamper with the token
        var parts = token.Split('.');
        parts[1] = "tampered_payload";
        var tamperedToken = string.Join(".", parts);

        var principal = _jwtService.ValidateToken(tamperedToken);

        Assert.That(principal, Is.Null);
    }

    [Test]
    public void ValidateToken_WrongSigningKey_ReturnsNull()
    {
        var user = CreateTestUser();
        var token = _jwtService.GenerateToken(user);

        // Create service with different key
        var differentSettings = new JwtSettings
        {
            SecretKey = "DifferentSecretKeyForTesting12345!",
            Issuer = _settings.Issuer,
            Audience = _settings.Audience
        };
        var differentService = new JwtTokenService(differentSettings);

        var principal = differentService.ValidateToken(token);

        Assert.That(principal, Is.Null);
    }

    #endregion

    #region User Extraction Tests

    [Test]
    public void GetUserFromToken_ValidToken_ReturnsCorrectUser()
    {
        var originalUser = CreateTestUser(123, "testuser", "test@example.com", "Admin");
        var token = _jwtService.GenerateToken(originalUser);

        var extractedUser = _jwtService.GetUserFromToken(token);

        Assert.That(extractedUser, Is.Not.Null);
        Assert.That(extractedUser!.UserId, Is.EqualTo(123));
        Assert.That(extractedUser.Username, Is.EqualTo("testuser"));
        Assert.That(extractedUser.Email, Is.EqualTo("test@example.com"));
        Assert.That(extractedUser.Role, Is.EqualTo("Admin"));
    }

    [Test]
    public void GetUserFromToken_InvalidToken_ReturnsNull()
    {
        var user = _jwtService.GetUserFromToken("invalid.token");

        Assert.That(user, Is.Null);
    }

    [Test]
    public void GetUserFromToken_PreservesAllRoles()
    {
        var adminUser = CreateTestUser(1, "admin", "admin@test.com", "Admin");
        var managerUser = CreateTestUser(2, "manager", "manager@test.com", "Manager");
        var regularUser = CreateTestUser(3, "user", "user@test.com", "User");

        var adminToken = _jwtService.GenerateToken(adminUser);
        var managerToken = _jwtService.GenerateToken(managerUser);
        var userToken = _jwtService.GenerateToken(regularUser);

        var extractedAdmin = _jwtService.GetUserFromToken(adminToken);
        var extractedManager = _jwtService.GetUserFromToken(managerToken);
        var extractedUser = _jwtService.GetUserFromToken(userToken);

        Assert.That(extractedAdmin!.Role, Is.EqualTo("Admin"));
        Assert.That(extractedManager!.Role, Is.EqualTo("Manager"));
        Assert.That(extractedUser!.Role, Is.EqualTo("User"));
    }

    #endregion

    #region Security Tests

    [Test]
    public void JwtSettings_ShortSecretKey_ThrowsException()
    {
        var shortKeySettings = new JwtSettings
        {
            SecretKey = "short", // Less than 32 characters
            Issuer = "Test",
            Audience = "Test"
        };

        Assert.Throws<ArgumentException>(() => new JwtTokenService(shortKeySettings));
    }

    [Test]
    public void JwtSettings_EmptySecretKey_ThrowsException()
    {
        var emptyKeySettings = new JwtSettings
        {
            SecretKey = "",
            Issuer = "Test",
            Audience = "Test"
        };

        Assert.Throws<ArgumentException>(() => new JwtTokenService(emptyKeySettings));
    }

    [Test]
    public void ValidateToken_WrongIssuer_ReturnsNull()
    {
        var user = CreateTestUser();
        var token = _jwtService.GenerateToken(user);

        // Create service with different issuer
        var differentSettings = new JwtSettings
        {
            SecretKey = _settings.SecretKey,
            Issuer = "DifferentIssuer",
            Audience = _settings.Audience
        };
        var differentService = new JwtTokenService(differentSettings);

        var principal = differentService.ValidateToken(token);

        Assert.That(principal, Is.Null);
    }

    [Test]
    public void ValidateToken_WrongAudience_ReturnsNull()
    {
        var user = CreateTestUser();
        var token = _jwtService.GenerateToken(user);

        // Create service with different audience
        var differentSettings = new JwtSettings
        {
            SecretKey = _settings.SecretKey,
            Issuer = _settings.Issuer,
            Audience = "DifferentAudience"
        };
        var differentService = new JwtTokenService(differentSettings);

        var principal = differentService.ValidateToken(token);

        Assert.That(principal, Is.Null);
    }

    #endregion

    #region Helper Methods

    private static AuthenticatedUser CreateTestUser(
        int userId = 1,
        string username = "testuser",
        string email = "test@example.com",
        string role = "User")
    {
        return new AuthenticatedUser
        {
            UserId = userId,
            Username = username,
            Email = email,
            Role = role
        };
    }

    #endregion
}
