using Microsoft.Data.Sqlite;
using NUnit.Framework;
using SafeVault.Web.Data;
using SafeVault.Web.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthentication
{
    private IAuthenticationService _authService = null!;
    private IUserRepository _repository = null!;
    private SqliteConnection _keepAliveConnection = null!;

    [SetUp]
    public async Task Setup()
    {
        var connectionString = "Data Source=AuthTestDb;Mode=Memory;Cache=Shared";

        _keepAliveConnection = new SqliteConnection(connectionString);
        await _keepAliveConnection.OpenAsync();

        _repository = new UserRepository(connectionString);
        await _repository.InitializeDatabaseAsync();

        var validationService = new InputValidationService();
        _authService = new AuthenticationService(_repository, validationService);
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

    #region Password Hashing Tests

    [Test]
    public void HashPassword_ShouldReturnBCryptHash()
    {
        var password = "SecurePass123!";

        var hash = _authService.HashPassword(password);

        // BCrypt hashes start with $2
        Assert.That(hash, Does.StartWith("$2"));
        Assert.That(hash.Length, Is.GreaterThan(50));
    }

    [Test]
    public void HashPassword_SamePasswordDifferentHashes()
    {
        var password = "SecurePass123!";

        var hash1 = _authService.HashPassword(password);
        var hash2 = _authService.HashPassword(password);

        // BCrypt generates unique salt each time
        Assert.That(hash1, Is.Not.EqualTo(hash2));
    }

    [Test]
    public void VerifyPassword_CorrectPassword_ShouldReturnTrue()
    {
        var password = "SecurePass123!";
        var hash = _authService.HashPassword(password);

        var result = _authService.VerifyPassword(password, hash);

        Assert.That(result, Is.True);
    }

    [Test]
    public void VerifyPassword_WrongPassword_ShouldReturnFalse()
    {
        var password = "SecurePass123!";
        var wrongPassword = "WrongPass456!";
        var hash = _authService.HashPassword(password);

        var result = _authService.VerifyPassword(wrongPassword, hash);

        Assert.That(result, Is.False);
    }

    [Test]
    public void VerifyPassword_InvalidHash_ShouldReturnFalse()
    {
        var result = _authService.VerifyPassword("password", "invalid_hash");

        Assert.That(result, Is.False);
    }

    [Test]
    public void VerifyPassword_EmptyHash_ShouldReturnFalse()
    {
        var result = _authService.VerifyPassword("password", "");

        Assert.That(result, Is.False);
    }

    #endregion

    #region Registration Tests

    [Test]
    public async Task Register_ValidUser_ShouldSucceed()
    {
        var result = await _authService.RegisterAsync(
            "testuser",
            "test@example.com",
            "SecurePass123!");

        Assert.That(result.IsSuccess, Is.True);
        Assert.That(result.User, Is.Not.Null);
        Assert.That(result.User!.Username, Is.EqualTo("testuser"));
        Assert.That(result.User.Role, Is.EqualTo("User"));
    }

    [Test]
    public async Task Register_WithAdminRole_ShouldSucceed()
    {
        var result = await _authService.RegisterAsync(
            "adminuser",
            "admin@example.com",
            "SecurePass123!",
            "Admin");

        Assert.That(result.IsSuccess, Is.True);
        Assert.That(result.User!.Role, Is.EqualTo("Admin"));
    }

    [Test]
    public async Task Register_DuplicateUsername_ShouldFail()
    {
        await _authService.RegisterAsync("testuser", "test1@example.com", "SecurePass123!");

        var result = await _authService.RegisterAsync(
            "testuser",
            "test2@example.com",
            "SecurePass123!");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Username already exists."));
    }

    [Test]
    public async Task Register_DuplicateEmail_ShouldFail()
    {
        await _authService.RegisterAsync("user1", "same@example.com", "SecurePass123!");

        var result = await _authService.RegisterAsync(
            "user2",
            "same@example.com",
            "SecurePass123!");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Email already registered."));
    }

    [Test]
    public async Task Register_WeakPassword_ShouldFail()
    {
        var result = await _authService.RegisterAsync(
            "testuser",
            "test@example.com",
            "weak");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors.Count, Is.GreaterThan(0));
    }

    [Test]
    public async Task Register_PasswordWithoutUppercase_ShouldFail()
    {
        var result = await _authService.RegisterAsync(
            "testuser",
            "test@example.com",
            "lowercase123!");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Password must contain at least one uppercase letter."));
    }

    [Test]
    public async Task Register_PasswordWithoutSpecialChar_ShouldFail()
    {
        var result = await _authService.RegisterAsync(
            "testuser",
            "test@example.com",
            "Password123");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Password must contain at least one special character."));
    }

    [Test]
    public async Task Register_InvalidRole_ShouldFail()
    {
        var result = await _authService.RegisterAsync(
            "testuser",
            "test@example.com",
            "SecurePass123!",
            "SuperAdmin");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Invalid role specified."));
    }

    [Test]
    public async Task Register_InvalidUsername_ShouldFail()
    {
        var result = await _authService.RegisterAsync(
            "<script>alert('xss')</script>",
            "test@example.com",
            "SecurePass123!");

        Assert.That(result.IsSuccess, Is.False);
    }

    #endregion

    #region Login Tests

    [Test]
    public async Task Login_ValidCredentials_ShouldSucceed()
    {
        await _authService.RegisterAsync("loginuser", "login@example.com", "SecurePass123!");

        var result = await _authService.LoginAsync("loginuser", "SecurePass123!");

        Assert.That(result.IsSuccess, Is.True);
        Assert.That(result.User, Is.Not.Null);
        Assert.That(result.User!.Username, Is.EqualTo("loginuser"));
    }

    [Test]
    public async Task Login_WrongPassword_ShouldFail()
    {
        await _authService.RegisterAsync("loginuser", "login@example.com", "SecurePass123!");

        var result = await _authService.LoginAsync("loginuser", "WrongPassword!");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Invalid username or password."));
    }

    [Test]
    public async Task Login_NonExistentUser_ShouldFail()
    {
        var result = await _authService.LoginAsync("nonexistent", "SecurePass123!");

        Assert.That(result.IsSuccess, Is.False);
        Assert.That(result.Errors, Does.Contain("Invalid username or password."));
    }

    [Test]
    public async Task Login_EmptyUsername_ShouldFail()
    {
        var result = await _authService.LoginAsync("", "SecurePass123!");

        Assert.That(result.IsSuccess, Is.False);
    }

    [Test]
    public async Task Login_EmptyPassword_ShouldFail()
    {
        await _authService.RegisterAsync("loginuser", "login@example.com", "SecurePass123!");

        var result = await _authService.LoginAsync("loginuser", "");

        Assert.That(result.IsSuccess, Is.False);
    }

    [Test]
    public async Task Login_SqlInjectionAttempt_ShouldFail()
    {
        await _authService.RegisterAsync("realuser", "real@example.com", "SecurePass123!");

        // SQL injection attempt
        var result = await _authService.LoginAsync("' OR '1'='1", "anything");

        Assert.That(result.IsSuccess, Is.False);
    }

    [Test]
    public async Task Login_ReturnsCorrectRole()
    {
        await _authService.RegisterAsync("adminuser", "admin@example.com", "SecurePass123!", "Admin");

        var result = await _authService.LoginAsync("adminuser", "SecurePass123!");

        Assert.That(result.IsSuccess, Is.True);
        Assert.That(result.User!.Role, Is.EqualTo("Admin"));
    }

    #endregion
}
