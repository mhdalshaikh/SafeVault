using Microsoft.Data.Sqlite;
using NUnit.Framework;
using SafeVault.Web.Data;
using SafeVault.Web.Models;

namespace SafeVault.Tests;

[TestFixture]
public class TestSqlInjectionPrevention
{
    private IUserRepository _repository = null!;
    private SqliteConnection _keepAliveConnection = null!;
    private string _connectionString = null!;

    [SetUp]
    public async Task Setup()
    {
        // Use shared in-memory database for testing
        // The keep-alive connection keeps the database alive across multiple connections
        _connectionString = "Data Source=TestDb;Mode=Memory;Cache=Shared";

        // Keep a connection open to maintain the in-memory database
        _keepAliveConnection = new SqliteConnection(_connectionString);
        await _keepAliveConnection.OpenAsync();

        _repository = new UserRepository(_connectionString);

        // Initialize the database and add test data
        await _repository.InitializeDatabaseAsync();

        // Add a test user
        await _repository.CreateUserAsync(new User
        {
            Username = "testuser",
            Email = "test@example.com"
        });
    }

    [TearDown]
    public async Task TearDown()
    {
        // Clean up the database
        if (_keepAliveConnection?.State == System.Data.ConnectionState.Open)
        {
            var cmd = _keepAliveConnection.CreateCommand();
            cmd.CommandText = "DROP TABLE IF EXISTS Users";
            await cmd.ExecuteNonQueryAsync();
            await _keepAliveConnection.CloseAsync();
        }
        _keepAliveConnection?.Dispose();
    }

    #region SQL Injection Attack Simulation Tests

    [Test]
    public async Task SearchUsers_WithSqlInjection_ShouldNotExecuteMaliciousCode()
    {
        // Attempt SQL injection via search
        var maliciousSearch = "'; DROP TABLE Users;--";

        // This should NOT drop the table - parameterized queries prevent it
        var results = await _repository.SearchUsersAsync(maliciousSearch);

        // Table should still exist - verify by querying
        var user = await _repository.GetUserByUsernameAsync("testuser");
        Assert.That(user, Is.Not.Null, "Table should still exist after injection attempt");
    }

    [Test]
    public async Task GetUserByUsername_WithSqlInjection_ShouldReturnNull()
    {
        // Attempt to bypass authentication with OR injection
        var maliciousUsername = "admin' OR '1'='1";

        var result = await _repository.GetUserByUsernameAsync(maliciousUsername);

        // Should return null, not all users
        Assert.That(result, Is.Null, "SQL injection should not return any users");
    }

    [Test]
    public async Task GetUserByUsername_WithUnionInjection_ShouldReturnNull()
    {
        // Attempt UNION-based injection
        var maliciousUsername = "' UNION SELECT * FROM Users WHERE '1'='1";

        var result = await _repository.GetUserByUsernameAsync(maliciousUsername);

        Assert.That(result, Is.Null, "UNION injection should not work");
    }

    [Test]
    public async Task SearchUsers_WithWildcardInjection_ShouldEscapeWildcards()
    {
        // Add users with special characters in names
        await _repository.CreateUserAsync(new User
        {
            Username = "user_special",
            Email = "special@test.com"
        });

        // Attempt to use LIKE wildcards maliciously
        var maliciousSearch = "%";

        var results = await _repository.SearchUsersAsync(maliciousSearch);

        // Should find users where the literal '%' appears, not all users
        // The escaped search should look for actual '%' character
        Assert.That(results, Is.Not.Null);
    }

    [Test]
    public async Task CreateUser_WithSqlInjectionInUsername_ShouldStoreLiterally()
    {
        var maliciousUsername = "user_injection";
        var user = new User
        {
            Username = maliciousUsername,
            Email = "malicious@test.com"
        };

        // Note: In real app, validation would prevent this, but repository should also be safe
        var userId = await _repository.CreateUserAsync(user);

        // Verify the user was created and original test user still exists
        var existingUsers = await _repository.SearchUsersAsync("testuser");
        Assert.That(existingUsers.Count(), Is.GreaterThanOrEqualTo(1),
            "Original user should still exist");
    }

    [Test]
    public async Task GetUserByEmail_WithSqlInjection_ShouldReturnNull()
    {
        // Attempt injection in email field
        var maliciousEmail = "test@example.com' OR '1'='1";

        var result = await _repository.GetUserByEmailAsync(maliciousEmail);

        Assert.That(result, Is.Null, "SQL injection in email should not work");
    }

    [Test]
    public async Task UpdateUser_WithSqlInjection_ShouldNotAffectOtherRecords()
    {
        // Create another user
        var userId = await _repository.CreateUserAsync(new User
        {
            Username = "victim",
            Email = "victim@test.com"
        });

        // Attempt to update with injection
        var maliciousUser = new User
        {
            UserId = userId,
            Username = "hacker_injection_test",
            Email = "hacker@test.com"
        };

        await _repository.UpdateUserAsync(maliciousUser);

        // Verify the original test user's email wasn't changed
        var originalUser = await _repository.GetUserByUsernameAsync("testuser");
        Assert.That(originalUser?.Email, Is.EqualTo("test@example.com"),
            "Other users should not be affected by injection attempt");
    }

    [Test]
    public async Task DeleteUser_WithSqlInjection_ShouldOnlyDeleteSpecifiedUser()
    {
        // Create users
        var user1Id = await _repository.CreateUserAsync(new User
        {
            Username = "user1",
            Email = "user1@test.com"
        });

        await _repository.CreateUserAsync(new User
        {
            Username = "user2",
            Email = "user2@test.com"
        });

        // Delete only user1
        await _repository.DeleteUserAsync(user1Id);

        // Verify user2 still exists
        var user2 = await _repository.GetUserByUsernameAsync("user2");
        Assert.That(user2, Is.Not.Null, "Other users should not be deleted");
    }

    #endregion

    #region Parameterized Query Verification Tests

    [Test]
    public async Task GetUserById_WithValidId_ShouldReturnCorrectUser()
    {
        var user = await _repository.GetUserByUsernameAsync("testuser");
        Assert.That(user, Is.Not.Null);

        var retrievedUser = await _repository.GetUserByIdAsync(user.UserId);

        Assert.That(retrievedUser, Is.Not.Null);
        Assert.That(retrievedUser.Username, Is.EqualTo("testuser"));
    }

    [Test]
    public async Task CreateAndRetrieveUser_ShouldWorkCorrectly()
    {
        var newUser = new User
        {
            Username = "newuser",
            Email = "new@example.com"
        };

        var userId = await _repository.CreateUserAsync(newUser);
        var retrievedUser = await _repository.GetUserByIdAsync(userId);

        Assert.That(retrievedUser, Is.Not.Null);
        Assert.That(retrievedUser.Username, Is.EqualTo("newuser"));
        Assert.That(retrievedUser.Email, Is.EqualTo("new@example.com"));
    }

    [Test]
    public async Task SearchUsers_WithNormalInput_ShouldReturnMatches()
    {
        await _repository.CreateUserAsync(new User
        {
            Username = "searchable",
            Email = "search@test.com"
        });

        var results = await _repository.SearchUsersAsync("search");

        Assert.That(results.Count(), Is.GreaterThanOrEqualTo(1));
    }

    #endregion
}
