using Microsoft.Data.Sqlite;
using SafeVault.Web.Models;

namespace SafeVault.Web.Data;

/// <summary>
/// Repository for user data access using parameterized queries to prevent SQL injection.
/// </summary>
public interface IUserRepository
{
    Task<User?> GetUserByIdAsync(int userId);
    Task<User?> GetUserByUsernameAsync(string username);
    Task<User?> GetUserByEmailAsync(string email);
    Task<IEnumerable<User>> SearchUsersAsync(string searchTerm);
    Task<IEnumerable<User>> GetUsersByRoleAsync(string role);
    Task<int> CreateUserAsync(User user);
    Task<bool> UpdateUserAsync(User user);
    Task<bool> UpdateUserRoleAsync(int userId, string role);
    Task<bool> DeleteUserAsync(int userId);
    Task InitializeDatabaseAsync();
}

public class UserRepository : IUserRepository
{
    private readonly string _connectionString;

    public UserRepository(string connectionString)
    {
        _connectionString = connectionString;
    }

    /// <summary>
    /// Initializes the database with the Users table including auth fields.
    /// </summary>
    public async Task InitializeDatabaseAsync()
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            CREATE TABLE IF NOT EXISTS Users (
                UserId INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL UNIQUE,
                Email TEXT NOT NULL UNIQUE,
                PasswordHash TEXT,
                Role TEXT DEFAULT 'User',
                CreatedAt TEXT NOT NULL
            )";
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>
    /// Gets a user by ID using a parameterized query.
    /// </summary>
    public async Task<User?> GetUserByIdAsync(int userId)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserId, Username, Email, PasswordHash, Role, CreatedAt
            FROM Users WHERE UserId = @UserId";
        command.Parameters.AddWithValue("@UserId", userId);

        await using var reader = await command.ExecuteReaderAsync();
        if (await reader.ReadAsync())
        {
            return MapToUser(reader);
        }

        return null;
    }

    /// <summary>
    /// Gets a user by username using a parameterized query.
    /// </summary>
    public async Task<User?> GetUserByUsernameAsync(string username)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserId, Username, Email, PasswordHash, Role, CreatedAt
            FROM Users WHERE Username = @Username";
        command.Parameters.AddWithValue("@Username", username);

        await using var reader = await command.ExecuteReaderAsync();
        if (await reader.ReadAsync())
        {
            return MapToUser(reader);
        }

        return null;
    }

    /// <summary>
    /// Gets a user by email using a parameterized query.
    /// </summary>
    public async Task<User?> GetUserByEmailAsync(string email)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserId, Username, Email, PasswordHash, Role, CreatedAt
            FROM Users WHERE Email = @Email";
        command.Parameters.AddWithValue("@Email", email);

        await using var reader = await command.ExecuteReaderAsync();
        if (await reader.ReadAsync())
        {
            return MapToUser(reader);
        }

        return null;
    }

    /// <summary>
    /// Gets all users with a specific role.
    /// </summary>
    public async Task<IEnumerable<User>> GetUsersByRoleAsync(string role)
    {
        var users = new List<User>();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserId, Username, Email, PasswordHash, Role, CreatedAt
            FROM Users WHERE Role = @Role";
        command.Parameters.AddWithValue("@Role", role);

        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            users.Add(MapToUser(reader));
        }

        return users;
    }

    /// <summary>
    /// Searches for users by username or email using parameterized LIKE query.
    /// </summary>
    public async Task<IEnumerable<User>> SearchUsersAsync(string searchTerm)
    {
        var users = new List<User>();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserId, Username, Email, PasswordHash, Role, CreatedAt
            FROM Users
            WHERE Username LIKE @SearchTerm OR Email LIKE @SearchTerm";

        var escapedTerm = searchTerm
            .Replace("%", "[%]")
            .Replace("_", "[_]");
        command.Parameters.AddWithValue("@SearchTerm", $"%{escapedTerm}%");

        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            users.Add(MapToUser(reader));
        }

        return users;
    }

    /// <summary>
    /// Creates a new user with hashed password using parameterized INSERT query.
    /// </summary>
    public async Task<int> CreateUserAsync(User user)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            INSERT INTO Users (Username, Email, PasswordHash, Role, CreatedAt)
            VALUES (@Username, @Email, @PasswordHash, @Role, @CreatedAt);
            SELECT last_insert_rowid();";

        command.Parameters.AddWithValue("@Username", user.Username);
        command.Parameters.AddWithValue("@Email", user.Email);
        command.Parameters.AddWithValue("@PasswordHash", user.PasswordHash ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("@Role", user.Role ?? "User");
        command.Parameters.AddWithValue("@CreatedAt", user.CreatedAt.ToString("O"));

        var result = await command.ExecuteScalarAsync();
        return Convert.ToInt32(result);
    }

    /// <summary>
    /// Updates a user using parameterized UPDATE query.
    /// </summary>
    public async Task<bool> UpdateUserAsync(User user)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = @"
            UPDATE Users
            SET Username = @Username, Email = @Email, PasswordHash = @PasswordHash, Role = @Role
            WHERE UserId = @UserId";

        command.Parameters.AddWithValue("@Username", user.Username);
        command.Parameters.AddWithValue("@Email", user.Email);
        command.Parameters.AddWithValue("@PasswordHash", user.PasswordHash ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("@Role", user.Role ?? "User");
        command.Parameters.AddWithValue("@UserId", user.UserId);

        var rowsAffected = await command.ExecuteNonQueryAsync();
        return rowsAffected > 0;
    }

    /// <summary>
    /// Updates only the user's role.
    /// </summary>
    public async Task<bool> UpdateUserRoleAsync(int userId, string role)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = "UPDATE Users SET Role = @Role WHERE UserId = @UserId";
        command.Parameters.AddWithValue("@Role", role);
        command.Parameters.AddWithValue("@UserId", userId);

        var rowsAffected = await command.ExecuteNonQueryAsync();
        return rowsAffected > 0;
    }

    /// <summary>
    /// Deletes a user using parameterized DELETE query.
    /// </summary>
    public async Task<bool> DeleteUserAsync(int userId)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM Users WHERE UserId = @UserId";
        command.Parameters.AddWithValue("@UserId", userId);

        var rowsAffected = await command.ExecuteNonQueryAsync();
        return rowsAffected > 0;
    }

    private static User MapToUser(SqliteDataReader reader)
    {
        return new User
        {
            UserId = reader.GetInt32(0),
            Username = reader.GetString(1),
            Email = reader.GetString(2),
            PasswordHash = reader.IsDBNull(3) ? null : reader.GetString(3),
            Role = reader.IsDBNull(4) ? "User" : reader.GetString(4),
            CreatedAt = DateTime.Parse(reader.GetString(5))
        };
    }
}
