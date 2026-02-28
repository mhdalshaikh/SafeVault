using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace SafeVault.Web.Services;

/// <summary>
/// Configuration settings for JWT tokens.
/// </summary>
public class JwtSettings
{
    public string SecretKey { get; set; } = string.Empty;
    public string Issuer { get; set; } = "SafeVault";
    public string Audience { get; set; } = "SafeVaultUsers";
    public int ExpirationMinutes { get; set; } = 60;
}

/// <summary>
/// Service for generating and validating JWT tokens.
/// </summary>
public interface IJwtTokenService
{
    string GenerateToken(AuthenticatedUser user);
    ClaimsPrincipal? ValidateToken(string token);
    AuthenticatedUser? GetUserFromToken(string token);
}

public class JwtTokenService : IJwtTokenService
{
    private readonly JwtSettings _settings;
    private readonly SymmetricSecurityKey _signingKey;

    public JwtTokenService(JwtSettings settings)
    {
        _settings = settings;

        // Ensure key is at least 256 bits (32 bytes) for HS256
        if (string.IsNullOrEmpty(_settings.SecretKey) || _settings.SecretKey.Length < 32)
        {
            throw new ArgumentException("JWT SecretKey must be at least 32 characters long.");
        }

        _signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_settings.SecretKey));
    }

    /// <summary>
    /// Generates a JWT token for an authenticated user.
    /// </summary>
    public string GenerateToken(AuthenticatedUser user)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.UserId.ToString()),
            new(JwtRegisteredClaimNames.UniqueName, user.Username),
            new(JwtRegisteredClaimNames.Email, user.Email),
            new(ClaimTypes.Role, user.Role),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64)
        };

        var credentials = new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _settings.Issuer,
            audience: _settings.Audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(_settings.ExpirationMinutes),
            signingCredentials: credentials
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    /// <summary>
    /// Validates a JWT token and returns the claims principal.
    /// </summary>
    public ClaimsPrincipal? ValidateToken(string token)
    {
        if (string.IsNullOrEmpty(token))
            return null;

        var tokenHandler = new JwtSecurityTokenHandler();

        try
        {
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _signingKey,
                ValidateIssuer = true,
                ValidIssuer = _settings.Issuer,
                ValidateAudience = true,
                ValidAudience = _settings.Audience,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero // No tolerance for expiration
            };

            var principal = tokenHandler.ValidateToken(token, validationParameters, out _);
            return principal;
        }
        catch (SecurityTokenException)
        {
            return null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts user information from a JWT token.
    /// </summary>
    public AuthenticatedUser? GetUserFromToken(string token)
    {
        var principal = ValidateToken(token);
        if (principal == null)
            return null;

        var userIdClaim = principal.FindFirst(JwtRegisteredClaimNames.Sub)
            ?? principal.FindFirst(ClaimTypes.NameIdentifier);
        var usernameClaim = principal.FindFirst(JwtRegisteredClaimNames.UniqueName)
            ?? principal.FindFirst(ClaimTypes.Name);
        var emailClaim = principal.FindFirst(JwtRegisteredClaimNames.Email)
            ?? principal.FindFirst(ClaimTypes.Email);
        var roleClaim = principal.FindFirst(ClaimTypes.Role);

        if (userIdClaim == null || !int.TryParse(userIdClaim.Value, out var userId))
            return null;

        return new AuthenticatedUser
        {
            UserId = userId,
            Username = usernameClaim?.Value ?? string.Empty,
            Email = emailClaim?.Value ?? string.Empty,
            Role = roleClaim?.Value ?? "User"
        };
    }
}
