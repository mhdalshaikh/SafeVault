using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Web.Models;
using SafeVault.Web.Services;

namespace SafeVault.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly IAuthenticationService _authService;
    private readonly IJwtTokenService _jwtService;

    public AuthController(IAuthenticationService authService, IJwtTokenService jwtService)
    {
        _authService = authService;
        _jwtService = jwtService;
    }

    /// <summary>
    /// Registers a new user with securely hashed password.
    /// </summary>
    [HttpPost("register")]
    [AllowAnonymous]
    public async Task<IActionResult> Register([FromBody] RegisterDto model)
    {
        if (!ModelState.IsValid)
        {
            return BadRequest(ModelState);
        }

        var result = await _authService.RegisterAsync(
            model.Username,
            model.Email,
            model.Password,
            model.Role);

        if (!result.IsSuccess)
        {
            return BadRequest(new { Errors = result.Errors });
        }

        // Generate JWT token for the new user
        var token = _jwtService.GenerateToken(result.User!);

        return CreatedAtAction(
            nameof(Register),
            new
            {
                result.User!.UserId,
                result.User.Username,
                result.User.Email,
                result.User.Role,
                Token = token,
                Message = "User registered successfully."
            });
    }

    /// <summary>
    /// Authenticates a user and issues a JWT token.
    /// </summary>
    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<IActionResult> Login([FromBody] LoginDto model)
    {
        if (!ModelState.IsValid)
        {
            return BadRequest(ModelState);
        }

        var result = await _authService.LoginAsync(model.Username, model.Password);

        if (!result.IsSuccess)
        {
            return Unauthorized(new { Error = "Invalid username or password." });
        }

        // Generate JWT token
        var token = _jwtService.GenerateToken(result.User!);

        return Ok(new
        {
            Message = "Login successful.",
            Token = token,
            ExpiresIn = 3600, // 60 minutes in seconds
            User = new
            {
                result.User!.UserId,
                result.User.Username,
                result.User.Email,
                result.User.Role
            }
        });
    }

    /// <summary>
    /// Validates a JWT token and returns user info.
    /// </summary>
    [HttpGet("validate")]
    [Authorize]
    public IActionResult ValidateToken()
    {
        var userId = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? User.FindFirst("sub")?.Value;
        var username = User.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value
            ?? User.FindFirst("unique_name")?.Value;
        var email = User.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value;
        var role = User.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value;

        return Ok(new
        {
            Message = "Token is valid.",
            User = new
            {
                UserId = userId,
                Username = username,
                Email = email,
                Role = role
            }
        });
    }

    /// <summary>
    /// Refreshes a JWT token (issues a new token with extended expiration).
    /// </summary>
    [HttpPost("refresh")]
    [Authorize]
    public IActionResult RefreshToken()
    {
        var userId = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? User.FindFirst("sub")?.Value;
        var username = User.FindFirst(System.Security.Claims.ClaimTypes.Name)?.Value
            ?? User.FindFirst("unique_name")?.Value;
        var email = User.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value;
        var role = User.FindFirst(System.Security.Claims.ClaimTypes.Role)?.Value;

        if (string.IsNullOrEmpty(userId) || !int.TryParse(userId, out var id))
        {
            return Unauthorized(new { Error = "Invalid token." });
        }

        var user = new AuthenticatedUser
        {
            UserId = id,
            Username = username ?? string.Empty,
            Email = email ?? string.Empty,
            Role = role ?? "User"
        };

        var newToken = _jwtService.GenerateToken(user);

        return Ok(new
        {
            Message = "Token refreshed.",
            Token = newToken,
            ExpiresIn = 3600
        });
    }
}
