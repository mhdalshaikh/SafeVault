using Microsoft.AspNetCore.Mvc;
using SafeVault.Web.Data;
using SafeVault.Web.Models;
using SafeVault.Web.Services;

namespace SafeVault.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly IUserRepository _userRepository;
    private readonly IInputValidationService _validationService;

    public UsersController(IUserRepository userRepository, IInputValidationService validationService)
    {
        _userRepository = userRepository;
        _validationService = validationService;
    }

    /// <summary>
    /// Handles form submission with secure input validation.
    /// </summary>
    [HttpPost("submit")]
    public async Task<IActionResult> Submit([FromBody] UserDto userDto)
    {
        // Step 1: Validate inputs to prevent XSS and malicious data
        var validationResult = _validationService.ValidateUserInput(
            userDto.Username,
            userDto.Email);

        if (!validationResult.IsValid)
        {
            return BadRequest(new { Errors = validationResult.Errors });
        }

        // Step 2: Sanitize inputs before processing
        var sanitizedUsername = _validationService.SanitizeInput(userDto.Username);
        var sanitizedEmail = _validationService.SanitizeInput(userDto.Email);

        // Step 3: Check if user already exists (using parameterized query)
        var existingUser = await _userRepository.GetUserByUsernameAsync(sanitizedUsername);
        if (existingUser != null)
        {
            return Conflict(new { Error = "Username already exists." });
        }

        var existingEmail = await _userRepository.GetUserByEmailAsync(sanitizedEmail);
        if (existingEmail != null)
        {
            return Conflict(new { Error = "Email already registered." });
        }

        // Step 4: Create user with sanitized data (using parameterized INSERT)
        var user = new User
        {
            Username = sanitizedUsername,
            Email = sanitizedEmail
        };

        var userId = await _userRepository.CreateUserAsync(user);

        return CreatedAtAction(
            nameof(GetUser),
            new { id = userId },
            new { UserId = userId, user.Username, user.Email });
    }

    /// <summary>
    /// Gets a user by ID using parameterized query.
    /// </summary>
    [HttpGet("{id:int}")]
    public async Task<IActionResult> GetUser(int id)
    {
        var user = await _userRepository.GetUserByIdAsync(id);
        if (user == null)
        {
            return NotFound();
        }

        return Ok(user);
    }

    /// <summary>
    /// Searches users with validated and parameterized query.
    /// </summary>
    [HttpGet("search")]
    public async Task<IActionResult> Search([FromQuery] string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return BadRequest(new { Error = "Search query is required." });
        }

        // Sanitize search input
        var sanitizedQuery = _validationService.SanitizeInput(query);

        // Search uses parameterized LIKE query
        var users = await _userRepository.SearchUsersAsync(sanitizedQuery);

        return Ok(users);
    }

    /// <summary>
    /// Updates a user with validated inputs.
    /// </summary>
    [HttpPut("{id:int}")]
    public async Task<IActionResult> UpdateUser(int id, [FromBody] UserDto userDto)
    {
        var validationResult = _validationService.ValidateUserInput(
            userDto.Username,
            userDto.Email);

        if (!validationResult.IsValid)
        {
            return BadRequest(new { Errors = validationResult.Errors });
        }

        var existingUser = await _userRepository.GetUserByIdAsync(id);
        if (existingUser == null)
        {
            return NotFound();
        }

        existingUser.Username = _validationService.SanitizeInput(userDto.Username);
        existingUser.Email = _validationService.SanitizeInput(userDto.Email);

        var success = await _userRepository.UpdateUserAsync(existingUser);
        if (!success)
        {
            return StatusCode(500, new { Error = "Failed to update user." });
        }

        return Ok(existingUser);
    }

    /// <summary>
    /// Deletes a user.
    /// </summary>
    [HttpDelete("{id:int}")]
    public async Task<IActionResult> DeleteUser(int id)
    {
        var success = await _userRepository.DeleteUserAsync(id);
        if (!success)
        {
            return NotFound();
        }

        return NoContent();
    }
}
