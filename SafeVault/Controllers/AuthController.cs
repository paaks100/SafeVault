using Microsoft.AspNetCore.Mvc;
using MySql.Data.MySqlClient;
using SafeVault.DTOs;
using SafeVault.Helpers;
using SafeVault.Services;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController(AuthService authService, TokenService tokenService) : ControllerBase
{
    [HttpPost("register")]
    public IActionResult Register([FromBody] RegisterRequest request)
    {
        try
        {
            var username = InputValidator.SanitizeUsername(request.Username.Trim());
            var email = InputValidator.SanitizeEmail(request.Email);

            if (string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < 8)
                return BadRequest(new { message = "Password must be at least 8 characters." });

            if (authService.UserExists(username, email))
                return Conflict(new { message = "Username or email already exists." });

            authService.CreateUser(username, email, request.Password);
            return Ok(new { message = "User registered successfully." });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
        catch (MySqlException ex)
        {
            return Conflict(new { message = "Username or email already exists." });
        }
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest request)
    {
        var user = authService.ValidateCredentials(request.Username, request.Password);
        if (user is null)
            return Unauthorized(new { message = "Invalid username or password." });
        
        return Ok(new { token = tokenService.GenerateToken(user) });
    }
}