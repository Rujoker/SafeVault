using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Models;
using System.Security.Claims;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize] // Requires JWT authentication
public class SecureApiController : ControllerBase
{
    private readonly ILogger<SecureApiController> _logger;

    public SecureApiController(ILogger<SecureApiController> logger)
    {
        _logger = logger;
    }

    [HttpGet("profile")]
    public IActionResult GetProfile()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var email = User.FindFirst(ClaimTypes.Email)?.Value;
            var username = User.FindFirst(ClaimTypes.Name)?.Value;
            var roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value);

            var profile = new
            {
                userId,
                email,
                username,
                roles,
                message = "This is a secure endpoint that requires JWT authentication"
            };

            _logger.LogInformation("Profile accessed by user: {UserId}", userId);
            return Ok(profile);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving profile");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("data")]
    [CanViewReports]
    public IActionResult GetSecureData()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            
            var data = new
            {
                timestamp = DateTime.UtcNow,
                userId,
                data = new[]
                {
                    new { id = 1, name = "Secure Item 1", value = "Secret Value 1" },
                    new { id = 2, name = "Secure Item 2", value = "Secret Value 2" },
                    new { id = 3, name = "Secure Item 3", value = "Secret Value 3" }
                },
                message = "This sensitive data is only accessible with valid JWT token"
            };

            _logger.LogInformation("Secure data accessed by user: {UserId}", userId);
            return Ok(data);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving secure data");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("action")]
    [UserOrAdmin]
    [RecentlyAuthenticated]
    public IActionResult PerformSecureAction([FromBody] object data)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            
            _logger.LogInformation("Secure action performed by user: {UserId} with data: {Data}", 
                userId, System.Text.Json.JsonSerializer.Serialize(data));

            return Ok(new
            {
                success = true,
                message = "Secure action completed successfully",
                userId,
                timestamp = DateTime.UtcNow
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error performing secure action");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("admin-only")]
    [AdminOnly]
    public IActionResult AdminOnlyEndpoint()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            
            var adminData = new
            {
                message = "This endpoint is only accessible to users with Admin role",
                userId,
                timestamp = DateTime.UtcNow,
                adminFeatures = new[]
                {
                    "User Management",
                    "System Configuration",
                    "Audit Logs",
                    "Security Settings"
                }
            };

            _logger.LogInformation("Admin endpoint accessed by user: {UserId}", userId);
            return Ok(adminData);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in admin endpoint");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("user-data")]
    [UserOrAdmin]
    public IActionResult GetUserData()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value);

            var userData = new
            {
                message = "This endpoint is accessible to Admin and User roles only",
                userId,
                roles,
                timestamp = DateTime.UtcNow,
                userFeatures = new[]
                {
                    "Profile Management",
                    "Data Access",
                    "Basic Operations"
                }
            };

            _logger.LogInformation("User data endpoint accessed by user: {UserId}", userId);
            return Ok(userData);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in user data endpoint");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("guest-info")]
    [AuthenticatedUser]
    public IActionResult GetGuestInfo()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value);

            var guestInfo = new
            {
                message = "This endpoint is accessible to all authenticated users (Admin, User, Guest)",
                userId,
                roles,
                timestamp = DateTime.UtcNow,
                publicFeatures = new[]
                {
                    "Public Information",
                    "Basic Help",
                    "Contact Information"
                }
            };

            _logger.LogInformation("Guest info endpoint accessed by user: {UserId}", userId);
            return Ok(guestInfo);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in guest info endpoint");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }
}