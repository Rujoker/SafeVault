using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Authorization.BusinessRules;
using SafeVault.Models;
using System.Security.Claims;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[AdminOnly]
public class AdminApiController : ControllerBase
{
    private readonly ILogger<AdminApiController> _logger;
    private readonly IRoleBasedBusinessRules _businessRules;

    public AdminApiController(ILogger<AdminApiController> logger, IRoleBasedBusinessRules businessRules)
    {
        _logger = logger;
        _businessRules = businessRules;
    }

    [HttpGet("users")]
    [CanManageUsers]
    public async Task<IActionResult> GetAllUsers()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            
            if (!await _businessRules.CanUserPerformActionAsync(User, "ReadUser"))
            {
                return Forbid("Insufficient permissions to read users");
            }

            var users = new[]
            {
                new { id = "1", username = "admin", email = "admin@safevault.com", role = "Admin" },
                new { id = "2", username = "user1", email = "user1@safevault.com", role = "User" },
                new { id = "3", username = "guest1", email = "guest1@safevault.com", role = "Guest" }
            };

            _logger.LogInformation("All users retrieved by admin: {UserId}", userId);
            return Ok(new { users, count = users.Length });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving users");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("users")]
    [CanManageUsers]
    [RecentlyAuthenticated]
    public async Task<IActionResult> CreateUser([FromBody] CreateUserRequest request)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "CreateUser"))
            {
                return Forbid("Insufficient permissions to create users");
            }

            var newUser = new
            {
                id = Guid.NewGuid().ToString(),
                username = request.Username,
                email = request.Email,
                role = request.Role,
                createdBy = userId,
                createdAt = DateTime.UtcNow
            };

            _logger.LogInformation("User created: {Username} by admin: {UserId}", request.Username, userId);
            return Ok(new { success = true, user = newUser });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating user");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpDelete("users/{targetUserId}")]
    [SecureAdminOnly]
    [RequireStrongAuth]
    public async Task<IActionResult> DeleteUser(string targetUserId)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "DeleteUser"))
            {
                return Forbid("Insufficient permissions to delete users");
            }

            _logger.LogWarning("User {TargetUserId} deleted by admin: {UserId}", targetUserId, userId);
            return Ok(new { success = true, message = $"User {targetUserId} has been deleted" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting user {TargetUserId}", targetUserId);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("audit-logs")]
    [SecureAdminOnly]
    [WorkingHoursOnly]
    public async Task<IActionResult> GetAuditLogs([FromQuery] int page = 1, [FromQuery] int limit = 50)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var maxRecords = await _businessRules.GetMaxAllowedRecordsAsync(User, "AuditLogs");
            
            if (limit > maxRecords)
            {
                limit = maxRecords;
            }

            var auditLogs = new[]
            {
                new { timestamp = DateTime.UtcNow.AddHours(-1), userId = "user1", action = "Login", result = "Success" },
                new { timestamp = DateTime.UtcNow.AddHours(-2), userId = "user2", action = "DataAccess", result = "Success" },
                new { timestamp = DateTime.UtcNow.AddHours(-3), userId = "user3", action = "LoginFailure", result = "Failed" }
            };

            _logger.LogInformation("Audit logs accessed by admin: {UserId}", userId);
            return Ok(new { logs = auditLogs.Take(limit), page, limit, total = auditLogs.Length });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving audit logs");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("system-config")]
    [SecureAdminOnly]
    [RequireStrongAuth]
    public async Task<IActionResult> GetSystemConfiguration()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageSystem"))
            {
                return Forbid("Insufficient permissions to access system configuration");
            }

            var config = new
            {
                applicationSettings = new
                {
                    maxLoginAttempts = 5,
                    sessionTimeout = 60,
                    passwordPolicy = "Strong",
                    mfaEnabled = true
                },
                securitySettings = new
                {
                    httpsOnly = true,
                    cookieSecure = true,
                    auditingEnabled = true
                },
                lastModified = DateTime.UtcNow.AddDays(-7),
                modifiedBy = "system"
            };

            _logger.LogInformation("System configuration accessed by admin: {UserId}", userId);
            return Ok(config);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving system configuration");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("system-config")]
    [SecureAdminOnly]
    [RequireStrongAuth]
    public async Task<IActionResult> UpdateSystemConfiguration([FromBody] SystemConfigRequest request)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageSystem"))
            {
                return Forbid("Insufficient permissions to modify system configuration");
            }

            _logger.LogWarning("System configuration updated by admin: {UserId}. Changes: {Changes}", 
                userId, System.Text.Json.JsonSerializer.Serialize(request));
            
            return Ok(new 
            { 
                success = true, 
                message = "System configuration updated successfully",
                updatedBy = userId,
                updatedAt = DateTime.UtcNow
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error updating system configuration");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("security-reports")]
    [SecureAdminOnly]
    [WorkingHoursOnly]
    public async Task<IActionResult> GetSecurityReports([FromQuery] string reportType = "summary")
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            object securityReport;
            switch (reportType.ToLower())
            {
                case "summary":
                    securityReport = new
                    {
                        totalUsers = 150,
                        activeUsers = 142,
                        failedLogins = 12,
                        suspiciousActivity = 3,
                        lastUpdate = DateTime.UtcNow
                    };
                    break;
                case "detailed":
                    securityReport = new
                    {
                        userActivity =
                            new[]
                            {
                                new {userId = "user1", logins = 25, lastLogin = DateTime.UtcNow.AddHours(-2)},
                                new {userId = "user2", logins = 18, lastLogin = DateTime.UtcNow.AddHours(-4)}
                            },
                        securityEvents = new[]
                        {
                            new
                            {
                                timestamp = DateTime.UtcNow.AddHours(-1),
                                eventName = "Failed login attempt",
                                userId = "user3"
                            },
                            new
                            {
                                timestamp = DateTime.UtcNow.AddHours(-3),
                                eventName = "Suspicious IP access",
                                userId = "user4"
                            }
                        }
                    };
                    break;
                default:
                    securityReport = new {error = "Invalid report type"};
                    break;
            }

            _logger.LogInformation("Security report ({ReportType}) accessed by admin: {UserId}", reportType, userId);
            return Ok(securityReport);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving security reports");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }
}

public class CreateUserRequest
{
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public class SystemConfigRequest
{
    public int MaxLoginAttempts { get; set; }
    public int SessionTimeout { get; set; }
    public bool MfaEnabled { get; set; }
    public bool AuditingEnabled { get; set; }
}