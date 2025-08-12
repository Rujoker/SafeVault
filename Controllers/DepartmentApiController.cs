using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Authorization;
using SafeVault.Authorization.BusinessRules;
using System.Security.Claims;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[UserOrAdmin]
public class DepartmentApiController : ControllerBase
{
    private readonly ILogger<DepartmentApiController> _logger;
    private readonly IRoleBasedBusinessRules _businessRules;

    public DepartmentApiController(ILogger<DepartmentApiController> logger, IRoleBasedBusinessRules businessRules)
    {
        _logger = logger;
        _businessRules = businessRules;
    }

    [HttpGet("hr/employees")]
    [RequireDepartment(AuthorizationDepartments.HR)]
    public async Task<IActionResult> GetHREmployees()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            
            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageHR"))
            {
                return Forbid("Access denied: HR department access required");
            }

            var employees = new[]
            {
                new { id = 1, name = "John Doe", department = "HR", position = "HR Manager", salary = 75000 },
                new { id = 2, name = "Jane Smith", department = "HR", position = "HR Specialist", salary = 55000 },
                new { id = 3, name = "Bob Johnson", department = "HR", position = "Recruiter", salary = 50000 }
            };

            _logger.LogInformation("HR employee data accessed by user: {UserId}", userId);
            return Ok(new { employees, department = "HR" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving HR employees");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("finance/reports")]
    [RequireDepartment(AuthorizationDepartments.Finance)]
    [WorkingHoursOnly]
    public async Task<IActionResult> GetFinanceReports()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageFinance"))
            {
                return Forbid("Access denied: Finance department access required");
            }

            if (!await _businessRules.IsWithinBusinessHoursAsync(User))
            {
                return Forbid("Access denied: Finance reports only available during business hours");
            }

            var reports = new
            {
                quarterlyRevenue = 2500000,
                monthlyExpenses = 180000,
                profitMargin = 0.28,
                budgetStatus = "On Track",
                lastUpdate = DateTime.UtcNow.AddDays(-1)
            };

            _logger.LogInformation("Finance reports accessed by user: {UserId}", userId);
            return Ok(reports);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving finance reports");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("it/systems")]
    [RequireDepartment(AuthorizationDepartments.IT)]
    public async Task<IActionResult> GetITSystems()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageIT"))
            {
                return Forbid("Access denied: IT department access required");
            }

            var systems = new[]
            {
                new { name = "SafeVault Application", status = "Online", uptime = "99.9%", lastMaintenance = DateTime.UtcNow.AddDays(-7) },
                new { name = "Database Server", status = "Online", uptime = "99.8%", lastMaintenance = DateTime.UtcNow.AddDays(-3) },
                new { name = "Authentication Service", status = "Online", uptime = "100%", lastMaintenance = DateTime.UtcNow.AddDays(-14) }
            };

            _logger.LogInformation("IT systems data accessed by user: {UserId}", userId);
            return Ok(new { systems, department = "IT" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving IT systems");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("it/maintenance")]
    [RequireDepartment(AuthorizationDepartments.IT)]
    [RecentlyAuthenticated]
    public async Task<IActionResult> ScheduleMaintenance([FromBody] MaintenanceRequest request)
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            if (!await _businessRules.CanUserPerformActionAsync(User, "ManageIT"))
            {
                return Forbid("Access denied: IT department access required");
            }

            var maintenance = new
            {
                id = Guid.NewGuid(),
                systemName = request.SystemName,
                scheduledTime = request.ScheduledTime,
                duration = request.Duration,
                description = request.Description,
                scheduledBy = userId,
                createdAt = DateTime.UtcNow
            };

            _logger.LogInformation("Maintenance scheduled for {SystemName} by user: {UserId}", request.SystemName, userId);
            return Ok(new { success = true, maintenance });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error scheduling maintenance");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("security/incidents")]
    [RequireDepartment(AuthorizationDepartments.Security)]
    [RequireStrongAuth]
    public async Task<IActionResult> GetSecurityIncidents()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var maxRecords = await _businessRules.GetMaxAllowedRecordsAsync(User, "SecurityIncidents");

            var incidents = new[]
            {
                new { 
                    id = 1, 
                    type = "Unauthorized Access Attempt", 
                    severity = "High", 
                    status = "Investigating",
                    timestamp = DateTime.UtcNow.AddHours(-2),
                    affectedSystem = "User Authentication"
                },
                new { 
                    id = 2, 
                    type = "Suspicious Login Pattern", 
                    severity = "Medium", 
                    status = "Resolved",
                    timestamp = DateTime.UtcNow.AddDays(-1),
                    affectedSystem = "Admin Portal"
                }
            };

            _logger.LogInformation("Security incidents accessed by user: {UserId}", userId);
            return Ok(new { incidents = incidents.Take(maxRecords), department = "Security" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving security incidents");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("operations/metrics")]
    [RequireDepartment(AuthorizationDepartments.Operations)]
    public async Task<IActionResult> GetOperationalMetrics()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;

            var metrics = new
            {
                dailyActiveUsers = 1250,
                averageResponseTime = "120ms",
                errorRate = "0.02%",
                systemLoad = "65%",
                dataProcessed = "2.3TB",
                lastUpdate = DateTime.UtcNow.AddMinutes(-15)
            };

            _logger.LogInformation("Operations metrics accessed by user: {UserId}", userId);
            return Ok(metrics);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving operational metrics");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("my-department")]
    [CanEditOwnData]
    public async Task<IActionResult> GetMyDepartmentInfo()
    {
        try
        {
            var userId = User.FindFirst("userId")?.Value;
            var userDepartment = User.FindFirst(AuthorizationClaimTypes.Department)?.Value ?? "Unknown";

            var departmentInfo = new
            {
                department = userDepartment,
                userId,
                accessLevel = "Standard",
                permissions = await _businessRules.GetUserPermissionsAsync(User),
                lastAccess = DateTime.UtcNow
            };

            _logger.LogInformation("Department info accessed by user: {UserId} from department: {Department}", userId, userDepartment);
            return Ok(departmentInfo);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving department information");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }
}

public class MaintenanceRequest
{
    public string SystemName { get; set; } = string.Empty;
    public DateTime ScheduledTime { get; set; }
    public int Duration { get; set; } // in minutes
    public string Description { get; set; } = string.Empty;
}