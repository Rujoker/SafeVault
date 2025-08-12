using SafeVault.Models;
using SafeVault.Authorization;
using System.Security.Claims;

namespace SafeVault.Authorization.BusinessRules;

public interface IRoleBasedBusinessRules
{
    Task<bool> CanUserPerformActionAsync(ClaimsPrincipal user, string action, object? resource = null);
    Task<IEnumerable<string>> GetUserPermissionsAsync(ClaimsPrincipal user);
    Task<bool> CanAccessResourceAsync(ClaimsPrincipal user, string resourceType, string resourceId);
    Task<bool> IsWithinBusinessHoursAsync(ClaimsPrincipal user);
    Task<int> GetMaxAllowedRecordsAsync(ClaimsPrincipal user, string dataType);
}

public class RoleBasedBusinessRules : IRoleBasedBusinessRules
{
    private readonly ILogger<RoleBasedBusinessRules> _logger;

    public RoleBasedBusinessRules(ILogger<RoleBasedBusinessRules> logger)
    {
        _logger = logger;
    }

    public async Task<bool> CanUserPerformActionAsync(ClaimsPrincipal user, string action, object? resource = null)
    {
        if (!user.Identity?.IsAuthenticated ?? true)
            return false;

        var userId = user.FindFirst("userId")?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();
        var permissions = user.FindAll(AuthorizationClaimTypes.Permission).Select(c => c.Value).ToList();

        _logger.LogInformation("Checking action {Action} for user {UserId} with roles [{Roles}]", 
            action, userId, string.Join(", ", roles));

        return action switch
        {
            // Admin-only actions
            "DeleteUser" => roles.Contains(RoleConstants.Admin),
            "ManageSystem" => roles.Contains(RoleConstants.Admin),
            "ViewAuditLogs" => roles.Contains(RoleConstants.Admin),
            "AssignRoles" => roles.Contains(RoleConstants.Admin),
            "ConfigureAuth" => roles.Contains(RoleConstants.Admin),

            // Admin and User actions
            "CreateUser" => roles.Contains(RoleConstants.Admin) || roles.Contains(RoleConstants.User),
            "UpdateUser" => await CanUpdateUserAsync(user, resource),
            "ReadUser" => await CanReadUserAsync(user, resource),
            "ExportData" => roles.Contains(RoleConstants.Admin) || roles.Contains(RoleConstants.User),
            "GenerateReports" => roles.Contains(RoleConstants.Admin) || roles.Contains(RoleConstants.User),

            // All authenticated user actions
            "ReadData" => user.Identity.IsAuthenticated,
            "UpdateProfile" => await CanUpdateProfileAsync(user, resource),
            "ViewReports" => user.Identity.IsAuthenticated,

            // Permission-based actions
            _ when permissions.Contains(action) => true,

            // Department-specific actions
            "ManageHR" => await HasDepartmentAccessAsync(user, AuthorizationDepartments.HR),
            "ManageFinance" => await HasDepartmentAccessAsync(user, AuthorizationDepartments.Finance),
            "ManageIT" => await HasDepartmentAccessAsync(user, AuthorizationDepartments.IT),

            _ => false
        };
    }

    public async Task<IEnumerable<string>> GetUserPermissionsAsync(ClaimsPrincipal user)
    {
        if (!user.Identity?.IsAuthenticated ?? true)
            return Enumerable.Empty<string>();

        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();
        var explicitPermissions = user.FindAll(AuthorizationClaimTypes.Permission).Select(c => c.Value).ToList();

        var roleBasedPermissions = new List<string>();

        if (roles.Contains(RoleConstants.Admin))
        {
            roleBasedPermissions.AddRange(new[]
            {
                AuthorizationPermissions.CreateUser,
                AuthorizationPermissions.ReadUser,
                AuthorizationPermissions.UpdateUser,
                AuthorizationPermissions.DeleteUser,
                AuthorizationPermissions.AssignRoles,
                AuthorizationPermissions.ReadData,
                AuthorizationPermissions.WriteData,
                AuthorizationPermissions.DeleteData,
                AuthorizationPermissions.ExportData,
                AuthorizationPermissions.ViewLogs,
                AuthorizationPermissions.ManageSystem,
                AuthorizationPermissions.ViewReports,
                AuthorizationPermissions.GenerateReports,
                AuthorizationPermissions.ManageSecurity,
                AuthorizationPermissions.ViewAuditLogs,
                AuthorizationPermissions.ConfigureAuth
            });
        }

        if (roles.Contains(RoleConstants.User))
        {
            roleBasedPermissions.AddRange(new[]
            {
                AuthorizationPermissions.ReadUser,
                AuthorizationPermissions.UpdateUser,
                AuthorizationPermissions.ReadData,
                AuthorizationPermissions.WriteData,
                AuthorizationPermissions.ExportData,
                AuthorizationPermissions.ViewReports,
                AuthorizationPermissions.GenerateReports
            });
        }

        if (roles.Contains(RoleConstants.Guest))
        {
            roleBasedPermissions.AddRange(new[]
            {
                AuthorizationPermissions.ReadData,
                AuthorizationPermissions.ViewReports
            });
        }

        return roleBasedPermissions.Concat(explicitPermissions).Distinct();
    }

    public async Task<bool> CanAccessResourceAsync(ClaimsPrincipal user, string resourceType, string resourceId)
    {
        if (!user.Identity?.IsAuthenticated ?? true)
            return false;

        var userId = user.FindFirst("userId")?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        return resourceType switch
        {
            "User" => roles.Contains(RoleConstants.Admin) || userId == resourceId,
            "UserProfile" => userId == resourceId,
            "AdminData" => roles.Contains(RoleConstants.Admin),
            "DepartmentData" => await HasDepartmentDataAccessAsync(user, resourceId),
            "PublicData" => true,
            _ => roles.Contains(RoleConstants.Admin)
        };
    }

    public async Task<bool> IsWithinBusinessHoursAsync(ClaimsPrincipal user)
    {
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        if (roles.Contains(RoleConstants.Admin))
            return true;

        var currentTime = DateTime.Now;
        var currentDay = currentTime.DayOfWeek;
        var currentHour = currentTime.Hour;

        var isWeekday = currentDay != DayOfWeek.Saturday && currentDay != DayOfWeek.Sunday;
        var isBusinessHours = currentHour >= 8 && currentHour < 18;

        return isWeekday && isBusinessHours;
    }

    public async Task<int> GetMaxAllowedRecordsAsync(ClaimsPrincipal user, string dataType)
    {
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        if (roles.Contains(RoleConstants.Admin))
            return int.MaxValue;

        if (roles.Contains(RoleConstants.User))
        {
            return dataType switch
            {
                "ExportData" => 10000,
                "ViewReports" => 5000,
                "UserData" => 1000,
                _ => 100
            };
        }

        if (roles.Contains(RoleConstants.Guest))
        {
            return dataType switch
            {
                "ViewReports" => 100,
                "PublicData" => 50,
                _ => 10
            };
        }

        return 0;
    }

    private async Task<bool> CanUpdateUserAsync(ClaimsPrincipal user, object? resource)
    {
        var userId = user.FindFirst("userId")?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        if (roles.Contains(RoleConstants.Admin))
            return true;

        if (resource is string targetUserId)
            return userId == targetUserId;

        if (resource is Dictionary<string, object> resourceDict)
        {
            var targetId = resourceDict.GetValueOrDefault("userId")?.ToString();
            return userId == targetId;
        }

        return false;
    }

    private async Task<bool> CanReadUserAsync(ClaimsPrincipal user, object? resource)
    {
        var userId = user.FindFirst("userId")?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        if (roles.Contains(RoleConstants.Admin))
            return true;

        if (roles.Contains(RoleConstants.User))
        {
            if (resource is string targetUserId)
                return userId == targetUserId;

            if (resource is Dictionary<string, object> resourceDict)
            {
                var targetId = resourceDict.GetValueOrDefault("userId")?.ToString();
                return userId == targetId;
            }

            return true;
        }

        return false;
    }

    private async Task<bool> CanUpdateProfileAsync(ClaimsPrincipal user, object? resource)
    {
        var userId = user.FindFirst("userId")?.Value;

        if (resource is string profileUserId)
            return userId == profileUserId;

        if (resource is Dictionary<string, object> resourceDict)
        {
            var profileId = resourceDict.GetValueOrDefault("userId")?.ToString();
            return userId == profileId;
        }

        return true;
    }

    private async Task<bool> HasDepartmentAccessAsync(ClaimsPrincipal user, string requiredDepartment)
    {
        var userDepartment = user.FindFirst(AuthorizationClaimTypes.Department)?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        return roles.Contains(RoleConstants.Admin) || userDepartment == requiredDepartment;
    }

    private async Task<bool> HasDepartmentDataAccessAsync(ClaimsPrincipal user, string resourceId)
    {
        var userDepartment = user.FindFirst(AuthorizationClaimTypes.Department)?.Value;
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        if (roles.Contains(RoleConstants.Admin))
            return true;

        return userDepartment == resourceId;
    }
}