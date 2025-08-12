using Microsoft.AspNetCore.Authorization;
using SafeVault.Models;

namespace SafeVault.Attributes;

/// <summary>
/// Custom authorization attribute for role-based access control
/// </summary>
public class AdminOnlyAttribute : AuthorizeAttribute
{
    public AdminOnlyAttribute()
    {
        Roles = RoleConstants.Admin;
    }
}

/// <summary>
/// Authorization attribute for Admin and User roles
/// </summary>
public class UserOrAdminAttribute : AuthorizeAttribute
{
    public UserOrAdminAttribute()
    {
        Roles = $"{RoleConstants.Admin},{RoleConstants.User}";
    }
}

/// <summary>
/// Authorization attribute for all authenticated users (Admin, User, Guest)
/// </summary>
public class AuthenticatedUserAttribute : AuthorizeAttribute
{
    public AuthenticatedUserAttribute()
    {
        Roles = $"{RoleConstants.Admin},{RoleConstants.User},{RoleConstants.Guest}";
    }
}

/// <summary>
/// Authorization attribute for Guest access only
/// </summary>
public class GuestOnlyAttribute : AuthorizeAttribute
{
    public GuestOnlyAttribute()
    {
        Roles = RoleConstants.Guest;
    }
}

/// <summary>
/// Custom authorization requirement for minimum role level
/// </summary>
public class MinimumRoleRequirement : IAuthorizationRequirement
{
    public string RequiredRole { get; }
    
    public MinimumRoleRequirement(string requiredRole)
    {
        RequiredRole = requiredRole;
    }
}

/// <summary>
/// Authorization handler for minimum role requirements
/// </summary>
public class MinimumRoleHandler : AuthorizationHandler<MinimumRoleRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        MinimumRoleRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
        {
            return Task.CompletedTask;
        }

        var userRoles = context.User.Claims
            .Where(c => c.Type == System.Security.Claims.ClaimTypes.Role)
            .Select(c => c.Value)
            .ToList();

        // Define role hierarchy (higher number = higher privilege)
        var roleHierarchy = new Dictionary<string, int>
        {
            { RoleConstants.Guest, 1 },
            { RoleConstants.User, 2 },
            { RoleConstants.Admin, 3 }
        };

        var requiredLevel = roleHierarchy.GetValueOrDefault(requirement.RequiredRole, 0);
        var userHighestLevel = userRoles
            .Where(role => roleHierarchy.ContainsKey(role))
            .Max(role => roleHierarchy[role]);

        if (userHighestLevel >= requiredLevel)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}