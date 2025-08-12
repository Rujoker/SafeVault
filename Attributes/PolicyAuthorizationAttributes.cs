using Microsoft.AspNetCore.Authorization;
using SafeVault.Authorization;

namespace SafeVault.Attributes;

/// <summary>
/// Authorization attribute for users who can manage other users
/// </summary>
public class CanManageUsersAttribute : AuthorizeAttribute
{
    public CanManageUsersAttribute()
    {
        Policy = AuthorizationPolicies.CanManageUsers;
    }
}

/// <summary>
/// Authorization attribute for users who can view reports
/// </summary>
public class CanViewReportsAttribute : AuthorizeAttribute
{
    public CanViewReportsAttribute()
    {
        Policy = AuthorizationPolicies.CanViewReports;
    }
}

/// <summary>
/// Authorization attribute for users who can edit their own data
/// </summary>
public class CanEditOwnDataAttribute : AuthorizeAttribute
{
    public CanEditOwnDataAttribute()
    {
        Policy = AuthorizationPolicies.CanEditOwnData;
    }
}

/// <summary>
/// Authorization attribute for working hours access
/// </summary>
public class WorkingHoursOnlyAttribute : AuthorizeAttribute
{
    public WorkingHoursOnlyAttribute()
    {
        Policy = AuthorizationPolicies.WorkingHours;
    }
}

/// <summary>
/// Authorization attribute requiring recent authentication
/// </summary>
public class RecentlyAuthenticatedAttribute : AuthorizeAttribute
{
    public RecentlyAuthenticatedAttribute()
    {
        Policy = AuthorizationPolicies.RecentlyAuthenticated;
    }
}

/// <summary>
/// Authorization attribute requiring strong authentication
/// </summary>
public class RequireStrongAuthAttribute : AuthorizeAttribute
{
    public RequireStrongAuthAttribute()
    {
        Policy = AuthorizationPolicies.RequireStrongAuth;
    }
}

/// <summary>
/// Authorization attribute for admin access from secure locations only
/// </summary>
public class SecureAdminOnlyAttribute : AuthorizeAttribute
{
    public SecureAdminOnlyAttribute()
    {
        Policy = AuthorizationPolicies.RequireAdminFromSecureLocation;
    }
}

/// <summary>
/// Custom policy authorization attribute
/// </summary>
public class RequirePolicyAttribute : AuthorizeAttribute
{
    public RequirePolicyAttribute(string policyName)
    {
        Policy = policyName;
    }
}

/// <summary>
/// Department-specific authorization attribute
/// </summary>
public class RequireDepartmentAttribute : AuthorizeAttribute
{
    public RequireDepartmentAttribute(string department)
    {
        Policy = $"Department_{department}";
    }
}

/// <summary>
/// Permission-specific authorization attribute
/// </summary>
public class RequirePermissionAttribute : AuthorizeAttribute
{
    public RequirePermissionAttribute(string permission)
    {
        Policy = $"Permission_{permission}";
    }
}

/// <summary>
/// Security level authorization attribute
/// </summary>
public class RequireSecurityLevelAttribute : AuthorizeAttribute
{
    public RequireSecurityLevelAttribute(string securityLevel)
    {
        Policy = $"SecurityLevel_{securityLevel}";
    }
}