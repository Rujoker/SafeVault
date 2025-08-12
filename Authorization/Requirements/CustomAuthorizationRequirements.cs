using Microsoft.AspNetCore.Authorization;
using SafeVault.Models;
using System.Security.Claims;

namespace SafeVault.Authorization.Requirements;

// Resource ownership requirement
public class ResourceOwnerRequirement : IAuthorizationRequirement
{
    public string ResourceIdClaim { get; }
    
    public ResourceOwnerRequirement(string resourceIdClaim = "userId")
    {
        ResourceIdClaim = resourceIdClaim;
    }
}

// Permission-based requirement
public class PermissionRequirement : IAuthorizationRequirement
{
    public string Permission { get; }
    
    public PermissionRequirement(string permission)
    {
        Permission = permission;
    }
}

// Department access requirement
public class DepartmentRequirement : IAuthorizationRequirement
{
    public string[] AllowedDepartments { get; }
    
    public DepartmentRequirement(params string[] allowedDepartments)
    {
        AllowedDepartments = allowedDepartments;
    }
}

// Time-based access requirement
public class WorkingHoursRequirement : IAuthorizationRequirement
{
    public TimeSpan StartTime { get; }
    public TimeSpan EndTime { get; }
    public DayOfWeek[] WorkingDays { get; }
    
    public WorkingHoursRequirement(TimeSpan startTime, TimeSpan endTime, params DayOfWeek[] workingDays)
    {
        StartTime = startTime;
        EndTime = endTime;
        WorkingDays = workingDays;
    }
}

// Security level requirement
public class SecurityLevelRequirement : IAuthorizationRequirement
{
    public string MinimumSecurityLevel { get; }
    
    public SecurityLevelRequirement(string minimumSecurityLevel)
    {
        MinimumSecurityLevel = minimumSecurityLevel;
    }
}

// Recent authentication requirement
public class RecentAuthenticationRequirement : IAuthorizationRequirement
{
    public TimeSpan MaxAge { get; }
    
    public RecentAuthenticationRequirement(TimeSpan maxAge)
    {
        MaxAge = maxAge;
    }
}

// Multi-factor authentication requirement
public class MfaRequirement : IAuthorizationRequirement
{
    public bool RequireMfa { get; }
    
    public MfaRequirement(bool requireMfa = true)
    {
        RequireMfa = requireMfa;
    }
}

// IP address restriction requirement
public class IpAddressRequirement : IAuthorizationRequirement
{
    public string[] AllowedIpRanges { get; }
    
    public IpAddressRequirement(params string[] allowedIpRanges)
    {
        AllowedIpRanges = allowedIpRanges;
    }
}

// Age-based requirement
public class AgeRequirement : IAuthorizationRequirement
{
    public int MinimumAge { get; }
    
    public AgeRequirement(int minimumAge)
    {
        MinimumAge = minimumAge;
    }
}

// Role hierarchy requirement
public class RoleHierarchyRequirement : IAuthorizationRequirement
{
    public string MinimumRole { get; }
    
    public RoleHierarchyRequirement(string minimumRole)
    {
        MinimumRole = minimumRole;
    }
}

// Password age requirement
public class PasswordAgeRequirement : IAuthorizationRequirement
{
    public TimeSpan MaxPasswordAge { get; }
    
    public PasswordAgeRequirement(TimeSpan maxPasswordAge)
    {
        MaxPasswordAge = maxPasswordAge;
    }
}

// Device trust requirement
public class TrustedDeviceRequirement : IAuthorizationRequirement
{
    public bool RequireTrustedDevice { get; }
    
    public TrustedDeviceRequirement(bool requireTrustedDevice = true)
    {
        RequireTrustedDevice = requireTrustedDevice;
    }
}

// Composite requirement for complex scenarios
public class CompositeRequirement : IAuthorizationRequirement
{
    public IAuthorizationRequirement[] Requirements { get; }
    public bool RequireAll { get; }
    
    public CompositeRequirement(bool requireAll, params IAuthorizationRequirement[] requirements)
    {
        Requirements = requirements;
        RequireAll = requireAll;
    }
}