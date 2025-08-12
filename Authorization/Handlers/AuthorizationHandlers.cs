using Microsoft.AspNetCore.Authorization;
using SafeVault.Authorization.Requirements;
using SafeVault.Authorization;
using System.Security.Claims;
using System.Net;

namespace SafeVault.Authorization.Handlers;

public class ResourceOwnerHandler : AuthorizationHandler<ResourceOwnerRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ResourceOwnerRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var userId = context.User.FindFirst("userId")?.Value;
        var resourceUserId = context.Resource switch
        {
            string resourceId => resourceId,
            IDictionary<string, object> resource => resource.TryGetValue(requirement.ResourceIdClaim, out var value) ? value?.ToString() : null,
            _ => context.User.FindFirst(requirement.ResourceIdClaim)?.Value
        };

        if (!string.IsNullOrEmpty(userId) && userId == resourceUserId)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class PermissionHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        PermissionRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var permissions = context.User.FindAll(AuthorizationClaimTypes.Permission)
            .Select(c => c.Value)
            .ToList();

        if (permissions.Contains(requirement.Permission))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class DepartmentHandler : AuthorizationHandler<DepartmentRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        DepartmentRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var userDepartment = context.User.FindFirst(AuthorizationClaimTypes.Department)?.Value;

        if (!string.IsNullOrEmpty(userDepartment) && 
            requirement.AllowedDepartments.Contains(userDepartment))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class WorkingHoursHandler : AuthorizationHandler<WorkingHoursRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        WorkingHoursRequirement requirement)
    {
        var currentTime = DateTime.Now;
        var currentDay = currentTime.DayOfWeek;
        var currentTimeSpan = currentTime.TimeOfDay;

        var isWorkingDay = requirement.WorkingDays.Contains(currentDay);
        var isWorkingHours = currentTimeSpan >= requirement.StartTime && 
                           currentTimeSpan <= requirement.EndTime;

        if (isWorkingDay && isWorkingHours)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class SecurityLevelHandler : AuthorizationHandler<SecurityLevelRequirement>
{
    private readonly Dictionary<string, int> _securityLevels = new()
    {
        { SecurityLevels.Low, 1 },
        { SecurityLevels.Medium, 2 },
        { SecurityLevels.High, 3 },
        { SecurityLevels.Critical, 4 }
    };

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        SecurityLevelRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var userSecurityLevel = context.User.FindFirst(AuthorizationClaimTypes.SecurityLevel)?.Value;
        
        if (string.IsNullOrEmpty(userSecurityLevel))
            return Task.CompletedTask;

        var requiredLevel = _securityLevels.GetValueOrDefault(requirement.MinimumSecurityLevel, 0);
        var userLevel = _securityLevels.GetValueOrDefault(userSecurityLevel, 0);

        if (userLevel >= requiredLevel)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class RecentAuthenticationHandler : AuthorizationHandler<RecentAuthenticationRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        RecentAuthenticationRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var authTimeClaim = context.User.FindFirst("auth_time");
        if (authTimeClaim == null || !long.TryParse(authTimeClaim.Value, out var authTimeUnix))
            return Task.CompletedTask;

        var authTime = DateTimeOffset.FromUnixTimeSeconds(authTimeUnix);
        var timeSinceAuth = DateTimeOffset.UtcNow - authTime;

        if (timeSinceAuth <= requirement.MaxAge)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class MfaHandler : AuthorizationHandler<MfaRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        MfaRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        if (!requirement.RequireMfa)
        {
            context.Succeed(requirement);
            return Task.CompletedTask;
        }

        var mfaClaim = context.User.FindFirst("mfa_verified");
        var hasMfa = mfaClaim?.Value?.ToLowerInvariant() == "true";

        if (hasMfa)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class IpAddressHandler : AuthorizationHandler<IpAddressRequirement>
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public IpAddressHandler(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        IpAddressRequirement requirement)
    {
        var httpContext = _httpContextAccessor.HttpContext;
        if (httpContext == null)
            return Task.CompletedTask;

        var remoteIp = httpContext.Connection.RemoteIpAddress?.ToString();
        if (string.IsNullOrEmpty(remoteIp))
            return Task.CompletedTask;

        foreach (var allowedRange in requirement.AllowedIpRanges)
        {
            if (IsIpInRange(remoteIp, allowedRange))
            {
                context.Succeed(requirement);
                break;
            }
        }

        return Task.CompletedTask;
    }

    private static bool IsIpInRange(string ipAddress, string cidrRange)
    {
        try
        {
            if (!IPAddress.TryParse(ipAddress, out var ip))
                return false;

            if (!cidrRange.Contains('/'))
            {
                return IPAddress.TryParse(cidrRange, out var singleIp) && ip.Equals(singleIp);
            }

            var parts = cidrRange.Split('/');
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var networkIp) || !int.TryParse(parts[1], out var prefixLength))
                return false;

            var networkBytes = networkIp.GetAddressBytes();
            var ipBytes = ip.GetAddressBytes();

            if (networkBytes.Length != ipBytes.Length)
                return false;

            var bytesToCheck = prefixLength / 8;
            var bitsToCheck = prefixLength % 8;

            for (int i = 0; i < bytesToCheck; i++)
            {
                if (networkBytes[i] != ipBytes[i])
                    return false;
            }

            if (bitsToCheck > 0 && bytesToCheck < networkBytes.Length)
            {
                var mask = (byte)(0xFF << (8 - bitsToCheck));
                return (networkBytes[bytesToCheck] & mask) == (ipBytes[bytesToCheck] & mask);
            }

            return true;
        }
        catch
        {
            return false;
        }
    }
}

public class AgeHandler : AuthorizationHandler<AgeRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        AgeRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var birthDateClaim = context.User.FindFirst(ClaimTypes.DateOfBirth);
        if (birthDateClaim == null || !DateTime.TryParse(birthDateClaim.Value, out var birthDate))
            return Task.CompletedTask;

        var age = DateTime.Today.Year - birthDate.Year;
        if (birthDate.Date > DateTime.Today.AddYears(-age))
            age--;

        if (age >= requirement.MinimumAge)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class RoleHierarchyHandler : AuthorizationHandler<RoleHierarchyRequirement>
{
    private readonly Dictionary<string, int> _roleHierarchy = new()
    {
        { "Guest", 1 },
        { "User", 2 },
        { "Admin", 3 }
    };

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        RoleHierarchyRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var userRoles = context.User.FindAll(ClaimTypes.Role).Select(c => c.Value);
        var requiredLevel = _roleHierarchy.GetValueOrDefault(requirement.MinimumRole, 0);
        
        var userHighestLevel = userRoles
            .Where(role => _roleHierarchy.ContainsKey(role))
            .DefaultIfEmpty()
            .Max(role => _roleHierarchy.GetValueOrDefault(role, 0));

        if (userHighestLevel >= requiredLevel)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class PasswordAgeHandler : AuthorizationHandler<PasswordAgeRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        PasswordAgeRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        var lastPasswordChangeClaim = context.User.FindFirst(AuthorizationClaimTypes.LastPasswordChange);
        if (lastPasswordChangeClaim == null || !DateTime.TryParse(lastPasswordChangeClaim.Value, out var lastPasswordChange))
            return Task.CompletedTask;

        var passwordAge = DateTime.UtcNow - lastPasswordChange;
        if (passwordAge <= requirement.MaxPasswordAge)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class TrustedDeviceHandler : AuthorizationHandler<TrustedDeviceRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        TrustedDeviceRequirement requirement)
    {
        if (!context.User.Identity?.IsAuthenticated ?? true)
            return Task.CompletedTask;

        if (!requirement.RequireTrustedDevice)
        {
            context.Succeed(requirement);
            return Task.CompletedTask;
        }

        var deviceIdClaim = context.User.FindFirst(AuthorizationClaimTypes.DeviceId);
        var trustedDeviceClaim = context.User.FindFirst("trusted_device");

        var isTrustedDevice = trustedDeviceClaim?.Value?.ToLowerInvariant() == "true";

        if (isTrustedDevice && !string.IsNullOrEmpty(deviceIdClaim?.Value))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public class CompositeHandler : AuthorizationHandler<CompositeRequirement>
{
    private readonly IServiceProvider _serviceProvider;

    public CompositeHandler(IServiceProvider serviceProvider)
    {
        _serviceProvider = serviceProvider;
    }

    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        CompositeRequirement requirement)
    {
        var results = new List<bool>();

        foreach (var req in requirement.Requirements)
        {
            var success = await EvaluateRequirementAsync(context, req);
            results.Add(success);
        }

        var overallSuccess = requirement.RequireAll 
            ? results.All(r => r) 
            : results.Any(r => r);

        if (overallSuccess)
        {
            context.Succeed(requirement);
        }
    }

    private async Task<bool> EvaluateRequirementAsync(AuthorizationHandlerContext context, IAuthorizationRequirement requirement)
    {
        var handlerType = GetHandlerTypeForRequirement(requirement);
        if (handlerType == null) return false;

        using var scope = _serviceProvider.CreateScope();
        var handler = ActivatorUtilities.CreateInstance(scope.ServiceProvider, handlerType);
        
        if (handler is IAuthorizationHandler authHandler)
        {
            var testContext = new AuthorizationHandlerContext(new[] { requirement }, context.User, context.Resource);
            await authHandler.HandleAsync(testContext);
            return testContext.HasSucceeded;
        }

        return false;
    }

    private static Type? GetHandlerTypeForRequirement(IAuthorizationRequirement requirement)
    {
        return requirement switch
        {
            ResourceOwnerRequirement => typeof(ResourceOwnerHandler),
            PermissionRequirement => typeof(PermissionHandler),
            DepartmentRequirement => typeof(DepartmentHandler),
            WorkingHoursRequirement => typeof(WorkingHoursHandler),
            SecurityLevelRequirement => typeof(SecurityLevelHandler),
            RecentAuthenticationRequirement => typeof(RecentAuthenticationHandler),
            MfaRequirement => typeof(MfaHandler),
            IpAddressRequirement => typeof(IpAddressHandler),
            AgeRequirement => typeof(AgeHandler),
            RoleHierarchyRequirement => typeof(RoleHierarchyHandler),
            PasswordAgeRequirement => typeof(PasswordAgeHandler),
            TrustedDeviceRequirement => typeof(TrustedDeviceHandler),
            _ => null
        };
    }
}