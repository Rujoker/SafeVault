using Microsoft.AspNetCore.Authorization;
using SafeVault.Authorization.Requirements;
using SafeVault.Authorization;
using System.Security.Claims;
using System.Net;
using Microsoft.Extensions.Logging;

namespace SafeVault.Authorization.Handlers;

public class SecureResourceOwnerHandler : AuthorizationHandler<ResourceOwnerRequirement>
{
    private readonly ILogger<SecureResourceOwnerHandler> _logger;

    public SecureResourceOwnerHandler(ILogger<SecureResourceOwnerHandler> logger)
    {
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ResourceOwnerRequirement requirement)
    {
        try
        {
            // Enhanced authentication check
            if (context.User?.Identity?.IsAuthenticated != true)
            {
                _logger.LogWarning("Unauthenticated user attempted resource access");
                return Task.CompletedTask;
            }

            var userId = context.User.FindFirst("userId")?.Value;
            if (string.IsNullOrEmpty(userId))
            {
                _logger.LogWarning("User token missing userId claim");
                return Task.CompletedTask;
            }

            var resourceUserId = ExtractResourceUserId(context.Resource, requirement.ResourceIdClaim);
            
            if (string.IsNullOrEmpty(resourceUserId))
            {
                _logger.LogWarning("Resource ownership check failed - no resource ID found");
                return Task.CompletedTask;
            }

            // Case-insensitive comparison for GUIDs and secure string comparison
            if (string.Equals(userId, resourceUserId, StringComparison.OrdinalIgnoreCase))
            {
                context.Succeed(requirement);
                _logger.LogDebug("Resource ownership verified for user: {UserId}", userId.Substring(0, 8) + "...");
            }
            else
            {
                _logger.LogWarning("Resource ownership denied - user {UserId} attempted access to resource {ResourceId}", 
                    userId.Substring(0, 8) + "...", resourceUserId.Substring(0, 8) + "...");
            }

            return Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in resource ownership authorization");
            return Task.CompletedTask;
        }
    }

    private static string? ExtractResourceUserId(object? resource, string claimName)
    {
        return resource switch
        {
            string resourceId when !string.IsNullOrEmpty(resourceId) => resourceId,
            Dictionary<string, object> resourceDict => resourceDict.GetValueOrDefault(claimName)?.ToString(),
            _ => null
        };
    }
}

public class SecurePermissionHandler : AuthorizationHandler<PermissionRequirement>
{
    private readonly ILogger<SecurePermissionHandler> _logger;

    public SecurePermissionHandler(ILogger<SecurePermissionHandler> logger)
    {
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        PermissionRequirement requirement)
    {
        try
        {
            if (context.User?.Identity?.IsAuthenticated != true)
                return Task.CompletedTask;

            if (string.IsNullOrEmpty(requirement.Permission))
            {
                _logger.LogWarning("Permission requirement with empty permission value");
                return Task.CompletedTask;
            }

            var userPermissions = context.User.FindAll(AuthorizationClaimTypes.Permission)
                .Select(c => c.Value)
                .Where(p => !string.IsNullOrEmpty(p))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (userPermissions.Contains(requirement.Permission))
            {
                context.Succeed(requirement);
                _logger.LogDebug("Permission granted: {Permission}", requirement.Permission);
            }
            else
            {
                var userId = context.User.FindFirst("userId")?.Value ?? "unknown";
                _logger.LogWarning("Permission denied for user {UserId}: {Permission}", 
                    userId.Length > 8 ? userId.Substring(0, 8) + "..." : userId, requirement.Permission);
            }

            return Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in permission authorization for: {Permission}", requirement.Permission);
            return Task.CompletedTask;
        }
    }
}

public class SecureDepartmentHandler : AuthorizationHandler<DepartmentRequirement>
{
    private readonly ILogger<SecureDepartmentHandler> _logger;

    public SecureDepartmentHandler(ILogger<SecureDepartmentHandler> logger)
    {
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        DepartmentRequirement requirement)
    {
        try
        {
            if (context.User?.Identity?.IsAuthenticated != true)
                return Task.CompletedTask;

            var userDepartment = context.User.FindFirst(AuthorizationClaimTypes.Department)?.Value;
            
            if (string.IsNullOrEmpty(userDepartment))
            {
                _logger.LogWarning("User missing department claim");
                return Task.CompletedTask;
            }

            if (requirement.AllowedDepartments?.Length == 0)
            {
                _logger.LogWarning("Department requirement with no allowed departments");
                return Task.CompletedTask;
            }

            var allowedDepartments = requirement.AllowedDepartments
                .Where(d => !string.IsNullOrEmpty(d))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (allowedDepartments.Contains(userDepartment))
            {
                context.Succeed(requirement);
                _logger.LogDebug("Department access granted: {Department}", userDepartment);
            }
            else
            {
                var userId = context.User.FindFirst("userId")?.Value ?? "unknown";
                _logger.LogWarning("Department access denied for user {UserId} from {Department}. Required: [{Departments}]", 
                    userId.Length > 8 ? userId.Substring(0, 8) + "..." : userId, 
                    userDepartment, 
                    string.Join(", ", allowedDepartments));
            }

            return Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in department authorization");
            return Task.CompletedTask;
        }
    }
}

public class SecureWorkingHoursHandler : AuthorizationHandler<WorkingHoursRequirement>
{
    private readonly ILogger<SecureWorkingHoursHandler> _logger;

    public SecureWorkingHoursHandler(ILogger<SecureWorkingHoursHandler> logger)
    {
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        WorkingHoursRequirement requirement)
    {
        try
        {
            // Use UTC to prevent timezone manipulation attacks
            var currentTime = DateTime.UtcNow;
            var currentDay = currentTime.DayOfWeek;
            var currentTimeSpan = currentTime.TimeOfDay;

            // Validate requirement parameters
            if (requirement.WorkingDays?.Length == 0)
            {
                _logger.LogWarning("Working hours requirement with no working days specified");
                return Task.CompletedTask;
            }

            if (requirement.StartTime >= requirement.EndTime)
            {
                _logger.LogWarning("Invalid working hours range: {StartTime} - {EndTime}", 
                    requirement.StartTime, requirement.EndTime);
                return Task.CompletedTask;
            }

            var isWorkingDay = requirement.WorkingDays.Contains(currentDay);
            var isWorkingHours = currentTimeSpan >= requirement.StartTime && currentTimeSpan <= requirement.EndTime;

            if (isWorkingDay && isWorkingHours)
            {
                context.Succeed(requirement);
                _logger.LogDebug("Working hours access granted at {CurrentTime}", currentTime);
            }
            else
            {
                var userId = context.User?.FindFirst("userId")?.Value ?? "unknown";
                _logger.LogInformation("Working hours access denied for user {UserId}. Current time: {CurrentTime}, Day: {Day}", 
                    userId.Length > 8 ? userId.Substring(0, 8) + "..." : userId, currentTime, currentDay);
            }

            return Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in working hours authorization");
            return Task.CompletedTask;
        }
    }
}

public class SecureIpAddressHandler : AuthorizationHandler<IpAddressRequirement>
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ILogger<SecureIpAddressHandler> _logger;

    public SecureIpAddressHandler(IHttpContextAccessor httpContextAccessor, ILogger<SecureIpAddressHandler> logger)
    {
        _httpContextAccessor = httpContextAccessor;
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        IpAddressRequirement requirement)
    {
        try
        {
            var httpContext = _httpContextAccessor.HttpContext;
            if (httpContext == null)
            {
                _logger.LogWarning("HTTP context not available for IP address validation");
                return Task.CompletedTask;
            }

            var clientIp = GetClientIpAddress(httpContext);
            if (string.IsNullOrEmpty(clientIp))
            {
                _logger.LogWarning("Client IP address not available");
                return Task.CompletedTask;
            }

            if (requirement.AllowedIpRanges?.Length == 0)
            {
                _logger.LogWarning("IP address requirement with no allowed ranges");
                return Task.CompletedTask;
            }

            var isAllowed = false;
            foreach (var allowedRange in requirement.AllowedIpRanges.Where(r => !string.IsNullOrEmpty(r)))
            {
                if (IsIpInRange(clientIp, allowedRange))
                {
                    isAllowed = true;
                    break;
                }
            }

            if (isAllowed)
            {
                context.Succeed(requirement);
                _logger.LogDebug("IP address access granted for: {ClientIp}", MaskIpAddress(clientIp));
            }
            else
            {
                var userId = context.User?.FindFirst("userId")?.Value ?? "unknown";
                _logger.LogWarning("IP address access denied for user {UserId} from IP: {ClientIp}", 
                    userId.Length > 8 ? userId.Substring(0, 8) + "..." : userId, MaskIpAddress(clientIp));
            }

            return Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in IP address authorization");
            return Task.CompletedTask;
        }
    }

    private string? GetClientIpAddress(HttpContext httpContext)
    {
        // Check for X-Forwarded-For header (from load balancers/proxies)
        var xForwardedFor = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
        {
            // Take the first IP address from the chain
            var firstIp = xForwardedFor.Split(',').FirstOrDefault()?.Trim();
            if (IPAddress.TryParse(firstIp, out _))
                return firstIp;
        }

        // Check for X-Real-IP header
        var xRealIp = httpContext.Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xRealIp) && IPAddress.TryParse(xRealIp, out _))
            return xRealIp;

        // Fall back to direct connection IP
        return httpContext.Connection.RemoteIpAddress?.ToString();
    }

    private static bool IsIpInRange(string ipAddress, string cidrRange)
    {
        try
        {
            if (!IPAddress.TryParse(ipAddress, out var ip))
                return false;

            // Handle single IP address
            if (!cidrRange.Contains('/'))
            {
                return IPAddress.TryParse(cidrRange, out var singleIp) && ip.Equals(singleIp);
            }

            // Handle CIDR range
            var parts = cidrRange.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 || 
                !IPAddress.TryParse(parts[0], out var networkIp) || 
                !int.TryParse(parts[1], out var prefixLength))
                return false;

            // Validate prefix length
            var maxPrefixLength = networkIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (prefixLength < 0 || prefixLength > maxPrefixLength)
                return false;

            var networkBytes = networkIp.GetAddressBytes();
            var ipBytes = ip.GetAddressBytes();

            if (networkBytes.Length != ipBytes.Length)
                return false;

            var bytesToCheck = prefixLength / 8;
            var bitsToCheck = prefixLength % 8;

            // Check full bytes
            for (int i = 0; i < bytesToCheck; i++)
            {
                if (networkBytes[i] != ipBytes[i])
                    return false;
            }

            // Check remaining bits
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

    private static string MaskIpAddress(string ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress))
            return "unknown";

        try
        {
            if (IPAddress.TryParse(ipAddress, out var ip))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    // IPv4: mask last octet
                    var parts = ipAddress.Split('.');
                    if (parts.Length == 4)
                        return $"{parts[0]}.{parts[1]}.{parts[2]}.xxx";
                }
                else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                {
                    // IPv6: show first 4 segments
                    var parts = ipAddress.Split(':');
                    if (parts.Length >= 4)
                        return $"{parts[0]}:{parts[1]}:{parts[2]}:{parts[3]}::xxxx";
                }
            }
        }
        catch
        {
            // Fall through to default masking
        }

        return ipAddress.Length > 8 ? ipAddress.Substring(0, 8) + "..." : ipAddress;
    }
}