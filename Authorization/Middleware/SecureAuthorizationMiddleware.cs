using Microsoft.AspNetCore.Authorization;
using SafeVault.Authorization;
using SafeVault.Utils;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Collections.Concurrent;
using System.Net;
using System.Text.RegularExpressions;
using System.Security;

namespace SafeVault.Authorization.Middleware;

public class SecureAuthorizationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<SecureAuthorizationMiddleware> _logger;
    
    // Rate limiting
    private readonly ConcurrentDictionary<string, RateLimitInfo> _rateLimitStore;
    private readonly Timer _cleanupTimer;
    
    // Security constants
    private const int MaxRequestsPerMinute = 100;
    private const int MaxRequestsPerHour = 1000;
    private const int SuspiciousActivityThreshold = 5;
    private readonly TimeSpan _rateLimitWindowMinute = TimeSpan.FromMinutes(1);
    private readonly TimeSpan _rateLimitWindowHour = TimeSpan.FromHours(1);

    public SecureAuthorizationMiddleware(RequestDelegate next, ILogger<SecureAuthorizationMiddleware> logger)
    {
        _next = next;
        _logger = logger;
        _rateLimitStore = new ConcurrentDictionary<string, RateLimitInfo>();
        
        // Setup cleanup timer for rate limit store
        _cleanupTimer = new Timer(CleanupExpiredRateLimits, null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            // Apply rate limiting first
            if (!await CheckRateLimitAsync(context))
            {
                await HandleRateLimitExceededAsync(context);
                return;
            }

            if (context.User?.Identity?.IsAuthenticated == true)
            {
                await EnhanceUserClaimsAsync(context);
                await LogUserAccessAsync(context);
                
                // Validate security constraints before proceeding
                var validationResult = await ValidateSecurityConstraintsAsync(context);
                if (!validationResult.IsValid)
                {
                    await HandleSecurityViolationAsync(context, validationResult.Violations);
                    return;
                }
            }

            await _next(context);
        }
        catch (UnauthorizedAccessException ex)
        {
            await HandleUnauthorizedAccessAsync(context, ex);
        }
        catch (SecurityException ex)
        {
            await HandleSecurityExceptionAsync(context, ex);
        }
        catch (Exception ex)
        {
            var userId = context.User?.FindFirst("userId")?.Value;
            _logger.LogError(ex, "Authorization middleware error for user: {UserId}", 
                string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId));
            throw;
        }
    }

    private async Task EnhanceUserClaimsAsync(HttpContext context)
    {
        var user = context.User;
        var identity = user.Identity as ClaimsIdentity;

        if (identity == null) return;

        var userId = user.FindFirst("userId")?.Value;
        if (string.IsNullOrEmpty(userId)) return;

        var claims = new List<Claim>();

        // Add login location with IP masking
        if (!user.HasClaim(AuthorizationClaimTypes.LoginLocation, null))
        {
            var ipAddress = GetClientIpAddress(context);
            if (!string.IsNullOrEmpty(ipAddress))
            {
                claims.Add(new Claim(AuthorizationClaimTypes.LoginLocation, MaskIpAddress(ipAddress)));
            }
        }

        // Enhanced device fingerprinting
        var userAgent = GetUserAgent(context);
        if (!string.IsNullOrEmpty(userAgent) && !user.HasClaim(AuthorizationClaimTypes.DeviceId, null))
        {
            var deviceHash = ComputeSecureDeviceHash(userAgent, GetClientIpAddress(context));
            claims.Add(new Claim(AuthorizationClaimTypes.DeviceId, deviceHash));
        }

        // Secure authentication time handling
        if (!user.HasClaim("auth_time", null))
        {
            var authTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            claims.Add(new Claim("auth_time", authTime));
        }

        // Add security level based on roles
        if (!user.HasClaim(AuthorizationClaimTypes.SecurityLevel, null))
        {
            var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value);
            var securityLevel = DetermineSecurityLevel(roles);
            claims.Add(new Claim(AuthorizationClaimTypes.SecurityLevel, securityLevel));
        }

        if (claims.Any())
        {
            identity.AddClaims(claims);
        }
    }

    private async Task LogUserAccessAsync(HttpContext context)
    {
        var userId = context.User.FindFirst("userId")?.Value;
        var endpoint = $"{context.Request.Method} {context.Request.Path}";
        var ipAddress = GetClientIpAddress(context);
        var userAgent = GetUserAgent(context);

        // Sanitized logging with masked sensitive information
        _logger.LogInformation("User access: {UserId} accessing {Endpoint} from {IpAddress}",
            string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId),
            endpoint,
            MaskIpAddress(ipAddress ?? "unknown"));
    }

    private async Task<SecurityValidationResult> ValidateSecurityConstraintsAsync(HttpContext context)
    {
        var user = context.User;
        var violations = new List<string>();

        try
        {
            var ipAddress = GetClientIpAddress(context);
            if (!string.IsNullOrEmpty(ipAddress))
            {
                // Enhanced suspicious IP detection
                if (await IsIpAddressSuspiciousAsync(ipAddress))
                {
                    violations.Add($"Suspicious IP address detected");
                    await RecordSecurityEventAsync(context, "suspicious_ip", ipAddress);
                }

                // Check for IP address changes within session
                var loginIpClaim = user.FindFirst(AuthorizationClaimTypes.LoginLocation)?.Value;
                if (!string.IsNullOrEmpty(loginIpClaim))
                {
                    var loginIp = UnmaskIpAddressForComparison(loginIpClaim);
                    if (!string.IsNullOrEmpty(loginIp) && !IsSameIpNetwork(ipAddress, loginIp))
                    {
                        violations.Add("IP address change detected during session");
                        await RecordSecurityEventAsync(context, "ip_change", $"from:{loginIp},to:{ipAddress}");
                    }
                }
            }

            // Enhanced session validation
            var authTimeClaim = user.FindFirst("auth_time");
            if (authTimeClaim != null && long.TryParse(authTimeClaim.Value, out var authTimeUnix))
            {
                var authTime = DateTimeOffset.FromUnixTimeSeconds(authTimeUnix);
                var sessionAge = DateTimeOffset.UtcNow - authTime;
                
                // Dynamic session timeout based on security level
                var maxSessionAge = GetMaxSessionAgeForUser(user);
                if (sessionAge > maxSessionAge)
                {
                    violations.Add($"Session expired (age: {sessionAge.TotalMinutes:F1} minutes)");
                    await RecordSecurityEventAsync(context, "session_expired", sessionAge.TotalMinutes.ToString("F1"));
                }
            }

            // Enhanced user agent validation
            var userAgent = GetUserAgent(context);
            if (await IsUserAgentSuspiciousAsync(userAgent))
            {
                violations.Add("Suspicious user agent detected");
                await RecordSecurityEventAsync(context, "suspicious_user_agent", userAgent?.Length > 50 ? userAgent.Substring(0, 50) + "..." : userAgent ?? "empty");
            }

            // Device fingerprint validation
            var currentDeviceHash = ComputeSecureDeviceHash(userAgent, ipAddress);
            var storedDeviceHash = user.FindFirst(AuthorizationClaimTypes.DeviceId)?.Value;
            
            if (!string.IsNullOrEmpty(storedDeviceHash) && !string.Equals(currentDeviceHash, storedDeviceHash, StringComparison.Ordinal))
            {
                violations.Add("Device fingerprint mismatch detected");
                await RecordSecurityEventAsync(context, "device_mismatch", "fingerprint_changed");
            }

            // Working hours validation for high-privilege users
            if (IsHighPrivilegeUser(user) && !IsWithinWorkingHours())
            {
                violations.Add("Access attempted outside working hours for privileged account");
                await RecordSecurityEventAsync(context, "after_hours_access", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"));
            }

            return new SecurityValidationResult
            {
                IsValid = !violations.Any(),
                Violations = violations
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during security constraint validation");
            // Fail securely - deny access on validation error
            return new SecurityValidationResult
            {
                IsValid = false,
                Violations = new List<string> { "Security validation error" }
            };
        }
    }

    private async Task<bool> CheckRateLimitAsync(HttpContext context)
    {
        var clientId = GetClientIdentifier(context);
        var now = DateTime.UtcNow;

        var rateLimitInfo = _rateLimitStore.AddOrUpdate(clientId, 
            new RateLimitInfo { FirstRequest = now, RequestCount = 1, HourlyRequestCount = 1 },
            (key, existing) =>
            {
                // Reset counters if windows have expired
                if (now - existing.FirstRequest > _rateLimitWindowMinute)
                {
                    existing.FirstRequest = now;
                    existing.RequestCount = 1;
                }
                else
                {
                    existing.RequestCount++;
                }

                if (now - existing.FirstHourlyRequest > _rateLimitWindowHour)
                {
                    existing.FirstHourlyRequest = now;
                    existing.HourlyRequestCount = 1;
                }
                else
                {
                    existing.HourlyRequestCount++;
                }

                return existing;
            });

        return rateLimitInfo.RequestCount <= MaxRequestsPerMinute && 
               rateLimitInfo.HourlyRequestCount <= MaxRequestsPerHour;
    }

    private async Task HandleRateLimitExceededAsync(HttpContext context)
    {
        var clientId = GetClientIdentifier(context);
        _logger.LogWarning("Rate limit exceeded for client: {ClientId} from IP: {IpAddress}", 
            clientId, MaskIpAddress(GetClientIpAddress(context) ?? "unknown"));
        
        context.Response.StatusCode = 429; // Too Many Requests
        context.Response.Headers.Add("Retry-After", "60");
        await context.Response.WriteAsync("Rate limit exceeded. Please try again later.");
    }

    private async Task HandleSecurityViolationAsync(HttpContext context, List<string> violations)
    {
        var userId = context.User?.FindFirst("userId")?.Value;
        
        _logger.LogWarning("Security violations detected for user {UserId}: {ViolationCount} violations", 
            string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId), violations.Count);

        // Check if violations warrant immediate session termination
        var criticalViolations = violations.Where(v => 
            v.Contains("Suspicious IP") || 
            v.Contains("Session expired") || 
            v.Contains("Device fingerprint mismatch")).Any();

        if (criticalViolations)
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Authentication required. Please re-authenticate due to security concerns.");
        }
        else
        {
            context.Response.StatusCode = 403;
            await context.Response.WriteAsync("Access denied due to security policy violations.");
        }
    }

    private async Task HandleUnauthorizedAccessAsync(HttpContext context, UnauthorizedAccessException ex)
    {
        var userId = context.User?.FindFirst("userId")?.Value;
        var endpoint = $"{context.Request.Method} {context.Request.Path}";

        _logger.LogWarning("Unauthorized access attempt by user {UserId} to {Endpoint}: {Message}", 
            string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId), endpoint, ex.Message);

        context.Response.StatusCode = 403;
        await context.Response.WriteAsync("Access denied. Insufficient permissions.");
    }

    private async Task HandleSecurityExceptionAsync(HttpContext context, SecurityException ex)
    {
        var userId = context.User?.FindFirst("userId")?.Value;
        
        _logger.LogError(ex, "Security exception for user {UserId}: {Message}", 
            string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId), ex.Message);

        context.Response.StatusCode = 500;
        await context.Response.WriteAsync("A security error occurred. Please contact support.");
    }

    private string ComputeSecureDeviceHash(string? userAgent, string? ipAddress)
    {
        if (string.IsNullOrEmpty(userAgent) && string.IsNullOrEmpty(ipAddress))
            return "unknown";

        var deviceInfo = $"{userAgent ?? ""}|{GetIpNetwork(ipAddress)}";
        
        using var sha512 = SHA512.Create();
        var hash = sha512.ComputeHash(Encoding.UTF8.GetBytes(deviceInfo));
        
        // Use full hash with base64 encoding for better security
        return Convert.ToBase64String(hash);
    }

    private string DetermineSecurityLevel(IEnumerable<string> roles)
    {
        var roleList = roles.ToList();
        
        if (roleList.Contains("Admin", StringComparer.OrdinalIgnoreCase))
            return SecurityLevels.Critical;
        if (roleList.Contains("User", StringComparer.OrdinalIgnoreCase))
            return SecurityLevels.Medium;
        if (roleList.Contains("Guest", StringComparer.OrdinalIgnoreCase))
            return SecurityLevels.Low;
        
        return SecurityLevels.Low;
    }

    private async Task<bool> IsIpAddressSuspiciousAsync(string ipAddress)
    {
        try
        {
            if (!IPAddress.TryParse(ipAddress, out var ip))
                return true; // Invalid IP is suspicious

            // Check for private/internal networks in public deployments
            if (EnhancedValidationHelpers.IsPrivateIpAddress(ipAddress))
            {
                // Log but don't block private IPs in development
                _logger.LogDebug("Private IP address detected: {IpAddress}", MaskIpAddress(ipAddress));
            }

            // Check against known threat intelligence (placeholder)
            // In production, this would integrate with threat intelligence feeds
            var suspiciousRanges = new[]
            {
                "0.0.0.0/8",     // Invalid range
                "127.0.0.0/8",   // Loopback (suspicious if from external)
                "224.0.0.0/4",   // Multicast
                "240.0.0.0/4"    // Reserved
            };

            foreach (var range in suspiciousRanges)
            {
                if (IsIpInRange(ipAddress, range))
                {
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return true; // Error parsing IP is suspicious
        }
    }

    private async Task<bool> IsUserAgentSuspiciousAsync(string? userAgent)
    {
        if (string.IsNullOrEmpty(userAgent))
            return true;

        // Enhanced suspicious patterns
        var suspiciousPatterns = new[]
        {
            @"\b(bot|crawler|scraper|spider)\b",
            @"\b(curl|wget|python-requests|java|go-http)\b",
            @"\b(scanner|vulnerability|pen[-_]?test)\b",
            @"<script|javascript:|vbscript:",
            @"union\s+select|drop\s+table",
            @"\x00|\x04|\x08|\x0A|\x0D" // Control characters
        };

        foreach (var pattern in suspiciousPatterns)
        {
            if (Regex.IsMatch(userAgent, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        // Check for abnormally short or long user agents
        return userAgent.Length < 10 || userAgent.Length > 2000;
    }

    private TimeSpan GetMaxSessionAgeForUser(ClaimsPrincipal user)
    {
        var securityLevel = user.FindFirst(AuthorizationClaimTypes.SecurityLevel)?.Value;
        
        return securityLevel switch
        {
            SecurityLevels.Critical => TimeSpan.FromHours(2),  // Admin users
            SecurityLevels.Medium => TimeSpan.FromHours(8),    // Regular users
            SecurityLevels.Low => TimeSpan.FromHours(12),      // Guest users
            _ => TimeSpan.FromHours(8) // Default
        };
    }

    private bool IsHighPrivilegeUser(ClaimsPrincipal user)
    {
        var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value);
        return roles.Contains("Admin", StringComparer.OrdinalIgnoreCase);
    }

    private bool IsWithinWorkingHours()
    {
        var now = DateTime.UtcNow;
        var workingDays = new[] { DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday };
        var workingStartHour = 8; // 8 AM UTC
        var workingEndHour = 18;  // 6 PM UTC

        return workingDays.Contains(now.DayOfWeek) && 
               now.Hour >= workingStartHour && 
               now.Hour < workingEndHour;
    }

    private async Task RecordSecurityEventAsync(HttpContext context, string eventType, string details)
    {
        try
        {
            var userId = context.User?.FindFirst("userId")?.Value;
            var ipAddress = GetClientIpAddress(context);
            
            _logger.LogWarning("Security event recorded: {EventType} for user {UserId} from {IpAddress} - {Details}",
                eventType,
                string.IsNullOrEmpty(userId) ? "unknown" : MaskUserId(userId),
                MaskIpAddress(ipAddress ?? "unknown"),
                details?.Length > 100 ? details.Substring(0, 100) + "..." : details);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to record security event: {EventType}", eventType);
        }
    }

    private string GetClientIpAddress(HttpContext context)
    {
        // Check X-Forwarded-For header (from load balancers/proxies)
        var xForwardedFor = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
        {
            var firstIp = xForwardedFor.Split(',').FirstOrDefault()?.Trim();
            if (IPAddress.TryParse(firstIp, out _))
                return firstIp;
        }

        // Check X-Real-IP header
        var xRealIp = context.Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xRealIp) && IPAddress.TryParse(xRealIp, out _))
            return xRealIp;

        // Fall back to direct connection IP
        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private string? GetUserAgent(HttpContext context)
    {
        return context.Request.Headers["User-Agent"].FirstOrDefault();
    }

    private string GetClientIdentifier(HttpContext context)
    {
        var userId = context.User?.FindFirst("userId")?.Value;
        var ipAddress = GetClientIpAddress(context);
        
        return !string.IsNullOrEmpty(userId) ? $"user:{userId}" : $"ip:{ipAddress}";
    }

    private string MaskIpAddress(string ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress))
            return "unknown";

        try
        {
            if (IPAddress.TryParse(ipAddress, out var ip))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    // IPv4: mask last two octets
                    var parts = ipAddress.Split('.');
                    if (parts.Length == 4)
                        return $"{parts[0]}.{parts[1]}.xxx.xxx";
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

    private string MaskUserId(string userId)
    {
        if (string.IsNullOrEmpty(userId))
            return "unknown";
        
        return userId.Length > 8 ? userId.Substring(0, 8) + "..." : userId;
    }

    private string GetIpNetwork(string? ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress) || !IPAddress.TryParse(ipAddress, out var ip))
            return "unknown";

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var parts = ipAddress.Split('.');
            if (parts.Length == 4)
                return $"{parts[0]}.{parts[1]}.{parts[2]}.0"; // /24 network
        }

        return ipAddress;
    }

    private string? UnmaskIpAddressForComparison(string maskedIp)
    {
        // This is a simplified approach - in production, you'd store the actual IP securely
        if (maskedIp.Contains("xxx"))
            return null; // Cannot unmask for comparison
        
        return maskedIp;
    }

    private bool IsSameIpNetwork(string ip1, string ip2)
    {
        return GetIpNetwork(ip1) == GetIpNetwork(ip2);
    }

    private bool IsIpInRange(string ipAddress, string cidrRange)
    {
        try
        {
            if (!IPAddress.TryParse(ipAddress, out var ip))
                return false;

            if (!cidrRange.Contains('/'))
                return IPAddress.TryParse(cidrRange, out var singleIp) && ip.Equals(singleIp);

            var parts = cidrRange.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 || 
                !IPAddress.TryParse(parts[0], out var networkIp) || 
                !int.TryParse(parts[1], out var prefixLength))
                return false;

            var maxPrefixLength = networkIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (prefixLength < 0 || prefixLength > maxPrefixLength)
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

    private void CleanupExpiredRateLimits(object? state)
    {
        try
        {
            var now = DateTime.UtcNow;
            var expiredKeys = _rateLimitStore
                .Where(kvp => now - kvp.Value.FirstRequest > _rateLimitWindowHour)
                .Select(kvp => kvp.Key)
                .ToList();

            foreach (var key in expiredKeys)
            {
                _rateLimitStore.TryRemove(key, out _);
            }

            if (expiredKeys.Count > 0)
            {
                _logger.LogDebug("Cleaned up {Count} expired rate limit entries", expiredKeys.Count);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during rate limit cleanup");
        }
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _cleanupTimer?.Dispose();
        }
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }
}

public class SecurityValidationResult
{
    public bool IsValid { get; set; }
    public List<string> Violations { get; set; } = new();
}

public class RateLimitInfo
{
    public DateTime FirstRequest { get; set; }
    public int RequestCount { get; set; }
    public DateTime FirstHourlyRequest { get; set; }
    public int HourlyRequestCount { get; set; }
}

public static class SecureAuthorizationMiddlewareExtensions
{
    public static IApplicationBuilder UseSecureAuthorization(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<SecureAuthorizationMiddleware>();
    }
}