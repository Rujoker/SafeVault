using Microsoft.AspNetCore.Authorization;
using SafeVault.Authorization;
using System.Security.Claims;

namespace SafeVault.Authorization.Middleware;

public class EnhancedAuthorizationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<EnhancedAuthorizationMiddleware> _logger;

    public EnhancedAuthorizationMiddleware(RequestDelegate next, ILogger<EnhancedAuthorizationMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            // Enforce HTTPS for all requests
            if (!context.Request.IsHttps)
            {
                _logger.LogWarning("HTTP request detected, redirecting to HTTPS: {Path} from IP: {RemoteIp}", 
                    context.Request.Path, context.Connection.RemoteIpAddress?.ToString());
                
                var httpsUrl = $"https://{context.Request.Host}{context.Request.PathBase}{context.Request.Path}{context.Request.QueryString}";
                context.Response.Redirect(httpsUrl, permanent: true);
                return;
            }

            if (context.User?.Identity?.IsAuthenticated == true)
            {
                await EnhanceUserClaims(context);
                LogUserAccess(context);
                await ValidateSecurityConstraints(context);
            }

            await _next(context);
        }
        catch (UnauthorizedAccessException)
        {
            await HandleUnauthorizedAccess(context);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Authorization middleware error for user {UserId}", 
                context.User?.FindFirst("userId")?.Value);
            throw;
        }
    }

    private async Task EnhanceUserClaims(HttpContext context)
    {
        var user = context.User;
        var identity = user.Identity as ClaimsIdentity;

        if (identity == null) return;

        var userId = user.FindFirst("userId")?.Value;
        if (string.IsNullOrEmpty(userId)) return;

        var claims = new List<Claim>();

        if (!user.HasClaim(AuthorizationClaimTypes.LoginLocation, null))
        {
            var ipAddress = context.Connection.RemoteIpAddress?.ToString();
            if (!string.IsNullOrEmpty(ipAddress))
            {
                claims.Add(new Claim(AuthorizationClaimTypes.LoginLocation, ipAddress));
            }
        }

        var userAgent = context.Request.Headers["User-Agent"].ToString();
        if (!string.IsNullOrEmpty(userAgent) && !user.HasClaim(AuthorizationClaimTypes.DeviceId, null))
        {
            var deviceHash = ComputeDeviceHash(userAgent, context.Connection.RemoteIpAddress?.ToString());
            claims.Add(new Claim(AuthorizationClaimTypes.DeviceId, deviceHash));
        }

        if (!user.HasClaim("auth_time", null))
        {
            var authTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            claims.Add(new Claim("auth_time", authTime));
        }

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

    private void LogUserAccess(HttpContext context)
    {
        var userId = context.User.FindFirst("userId")?.Value;
        var endpoint = $"{context.Request.Method} {context.Request.Path}";
        var ipAddress = context.Connection.RemoteIpAddress?.ToString();
        var userAgent = context.Request.Headers["User-Agent"].ToString();

        _logger.LogInformation("User access: {UserId} accessing {Endpoint} from {IpAddress} with {UserAgent}",
            userId, endpoint, ipAddress, userAgent);
    }

    private async Task ValidateSecurityConstraints(HttpContext context)
    {
        var user = context.User;

        var suspiciousActivity = false;
        var reasons = new List<string>();

        var ipAddress = context.Connection.RemoteIpAddress?.ToString();
        if (!string.IsNullOrEmpty(ipAddress))
        {
            if (IsIpAddressSuspicious(ipAddress))
            {
                suspiciousActivity = true;
                reasons.Add($"Suspicious IP address: {ipAddress}");
            }
        }

        var authTimeClaim = user.FindFirst("auth_time");
        if (authTimeClaim != null && long.TryParse(authTimeClaim.Value, out var authTimeUnix))
        {
            var authTime = DateTimeOffset.FromUnixTimeSeconds(authTimeUnix);
            var sessionAge = DateTimeOffset.UtcNow - authTime;
            
            if (sessionAge > TimeSpan.FromHours(8))
            {
                suspiciousActivity = true;
                reasons.Add($"Session age exceeds maximum: {sessionAge.TotalHours:F1} hours");
            }
        }

        var userAgent = context.Request.Headers["User-Agent"].ToString();
        if (string.IsNullOrEmpty(userAgent) || IsUserAgentSuspicious(userAgent))
        {
            suspiciousActivity = true;
            reasons.Add($"Suspicious user agent: {userAgent}");
        }

        if (suspiciousActivity)
        {
            var userId = user.FindFirst("userId")?.Value;
            _logger.LogWarning("Suspicious activity detected for user {UserId}: {Reasons}",
                userId, string.Join(", ", reasons));

            await HandleSuspiciousActivity(context, reasons);
        }
    }

    private async Task HandleUnauthorizedAccess(HttpContext context)
    {
        var userId = context.User?.FindFirst("userId")?.Value;
        var endpoint = $"{context.Request.Method} {context.Request.Path}";

        _logger.LogWarning("Unauthorized access attempt by user {UserId} to {Endpoint}", userId, endpoint);

        context.Response.StatusCode = 403;
        await context.Response.WriteAsync("Access denied. Insufficient permissions.");
    }

    private async Task HandleSuspiciousActivity(HttpContext context, List<string> reasons)
    {
        if (reasons.Any(r => r.Contains("Suspicious IP") || r.Contains("Session age")))
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Authentication required. Please re-authenticate due to security concerns.");
        }
    }

    private string ComputeDeviceHash(string userAgent, string? ipAddress)
    {
        var deviceInfo = $"{userAgent}|{ipAddress}";
        using var sha256 = System.Security.Cryptography.SHA256.Create();
        var hash = sha256.ComputeHash(System.Text.Encoding.UTF8.GetBytes(deviceInfo));
        return Convert.ToBase64String(hash)[..16];
    }

    private string DetermineSecurityLevel(IEnumerable<string> roles)
    {
        if (roles.Contains("Admin"))
            return SecurityLevels.Critical;
        if (roles.Contains("User"))
            return SecurityLevels.Medium;
        if (roles.Contains("Guest"))
            return SecurityLevels.Low;
        return SecurityLevels.Low;
    }

    private bool IsIpAddressSuspicious(string ipAddress)
    {
        var knownBadRanges = new[]
        {
            "10.0.0.0/8",
            "192.168.0.0/16", 
            "172.16.0.0/12"
        };

        return false;
    }

    private bool IsUserAgentSuspicious(string userAgent)
    {
        var suspiciousPatterns = new[]
        {
            "bot", "crawler", "scraper", "curl", "wget", "python-requests"
        };

        return suspiciousPatterns.Any(pattern => 
            userAgent.Contains(pattern, StringComparison.OrdinalIgnoreCase));
    }
}

public static class AuthorizationMiddlewareExtensions
{
    public static IApplicationBuilder UseEnhancedAuthorization(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<EnhancedAuthorizationMiddleware>();
    }
}