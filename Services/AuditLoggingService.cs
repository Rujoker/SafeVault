using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using System.Text.Json;

namespace SafeVault.Services;

public class AuditLoggingService : IAuditLoggingService
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<AuditLoggingService> _logger;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public AuditLoggingService(
        ApplicationDbContext context,
        ILogger<AuditLoggingService> logger,
        IHttpContextAccessor httpContextAccessor)
    {
        _context = context;
        _logger = logger;
        _httpContextAccessor = httpContextAccessor;
    }

    public async Task LogAuthenticationEventAsync(string eventType, string action, string? userId, 
        string? username, string? ipAddress, string? userAgent, string? deviceId, bool success, 
        string? details = null, string? correlationId = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.Authentication,
                Action = action,
                UserId = userId,
                Username = username,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                DeviceId = deviceId,
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = DetermineSeverity(action, success),
                Details = details,
                CorrelationId = correlationId,
                RiskScore = CalculateRiskScore(action, success, ipAddress, userAgent),
                SessionId = GetSessionId()
            };

            // Add geolocation data if available
            await EnrichWithGeolocationAsync(auditLog, ipAddress);

            // Set risk factors
            auditLog.RiskFactors = DetermineRiskFactors(action, success, ipAddress, userAgent, deviceId);

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            // Log to system logger as well
            var logLevel = success ? LogLevel.Information : LogLevel.Warning;
            _logger.Log(logLevel, "Authentication event: {Action} for user {Username} from {IpAddress} - Status: {Status}",
                action, username, MaskIpAddress(ipAddress), auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log authentication event for user {Username}", username);
        }
    }

    public async Task LogAuthorizationEventAsync(string action, string? userId, string? username, 
        string? resource, string? ipAddress, bool success, string? details = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.Authorization,
                Action = action,
                UserId = userId,
                Username = username,
                Resource = resource,
                IpAddress = ipAddress,
                UserAgent = GetUserAgent(),
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = success ? AuditSeverity.Low : AuditSeverity.Medium,
                Details = details,
                RiskScore = success ? 10 : 40,
                SessionId = GetSessionId()
            };

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            var logLevel = success ? LogLevel.Information : LogLevel.Warning;
            _logger.Log(logLevel, "Authorization event: {Action} for user {Username} on resource {Resource} - Status: {Status}",
                action, username, resource, auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log authorization event for user {Username}", username);
        }
    }

    public async Task LogDataAccessEventAsync(string action, string? userId, string? username, 
        string resource, string? ipAddress, bool success, string? details = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.DataAccess,
                Action = action,
                UserId = userId,
                Username = username,
                Resource = resource,
                IpAddress = ipAddress,
                UserAgent = GetUserAgent(),
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = DetermineSeverityForDataAccess(action, resource),
                Details = details,
                RiskScore = CalculateDataAccessRiskScore(action, resource, success),
                SessionId = GetSessionId()
            };

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Data access event: {Action} by user {Username} on {Resource} - Status: {Status}",
                action, username, resource, auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log data access event for user {Username}", username);
        }
    }

    public async Task LogUserManagementEventAsync(string action, string? actorUserId, string? actorUsername, 
        string? targetUserId, string? targetUsername, string? ipAddress, bool success, string? details = null)
    {
        try
        {
            var additionalData = new
            {
                ActorUserId = actorUserId,
                ActorUsername = actorUsername,
                TargetUserId = targetUserId,
                TargetUsername = targetUsername
            };

            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.UserManagement,
                Action = action,
                UserId = actorUserId,
                Username = actorUsername,
                Resource = $"User:{targetUsername}",
                IpAddress = ipAddress,
                UserAgent = GetUserAgent(),
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = AuditSeverity.High, // User management is always high severity
                Details = details,
                AdditionalData = JsonSerializer.Serialize(additionalData),
                RiskScore = 60, // User management has inherent risk
                SessionId = GetSessionId()
            };

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogWarning("User management event: {Action} by {ActorUsername} on {TargetUsername} - Status: {Status}",
                action, actorUsername, targetUsername, auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log user management event");
        }
    }

    public async Task LogSecurityEventAsync(string action, string? userId, string? username, 
        string? ipAddress, string severity, string? details = null, int? riskScore = null, 
        string? riskFactors = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.SecurityEvent,
                Action = action,
                UserId = userId,
                Username = username,
                IpAddress = ipAddress,
                UserAgent = GetUserAgent(),
                Status = AuditStatus.Warning,
                Severity = severity,
                Details = details,
                RiskScore = riskScore ?? 70,
                RiskFactors = riskFactors,
                SessionId = GetSessionId()
            };

            await EnrichWithGeolocationAsync(auditLog, ipAddress);

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            var logLevel = severity == AuditSeverity.Critical ? LogLevel.Critical : LogLevel.Warning;
            _logger.Log(logLevel, "Security event: {Action} for user {Username} from {IpAddress} - Severity: {Severity}",
                action, username, MaskIpAddress(ipAddress), severity);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log security event");
        }
    }

    public async Task LogTokenEventAsync(string action, string? userId, string? username, 
        string? ipAddress, bool success, string? tokenType = null, string? details = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.TokenManagement,
                Action = action,
                UserId = userId,
                Username = username,
                Resource = tokenType,
                IpAddress = ipAddress,
                UserAgent = GetUserAgent(),
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = DetermineTokenEventSeverity(action, success),
                Details = details,
                RiskScore = CalculateTokenRiskScore(action, success),
                SessionId = GetSessionId()
            };

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Token event: {Action} for user {Username} - Status: {Status}",
                action, username, auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log token event for user {Username}", username);
        }
    }

    public async Task LogSystemEventAsync(string action, string? userId, string? username, 
        string? resource, bool success, string? details = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.SystemAccess,
                Action = action,
                UserId = userId,
                Username = username,
                Resource = resource,
                IpAddress = GetClientIpAddress(),
                UserAgent = GetUserAgent(),
                Status = success ? AuditStatus.Success : AuditStatus.Failed,
                Severity = AuditSeverity.Medium,
                Details = details,
                RiskScore = 30,
                SessionId = GetSessionId()
            };

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogInformation("System event: {Action} by user {Username} on {Resource} - Status: {Status}",
                action, username, resource, auditLog.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log system event for user {Username}", username);
        }
    }

    public async Task LogSuspiciousActivityAsync(string action, string? userId, string? username, 
        string? ipAddress, string? userAgent, string? details, int riskScore, string? riskFactors = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                EventType = AuditEventTypes.SuspiciousActivity,
                Action = action,
                UserId = userId,
                Username = username,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                Status = AuditStatus.Warning,
                Severity = riskScore >= 80 ? AuditSeverity.Critical : AuditSeverity.High,
                Details = details,
                RiskScore = riskScore,
                RiskFactors = riskFactors,
                SessionId = GetSessionId()
            };

            await EnrichWithGeolocationAsync(auditLog, ipAddress);

            await _context.AuditLogs.AddAsync(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogWarning("Suspicious activity: {Action} by user {Username} from {IpAddress} - Risk Score: {RiskScore}",
                action, username, MaskIpAddress(ipAddress), riskScore);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to log suspicious activity");
        }
    }

    public async Task<IEnumerable<AuditLog>> GetAuditLogsAsync(string? userId = null, string? eventType = null, 
        DateTime? startDate = null, DateTime? endDate = null, int? limit = null)
    {
        var query = _context.AuditLogs.AsQueryable();

        if (!string.IsNullOrEmpty(userId))
            query = query.Where(log => log.UserId == userId);

        if (!string.IsNullOrEmpty(eventType))
            query = query.Where(log => log.EventType == eventType);

        if (startDate.HasValue)
            query = query.Where(log => log.Timestamp >= startDate.Value);

        if (endDate.HasValue)
            query = query.Where(log => log.Timestamp <= endDate.Value);

        query = query.OrderByDescending(log => log.Timestamp);

        if (limit.HasValue)
            query = query.Take(limit.Value);

        return await query.ToListAsync();
    }

    public async Task<IEnumerable<AuditLog>> GetSecurityEventsAsync(DateTime? startDate = null, 
        DateTime? endDate = null, string? severity = null, int? limit = null)
    {
        var query = _context.AuditLogs
            .Where(log => log.EventType == AuditEventTypes.SecurityEvent || 
                         log.EventType == AuditEventTypes.SuspiciousActivity);

        if (startDate.HasValue)
            query = query.Where(log => log.Timestamp >= startDate.Value);

        if (endDate.HasValue)
            query = query.Where(log => log.Timestamp <= endDate.Value);

        if (!string.IsNullOrEmpty(severity))
            query = query.Where(log => log.Severity == severity);

        query = query.OrderByDescending(log => log.RiskScore)
                     .ThenByDescending(log => log.Timestamp);

        if (limit.HasValue)
            query = query.Take(limit.Value);

        return await query.ToListAsync();
    }

    public async Task<IEnumerable<AuditLog>> GetUserActivityAsync(string userId, DateTime? startDate = null, 
        DateTime? endDate = null, int? limit = null)
    {
        var query = _context.AuditLogs.Where(log => log.UserId == userId);

        if (startDate.HasValue)
            query = query.Where(log => log.Timestamp >= startDate.Value);

        if (endDate.HasValue)
            query = query.Where(log => log.Timestamp <= endDate.Value);

        query = query.OrderByDescending(log => log.Timestamp);

        if (limit.HasValue)
            query = query.Take(limit.Value);

        return await query.ToListAsync();
    }

    public async Task CleanupOldLogsAsync(TimeSpan retentionPeriod)
    {
        try
        {
            var cutoffDate = DateTime.UtcNow - retentionPeriod;
            var oldLogs = _context.AuditLogs.Where(log => log.Timestamp < cutoffDate);

            var count = await oldLogs.CountAsync();
            if (count > 0)
            {
                _context.AuditLogs.RemoveRange(oldLogs);
                await _context.SaveChangesAsync();
                _logger.LogInformation("Cleaned up {Count} old audit logs older than {CutoffDate}", count, cutoffDate);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to cleanup old audit logs");
        }
    }

    #region Private Helper Methods

    private string DetermineSeverity(string action, bool success)
    {
        if (action == AuditActions.LoginFailed || action == AuditActions.SuspiciousLoginAttempt)
            return AuditSeverity.High;

        if (action == AuditActions.LoginLocked)
            return AuditSeverity.Critical;

        return success ? AuditSeverity.Low : AuditSeverity.Medium;
    }

    private string DetermineSeverityForDataAccess(string action, string resource)
    {
        if (resource.Contains("Admin", StringComparison.OrdinalIgnoreCase) ||
            resource.Contains("Secret", StringComparison.OrdinalIgnoreCase) ||
            resource.Contains("Config", StringComparison.OrdinalIgnoreCase))
            return AuditSeverity.High;

        return action switch
        {
            AuditActions.DataDeleted => AuditSeverity.High,
            AuditActions.DataUpdated => AuditSeverity.Medium,
            AuditActions.DataExported => AuditSeverity.Medium,
            _ => AuditSeverity.Low
        };
    }

    private string DetermineTokenEventSeverity(string action, bool success)
    {
        return action switch
        {
            AuditActions.TokenRevoked => AuditSeverity.High,
            AuditActions.TokenExpired => AuditSeverity.Medium,
            _ => success ? AuditSeverity.Low : AuditSeverity.Medium
        };
    }

    private int CalculateRiskScore(string action, bool success, string? ipAddress, string? userAgent)
    {
        int baseScore = action switch
        {
            AuditActions.LoginFailed => 40,
            AuditActions.LoginLocked => 90,
            AuditActions.SuspiciousLoginAttempt => 80,
            _ => success ? 10 : 30
        };

        // Adjust for suspicious IP
        if (!string.IsNullOrEmpty(ipAddress) && IsIpAddressSuspicious(ipAddress))
            baseScore += 20;

        // Adjust for suspicious user agent
        if (!string.IsNullOrEmpty(userAgent) && IsUserAgentSuspicious(userAgent))
            baseScore += 15;

        return Math.Min(baseScore, 100);
    }

    private int CalculateDataAccessRiskScore(string action, string resource, bool success)
    {
        int baseScore = action switch
        {
            AuditActions.DataDeleted => 50,
            AuditActions.DataExported => 40,
            AuditActions.DataUpdated => 30,
            _ => 10
        };

        if (resource.Contains("Admin", StringComparison.OrdinalIgnoreCase) ||
            resource.Contains("Secret", StringComparison.OrdinalIgnoreCase))
            baseScore += 30;

        return success ? baseScore : Math.Min(baseScore + 20, 100);
    }

    private int CalculateTokenRiskScore(string action, bool success)
    {
        return action switch
        {
            AuditActions.TokenRevoked => 60,
            AuditActions.TokenExpired => 30,
            _ => success ? 10 : 40
        };
    }

    private string? DetermineRiskFactors(string action, bool success, string? ipAddress, 
        string? userAgent, string? deviceId)
    {
        var factors = new List<string>();

        if (!success)
            factors.Add("Failed attempt");

        if (!string.IsNullOrEmpty(ipAddress) && IsIpAddressSuspicious(ipAddress))
            factors.Add("Suspicious IP address");

        if (!string.IsNullOrEmpty(userAgent) && IsUserAgentSuspicious(userAgent))
            factors.Add("Suspicious user agent");

        if (string.IsNullOrEmpty(deviceId))
            factors.Add("Unknown device");

        return factors.Any() ? string.Join(", ", factors) : null;
    }

    private async Task EnrichWithGeolocationAsync(AuditLog auditLog, string? ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress) || IsPrivateIpAddress(ipAddress))
            return;

        // This would typically call a geolocation service
        // For now, we'll just mark it as implemented
        try
        {
            // TODO: Implement actual geolocation lookup
            // var location = await _geolocationService.GetLocationAsync(ipAddress);
            // auditLog.Country = location.Country;
            // auditLog.City = location.City;
            // auditLog.Latitude = location.Latitude;
            // auditLog.Longitude = location.Longitude;
        }
        catch
        {
            // Geolocation lookup failed, continue without location data
        }
    }

    private bool IsIpAddressSuspicious(string ipAddress)
    {
        // This is a placeholder - in production, you'd check against threat intelligence
        var suspiciousRanges = new[] { "10.0.0.0", "192.168.0.0" };
        return suspiciousRanges.Any(range => ipAddress.StartsWith(range.Split('.')[0]));
    }

    private bool IsUserAgentSuspicious(string userAgent)
    {
        var suspiciousPatterns = new[] { "bot", "crawler", "scraper", "curl", "wget", "python-requests" };
        return suspiciousPatterns.Any(pattern => 
            userAgent.Contains(pattern, StringComparison.OrdinalIgnoreCase));
    }

    private bool IsPrivateIpAddress(string ipAddress)
    {
        return ipAddress.StartsWith("10.") || 
               ipAddress.StartsWith("192.168.") || 
               ipAddress.StartsWith("172.16.");
    }

    private string? GetClientIpAddress()
    {
        var httpContext = _httpContextAccessor.HttpContext;
        if (httpContext == null) return null;

        var xForwardedFor = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
            return xForwardedFor.Split(',').FirstOrDefault()?.Trim();

        var xRealIp = httpContext.Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xRealIp))
            return xRealIp;

        return httpContext.Connection.RemoteIpAddress?.ToString();
    }

    private string? GetUserAgent()
    {
        var httpContext = _httpContextAccessor.HttpContext;
        return httpContext?.Request.Headers["User-Agent"].ToString();
    }

    private string? GetSessionId()
    {
        var httpContext = _httpContextAccessor.HttpContext;
        return httpContext?.Session?.Id;
    }

    private string MaskIpAddress(string? ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress)) return "unknown";

        var parts = ipAddress.Split('.');
        if (parts.Length == 4)
            return $"{parts[0]}.{parts[1]}.xxx.xxx";

        return ipAddress.Length > 8 ? ipAddress[..8] + "..." : ipAddress;
    }

    #endregion
}