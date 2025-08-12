using SafeVault.Models;

namespace SafeVault.Services;

public interface IAuditLoggingService
{
    Task LogAuthenticationEventAsync(string eventType, string action, string? userId, string? username, 
        string? ipAddress, string? userAgent, string? deviceId, bool success, string? details = null, 
        string? correlationId = null);

    Task LogAuthorizationEventAsync(string action, string? userId, string? username, string? resource, 
        string? ipAddress, bool success, string? details = null);

    Task LogDataAccessEventAsync(string action, string? userId, string? username, string resource, 
        string? ipAddress, bool success, string? details = null);

    Task LogUserManagementEventAsync(string action, string? actorUserId, string? actorUsername, 
        string? targetUserId, string? targetUsername, string? ipAddress, bool success, string? details = null);

    Task LogSecurityEventAsync(string action, string? userId, string? username, string? ipAddress, 
        string severity, string? details = null, int? riskScore = null, string? riskFactors = null);

    Task LogTokenEventAsync(string action, string? userId, string? username, string? ipAddress, 
        bool success, string? tokenType = null, string? details = null);

    Task LogSystemEventAsync(string action, string? userId, string? username, string? resource, 
        bool success, string? details = null);

    Task LogSuspiciousActivityAsync(string action, string? userId, string? username, string? ipAddress, 
        string? userAgent, string? details, int riskScore, string? riskFactors = null);

    Task<IEnumerable<AuditLog>> GetAuditLogsAsync(string? userId = null, string? eventType = null, 
        DateTime? startDate = null, DateTime? endDate = null, int? limit = null);

    Task<IEnumerable<AuditLog>> GetSecurityEventsAsync(DateTime? startDate = null, DateTime? endDate = null, 
        string? severity = null, int? limit = null);

    Task<IEnumerable<AuditLog>> GetUserActivityAsync(string userId, DateTime? startDate = null, 
        DateTime? endDate = null, int? limit = null);

    Task CleanupOldLogsAsync(TimeSpan retentionPeriod);
}