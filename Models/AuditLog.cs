using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SafeVault.Models;

[Table("AuditLogs")]
public class AuditLog
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(450)]
    public string? UserId { get; set; }

    [MaxLength(100)]
    public string? Username { get; set; }

    [Required]
    [MaxLength(50)]
    public string EventType { get; set; } = string.Empty;

    [Required]
    [MaxLength(100)]
    public string Action { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? Resource { get; set; }

    [Required]
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    [MaxLength(500)]
    public string? UserAgent { get; set; }

    [MaxLength(100)]
    public string? DeviceId { get; set; }

    [MaxLength(100)]
    public string? SessionId { get; set; }

    [MaxLength(50)]
    public string? Severity { get; set; }

    [MaxLength(50)]
    public string? Status { get; set; }

    [MaxLength(2000)]
    public string? Details { get; set; }

    [MaxLength(1000)]
    public string? AdditionalData { get; set; }

    // Geolocation data
    [MaxLength(100)]
    public string? Country { get; set; }

    [MaxLength(100)]
    public string? City { get; set; }

    [MaxLength(20)]
    public string? Latitude { get; set; }

    [MaxLength(20)]
    public string? Longitude { get; set; }

    // Risk assessment
    [Range(0, 100)]
    public int RiskScore { get; set; }

    [MaxLength(500)]
    public string? RiskFactors { get; set; }

    // Correlation ID for related events
    [MaxLength(100)]
    public string? CorrelationId { get; set; }

    // Navigation properties
    public virtual ApplicationUser? User { get; set; }
}

// Enum for event types
public static class AuditEventTypes
{
    public const string Authentication = "Authentication";
    public const string Authorization = "Authorization";
    public const string DataAccess = "DataAccess";
    public const string DataModification = "DataModification";
    public const string SystemAccess = "SystemAccess";
    public const string SecurityEvent = "SecurityEvent";
    public const string AdminAction = "AdminAction";
    public const string PasswordChange = "PasswordChange";
    public const string UserManagement = "UserManagement";
    public const string RoleManagement = "RoleManagement";
    public const string TokenManagement = "TokenManagement";
    public const string SuspiciousActivity = "SuspiciousActivity";
    public const string Error = "Error";
}

// Enum for audit actions
public static class AuditActions
{
    // Authentication actions
    public const string Login = "Login";
    public const string Logout = "Logout";
    public const string LoginFailed = "LoginFailed";
    public const string LoginLocked = "LoginLocked";
    public const string Register = "Register";
    public const string RegistrationFailed = "RegistrationFailed";
    
    // Authorization actions
    public const string AccessGranted = "AccessGranted";
    public const string AccessDenied = "AccessDenied";
    public const string PermissionCheck = "PermissionCheck";
    
    // Token actions
    public const string TokenGenerated = "TokenGenerated";
    public const string TokenRefreshed = "TokenRefreshed";
    public const string TokenRevoked = "TokenRevoked";
    public const string TokenExpired = "TokenExpired";
    public const string TokenValidated = "TokenValidated";
    
    // Data actions
    public const string DataRead = "DataRead";
    public const string DataCreated = "DataCreated";
    public const string DataUpdated = "DataUpdated";
    public const string DataDeleted = "DataDeleted";
    public const string DataExported = "DataExported";
    
    // Password actions
    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordReset = "PasswordReset";
    public const string PasswordResetRequested = "PasswordResetRequested";
    
    // User management actions
    public const string UserCreated = "UserCreated";
    public const string UserUpdated = "UserUpdated";
    public const string UserDeleted = "UserDeleted";
    public const string UserLocked = "UserLocked";
    public const string UserUnlocked = "UserUnlocked";
    public const string UserActivated = "UserActivated";
    public const string UserDeactivated = "UserDeactivated";
    
    // Role management actions
    public const string RoleAssigned = "RoleAssigned";
    public const string RoleRemoved = "RoleRemoved";
    public const string RoleCreated = "RoleCreated";
    public const string RoleDeleted = "RoleDeleted";
    
    // Security events
    public const string SuspiciousLoginAttempt = "SuspiciousLoginAttempt";
    public const string MultipleFailedLogins = "MultipleFailedLogins";
    public const string IpAddressBlocked = "IpAddressBlocked";
    public const string SecurityViolation = "SecurityViolation";
    public const string UnauthorizedAccess = "UnauthorizedAccess";
    
    // System actions
    public const string SystemAccessed = "SystemAccessed";
    public const string ConfigurationChanged = "ConfigurationChanged";
    public const string ServiceStarted = "ServiceStarted";
    public const string ServiceStopped = "ServiceStopped";
}

// Enum for severity levels
public static class AuditSeverity
{
    public const string Low = "Low";
    public const string Medium = "Medium";
    public const string High = "High";
    public const string Critical = "Critical";
}

// Enum for status
public static class AuditStatus
{
    public const string Success = "Success";
    public const string Failed = "Failed";
    public const string Warning = "Warning";
    public const string Error = "Error";
    public const string Blocked = "Blocked";
}