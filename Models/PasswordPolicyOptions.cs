namespace SafeVault.Models;

public class PasswordPolicyOptions
{
    public const string SectionName = "PasswordPolicy";
    
    /// <summary>
    /// Minimum password length (default: 12, NIST recommendation)
    /// </summary>
    public int MinLength { get; set; } = 12;
    
    /// <summary>
    /// Maximum password length (default: 128, prevents DoS attacks)
    /// </summary>
    public int MaxLength { get; set; } = 128;
    
    /// <summary>
    /// Require at least one lowercase letter
    /// </summary>
    public bool RequireLowercase { get; set; } = true;
    
    /// <summary>
    /// Require at least one uppercase letter
    /// </summary>
    public bool RequireUppercase { get; set; } = true;
    
    /// <summary>
    /// Require at least one digit
    /// </summary>
    public bool RequireDigit { get; set; } = true;
    
    /// <summary>
    /// Require at least one special character
    /// </summary>
    public bool RequireSpecialCharacter { get; set; } = true;
    
    /// <summary>
    /// PBKDF2 iteration count (default: 600,000, current OWASP recommendation for 2024)
    /// </summary>
    public int Iterations { get; set; } = 600000;
    
    /// <summary>
    /// Salt size in bytes (default: 32 bytes = 256 bits)
    /// </summary>
    public int SaltSize { get; set; } = 32;
    
    /// <summary>
    /// Derived key size in bytes (default: 64 bytes = 512 bits)
    /// </summary>
    public int KeySize { get; set; } = 64;
    
    /// <summary>
    /// Maximum password age in days (0 = no expiration)
    /// </summary>
    public int MaxPasswordAgeDays { get; set; } = 90;
    
    /// <summary>
    /// Number of previous passwords to remember (prevents reuse)
    /// </summary>
    public int PasswordHistoryCount { get; set; } = 12;
    
    /// <summary>
    /// Account lockout after failed attempts
    /// </summary>
    public int MaxFailedAttempts { get; set; } = 5;
    
    /// <summary>
    /// Account lockout duration in minutes
    /// </summary>
    public int LockoutDurationMinutes { get; set; } = 15;
    
    /// <summary>
    /// Enable password complexity validation
    /// </summary>
    public bool EnableComplexityValidation { get; set; } = true;
    
    /// <summary>
    /// Enable breach detection (HaveIBeenPwned integration)
    /// </summary>
    public bool EnableBreachDetection { get; set; } = true;
    
    /// <summary>
    /// Minimum password strength score (0-100)
    /// </summary>
    public int MinPasswordStrengthScore { get; set; } = 60;
    
    /// <summary>
    /// Force password change on first login
    /// </summary>
    public bool ForcePasswordChangeOnFirstLogin { get; set; } = true;
    
    /// <summary>
    /// Allow password resets via email
    /// </summary>
    public bool AllowPasswordResetViaEmail { get; set; } = true;
    
    /// <summary>
    /// Password reset token validity in hours
    /// </summary>
    public int PasswordResetTokenValidityHours { get; set; } = 1;
}