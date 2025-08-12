using SafeVault.Models;
using SafeVault.Services;
using Microsoft.Extensions.Options;
using PasswordPolicyOptions = SafeVault.Models.PasswordPolicyOptions;

namespace SafeVault.Extensions;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Adds secure password services to the dependency injection container
    /// </summary>
    public static IServiceCollection AddSecurePasswordServices(this IServiceCollection services, IConfiguration configuration)
    {
        // Configure password policy options
        services.Configure<PasswordPolicyOptions>(configuration.GetSection(PasswordPolicyOptions.SectionName));
        
        // Validate password policy configuration at startup
        services.AddSingleton<IValidateOptions<PasswordPolicyOptions>, ValidatePasswordPolicyOptions>();
        
        // Register secure password service
        services.AddScoped<ISecurePasswordService, SecurePasswordService>();
        
        return services;
    }
    
    /// <summary>
    /// Adds secure authentication services with updated components
    /// </summary>
    public static IServiceCollection AddSecureAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        // Add password services first
        services.AddSecurePasswordServices(configuration);
        
        // Register updated login manager with password service dependency
        services.AddScoped<LoginManagers>();
        
        // Add secure login manager as well
        services.AddScoped<SecureLoginManager>();
        
        return services;
    }
}

/// <summary>
/// Validates password policy options at startup
/// </summary>
public class ValidatePasswordPolicyOptions : IValidateOptions<PasswordPolicyOptions>
{
    public ValidateOptionsResult Validate(string name, PasswordPolicyOptions options)
    {
        var failures = new List<string>();
        
        if (options.MinLength < 8)
            failures.Add("MinLength must be at least 8 characters");
            
        if (options.MaxLength > 256)
            failures.Add("MaxLength cannot exceed 256 characters");
            
        if (options.MinLength >= options.MaxLength)
            failures.Add("MinLength must be less than MaxLength");
            
        if (options.Iterations < 100000)
            failures.Add("Iterations must be at least 100,000");
            
        if (options.SaltSize < 16)
            failures.Add("SaltSize must be at least 16 bytes");
            
        if (options.KeySize < 32)
            failures.Add("KeySize must be at least 32 bytes");
            
        if (options.MaxFailedAttempts < 3 || options.MaxFailedAttempts > 10)
            failures.Add("MaxFailedAttempts must be between 3 and 10");
            
        if (options.LockoutDurationMinutes < 1 || options.LockoutDurationMinutes > 1440)
            failures.Add("LockoutDurationMinutes must be between 1 and 1440 minutes (24 hours)");
            
        if (options.MinPasswordStrengthScore < 0 || options.MinPasswordStrengthScore > 100)
            failures.Add("MinPasswordStrengthScore must be between 0 and 100");
            
        if (options.PasswordResetTokenValidityHours < 1 || options.PasswordResetTokenValidityHours > 24)
            failures.Add("PasswordResetTokenValidityHours must be between 1 and 24 hours");

        return failures.Any() 
            ? ValidateOptionsResult.Fail(failures) 
            : ValidateOptionsResult.Success;
    }
}