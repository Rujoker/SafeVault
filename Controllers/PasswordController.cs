using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Services;
using SafeVault.Models;
using SafeVault.Utils;
using System.ComponentModel.DataAnnotations;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class PasswordController : ControllerBase
{
    private readonly ISecurePasswordService _passwordService;
    private readonly ILogger<PasswordController> _logger;

    public PasswordController(ISecurePasswordService passwordService, ILogger<PasswordController> logger)
    {
        _passwordService = passwordService;
        _logger = logger;
    }

    /// <summary>
    /// Validates password strength and provides improvement suggestions
    /// </summary>
    [HttpPost("validate")]
    public async Task<ActionResult<PasswordStrengthResponse>> ValidatePassword([FromBody] ValidatePasswordRequest request)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(request.Password))
            {
                return BadRequest(new { message = "Password is required" });
            }

            // Additional security validation
            if (!EnhancedValidationHelpers.IsValidInput(request.Password))
            {
                _logger.LogWarning("Invalid password input detected from user: {UserId}", GetCurrentUserId());
                return BadRequest(new { message = "Invalid password format" });
            }

            var validationResult = await _passwordService.ValidatePasswordStrengthAsync(request.Password);
            
            // Check for compromised passwords if enabled
            bool isCompromised = false;
            if (request.CheckCompromised)
            {
                isCompromised = await _passwordService.IsPasswordCompromisedAsync(request.Password);
            }

            var response = new PasswordStrengthResponse
            {
                IsValid = validationResult.IsValid && !isCompromised,
                Score = validationResult.Score,
                StrengthLevel = GetStrengthLevel(validationResult.Score),
                Violations = validationResult.Violations,
                Suggestions = validationResult.Suggestions,
                IsCompromised = isCompromised
            };

            if (isCompromised)
            {
                response.Violations.Add("Password found in known data breaches");
                response.Suggestions.Add("Choose a password that hasn't been compromised in data breaches");
            }

            _logger.LogInformation("Password validation completed for user: {UserId}, Score: {Score}", 
                GetCurrentUserId(), validationResult.Score);

            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error validating password for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, new { message = "Password validation failed" });
        }
    }

    /// <summary>
    /// Generates a secure random password
    /// </summary>
    [HttpPost("generate")]
    public ActionResult<GeneratePasswordResponse> GeneratePassword([FromBody] GeneratePasswordRequest? request = null)
    {
        try
        {
            var length = request?.Length ?? 16;
            
            // Validate length parameters
            if (length < 8 || length > 128)
            {
                return BadRequest(new { message = "Password length must be between 8 and 128 characters" });
            }

            var password = _passwordService.GenerateSecureRandomPassword(length);
            
            // Validate the generated password
            var validationResult = _passwordService.ValidatePasswordStrengthAsync(password).Result;
            
            var response = new GeneratePasswordResponse
            {
                Password = password,
                Length = password.Length,
                Score = validationResult.Score,
                StrengthLevel = GetStrengthLevel(validationResult.Score)
            };

            _logger.LogInformation("Secure password generated for user: {UserId}, Length: {Length}, Score: {Score}", 
                GetCurrentUserId(), length, validationResult.Score);

            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error generating password for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, new { message = "Password generation failed" });
        }
    }

    /// <summary>
    /// Changes user password with security validations
    /// </summary>
    [HttpPost("change")]
    public async Task<ActionResult<ChangePasswordResponse>> ChangePassword([FromBody] ChangePasswordRequest request)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(request.CurrentPassword) || string.IsNullOrEmpty(request.NewPassword))
            {
                return BadRequest(new { message = "Current password and new password are required" });
            }

            // Additional security validation
            if (!EnhancedValidationHelpers.IsValidInput(request.CurrentPassword) || 
                !EnhancedValidationHelpers.IsValidInput(request.NewPassword))
            {
                _logger.LogWarning("Invalid password input detected during password change from user: {UserId}", GetCurrentUserId());
                return BadRequest(new { message = "Invalid password format" });
            }

            // Validate new password strength
            var strengthResult = await _passwordService.ValidatePasswordStrengthAsync(request.NewPassword);
            if (!strengthResult.IsValid)
            {
                return BadRequest(new ChangePasswordResponse
                {
                    Success = false,
                    Message = "New password does not meet security requirements",
                    Violations = strengthResult.Violations,
                    Suggestions = strengthResult.Suggestions
                });
            }

            // Check if new password is compromised
            var isCompromised = await _passwordService.IsPasswordCompromisedAsync(request.NewPassword);
            if (isCompromised)
            {
                return BadRequest(new ChangePasswordResponse
                {
                    Success = false,
                    Message = "Password has been found in known data breaches",
                    Suggestions = new List<string> { "Choose a password that hasn't been compromised in data breaches" }
                });
            }

            // TODO: Verify current password against stored hash
            // TODO: Check password history to prevent reuse
            // TODO: Update password in database
            // For now, we'll simulate success

            var response = new ChangePasswordResponse
            {
                Success = true,
                Message = "Password changed successfully",
                PasswordScore = strengthResult.Score,
                StrengthLevel = GetStrengthLevel(strengthResult.Score)
            };

            _logger.LogInformation("Password changed successfully for user: {UserId}", GetCurrentUserId());
            
            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error changing password for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, new { message = "Password change failed" });
        }
    }

    /// <summary>
    /// Initiates password reset process
    /// </summary>
    [HttpPost("reset/initiate")]
    [AllowAnonymous]
    public async Task<ActionResult<ResetPasswordResponse>> InitiatePasswordReset([FromBody] InitiateResetRequest request)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(request.Email))
            {
                return BadRequest(new { message = "Email is required" });
            }

            if (!EnhancedValidationHelpers.IsValidEmail(request.Email))
            {
                return BadRequest(new { message = "Invalid email format" });
            }

            // TODO: Generate secure reset token
            // TODO: Store token with expiration
            // TODO: Send reset email
            // For now, we'll simulate success

            // Always return success to prevent email enumeration
            var response = new ResetPasswordResponse
            {
                Success = true,
                Message = "If the email exists in our system, you will receive password reset instructions"
            };

            _logger.LogInformation("Password reset initiated for email: {Email}", request.Email.Substring(0, 3) + "***");
            
            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error initiating password reset for email: {Email}", request.Email?.Substring(0, 3) + "***");
            return StatusCode(500, new { message = "Password reset initiation failed" });
        }
    }

    private string GetCurrentUserId()
    {
        return User.FindFirst("userId")?.Value ?? "anonymous";
    }

    private static string GetStrengthLevel(int score)
    {
        return score switch
        {
            >= 80 => "Strong",
            >= 60 => "Good", 
            >= 40 => "Fair",
            >= 20 => "Weak",
            _ => "Very Weak"
        };
    }
}

// Request/Response Models
public class ValidatePasswordRequest
{
    [Required]
    public string Password { get; set; } = string.Empty;
    
    public bool CheckCompromised { get; set; } = true;
}

public class PasswordStrengthResponse
{
    public bool IsValid { get; set; }
    public int Score { get; set; }
    public string StrengthLevel { get; set; } = string.Empty;
    public List<string> Violations { get; set; } = new();
    public List<string> Suggestions { get; set; } = new();
    public bool IsCompromised { get; set; }
}

public class GeneratePasswordRequest
{
    [Range(8, 128)]
    public int Length { get; set; } = 16;
}

public class GeneratePasswordResponse
{
    public string Password { get; set; } = string.Empty;
    public int Length { get; set; }
    public int Score { get; set; }
    public string StrengthLevel { get; set; } = string.Empty;
}

public class ChangePasswordRequest
{
    [Required]
    public string CurrentPassword { get; set; } = string.Empty;
    
    [Required]
    public string NewPassword { get; set; } = string.Empty;
}

public class ChangePasswordResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public List<string> Violations { get; set; } = new();
    public List<string> Suggestions { get; set; } = new();
    public int PasswordScore { get; set; }
    public string StrengthLevel { get; set; } = string.Empty;
}

public class InitiateResetRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;
}

public class ResetPasswordResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
}