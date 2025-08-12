using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using SafeVault.Utils;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace SafeVault.Filters;

/// <summary>
/// Action filter that provides comprehensive input validation and sanitization
/// </summary>
public class ValidationActionFilter : IActionFilter, IOrderedFilter
{
    private readonly ILogger<ValidationActionFilter> _logger;
    
    public int Order => -1000; // Execute early in the pipeline

    public ValidationActionFilter(ILogger<ValidationActionFilter> logger)
    {
        _logger = logger;
    }

    public void OnActionExecuting(ActionExecutingContext context)
    {
        try
        {
            // Validate route parameters
            var routeValidation = ValidateRouteParameters(context);
            if (!routeValidation.IsValid)
            {
                HandleValidationFailure(context, routeValidation.ErrorMessage, "route_parameters");
                return;
            }

            // Validate action arguments
            var argumentValidation = ValidateActionArguments(context);
            if (!argumentValidation.IsValid)
            {
                HandleValidationFailure(context, argumentValidation.ErrorMessage, "action_arguments");
                return;
            }

            // Check ModelState for validation errors
            if (!context.ModelState.IsValid)
            {
                var validationErrors = GetModelStateErrors(context.ModelState);
                HandleValidationFailure(context, "Model validation failed", "model_state", validationErrors);
                return;
            }

            // Additional security checks for specific parameter types
            var securityValidation = PerformSecurityValidation(context);
            if (!securityValidation.IsValid)
            {
                HandleValidationFailure(context, securityValidation.ErrorMessage, "security_validation");
                return;
            }

            _logger.LogDebug("Validation passed for {Controller}.{Action}", 
                context.RouteData.Values["controller"], 
                context.RouteData.Values["action"]);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in validation action filter for {Controller}.{Action}", 
                context.RouteData.Values["controller"], 
                context.RouteData.Values["action"]);
            
            // Don't block the request on filter errors, but log them
        }
    }

    public void OnActionExecuted(ActionExecutedContext context)
    {
        // Post-action validation if needed
        // Currently not implemented but could be used for response validation
    }

    private ValidationFilterResult ValidateRouteParameters(ActionExecutingContext context)
    {
        try
        {
            foreach (var routeValue in context.RouteData.Values)
            {
                if (routeValue.Key.Equals("controller", StringComparison.OrdinalIgnoreCase) ||
                    routeValue.Key.Equals("action", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var paramValue = routeValue.Value?.ToString() ?? "";
                
                // Check for basic injection patterns
                if (!EnhancedValidationHelpers.IsValidInput(paramValue))
                {
                    return new ValidationFilterResult(false, $"Invalid route parameter: {routeValue.Key}");
                }

                // Specific validations based on parameter name
                if (routeValue.Key.ToLowerInvariant().Contains("id"))
                {
                    if (!IsValidId(paramValue))
                    {
                        return new ValidationFilterResult(false, $"Invalid ID format in route parameter: {routeValue.Key}");
                    }
                }

                if (routeValue.Key.ToLowerInvariant().Contains("email"))
                {
                    if (!EnhancedValidationHelpers.IsValidEmail(paramValue))
                    {
                        return new ValidationFilterResult(false, $"Invalid email format in route parameter: {routeValue.Key}");
                    }
                }
            }

            return new ValidationFilterResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating route parameters");
            return new ValidationFilterResult(false, "Route parameter validation error");
        }
    }

    private ValidationFilterResult ValidateActionArguments(ActionExecutingContext context)
    {
        try
        {
            foreach (var argument in context.ActionArguments)
            {
                var paramName = argument.Key;
                var paramValue = argument.Value;

                if (paramValue == null) continue;

                // Validate different types of arguments
                var validationResult = paramValue switch
                {
                    string stringValue => ValidateStringArgument(paramName, stringValue),
                    IEnumerable<string> stringCollection => ValidateStringCollection(paramName, stringCollection),
                    _ => ValidateComplexArgument(paramName, paramValue)
                };

                if (!validationResult.IsValid)
                {
                    return validationResult;
                }
            }

            return new ValidationFilterResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating action arguments");
            return new ValidationFilterResult(false, "Action argument validation error");
        }
    }

    private ValidationFilterResult ValidateStringArgument(string paramName, string value)
    {
        // Basic input validation
        if (!EnhancedValidationHelpers.IsValidInput(value))
        {
            return new ValidationFilterResult(false, $"Invalid input in parameter: {paramName}");
        }

        // Parameter-specific validations
        var lowerParamName = paramName.ToLowerInvariant();
        
        if (lowerParamName.Contains("email") && !EnhancedValidationHelpers.IsValidEmail(value))
        {
            return new ValidationFilterResult(false, $"Invalid email format in parameter: {paramName}");
        }

        if (lowerParamName.Contains("phone") && !EnhancedValidationHelpers.IsValidPhoneNumber(value))
        {
            return new ValidationFilterResult(false, $"Invalid phone number format in parameter: {paramName}");
        }

        if (lowerParamName.Contains("url") && !EnhancedValidationHelpers.IsValidUrl(value))
        {
            return new ValidationFilterResult(false, $"Invalid URL format in parameter: {paramName}");
        }

        if ((lowerParamName.Contains("id") || lowerParamName.Contains("guid")) && !IsValidId(value))
        {
            return new ValidationFilterResult(false, $"Invalid ID format in parameter: {paramName}");
        }

        return new ValidationFilterResult(true, null);
    }

    private ValidationFilterResult ValidateStringCollection(string paramName, IEnumerable<string> values)
    {
        foreach (var value in values)
        {
            if (value != null)
            {
                var result = ValidateStringArgument($"{paramName}[]", value);
                if (!result.IsValid)
                {
                    return result;
                }
            }
        }

        return new ValidationFilterResult(true, null);
    }

    private ValidationFilterResult ValidateComplexArgument(string paramName, object value)
    {
        try
        {
            // For complex objects, validate their string properties using reflection
            var properties = value.GetType().GetProperties()
                .Where(p => p.PropertyType == typeof(string) && p.CanRead);

            foreach (var property in properties)
            {
                var propertyValue = property.GetValue(value) as string;
                if (!string.IsNullOrEmpty(propertyValue))
                {
                    var result = ValidateStringArgument($"{paramName}.{property.Name}", propertyValue);
                    if (!result.IsValid)
                    {
                        return result;
                    }
                }
            }

            // Also validate if the object can be serialized safely (prevents exotic attacks)
            var jsonOptions = new JsonSerializerOptions
            {
                MaxDepth = 10, // Prevent deeply nested objects
                PropertyNameCaseInsensitive = true
            };

            try
            {
                var json = JsonSerializer.Serialize(value, jsonOptions);
                if (json.Length > 1024 * 1024) // 1MB limit
                {
                    return new ValidationFilterResult(false, $"Complex argument too large: {paramName}");
                }
            }
            catch (JsonException)
            {
                return new ValidationFilterResult(false, $"Complex argument not serializable: {paramName}");
            }

            return new ValidationFilterResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating complex argument: {ParamName}", paramName);
            return new ValidationFilterResult(false, $"Complex argument validation error: {paramName}");
        }
    }

    private ValidationFilterResult PerformSecurityValidation(ActionExecutingContext context)
    {
        try
        {
            var controllerName = context.RouteData.Values["controller"]?.ToString()?.ToLowerInvariant() ?? "";
            var actionName = context.RouteData.Values["action"]?.ToString()?.ToLowerInvariant() ?? "";

            // Special validation for sensitive operations
            if (IsSensitiveOperation(controllerName, actionName))
            {
                // Additional validation for sensitive operations
                var userAgent = context.HttpContext.Request.Headers["User-Agent"].ToString();
                if (string.IsNullOrEmpty(userAgent) || IsUserAgentSuspicious(userAgent))
                {
                    return new ValidationFilterResult(false, "Suspicious request detected for sensitive operation");
                }

                // Check for common attack patterns in headers
                foreach (var header in context.HttpContext.Request.Headers)
                {
                    if (ContainsSuspiciousPatterns(header.Value.ToString()))
                    {
                        return new ValidationFilterResult(false, $"Suspicious pattern detected in header: {header.Key}");
                    }
                }
            }

            // Validate file operations
            if (actionName.Contains("upload") || actionName.Contains("file"))
            {
                // Add file-specific validations
                var contentType = context.HttpContext.Request.ContentType ?? "";
                if (!IsValidFileUploadContentType(contentType))
                {
                    return new ValidationFilterResult(false, "Invalid content type for file operation");
                }
            }

            return new ValidationFilterResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error in security validation");
            return new ValidationFilterResult(false, "Security validation error");
        }
    }

    private bool IsValidId(string id)
    {
        if (string.IsNullOrEmpty(id)) return false;
        
        // Allow integers, GUIDs, or alphanumeric identifiers
        return int.TryParse(id, out _) || 
               Guid.TryParse(id, out _) ||
               System.Text.RegularExpressions.Regex.IsMatch(id, @"^[a-zA-Z0-9_\-]{1,50}$");
    }

    private bool IsSensitiveOperation(string controller, string action)
    {
        var sensitiveOperations = new Dictionary<string, string[]>
        {
            ["account"] = new[] { "register", "login", "changepassword", "resetpassword" },
            ["admin"] = new[] { "delete", "create", "update", "assign", "revoke" },
            ["user"] = new[] { "delete", "create", "promote", "demote" },
            ["role"] = new[] { "assign", "remove", "create", "delete" },
            ["token"] = new[] { "refresh", "revoke", "generate" },
            ["password"] = new[] { "change", "reset", "validate" }
        };

        return sensitiveOperations.ContainsKey(controller) && 
               sensitiveOperations[controller].Contains(action);
    }

    private bool IsUserAgentSuspicious(string userAgent)
    {
        var suspiciousPatterns = new[]
        {
            "bot", "crawler", "scraper", "spider", "curl", "wget", 
            "python-requests", "java", "go-http", "scanner"
        };

        var userAgentLower = userAgent.ToLowerInvariant();
        return suspiciousPatterns.Any(pattern => userAgentLower.Contains(pattern));
    }

    private bool ContainsSuspiciousPatterns(string input)
    {
        if (string.IsNullOrEmpty(input)) return false;

        var suspiciousPatterns = new[]
        {
            "<script", "javascript:", "vbscript:", "onload=", "onerror=",
            "union select", "drop table", "exec(", "xp_cmdshell",
            "../", "..\\", "%2e%2e", "cmd.exe", "powershell"
        };

        var inputLower = input.ToLowerInvariant();
        return suspiciousPatterns.Any(pattern => inputLower.Contains(pattern));
    }

    private bool IsValidFileUploadContentType(string contentType)
    {
        if (string.IsNullOrEmpty(contentType)) return false;

        var allowedContentTypes = new[]
        {
            "multipart/form-data",
            "application/octet-stream",
            "image/jpeg", "image/png", "image/gif", "image/webp",
            "application/pdf",
            "text/plain", "text/csv",
            "application/json", "application/xml"
        };

        var baseContentType = contentType.Split(';')[0].Trim().ToLowerInvariant();
        return allowedContentTypes.Contains(baseContentType);
    }

    private List<string> GetModelStateErrors(ModelStateDictionary modelState)
    {
        var errors = new List<string>();
        
        foreach (var state in modelState)
        {
            foreach (var error in state.Value.Errors)
            {
                var errorMessage = !string.IsNullOrEmpty(error.ErrorMessage) 
                    ? error.ErrorMessage 
                    : error.Exception?.Message ?? "Unknown validation error";
                
                errors.Add($"{state.Key}: {errorMessage}");
            }
        }

        return errors;
    }

    private void HandleValidationFailure(ActionExecutingContext context, string message, string source, List<string>? details = null)
    {
        var clientIp = GetClientIpAddress(context.HttpContext);
        
        _logger.LogWarning("Validation failed for {Controller}.{Action} from {ClientIP}. Source: {Source}, Message: {Message}", 
            context.RouteData.Values["controller"], 
            context.RouteData.Values["action"],
            MaskIpAddress(clientIp), 
            source, 
            message);

        if (details?.Any() == true)
        {
            _logger.LogWarning("Validation details: {Details}", string.Join("; ", details));
        }

        var errorResponse = new
        {
            error = "Validation Failed",
            message = "The request contains invalid input.",
            details = details?.Take(5).ToArray(), // Limit details to prevent information leakage
            timestamp = DateTime.UtcNow
        };

        context.Result = new BadRequestObjectResult(errorResponse);
    }

    private string GetClientIpAddress(HttpContext context)
    {
        var xForwardedFor = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
        {
            return xForwardedFor.Split(',').FirstOrDefault()?.Trim() ?? "unknown";
        }

        var xRealIp = context.Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xRealIp))
        {
            return xRealIp;
        }

        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private string MaskIpAddress(string ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress)) return "unknown";
        
        var parts = ipAddress.Split('.');
        if (parts.Length == 4)
        {
            return $"{parts[0]}.{parts[1]}.xxx.xxx";
        }
        
        return ipAddress.Length > 8 ? ipAddress.Substring(0, 8) + "..." : ipAddress;
    }
}

public class ValidationFilterResult
{
    public bool IsValid { get; }
    public string? ErrorMessage { get; }

    public ValidationFilterResult(bool isValid, string? errorMessage)
    {
        IsValid = isValid;
        ErrorMessage = errorMessage;
    }
}

/// <summary>
/// Attribute to apply validation filter to specific controllers or actions
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public class ValidateInputAttribute : Attribute, IFilterFactory
{
    public bool IsReusable => true;

    public IFilterMetadata CreateInstance(IServiceProvider serviceProvider)
    {
        return serviceProvider.GetRequiredService<ValidationActionFilter>();
    }
}

/// <summary>
/// Attribute to skip validation for specific controllers or actions
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public class SkipInputValidationAttribute : Attribute
{
}

public static class ValidationActionFilterExtensions
{
    public static IServiceCollection AddInputValidationFilter(this IServiceCollection services)
    {
        services.AddScoped<ValidationActionFilter>();
        return services;
    }
}