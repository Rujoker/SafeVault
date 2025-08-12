using Microsoft.Extensions.Primitives;
using SafeVault.Utils;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace SafeVault.Middleware;

public class InputValidationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<InputValidationMiddleware> _logger;
    private readonly InputValidationOptions _options;
    
    // Dangerous patterns that should trigger immediate blocking
    private static readonly string[] CriticalPatterns = {
        @"<script[^>]*>.*?</script>",
        @"javascript\s*:",
        @"data\s*:.*base64",
        @"vbscript\s*:",
        @"on\w+\s*=",
        @"expression\s*\(",
        @"(union\s+all\s+select|union\s+select)",
        @"(drop\s+table|truncate\s+table)",
        @"(exec\s*\(|execute\s*\()",
        @"xp_cmdshell",
        @"sp_executesql",
        @"\|\s*(nc|netcat|telnet|ssh)\s+",
        @";\s*(rm\s+-rf|del\s+/f)",
        @"\.\.[\\/].*[\\/]",
        @"%2e%2e[\\/]",
        @"\x00"
    };

    // Content types that should be validated
    private static readonly HashSet<string> ValidatedContentTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "application/json",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
        "text/plain",
        "application/xml",
        "text/xml"
    };

    public InputValidationMiddleware(RequestDelegate next, ILogger<InputValidationMiddleware> logger, IOptions<InputValidationOptions> options)
    {
        _next = next;
        _logger = logger;
        _options = options.Value;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            // Skip validation for certain paths if configured
            if (ShouldSkipValidation(context))
            {
                await _next(context);
                return;
            }

            // Validate request headers
            var headerValidationResult = ValidateHeaders(context.Request.Headers);
            if (!headerValidationResult.IsValid)
            {
                await HandleValidationFailure(context, headerValidationResult.Reason, "headers");
                return;
            }

            // Validate query parameters
            var queryValidationResult = ValidateQueryParameters(context.Request.Query);
            if (!queryValidationResult.IsValid)
            {
                await HandleValidationFailure(context, queryValidationResult.Reason, "query_parameters");
                return;
            }

            // Validate route parameters
            var routeValidationResult = ValidateRouteParameters(context.Request.RouteValues);
            if (!routeValidationResult.IsValid)
            {
                await HandleValidationFailure(context, routeValidationResult.Reason, "route_parameters");
                return;
            }

            // Validate request body if applicable
            if (ShouldValidateBody(context.Request))
            {
                var bodyValidationResult = await ValidateRequestBodyAsync(context);
                if (!bodyValidationResult.IsValid)
                {
                    await HandleValidationFailure(context, bodyValidationResult.Reason, "request_body");
                    return;
                }
            }

            // All validations passed, continue to next middleware
            await _next(context);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in input validation middleware for request {Method} {Path}", 
                context.Request.Method, context.Request.Path);
            
            // Continue processing to avoid breaking the application
            await _next(context);
        }
    }

    private bool ShouldSkipValidation(HttpContext context)
    {
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        
        // Skip validation for certain paths
        var skipPaths = new[]
        {
            "/health",
            "/metrics",
            "/swagger",
            "/_framework",
            "/css/",
            "/js/",
            "/lib/",
            "/images/",
            "/favicon.ico"
        };

        return skipPaths.Any(skipPath => path.StartsWith(skipPath));
    }

    private ValidationResult ValidateHeaders(IHeaderDictionary headers)
    {
        try
        {
            // Check for suspicious headers
            foreach (var header in headers)
            {
                var headerName = header.Key?.ToLowerInvariant() ?? "";
                var headerValue = header.Value.ToString();

                // Validate header name
                if (!IsValidHeaderName(headerName))
                {
                    return new ValidationResult(false, $"Invalid header name: {headerName}");
                }

                // Validate header value
                if (!IsValidHeaderValue(headerValue))
                {
                    return new ValidationResult(false, $"Invalid header value in: {headerName}");
                }

                // Check for injection patterns in header values
                if (ContainsCriticalPatterns(headerValue))
                {
                    return new ValidationResult(false, $"Malicious pattern detected in header: {headerName}");
                }
            }

            // Validate Content-Type if present
            if (headers.ContainsKey("Content-Type"))
            {
                var contentType = headers["Content-Type"].ToString().Split(';')[0].Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(contentType) && !IsValidContentType(contentType))
                {
                    return new ValidationResult(false, $"Invalid Content-Type: {contentType}");
                }
            }

            return new ValidationResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating headers");
            return new ValidationResult(false, "Header validation error");
        }
    }

    private ValidationResult ValidateQueryParameters(IQueryCollection query)
    {
        try
        {
            foreach (var param in query)
            {
                var paramName = param.Key;
                var paramValues = param.Value;

                // Validate parameter name
                if (!IsValidParameterName(paramName))
                {
                    return new ValidationResult(false, $"Invalid query parameter name: {paramName}");
                }

                // Validate parameter values
                foreach (var value in paramValues)
                {
                    if (value == null) continue;

                    // Check length limits
                    if (value.Length > _options.MaxParameterValueLength)
                    {
                        return new ValidationResult(false, $"Query parameter value too long: {paramName}");
                    }

                    // Check for malicious patterns
                    if (ContainsCriticalPatterns(value))
                    {
                        return new ValidationResult(false, $"Malicious pattern detected in query parameter: {paramName}");
                    }

                    // Enhanced validation using existing helpers
                    if (!EnhancedValidationHelpers.IsValidInput(value))
                    {
                        return new ValidationResult(false, $"Invalid input in query parameter: {paramName}");
                    }
                }
            }

            return new ValidationResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating query parameters");
            return new ValidationResult(false, "Query parameter validation error");
        }
    }

    private ValidationResult ValidateRouteParameters(RouteValueDictionary routeValues)
    {
        try
        {
            foreach (var route in routeValues)
            {
                var paramName = route.Key;
                var paramValue = route.Value?.ToString() ?? "";

                // Skip controller and action parameters
                if (paramName.Equals("controller", StringComparison.OrdinalIgnoreCase) ||
                    paramName.Equals("action", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Validate parameter name
                if (!IsValidParameterName(paramName))
                {
                    return new ValidationResult(false, $"Invalid route parameter name: {paramName}");
                }

                // Check length limits
                if (paramValue.Length > _options.MaxParameterValueLength)
                {
                    return new ValidationResult(false, $"Route parameter value too long: {paramName}");
                }

                // Check for malicious patterns
                if (ContainsCriticalPatterns(paramValue))
                {
                    return new ValidationResult(false, $"Malicious pattern detected in route parameter: {paramName}");
                }

                // Enhanced validation for specific parameter types
                if (paramName.ToLowerInvariant().Contains("id") && !IsValidId(paramValue))
                {
                    return new ValidationResult(false, $"Invalid ID format in route parameter: {paramName}");
                }

                if (paramName.ToLowerInvariant().Contains("email") && !EnhancedValidationHelpers.IsValidEmail(paramValue))
                {
                    return new ValidationResult(false, $"Invalid email format in route parameter: {paramName}");
                }
            }

            return new ValidationResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating route parameters");
            return new ValidationResult(false, "Route parameter validation error");
        }
    }

    private bool ShouldValidateBody(HttpRequest request)
    {
        // Only validate body for certain HTTP methods and content types
        var method = request.Method?.ToUpperInvariant();
        if (method != "POST" && method != "PUT" && method != "PATCH")
        {
            return false;
        }

        if (request.ContentLength == 0)
        {
            return false;
        }

        var contentType = request.ContentType?.Split(';')[0].Trim().ToLowerInvariant() ?? "";
        return ValidatedContentTypes.Contains(contentType);
    }

    private async Task<ValidationResult> ValidateRequestBodyAsync(HttpContext context)
    {
        try
        {
            var request = context.Request;
            
            // Check content length limits
            if (request.ContentLength > _options.MaxRequestBodySize)
            {
                return new ValidationResult(false, "Request body too large");
            }

            // Enable buffering to read the body
            request.EnableBuffering();

            using var reader = new StreamReader(request.Body, Encoding.UTF8, leaveOpen: true);
            var body = await reader.ReadToEndAsync();
            
            // Reset the stream position for the next middleware
            request.Body.Position = 0;

            if (string.IsNullOrEmpty(body))
            {
                return new ValidationResult(true, null);
            }

            // Check for critical malicious patterns
            if (ContainsCriticalPatterns(body))
            {
                return new ValidationResult(false, "Malicious pattern detected in request body");
            }

            // Validate based on content type
            var contentType = request.ContentType?.Split(';')[0].Trim().ToLowerInvariant() ?? "";
            
            switch (contentType)
            {
                case "application/json":
                    return ValidateJsonBody(body);
                    
                case "application/x-www-form-urlencoded":
                    return ValidateFormBody(body);
                    
                case "text/plain":
                case "text/xml":
                case "application/xml":
                    return ValidateTextBody(body);
                    
                default:
                    return new ValidationResult(true, null);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating request body");
            return new ValidationResult(false, "Request body validation error");
        }
    }

    private ValidationResult ValidateJsonBody(string jsonBody)
    {
        try
        {
            // Validate JSON structure
            using var document = JsonDocument.Parse(jsonBody);
            
            // Recursively validate JSON values
            return ValidateJsonElement(document.RootElement);
        }
        catch (JsonException)
        {
            return new ValidationResult(false, "Invalid JSON format");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating JSON body");
            return new ValidationResult(false, "JSON validation error");
        }
    }

    private ValidationResult ValidateJsonElement(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var stringValue = element.GetString() ?? "";
                if (ContainsCriticalPatterns(stringValue) || !EnhancedValidationHelpers.IsValidInput(stringValue))
                {
                    return new ValidationResult(false, "Invalid string value in JSON");
                }
                break;
                
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    // Validate property name
                    if (!IsValidPropertyName(property.Name))
                    {
                        return new ValidationResult(false, $"Invalid property name: {property.Name}");
                    }
                    
                    // Recursively validate property value
                    var propertyValidation = ValidateJsonElement(property.Value);
                    if (!propertyValidation.IsValid)
                    {
                        return propertyValidation;
                    }
                }
                break;
                
            case JsonValueKind.Array:
                foreach (var arrayElement in element.EnumerateArray())
                {
                    var elementValidation = ValidateJsonElement(arrayElement);
                    if (!elementValidation.IsValid)
                    {
                        return elementValidation;
                    }
                }
                break;
        }

        return new ValidationResult(true, null);
    }

    private ValidationResult ValidateFormBody(string formBody)
    {
        try
        {
            var formData = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(formBody);
            
            foreach (var field in formData)
            {
                var fieldName = field.Key;
                var fieldValues = field.Value;

                if (!IsValidParameterName(fieldName))
                {
                    return new ValidationResult(false, $"Invalid form field name: {fieldName}");
                }

                foreach (var value in fieldValues)
                {
                    if (value == null) continue;
                    
                    if (value.Length > _options.MaxParameterValueLength)
                    {
                        return new ValidationResult(false, $"Form field value too long: {fieldName}");
                    }

                    if (ContainsCriticalPatterns(value) || !EnhancedValidationHelpers.IsValidInput(value))
                    {
                        return new ValidationResult(false, $"Invalid value in form field: {fieldName}");
                    }
                }
            }

            return new ValidationResult(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error validating form body");
            return new ValidationResult(false, "Form body validation error");
        }
    }

    private ValidationResult ValidateTextBody(string textBody)
    {
        if (ContainsCriticalPatterns(textBody))
        {
            return new ValidationResult(false, "Malicious pattern detected in text body");
        }

        if (!EnhancedValidationHelpers.IsValidInput(textBody))
        {
            return new ValidationResult(false, "Invalid text content");
        }

        return new ValidationResult(true, null);
    }

    private bool ContainsCriticalPatterns(string input)
    {
        if (string.IsNullOrEmpty(input)) return false;

        var inputLower = input.ToLowerInvariant();
        
        foreach (var pattern in CriticalPatterns)
        {
            if (Regex.IsMatch(inputLower, pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled))
            {
                return true;
            }
        }

        return false;
    }

    private bool IsValidHeaderName(string headerName)
    {
        if (string.IsNullOrEmpty(headerName)) return false;
        
        // HTTP header names should contain only visible ASCII characters
        return headerName.All(c => c >= 33 && c <= 126 && c != ':');
    }

    private bool IsValidHeaderValue(string headerValue)
    {
        if (string.IsNullOrEmpty(headerValue)) return true;
        
        // Header values should not contain control characters (except tab)
        return headerValue.All(c => c >= 32 || c == 9);
    }

    private bool IsValidContentType(string contentType)
    {
        var allowedContentTypes = new[]
        {
            "application/json",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "text/plain",
            "text/html",
            "application/xml",
            "text/xml"
        };

        return allowedContentTypes.Contains(contentType);
    }

    private bool IsValidParameterName(string paramName)
    {
        if (string.IsNullOrEmpty(paramName)) return false;
        
        // Parameter names should be alphanumeric with underscores and dashes
        return Regex.IsMatch(paramName, @"^[a-zA-Z0-9_\-\.]{1,100}$");
    }

    private bool IsValidPropertyName(string propertyName)
    {
        if (string.IsNullOrEmpty(propertyName)) return false;
        
        // JSON property names should be reasonable
        return Regex.IsMatch(propertyName, @"^[a-zA-Z0-9_\-\.]{1,100}$") && 
               !ContainsCriticalPatterns(propertyName);
    }

    private bool IsValidId(string id)
    {
        if (string.IsNullOrEmpty(id)) return false;
        
        // IDs can be integers or GUIDs
        return int.TryParse(id, out _) || Guid.TryParse(id, out _);
    }

    private async Task HandleValidationFailure(HttpContext context, string reason, string source)
    {
        var clientIp = GetClientIpAddress(context);
        
        _logger.LogWarning("Input validation failed for {Method} {Path} from {ClientIP}. Source: {Source}, Reason: {Reason}",
            context.Request.Method, context.Request.Path, MaskIpAddress(clientIp), source, reason);

        // Return appropriate error response
        context.Response.StatusCode = 400;
        context.Response.ContentType = "application/json";

        var errorResponse = new
        {
            error = "Invalid input",
            message = "The request contains invalid or potentially malicious input.",
            timestamp = DateTime.UtcNow
        };

        await context.Response.WriteAsync(JsonSerializer.Serialize(errorResponse));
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

public class ValidationResult
{
    public bool IsValid { get; }
    public string? Reason { get; }

    public ValidationResult(bool isValid, string? reason)
    {
        IsValid = isValid;
        Reason = reason;
    }
}

public class InputValidationOptions
{
    public const string SectionName = "InputValidation";
    
    public int MaxParameterValueLength { get; set; } = 10000;
    public int MaxRequestBodySize { get; set; } = 10 * 1024 * 1024; // 10MB
    public bool EnableStrictValidation { get; set; } = true;
    public string[] SkipValidationPaths { get; set; } = Array.Empty<string>();
    public bool LogValidationFailures { get; set; } = true;
}

public static class InputValidationMiddlewareExtensions
{
    public static IApplicationBuilder UseInputValidation(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<InputValidationMiddleware>();
    }
}