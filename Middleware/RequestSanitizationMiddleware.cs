using Microsoft.Extensions.Primitives;
using SafeVault.Utils;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace SafeVault.Middleware;

public class RequestSanitizationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RequestSanitizationMiddleware> _logger;
    private readonly RequestSanitizationOptions _options;

    public RequestSanitizationMiddleware(
        RequestDelegate next, 
        ILogger<RequestSanitizationMiddleware> logger,
        IOptions<RequestSanitizationOptions> options)
    {
        _next = next;
        _logger = logger;
        _options = options.Value;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            if (ShouldSanitizeRequest(context))
            {
                await SanitizeRequestAsync(context);
            }

            await _next(context);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in request sanitization middleware for {Method} {Path}", 
                context.Request.Method, context.Request.Path);
            
            // Continue processing to avoid breaking the application
            await _next(context);
        }
    }

    private bool ShouldSanitizeRequest(HttpContext context)
    {
        // Skip sanitization for certain paths
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        
        var skipPaths = new[]
        {
            "/health", "/metrics", "/swagger", "/_framework",
            "/css/", "/js/", "/lib/", "/images/", "/favicon.ico"
        };

        if (skipPaths.Any(skipPath => path.StartsWith(skipPath)))
        {
            return false;
        }

        // Only sanitize requests with potentially dangerous content
        var method = context.Request.Method?.ToUpperInvariant();
        return method == "POST" || method == "PUT" || method == "PATCH" || 
               context.Request.Query.Count > 0;
    }

    private async Task SanitizeRequestAsync(HttpContext context)
    {
        var sanitizationApplied = false;

        // Sanitize query parameters
        if (context.Request.Query.Count > 0)
        {
            var sanitizedQuery = SanitizeQueryParameters(context.Request.Query);
            if (sanitizedQuery.HasChanges)
            {
                // Replace the query collection (this requires creating a new request)
                ReplaceQueryString(context, sanitizedQuery.SanitizedValues);
                sanitizationApplied = true;
            }
        }

        // Sanitize request headers (be very careful here)
        if (_options.SanitizeHeaders)
        {
            var headerSanitization = SanitizeHeaders(context.Request.Headers);
            if (headerSanitization.HasChanges)
            {
                ApplyHeaderSanitization(context, headerSanitization.SanitizedHeaders);
                sanitizationApplied = true;
            }
        }

        // Sanitize request body
        if (ShouldSanitizeBody(context.Request))
        {
            var bodySanitization = await SanitizeRequestBodyAsync(context);
            if (bodySanitization.HasChanges)
            {
                await ReplaceRequestBodyAsync(context, bodySanitization.SanitizedBody);
                sanitizationApplied = true;
            }
        }

        if (sanitizationApplied && _options.LogSanitization)
        {
            var clientIp = GetClientIpAddress(context);
            _logger.LogInformation("Request sanitization applied for {Method} {Path} from {ClientIP}", 
                context.Request.Method, context.Request.Path, MaskIpAddress(clientIp));
        }
    }

    private SanitizationResult<Dictionary<string, StringValues>> SanitizeQueryParameters(IQueryCollection query)
    {
        var sanitized = new Dictionary<string, StringValues>();
        var hasChanges = false;

        foreach (var param in query)
        {
            var paramName = param.Key;
            var paramValues = param.Value;
            var sanitizedValues = new List<string>();

            foreach (var value in paramValues)
            {
                if (value == null)
                {
                    sanitizedValues.Add(string.Empty);
                    continue;
                }

                var sanitizedValue = SanitizeString(value, SanitizationType.QueryParameter);
                sanitizedValues.Add(sanitizedValue);

                if (sanitizedValue != value)
                {
                    hasChanges = true;
                }
            }

            sanitized[paramName] = new StringValues(sanitizedValues.ToArray());
        }

        return new SanitizationResult<Dictionary<string, StringValues>>(sanitized, hasChanges);
    }

    private SanitizationResult<Dictionary<string, string>> SanitizeHeaders(IHeaderDictionary headers)
    {
        var sanitized = new Dictionary<string, string>();
        var hasChanges = false;

        // Only sanitize specific headers that might contain user input
        var sanitizableHeaders = new[] { "User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP" };

        foreach (var header in headers)
        {
            if (sanitizableHeaders.Contains(header.Key, StringComparer.OrdinalIgnoreCase))
            {
                var originalValue = header.Value.ToString();
                var sanitizedValue = SanitizeString(originalValue, SanitizationType.Header);
                
                sanitized[header.Key] = sanitizedValue;
                
                if (sanitizedValue != originalValue)
                {
                    hasChanges = true;
                }
            }
        }

        return new SanitizationResult<Dictionary<string, string>>(sanitized, hasChanges);
    }

    private bool ShouldSanitizeBody(HttpRequest request)
    {
        if (request.ContentLength == 0) return false;

        var contentType = request.ContentType?.Split(';')[0].Trim().ToLowerInvariant() ?? "";
        var sanitizableTypes = new[]
        {
            "application/json",
            "application/x-www-form-urlencoded",
            "text/plain",
            "text/xml",
            "application/xml"
        };

        return sanitizableTypes.Contains(contentType);
    }

    private async Task<SanitizationResult<string>> SanitizeRequestBodyAsync(HttpContext context)
    {
        var request = context.Request;
        
        // Enable buffering to read the body
        request.EnableBuffering();
        
        using var reader = new StreamReader(request.Body, Encoding.UTF8, leaveOpen: true);
        var originalBody = await reader.ReadToEndAsync();
        
        // Reset position for next middleware
        request.Body.Position = 0;

        if (string.IsNullOrEmpty(originalBody))
        {
            return new SanitizationResult<string>(originalBody, false);
        }

        var contentType = request.ContentType?.Split(';')[0].Trim().ToLowerInvariant() ?? "";
        
        var sanitizedBody = contentType switch
        {
            "application/json" => SanitizeJsonBody(originalBody),
            "application/x-www-form-urlencoded" => SanitizeFormBody(originalBody),
            "text/plain" or "text/xml" or "application/xml" => SanitizeString(originalBody, SanitizationType.TextBody),
            _ => originalBody
        };

        return new SanitizationResult<string>(sanitizedBody, sanitizedBody != originalBody);
    }

    private string SanitizeJsonBody(string jsonBody)
    {
        try
        {
            using var document = JsonDocument.Parse(jsonBody);
            var sanitizedJson = SanitizeJsonElement(document.RootElement);
            return JsonSerializer.Serialize(sanitizedJson, new JsonSerializerOptions { WriteIndented = false });
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to parse JSON body for sanitization, applying string sanitization");
            return SanitizeString(jsonBody, SanitizationType.JsonBody);
        }
    }

    private object? SanitizeJsonElement(JsonElement element)
    {
        return element.ValueKind switch
        {
            JsonValueKind.String => SanitizeString(element.GetString() ?? "", SanitizationType.JsonValue),
            JsonValueKind.Object => SanitizeJsonObject(element),
            JsonValueKind.Array => SanitizeJsonArray(element),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => element.GetDecimal(),
            JsonValueKind.Null => null,
            _ => element.GetRawText()
        };
    }

    private Dictionary<string, object?> SanitizeJsonObject(JsonElement element)
    {
        var result = new Dictionary<string, object?>();
        
        foreach (var property in element.EnumerateObject())
        {
            var sanitizedKey = SanitizeString(property.Name, SanitizationType.PropertyName);
            var sanitizedValue = SanitizeJsonElement(property.Value);
            result[sanitizedKey] = sanitizedValue;
        }

        return result;
    }

    private List<object?> SanitizeJsonArray(JsonElement element)
    {
        var result = new List<object?>();
        
        foreach (var arrayElement in element.EnumerateArray())
        {
            result.Add(SanitizeJsonElement(arrayElement));
        }

        return result;
    }

    private string SanitizeFormBody(string formBody)
    {
        try
        {
            var formData = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(formBody);
            var sanitizedPairs = new List<string>();

            foreach (var field in formData)
            {
                var fieldName = Uri.EscapeDataString(SanitizeString(field.Key, SanitizationType.FormFieldName));
                
                foreach (var value in field.Value)
                {
                    var sanitizedValue = Uri.EscapeDataString(SanitizeString(value ?? "", SanitizationType.FormFieldValue));
                    sanitizedPairs.Add($"{fieldName}={sanitizedValue}");
                }
            }

            return string.Join("&", sanitizedPairs);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse form body for sanitization, applying string sanitization");
            return SanitizeString(formBody, SanitizationType.FormBody);
        }
    }

    private string SanitizeString(string input, SanitizationType type)
    {
        if (string.IsNullOrEmpty(input)) return input;

        var sanitized = input;

        // Remove null bytes and other dangerous control characters
        sanitized = RemoveControlCharacters(sanitized);

        // Apply HTML encoding for text content
        if (type == SanitizationType.JsonValue || type == SanitizationType.FormFieldValue || type == SanitizationType.TextBody)
        {
            sanitized = HtmlEncode(sanitized);
        }

        // Remove or replace dangerous patterns based on type
        sanitized = type switch
        {
            SanitizationType.QueryParameter => SanitizeQueryParameterValue(sanitized),
            SanitizationType.FormFieldValue => SanitizeFormFieldValue(sanitized),
            SanitizationType.JsonValue => SanitizeJsonStringValue(sanitized),
            SanitizationType.Header => SanitizeHeaderValue(sanitized),
            SanitizationType.PropertyName => SanitizePropertyName(sanitized),
            SanitizationType.FormFieldName => SanitizeFieldName(sanitized),
            _ => SanitizeGeneral(sanitized)
        };

        // Enforce length limits
        if (sanitized.Length > _options.MaxStringLength)
        {
            sanitized = sanitized.Substring(0, _options.MaxStringLength);
        }

        return sanitized;
    }

    private string RemoveControlCharacters(string input)
    {
        if (string.IsNullOrEmpty(input)) return input;

        var result = new StringBuilder(input.Length);
        
        foreach (char c in input)
        {
            if (char.IsControl(c))
            {
                // Allow specific whitespace characters
                if (c == '\t' || c == '\n' || c == '\r')
                {
                    result.Append(c);
                }
                // Replace other control characters with space
                else
                {
                    result.Append(' ');
                }
            }
            else
            {
                result.Append(c);
            }
        }

        return result.ToString();
    }

    private string HtmlEncode(string input)
    {
        return System.Net.WebUtility.HtmlEncode(input);
    }

    private string SanitizeQueryParameterValue(string input)
    {
        // Remove dangerous SQL and script patterns
        var sanitized = Regex.Replace(input, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"(union\s+select|drop\s+table|insert\s+into|delete\s+from)", "", RegexOptions.IgnoreCase);
        return sanitized.Trim();
    }

    private string SanitizeFormFieldValue(string input)
    {
        // Similar to query parameter but preserve more formatting
        var sanitized = Regex.Replace(input, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        return sanitized;
    }

    private string SanitizeJsonStringValue(string input)
    {
        // More conservative sanitization for JSON values
        var sanitized = input;
        
        // Remove script tags and javascript: URLs
        sanitized = Regex.Replace(sanitized, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"data\s*:\s*text/html", "data:text/plain", RegexOptions.IgnoreCase);
        
        return sanitized;
    }

    private string SanitizeHeaderValue(string input)
    {
        // Very conservative sanitization for headers
        return Regex.Replace(input, @"[<>""']", "", RegexOptions.IgnoreCase);
    }

    private string SanitizePropertyName(string input)
    {
        // Only allow alphanumeric and safe characters for property names
        return Regex.Replace(input, @"[^\w\-_\.]", "", RegexOptions.IgnoreCase);
    }

    private string SanitizeFieldName(string input)
    {
        // Only allow alphanumeric and safe characters for field names
        return Regex.Replace(input, @"[^\w\-_]", "", RegexOptions.IgnoreCase);
    }

    private string SanitizeGeneral(string input)
    {
        // General sanitization for unspecified content
        var sanitized = Regex.Replace(input, @"<script[^>]*>.*?</script>", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        sanitized = Regex.Replace(sanitized, @"on\w+\s*=", "", RegexOptions.IgnoreCase);
        return sanitized;
    }

    private void ReplaceQueryString(HttpContext context, Dictionary<string, StringValues> sanitizedQuery)
    {
        // Create new query string
        var queryString = Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("", sanitizedQuery);
        context.Request.QueryString = new QueryString(queryString);
    }

    private void ApplyHeaderSanitization(HttpContext context, Dictionary<string, string> sanitizedHeaders)
    {
        foreach (var header in sanitizedHeaders)
        {
            if (context.Request.Headers.ContainsKey(header.Key))
            {
                context.Request.Headers[header.Key] = header.Value;
            }
        }
    }

    private async Task ReplaceRequestBodyAsync(HttpContext context, string sanitizedBody)
    {
        var bytes = Encoding.UTF8.GetBytes(sanitizedBody);
        var stream = new MemoryStream(bytes);
        
        context.Request.Body = stream;
        context.Request.ContentLength = bytes.Length;
    }

    private string GetClientIpAddress(HttpContext context)
    {
        var xForwardedFor = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
        {
            return xForwardedFor.Split(',').FirstOrDefault()?.Trim() ?? "unknown";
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

public class SanitizationResult<T>
{
    public T SanitizedData { get; }
    public bool HasChanges { get; }

    public SanitizationResult(T sanitizedData, bool hasChanges)
    {
        SanitizedData = sanitizedData;
        HasChanges = hasChanges;
    }

    // For backward compatibility with different property names
    public T SanitizedValues => SanitizedData;
    public T SanitizedHeaders => SanitizedData;
    public T SanitizedBody => SanitizedData;
}

public enum SanitizationType
{
    QueryParameter,
    FormFieldName,
    FormFieldValue,
    FormBody,
    JsonValue,
    JsonBody,
    TextBody,
    Header,
    PropertyName,
    General
}

public class RequestSanitizationOptions
{
    public const string SectionName = "RequestSanitization";
    
    public bool EnableSanitization { get; set; } = true;
    public bool SanitizeHeaders { get; set; } = false; // Disabled by default as it can break functionality
    public bool LogSanitization { get; set; } = true;
    public int MaxStringLength { get; set; } = 10000;
    public string[] SkipPaths { get; set; } = Array.Empty<string>();
}

public static class RequestSanitizationMiddlewareExtensions
{
    public static IApplicationBuilder UseRequestSanitization(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<RequestSanitizationMiddleware>();
    }
}