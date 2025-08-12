using Microsoft.Extensions.Options;
using SafeVault.Models;

namespace SafeVault.Authorization.Middleware;

public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SecurityHeadersOptions _options;
    private readonly ILogger<SecurityHeadersMiddleware> _logger;

    public SecurityHeadersMiddleware(
        RequestDelegate next, 
        IOptions<SecurityHeadersOptions> options,
        ILogger<SecurityHeadersMiddleware> logger)
    {
        _next = next;
        _options = options.Value;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Add security headers before processing the request
        AddSecurityHeaders(context);

        // Enforce HTTPS
        if (_options.RequireHttps && !context.Request.IsHttps)
        {
            _logger.LogWarning("HTTP request detected, redirecting to HTTPS: {Path}", context.Request.Path);
            
            var httpsUrl = $"https://{context.Request.Host}{context.Request.PathBase}{context.Request.Path}{context.Request.QueryString}";
            context.Response.Redirect(httpsUrl, permanent: true);
            return;
        }

        await _next(context);
    }

    private void AddSecurityHeaders(HttpContext context)
    {
        var headers = context.Response.Headers;

        // HTTP Strict Transport Security (HSTS)
        if (_options.EnableHsts && context.Request.IsHttps)
        {
            var hstsValue = $"max-age={_options.HstsMaxAge}";
            if (_options.HstsIncludeSubDomains)
                hstsValue += "; includeSubDomains";
            if (_options.HstsPreload)
                hstsValue += "; preload";
            
            headers["Strict-Transport-Security"] = hstsValue;
        }

        // Content Security Policy (CSP)
        if (!string.IsNullOrEmpty(_options.ContentSecurityPolicy))
        {
            headers["Content-Security-Policy"] = _options.ContentSecurityPolicy;
        }

        // X-Content-Type-Options
        headers["X-Content-Type-Options"] = "nosniff";

        // X-Frame-Options
        headers["X-Frame-Options"] = _options.XFrameOptions;

        // X-XSS-Protection (legacy but still useful)
        headers["X-XSS-Protection"] = "1; mode=block";

        // Referrer Policy
        headers["Referrer-Policy"] = _options.ReferrerPolicy;

        // Permissions Policy (formerly Feature Policy)
        if (!string.IsNullOrEmpty(_options.PermissionsPolicy))
        {
            headers["Permissions-Policy"] = _options.PermissionsPolicy;
        }

        // Remove server information disclosure headers
        headers.Remove("Server");
        headers.Remove("X-Powered-By");
        headers.Remove("X-AspNet-Version");
        headers.Remove("X-AspNetMvc-Version");

        // Add custom security headers
        headers["X-Content-Security-Policy"] = _options.ContentSecurityPolicy ?? "default-src 'self'";
        headers["X-Permitted-Cross-Domain-Policies"] = "none";
        headers["Cross-Origin-Embedder-Policy"] = "require-corp";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";

        // Cache control for sensitive pages
        if (IsSensitivePage(context.Request.Path))
        {
            headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private";
            headers["Pragma"] = "no-cache";
            headers["Expires"] = "0";
        }

        _logger.LogDebug("Security headers added to response for path: {Path}", context.Request.Path);
    }

    private bool IsSensitivePage(string path)
    {
        var sensitivePaths = new[]
        {
            "/Identity/Account",
            "/api/",
            "/Admin/",
            "/Password/",
            "/User/"
        };

        return sensitivePaths.Any(sensitivePath => 
            path.StartsWith(sensitivePath, StringComparison.OrdinalIgnoreCase));
    }
}

public class SecurityHeadersOptions
{
    public bool RequireHttps { get; set; } = true;
    public bool EnableHsts { get; set; } = true;
    public int HstsMaxAge { get; set; } = 31536000; // 1 year in seconds
    public bool HstsIncludeSubDomains { get; set; } = true;
    public bool HstsPreload { get; set; } = true;
    public string XFrameOptions { get; set; } = "DENY";
    public string ReferrerPolicy { get; set; } = "strict-origin-when-cross-origin";
    public string ContentSecurityPolicy { get; set; } = 
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'; " +
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data: https:; " +
        "font-src 'self'; " +
        "connect-src 'self'; " +
        "media-src 'self'; " +
        "object-src 'none'; " +
        "child-src 'none'; " +
        "frame-ancestors 'none'; " +
        "form-action 'self'; " +
        "upgrade-insecure-requests";
    public string PermissionsPolicy { get; set; } = 
        "camera=(), " +
        "microphone=(), " +
        "geolocation=(), " +
        "payment=(), " +
        "usb=(), " +
        "magnetometer=(), " +
        "gyroscope=(), " +
        "accelerometer=()";
}

public static class SecurityHeadersMiddlewareExtensions
{
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<SecurityHeadersMiddleware>();
    }
}