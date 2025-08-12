using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Services;
using SafeVault.Utils;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
public class TokenController : ControllerBase
{
    private readonly ISecureJwtTokenService _tokenService;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly ILogger<TokenController> _logger;

    public TokenController(
        ISecureJwtTokenService tokenService,
        IRefreshTokenService refreshTokenService,
        ILogger<TokenController> logger)
    {
        _tokenService = tokenService;
        _refreshTokenService = refreshTokenService;
        _logger = logger;
    }

    /// <summary>
    /// Refreshes an expired access token using a valid refresh token
    /// </summary>
    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<ActionResult<TokenRefreshResponse>> RefreshToken([FromBody] RefreshTokenRequest request)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(request.RefreshToken))
            {
                return BadRequest(new TokenRefreshResponse
                {
                    Success = false,
                    Error = "Refresh token is required"
                });
            }

            // Additional security validation
            if (!EnhancedValidationHelpers.IsValidInput(request.RefreshToken))
            {
                _logger.LogWarning("Invalid refresh token format from IP: {IpAddress}", GetClientIpAddress());
                return BadRequest(new TokenRefreshResponse
                {
                    Success = false,
                    Error = "Invalid token format"
                });
            }

            // Get client information for security validation
            var clientIpAddress = GetClientIpAddress();
            var deviceFingerprint = ComputeDeviceFingerprint(HttpContext);

            // Attempt token refresh
            var refreshResult = await _tokenService.RefreshTokenAsync(request.RefreshToken, deviceFingerprint, clientIpAddress);

            if (!refreshResult.Success)
            {
                _logger.LogWarning("Token refresh failed from IP {IpAddress}: {Error}", 
                    MaskIpAddress(clientIpAddress), refreshResult.Error);
                
                return BadRequest(new TokenRefreshResponse
                {
                    Success = false,
                    Error = refreshResult.Error ?? "Token refresh failed"
                });
            }

            var response = new TokenRefreshResponse
            {
                Success = true,
                AccessToken = refreshResult.AccessToken,
                RefreshToken = refreshResult.RefreshToken,
                AccessTokenExpiresAt = refreshResult.AccessTokenExpiresAt,
                RefreshTokenExpiresAt = refreshResult.RefreshTokenExpiresAt,
                TokenType = "Bearer"
            };

            _logger.LogInformation("Token refreshed successfully from IP: {IpAddress}", MaskIpAddress(clientIpAddress));

            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during token refresh from IP: {IpAddress}", GetClientIpAddress());
            return StatusCode(500, new TokenRefreshResponse
            {
                Success = false,
                Error = "Internal server error during token refresh"
            });
        }
    }

    /// <summary>
    /// Revokes a refresh token to prevent further use
    /// </summary>
    [HttpPost("revoke")]
    [Authorize]
    public async Task<ActionResult<TokenRevokeResponse>> RevokeToken([FromBody] RevokeTokenRequest request)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(request.RefreshToken))
            {
                return BadRequest(new TokenRevokeResponse
                {
                    Success = false,
                    Error = "Refresh token is required"
                });
            }

            var success = await _refreshTokenService.RevokeRefreshTokenAsync(request.RefreshToken);

            if (!success)
            {
                return BadRequest(new TokenRevokeResponse
                {
                    Success = false,
                    Error = "Token not found or already revoked"
                });
            }

            var userId = GetCurrentUserId();
            _logger.LogInformation("Refresh token revoked by user {UserId} from IP: {IpAddress}", 
                userId, MaskIpAddress(GetClientIpAddress()));

            return Ok(new TokenRevokeResponse
            {
                Success = true,
                Message = "Token revoked successfully"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking token for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, new TokenRevokeResponse
            {
                Success = false,
                Error = "Internal server error during token revocation"
            });
        }
    }

    /// <summary>
    /// Revokes all refresh tokens for the current user
    /// </summary>
    [HttpPost("revoke-all")]
    [Authorize]
    public async Task<ActionResult<TokenRevokeResponse>> RevokeAllTokens()
    {
        try
        {
            var userId = GetCurrentUserId();
            if (string.IsNullOrEmpty(userId))
            {
                return BadRequest(new TokenRevokeResponse
                {
                    Success = false,
                    Error = "User not found"
                });
            }

            var success = await _refreshTokenService.RevokeAllUserRefreshTokensAsync(userId);

            if (!success)
            {
                return StatusCode(500, new TokenRevokeResponse
                {
                    Success = false,
                    Error = "Failed to revoke tokens"
                });
            }

            // Also revoke all JWT access tokens for this user
            await _tokenService.RevokeAllUserTokensAsync(userId);

            _logger.LogInformation("All tokens revoked for user {UserId} from IP: {IpAddress}", 
                userId, MaskIpAddress(GetClientIpAddress()));

            return Ok(new TokenRevokeResponse
            {
                Success = true,
                Message = "All tokens revoked successfully"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking all tokens for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, new TokenRevokeResponse
            {
                Success = false,
                Error = "Internal server error during token revocation"
            });
        }
    }

    /// <summary>
    /// Validates if an access token is still valid (not expired or revoked)
    /// </summary>
    [HttpPost("validate")]
    [AllowAnonymous]
    public async Task<ActionResult<TokenValidationResponse>> ValidateToken([FromBody] ValidateTokenRequest request)
    {
        try
        {
            if (string.IsNullOrEmpty(request.AccessToken))
            {
                return BadRequest(new TokenValidationResponse
                {
                    IsValid = false,
                    Error = "Access token is required"
                });
            }

            var isValid = _tokenService.ValidateToken(request.AccessToken);
            var response = new TokenValidationResponse
            {
                IsValid = isValid
            };

            if (!isValid)
            {
                response.Error = "Token is invalid or expired";
            }

            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error validating token from IP: {IpAddress}", GetClientIpAddress());
            return Ok(new TokenValidationResponse
            {
                IsValid = false,
                Error = "Token validation failed"
            });
        }
    }

    /// <summary>
    /// Gets information about token expiration times
    /// </summary>
    [HttpGet("info")]
    [Authorize]
    public ActionResult<TokenInfoResponse> GetTokenInfo()
    {
        try
        {
            // Extract token information from the current user's claims
            var authTimeClaim = User.FindFirst("auth_time");
            var jtiClaim = User.FindFirst("jti");

            var response = new TokenInfoResponse
            {
                UserId = GetCurrentUserId(),
                TokenId = jtiClaim?.Value?.Substring(0, 8) + "...",
                IssuedAt = DateTime.UtcNow, // This would be extracted from token in real implementation
                SecurityLevel = User.FindFirst("security_level")?.Value ?? "Unknown"
            };

            if (authTimeClaim != null && long.TryParse(authTimeClaim.Value, out var authTimeUnix))
            {
                response.IssuedAt = DateTimeOffset.FromUnixTimeSeconds(authTimeUnix).DateTime;
            }

            return Ok(response);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error getting token info for user: {UserId}", GetCurrentUserId());
            return StatusCode(500, "Error retrieving token information");
        }
    }

    private string GetCurrentUserId()
    {
        return User.FindFirst("userId")?.Value ?? User.FindFirst("sub")?.Value ?? "unknown";
    }

    private string GetClientIpAddress()
    {
        // Check X-Forwarded-For header (from load balancers/proxies)
        var xForwardedFor = Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xForwardedFor))
        {
            var firstIp = xForwardedFor.Split(',').FirstOrDefault()?.Trim();
            if (System.Net.IPAddress.TryParse(firstIp, out _))
                return firstIp;
        }

        // Check X-Real-IP header
        var xRealIp = Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrEmpty(xRealIp) && System.Net.IPAddress.TryParse(xRealIp, out _))
            return xRealIp;

        // Fall back to direct connection IP
        return HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private string ComputeDeviceFingerprint(HttpContext context)
    {
        var userAgent = context.Request.Headers["User-Agent"].ToString();
        var acceptLanguage = context.Request.Headers["Accept-Language"].ToString();
        var acceptEncoding = context.Request.Headers["Accept-Encoding"].ToString();

        var fingerprint = $"{userAgent}|{acceptLanguage}|{acceptEncoding}";

        using var sha256 = SHA256.Create();
        var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(fingerprint));
        return Convert.ToBase64String(hash);
    }

    private string MaskIpAddress(string ipAddress)
    {
        if (string.IsNullOrEmpty(ipAddress))
            return "unknown";

        try
        {
            if (System.Net.IPAddress.TryParse(ipAddress, out var ip))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    var parts = ipAddress.Split('.');
                    if (parts.Length == 4)
                        return $"{parts[0]}.{parts[1]}.xxx.xxx";
                }
            }
        }
        catch
        {
            // Fall through to default masking
        }

        return ipAddress.Length > 8 ? ipAddress.Substring(0, 8) + "..." : ipAddress;
    }
}

// Request/Response DTOs
public class RefreshTokenRequest
{
    [Required]
    public string RefreshToken { get; set; } = string.Empty;
}

public class TokenRefreshResponse
{
    public bool Success { get; set; }
    public string? AccessToken { get; set; }
    public string? RefreshToken { get; set; }
    public DateTime AccessTokenExpiresAt { get; set; }
    public DateTime RefreshTokenExpiresAt { get; set; }
    public string TokenType { get; set; } = "Bearer";
    public string? Error { get; set; }
}

public class RevokeTokenRequest
{
    [Required]
    public string RefreshToken { get; set; } = string.Empty;
}

public class TokenRevokeResponse
{
    public bool Success { get; set; }
    public string? Message { get; set; }
    public string? Error { get; set; }
}

public class ValidateTokenRequest
{
    [Required]
    public string AccessToken { get; set; } = string.Empty;
}

public class TokenValidationResponse
{
    public bool IsValid { get; set; }
    public string? Error { get; set; }
}

public class TokenInfoResponse
{
    public string? UserId { get; set; }
    public string? TokenId { get; set; }
    public DateTime IssuedAt { get; set; }
    public string? SecurityLevel { get; set; }
}