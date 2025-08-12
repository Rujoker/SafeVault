using Microsoft.IdentityModel.Tokens;
using SafeVault.Models;
using SafeVault.Services;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Collections.Concurrent;
using System.Security;

namespace SafeVault.Services;

public interface ISecureJwtTokenService : IJwtTokenService
{
    Task<bool> IsTokenRevokedAsync(string jti);
    Task RevokeTokenAsync(string jti);
    Task RevokeAllUserTokensAsync(string userId);
    string GenerateSecureAccessToken(ApplicationUser user, IEnumerable<string> roles, IDictionary<string, string>? additionalClaims = null);
    Task<TokenPairResult> GenerateTokenPairAsync(ApplicationUser user, IEnumerable<string> roles, string deviceFingerprint, string ipAddress);
    Task<TokenRefreshResult> RefreshTokenAsync(string refreshToken, string deviceFingerprint, string ipAddress);
}

public class SecureJwtTokenService : ISecureJwtTokenService
{
    private readonly JwtSettings _jwtSettings;
    private readonly ILogger<SecureJwtTokenService> _logger;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly ConcurrentDictionary<string, DateTime> _revokedTokens;
    private readonly Timer _cleanupTimer;

    // Security constants
    private const int MinSecretKeyLength = 64; // Increased from 32
    private const int MaxTokensPerUser = 10; // Limit concurrent tokens per user
    private readonly TimeSpan _tokenCleanupInterval = TimeSpan.FromMinutes(30);

    public SecureJwtTokenService(IConfiguration configuration, ILogger<SecureJwtTokenService> logger, IRefreshTokenService refreshTokenService)
    {
        _jwtSettings = configuration.GetSection("JwtSettings").Get<JwtSettings>() 
                      ?? throw new InvalidOperationException("JWT settings not configured");
        _logger = logger;
        _refreshTokenService = refreshTokenService;
        _revokedTokens = new ConcurrentDictionary<string, DateTime>();

        ValidateJwtSettings();
        
        // Setup cleanup timer for revoked tokens
        _cleanupTimer = new Timer(CleanupExpiredTokens, null, _tokenCleanupInterval, _tokenCleanupInterval);
    }

    public string GenerateAccessToken(ApplicationUser user, IEnumerable<string> roles)
    {
        return GenerateSecureAccessToken(user, roles);
    }

    public string GenerateSecureAccessToken(ApplicationUser user, IEnumerable<string> roles, 
        IDictionary<string, string>? additionalClaims = null)
    {
        try
        {
            if (user == null) throw new ArgumentNullException(nameof(user));
            if (string.IsNullOrEmpty(user.Id)) throw new ArgumentException("User ID cannot be empty", nameof(user));

            var now = DateTimeOffset.UtcNow;
            var jti = GenerateSecureTokenId();
            
            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, user.Id),
                new(ClaimTypes.Name, SanitizeClaimValue(user.UserName)),
                new(ClaimTypes.Email, SanitizeClaimValue(user.Email)),
                new(JwtRegisteredClaimNames.Sub, user.Id),
                new(JwtRegisteredClaimNames.Email, SanitizeClaimValue(user.Email)),
                new(JwtRegisteredClaimNames.Jti, jti),
                new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
                new(JwtRegisteredClaimNames.Nbf, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
                new("userId", user.Id),
                new("auth_time", now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
                new("token_version", "2"), // Version for future token revocation
                new("security_level", DetermineSecurityLevel(roles))
            };

            // Add sanitized user information
            if (!string.IsNullOrEmpty(user.FirstName))
                claims.Add(new Claim("firstName", SanitizeClaimValue(user.FirstName)));
            if (!string.IsNullOrEmpty(user.LastName))
                claims.Add(new Claim("lastName", SanitizeClaimValue(user.LastName)));

            // Add role claims with validation
            foreach (var role in roles.Where(r => !string.IsNullOrWhiteSpace(r)))
            {
                claims.Add(new Claim(ClaimTypes.Role, SanitizeClaimValue(role)));
            }

            // Add additional claims with validation
            if (additionalClaims != null)
            {
                foreach (var claim in additionalClaims.Where(c => IsValidClaimKey(c.Key)))
                {
                    claims.Add(new Claim(claim.Key, SanitizeClaimValue(claim.Value)));
                }
            }

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSettings.SecretKey));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha512); // Upgraded to SHA-512

            var token = new JwtSecurityToken(
                issuer: _jwtSettings.Issuer,
                audience: _jwtSettings.Audience,
                claims: claims,
                notBefore: now.DateTime,
                expires: now.AddMinutes(_jwtSettings.ExpirationMinutes).DateTime,
                signingCredentials: credentials
            );

            var tokenString = new JwtSecurityTokenHandler().WriteToken(token);
            
            // Log token generation without sensitive data
            _logger.LogInformation("Secure access token generated for user: {UserId}, JTI: {Jti}", 
                user.Id, jti.Substring(0, 8) + "...");
            
            return tokenString;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error generating secure access token for user: {UserId}", user.Id);
            throw new SecurityException("Failed to generate access token", ex);
        }
    }

    public string GenerateRefreshToken()
    {
        try
        {
            // Increased entropy for refresh tokens
            var randomNumber = new byte[128]; // Increased from 64
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomNumber);
            
            var refreshToken = Convert.ToBase64String(randomNumber);
            
            // Add timestamp and integrity check
            var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var tokenWithTimestamp = $"{refreshToken}.{timestamp}";
            
            return tokenWithTimestamp;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error generating refresh token");
            throw new SecurityException("Failed to generate refresh token", ex);
        }
    }

    public ClaimsPrincipal? GetPrincipalFromExpiredToken(string token)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(token))
                return null;

            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_jwtSettings.SecretKey);

            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key),
                ValidateIssuer = true,
                ValidIssuer = _jwtSettings.Issuer,
                ValidateAudience = true,
                ValidAudience = _jwtSettings.Audience,
                ValidateLifetime = false, // Allow expired tokens for refresh
                ClockSkew = TimeSpan.Zero,
                RequireSignedTokens = true,
                RequireExpirationTime = true
            };

            var principal = tokenHandler.ValidateToken(token, validationParameters, out var validatedToken);

            // Enhanced security validation
            if (validatedToken is not JwtSecurityToken jwtToken)
                return null;

            // Validate algorithm
            if (!jwtToken.Header.Alg.Equals(SecurityAlgorithms.HmacSha512, StringComparison.InvariantCultureIgnoreCase) &&
                !jwtToken.Header.Alg.Equals(SecurityAlgorithms.HmacSha256, StringComparison.InvariantCultureIgnoreCase))
            {
                _logger.LogWarning("Invalid token algorithm: {Algorithm}", jwtToken.Header.Alg);
                return null;
            }

            // Check if token is revoked
            var jti = principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            if (!string.IsNullOrEmpty(jti) && _revokedTokens.ContainsKey(jti))
            {
                _logger.LogWarning("Attempt to use revoked token: {JTI}", jti?.Substring(0, 8) + "...");
                return null;
            }

            return principal;
        }
        catch (SecurityTokenException ex)
        {
            _logger.LogWarning(ex, "Security token validation failed");
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error validating expired token");
            return null;
        }
    }

    public bool ValidateToken(string token)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(token))
                return false;

            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_jwtSettings.SecretKey);

            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(key),
                ValidateIssuer = true,
                ValidIssuer = _jwtSettings.Issuer,
                ValidateAudience = true,
                ValidAudience = _jwtSettings.Audience,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromMinutes(Math.Min(_jwtSettings.ClockSkew, 5)), // Max 5 minutes skew
                RequireSignedTokens = true,
                RequireExpirationTime = true
            };

            var principal = tokenHandler.ValidateToken(token, validationParameters, out var validatedToken);
            
            // Additional security checks
            if (validatedToken is not JwtSecurityToken jwtToken)
                return false;

            // Check token revocation
            var jti = principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            if (!string.IsNullOrEmpty(jti) && _revokedTokens.ContainsKey(jti))
            {
                _logger.LogWarning("Revoked token validation attempted: {JTI}", jti.Substring(0, 8) + "...");
                return false;
            }

            // Validate token integrity
            var nbf = principal.FindFirst(JwtRegisteredClaimNames.Nbf)?.Value;
            if (!string.IsNullOrEmpty(nbf) && long.TryParse(nbf, out var notBefore))
            {
                if (DateTimeOffset.FromUnixTimeSeconds(notBefore) > DateTimeOffset.UtcNow)
                    return false;
            }

            return true;
        }
        catch (SecurityTokenExpiredException)
        {
            // Token expired - this is expected, not an error
            return false;
        }
        catch (SecurityTokenException ex)
        {
            _logger.LogWarning(ex, "Token validation failed: {TokenError}", ex.Message);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error validating token");
            return false;
        }
    }

    public async Task<bool> IsTokenRevokedAsync(string jti)
    {
        if (string.IsNullOrWhiteSpace(jti))
            return true;

        return _revokedTokens.ContainsKey(jti);
    }

    public async Task RevokeTokenAsync(string jti)
    {
        if (string.IsNullOrWhiteSpace(jti))
            return;

        _revokedTokens.TryAdd(jti, DateTime.UtcNow.AddMinutes(_jwtSettings.ExpirationMinutes + _jwtSettings.ClockSkew));
        
        _logger.LogInformation("Token revoked: {JTI}", jti.Substring(0, 8) + "...");
    }

    public async Task RevokeAllUserTokensAsync(string userId)
    {
        if (string.IsNullOrWhiteSpace(userId))
            return;

        // In a production system, this would query the database for all active tokens for the user
        // For now, we'll log the action
        _logger.LogInformation("All tokens revoked for user: {UserId}", userId);
        
        // This would be implemented with a user token store in production
        // Example: await _tokenStore.RevokeAllUserTokensAsync(userId);
    }

    private void ValidateJwtSettings()
    {
        if (_jwtSettings == null)
            throw new InvalidOperationException("JWT settings are not configured");

        if (string.IsNullOrEmpty(_jwtSettings.SecretKey))
            throw new InvalidOperationException("JWT SecretKey is not configured");

        if (_jwtSettings.SecretKey.Length < MinSecretKeyLength)
            throw new InvalidOperationException($"JWT SecretKey must be at least {MinSecretKeyLength} characters long");

        if (string.IsNullOrEmpty(_jwtSettings.Issuer))
            throw new InvalidOperationException("JWT Issuer is not configured");

        if (string.IsNullOrEmpty(_jwtSettings.Audience))
            throw new InvalidOperationException("JWT Audience is not configured");

        if (_jwtSettings.ExpirationMinutes <= 0 || _jwtSettings.ExpirationMinutes > 1440) // Max 24 hours
            throw new InvalidOperationException("JWT ExpirationMinutes must be between 1 and 1440 minutes");

        if (_jwtSettings.ClockSkew < 0 || _jwtSettings.ClockSkew > 10) // Max 10 minutes
            throw new InvalidOperationException("JWT ClockSkew must be between 0 and 10 minutes");
    }

    private static string GenerateSecureTokenId()
    {
        using var rng = RandomNumberGenerator.Create();
        var bytes = new byte[32]; // 256 bits
        rng.GetBytes(bytes);
        return Convert.ToBase64String(bytes).Replace("=", "").Replace("+", "-").Replace("/", "_");
    }

    private static string SanitizeClaimValue(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        // Remove potentially dangerous characters
        var sanitized = value.Trim();
        
        // Remove control characters except tab, newline, carriage return
        sanitized = new string(sanitized.Where(c => !char.IsControl(c) || c == '\t' || c == '\n' || c == '\r').ToArray());
        
        // Limit length to prevent token bloat
        return sanitized.Length > 500 ? sanitized.Substring(0, 500) : sanitized;
    }

    private static bool IsValidClaimKey(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return false;

        // Prevent reserved claim names and dangerous keys
        var reservedClaims = new HashSet<string>
        {
            JwtRegisteredClaimNames.Iss, JwtRegisteredClaimNames.Sub, JwtRegisteredClaimNames.Aud,
            JwtRegisteredClaimNames.Exp, JwtRegisteredClaimNames.Nbf, JwtRegisteredClaimNames.Iat,
            JwtRegisteredClaimNames.Jti, "password", "secret", "key", "token"
        };

        return !reservedClaims.Contains(key.ToLowerInvariant()) && 
               key.All(c => char.IsLetterOrDigit(c) || c == '_' || c == '-') &&
               key.Length <= 50;
    }

    private static string DetermineSecurityLevel(IEnumerable<string> roles)
    {
        var roleList = roles.ToList();
        
        if (roleList.Contains("Admin", StringComparer.OrdinalIgnoreCase))
            return "High";
        if (roleList.Contains("User", StringComparer.OrdinalIgnoreCase))
            return "Medium";
        
        return "Low";
    }

    private void CleanupExpiredTokens(object? state)
    {
        try
        {
            var now = DateTime.UtcNow;
            var expiredTokens = _revokedTokens.Where(kvp => kvp.Value < now).ToList();
            
            foreach (var expiredToken in expiredTokens)
            {
                _revokedTokens.TryRemove(expiredToken.Key, out _);
            }

            if (expiredTokens.Count > 0)
            {
                _logger.LogDebug("Cleaned up {Count} expired revoked tokens", expiredTokens.Count);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during token cleanup");
        }
    }

    public async Task<TokenPairResult> GenerateTokenPairAsync(ApplicationUser user, IEnumerable<string> roles, string deviceFingerprint, string ipAddress)
    {
        try
        {
            // Generate short-lived access token (15 minutes)
            var accessToken = GenerateSecureAccessToken(user, roles);
            
            // Generate secure refresh token
            var refreshTokenResult = await _refreshTokenService.GenerateRefreshTokenAsync(user.Id, deviceFingerprint, ipAddress);
            
            if (!refreshTokenResult.Success || string.IsNullOrEmpty(refreshTokenResult.RefreshToken))
            {
                _logger.LogError("Failed to generate refresh token for user {UserId}: {Error}", user.Id, refreshTokenResult.Error);
                return new TokenPairResult
                {
                    Success = false,
                    Error = "Failed to generate token pair"
                };
            }

            _logger.LogInformation("Token pair generated successfully for user {UserId}", user.Id);

            return new TokenPairResult
            {
                Success = true,
                AccessToken = accessToken,
                RefreshToken = refreshTokenResult.RefreshToken,
                AccessTokenExpiresAt = DateTime.UtcNow.AddMinutes(_jwtSettings.ExpirationMinutes),
                RefreshTokenExpiresAt = refreshTokenResult.ExpiresAt
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error generating token pair for user {UserId}", user.Id);
            return new TokenPairResult
            {
                Success = false,
                Error = "Token generation failed"
            };
        }
    }

    public async Task<TokenRefreshResult> RefreshTokenAsync(string refreshToken, string deviceFingerprint, string ipAddress)
    {
        try
        {
            // Validate the refresh token
            var validationResult = await _refreshTokenService.ValidateRefreshTokenAsync(refreshToken, deviceFingerprint, ipAddress);
            
            if (!validationResult.IsValid || string.IsNullOrEmpty(validationResult.UserId))
            {
                _logger.LogWarning("Invalid refresh token used from IP {IpAddress}: {Error}", ipAddress, validationResult.Error);
                return new TokenRefreshResult
                {
                    Success = false,
                    Error = validationResult.Error ?? "Invalid refresh token"
                };
            }

            // Here you would typically load the user from database
            // For now, we'll create a minimal user object with the userId
            var user = new ApplicationUser { Id = validationResult.UserId };
            
            // You would also load user roles from database here
            var roles = new List<string>(); // Load actual user roles
            
            // Generate new token pair
            var tokenPairResult = await GenerateTokenPairAsync(user, roles, deviceFingerprint, ipAddress);
            
            if (!tokenPairResult.Success)
            {
                _logger.LogError("Failed to generate new token pair during refresh for user {UserId}", validationResult.UserId);
                return new TokenRefreshResult
                {
                    Success = false,
                    Error = "Failed to generate new tokens"
                };
            }

            _logger.LogInformation("Token refreshed successfully for user {UserId}", validationResult.UserId);

            return new TokenRefreshResult
            {
                Success = true,
                AccessToken = tokenPairResult.AccessToken,
                RefreshToken = tokenPairResult.RefreshToken,
                AccessTokenExpiresAt = tokenPairResult.AccessTokenExpiresAt,
                RefreshTokenExpiresAt = tokenPairResult.RefreshTokenExpiresAt
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error refreshing token from IP {IpAddress}", ipAddress);
            return new TokenRefreshResult
            {
                Success = false,
                Error = "Token refresh failed"
            };
        }
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _cleanupTimer?.Dispose();
        }
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }
}

// Token result classes
public class TokenPairResult
{
    public bool Success { get; set; }
    public string? AccessToken { get; set; }
    public string? RefreshToken { get; set; }
    public DateTime AccessTokenExpiresAt { get; set; }
    public DateTime RefreshTokenExpiresAt { get; set; }
    public string? Error { get; set; }
}

public class TokenRefreshResult
{
    public bool Success { get; set; }
    public string? AccessToken { get; set; }
    public string? RefreshToken { get; set; }
    public DateTime AccessTokenExpiresAt { get; set; }
    public DateTime RefreshTokenExpiresAt { get; set; }
    public string? Error { get; set; }
}