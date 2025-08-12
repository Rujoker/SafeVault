using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Utils;
using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Services;

public class RefreshTokenService : IRefreshTokenService
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<RefreshTokenService> _logger;
    private readonly IConfiguration _configuration;
    
    // Security constants
    private const int RefreshTokenLength = 64; // 512 bits
    private const int MaxRefreshTokensPerUser = 5; // Limit concurrent refresh tokens
    private const int MaxUseCount = 1; // Single-use refresh tokens for maximum security
    private readonly TimeSpan _defaultRefreshTokenLifetime = TimeSpan.FromDays(7);
    
    public RefreshTokenService(
        ApplicationDbContext context, 
        ILogger<RefreshTokenService> logger,
        IConfiguration configuration)
    {
        _context = context;
        _logger = logger;
        _configuration = configuration;
    }

    public async Task<RefreshTokenResult> GenerateRefreshTokenAsync(string userId, string deviceFingerprint, string ipAddress)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(userId) || !EnhancedValidationHelpers.IsValidInput(userId))
            {
                return new RefreshTokenResult { Success = false, Error = "Invalid user ID" };
            }

            if (string.IsNullOrEmpty(deviceFingerprint) || !EnhancedValidationHelpers.IsValidInput(deviceFingerprint))
            {
                return new RefreshTokenResult { Success = false, Error = "Invalid device fingerprint" };
            }

            if (string.IsNullOrEmpty(ipAddress) || !EnhancedValidationHelpers.IsValidIpAddress(ipAddress))
            {
                return new RefreshTokenResult { Success = false, Error = "Invalid IP address" };
            }

            // Check if user has too many active refresh tokens
            var activeTokenCount = await _context.RefreshTokens
                .CountAsync(rt => rt.UserId == userId && rt.IsRevoked == false && rt.ExpiresAt > DateTime.UtcNow);

            if (activeTokenCount >= MaxRefreshTokensPerUser)
            {
                // Revoke oldest token to make room for new one
                var oldestToken = await _context.RefreshTokens
                    .Where(rt => rt.UserId == userId && rt.IsRevoked == false && rt.ExpiresAt > DateTime.UtcNow)
                    .OrderBy(rt => rt.IssuedAt)
                    .FirstOrDefaultAsync();

                if (oldestToken != null)
                {
                    oldestToken.IsRevoked = true;
                    oldestToken.RevokedAt = DateTime.UtcNow;
                    oldestToken.RevokedReason = "Exceeded maximum refresh tokens per user";
                    
                    _logger.LogInformation("Revoked oldest refresh token for user {UserId} due to limit", userId);
                }
            }

            // Generate cryptographically secure refresh token
            var tokenValue = GenerateSecureToken();
            var tokenHash = ComputeTokenHash(tokenValue);
            var expiresAt = DateTime.UtcNow.Add(GetRefreshTokenLifetime());

            var refreshToken = new RefreshToken
            {
                Id = Guid.NewGuid(),
                UserId = userId,
                TokenHash = tokenHash,
                IssuedAt = DateTime.UtcNow,
                ExpiresAt = expiresAt,
                DeviceFingerprint = deviceFingerprint,
                IpAddress = ipAddress,
                UseCount = 0,
                MaxUseCount = MaxUseCount,
                IsRevoked = false
            };

            _context.RefreshTokens.Add(refreshToken);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Refresh token generated for user {UserId} from IP {IpAddress}", 
                userId, MaskIpAddress(ipAddress));

            return new RefreshTokenResult
            {
                Success = true,
                RefreshToken = tokenValue,
                ExpiresAt = expiresAt
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error generating refresh token for user {UserId}", userId);
            return new RefreshTokenResult { Success = false, Error = "Failed to generate refresh token" };
        }
    }

    public async Task<RefreshTokenValidationResult> ValidateRefreshTokenAsync(string refreshToken, string deviceFingerprint, string ipAddress)
    {
        try
        {
            // Input validation
            if (string.IsNullOrEmpty(refreshToken))
            {
                return new RefreshTokenValidationResult { IsValid = false, Error = "Refresh token is required" };
            }

            if (string.IsNullOrEmpty(deviceFingerprint) || !EnhancedValidationHelpers.IsValidInput(deviceFingerprint))
            {
                return new RefreshTokenValidationResult { IsValid = false, Error = "Invalid device fingerprint" };
            }

            if (string.IsNullOrEmpty(ipAddress) || !EnhancedValidationHelpers.IsValidIpAddress(ipAddress))
            {
                return new RefreshTokenValidationResult { IsValid = false, Error = "Invalid IP address" };
            }

            // Hash the provided token to compare with stored hash
            var tokenHash = ComputeTokenHash(refreshToken);

            // Find the refresh token in database
            var storedToken = await _context.RefreshTokens
                .FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash);

            if (storedToken == null)
            {
                _logger.LogWarning("Invalid refresh token attempted from IP {IpAddress}", MaskIpAddress(ipAddress));
                return new RefreshTokenValidationResult { IsValid = false, Error = "Invalid refresh token" };
            }

            // Check if token is revoked
            if (storedToken.IsRevoked)
            {
                _logger.LogWarning("Revoked refresh token used by user {UserId} from IP {IpAddress}", 
                    storedToken.UserId, MaskIpAddress(ipAddress));
                return new RefreshTokenValidationResult { IsValid = false, Error = "Token has been revoked" };
            }

            // Check if token is expired
            if (storedToken.ExpiresAt <= DateTime.UtcNow)
            {
                _logger.LogWarning("Expired refresh token used by user {UserId} from IP {IpAddress}", 
                    storedToken.UserId, MaskIpAddress(ipAddress));
                
                // Automatically revoke expired token
                storedToken.IsRevoked = true;
                storedToken.RevokedAt = DateTime.UtcNow;
                storedToken.RevokedReason = "Token expired";
                await _context.SaveChangesAsync();
                
                return new RefreshTokenValidationResult { IsValid = false, Error = "Token has expired" };
            }

            // Check use count for single-use tokens
            if (storedToken.UseCount >= storedToken.MaxUseCount)
            {
                _logger.LogWarning("Refresh token exceeded use count for user {UserId} from IP {IpAddress}", 
                    storedToken.UserId, MaskIpAddress(ipAddress));
                
                // Revoke token that exceeded use count
                storedToken.IsRevoked = true;
                storedToken.RevokedAt = DateTime.UtcNow;
                storedToken.RevokedReason = "Exceeded maximum use count";
                await _context.SaveChangesAsync();
                
                return new RefreshTokenValidationResult { IsValid = false, Error = "Token has been used too many times" };
            }

            // Enhanced security: Check device fingerprint match
            if (!string.Equals(storedToken.DeviceFingerprint, deviceFingerprint, StringComparison.Ordinal))
            {
                _logger.LogWarning("Device fingerprint mismatch for refresh token user {UserId} from IP {IpAddress}", 
                    storedToken.UserId, MaskIpAddress(ipAddress));
                
                // This could indicate token theft - revoke token
                storedToken.IsRevoked = true;
                storedToken.RevokedAt = DateTime.UtcNow;
                storedToken.RevokedReason = "Device fingerprint mismatch - possible token theft";
                await _context.SaveChangesAsync();
                
                return new RefreshTokenValidationResult { IsValid = false, Error = "Token validation failed" };
            }

            // Optional: Check IP address (more lenient than device fingerprint)
            if (!IsSameIpNetwork(storedToken.IpAddress, ipAddress))
            {
                _logger.LogInformation("IP address change detected for refresh token user {UserId}: {OldIp} -> {NewIp}", 
                    storedToken.UserId, MaskIpAddress(storedToken.IpAddress), MaskIpAddress(ipAddress));
                
                // Log but don't block - IP can change legitimately
                // In high-security environments, you might want to revoke the token
            }

            // Update use count and last used time
            storedToken.UseCount++;
            storedToken.LastUsedAt = DateTime.UtcNow;
            storedToken.LastUsedIp = ipAddress;

            // For single-use tokens, revoke after use
            if (storedToken.UseCount >= storedToken.MaxUseCount)
            {
                storedToken.IsRevoked = true;
                storedToken.RevokedAt = DateTime.UtcNow;
                storedToken.RevokedReason = "Single-use token consumed";
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation("Refresh token validated successfully for user {UserId} from IP {IpAddress}", 
                storedToken.UserId, MaskIpAddress(ipAddress));

            return new RefreshTokenValidationResult
            {
                IsValid = true,
                UserId = storedToken.UserId,
                IssuedAt = storedToken.IssuedAt,
                ExpiresAt = storedToken.ExpiresAt,
                UseCount = storedToken.UseCount
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error validating refresh token from IP {IpAddress}", MaskIpAddress(ipAddress));
            return new RefreshTokenValidationResult { IsValid = false, Error = "Token validation failed" };
        }
    }

    public async Task<bool> RevokeRefreshTokenAsync(string refreshToken)
    {
        try
        {
            if (string.IsNullOrEmpty(refreshToken))
                return false;

            var tokenHash = ComputeTokenHash(refreshToken);
            var storedToken = await _context.RefreshTokens
                .FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash && rt.IsRevoked == false);

            if (storedToken == null)
                return false;

            storedToken.IsRevoked = true;
            storedToken.RevokedAt = DateTime.UtcNow;
            storedToken.RevokedReason = "Manually revoked";

            await _context.SaveChangesAsync();

            _logger.LogInformation("Refresh token revoked for user {UserId}", storedToken.UserId);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking refresh token");
            return false;
        }
    }

    public async Task<bool> RevokeAllUserRefreshTokensAsync(string userId)
    {
        try
        {
            if (string.IsNullOrEmpty(userId))
                return false;

            var userTokens = await _context.RefreshTokens
                .Where(rt => rt.UserId == userId && rt.IsRevoked == false)
                .ToListAsync();

            var revokedCount = 0;
            foreach (var token in userTokens)
            {
                token.IsRevoked = true;
                token.RevokedAt = DateTime.UtcNow;
                token.RevokedReason = "All user tokens revoked";
                revokedCount++;
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation("Revoked {Count} refresh tokens for user {UserId}", revokedCount, userId);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking all refresh tokens for user {UserId}", userId);
            return false;
        }
    }

    public async Task CleanupExpiredTokensAsync()
    {
        try
        {
            var expiredTokens = await _context.RefreshTokens
                .Where(rt => rt.ExpiresAt <= DateTime.UtcNow || 
                           (rt.IsRevoked && rt.RevokedAt <= DateTime.UtcNow.AddDays(-30)))
                .ToListAsync();

            if (expiredTokens.Any())
            {
                _context.RefreshTokens.RemoveRange(expiredTokens);
                await _context.SaveChangesAsync();

                _logger.LogInformation("Cleaned up {Count} expired refresh tokens", expiredTokens.Count);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during refresh token cleanup");
        }
    }

    private string GenerateSecureToken()
    {
        using var rng = RandomNumberGenerator.Create();
        var bytes = new byte[RefreshTokenLength];
        rng.GetBytes(bytes);
        
        // Use URL-safe base64 encoding
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    private string ComputeTokenHash(string token)
    {
        using var sha256 = SHA256.Create();
        var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(token));
        return Convert.ToBase64String(hashBytes);
    }

    private TimeSpan GetRefreshTokenLifetime()
    {
        var days = _configuration.GetValue<int>("JwtSettings:RefreshTokenExpirationDays");
        return days > 0 ? TimeSpan.FromDays(days) : _defaultRefreshTokenLifetime;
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

    private bool IsSameIpNetwork(string ip1, string ip2)
    {
        try
        {
            if (System.Net.IPAddress.TryParse(ip1, out var addr1) && 
                System.Net.IPAddress.TryParse(ip2, out var addr2))
            {
                if (addr1.AddressFamily == addr2.AddressFamily && 
                    addr1.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    var parts1 = ip1.Split('.');
                    var parts2 = ip2.Split('.');
                    
                    // Compare first 3 octets for /24 network
                    return parts1.Length == 4 && parts2.Length == 4 &&
                           parts1[0] == parts2[0] && parts1[1] == parts2[1] && parts1[2] == parts2[2];
                }
            }
        }
        catch
        {
            // Fall through to default comparison
        }

        return string.Equals(ip1, ip2, StringComparison.OrdinalIgnoreCase);
    }
}