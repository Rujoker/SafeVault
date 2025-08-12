using SafeVault.Models;

namespace SafeVault.Services;

public interface IRefreshTokenService
{
    Task<RefreshTokenResult> GenerateRefreshTokenAsync(string userId, string deviceFingerprint, string ipAddress);
    Task<RefreshTokenValidationResult> ValidateRefreshTokenAsync(string refreshToken, string deviceFingerprint, string ipAddress);
    Task<bool> RevokeRefreshTokenAsync(string refreshToken);
    Task<bool> RevokeAllUserRefreshTokensAsync(string userId);
    Task CleanupExpiredTokensAsync();
}

public class RefreshTokenResult
{
    public bool Success { get; set; }
    public string? RefreshToken { get; set; }
    public string? Error { get; set; }
    public DateTime ExpiresAt { get; set; }
}

public class RefreshTokenValidationResult
{
    public bool IsValid { get; set; }
    public string? UserId { get; set; }
    public string? Error { get; set; }
    public DateTime IssuedAt { get; set; }
    public DateTime ExpiresAt { get; set; }
    public int UseCount { get; set; }
}