using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace SafeVault.Models;

[Table("RefreshTokens")]
public class RefreshToken
{
    [Key]
    public Guid Id { get; set; }

    [Required]
    [MaxLength(450)]
    public string UserId { get; set; } = string.Empty;

    [Required]
    [MaxLength(500)]
    public string TokenHash { get; set; } = string.Empty;

    [Required]
    public DateTime IssuedAt { get; set; }

    [Required]
    public DateTime ExpiresAt { get; set; }

    public DateTime? LastUsedAt { get; set; }

    [Required]
    [MaxLength(500)]
    public string DeviceFingerprint { get; set; } = string.Empty;

    [Required]
    [MaxLength(45)]
    public string IpAddress { get; set; } = string.Empty;

    [MaxLength(45)]
    public string? LastUsedIp { get; set; }

    [Required]
    public int UseCount { get; set; } = 0;

    [Required]
    public int MaxUseCount { get; set; } = 1;

    [Required]
    public bool IsRevoked { get; set; } = false;

    public DateTime? RevokedAt { get; set; }

    [MaxLength(200)]
    public string? RevokedReason { get; set; }

    [MaxLength(200)]
    public string? UserAgent { get; set; }

    // Navigation property
    [ForeignKey(nameof(UserId))]
    public virtual ApplicationUser? User { get; set; }

    // Indexes for performance
    public static void ConfigureIndexes(Microsoft.EntityFrameworkCore.ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<RefreshToken>(entity =>
        {
            // Primary index for token lookup
            entity.HasIndex(e => e.TokenHash)
                  .IsUnique()
                  .HasDatabaseName("IX_RefreshTokens_TokenHash");

            // Index for user token lookup
            entity.HasIndex(e => e.UserId)
                  .HasDatabaseName("IX_RefreshTokens_UserId");

            // Index for cleanup operations
            entity.HasIndex(e => new { e.ExpiresAt, e.IsRevoked })
                  .HasDatabaseName("IX_RefreshTokens_ExpiresAt_IsRevoked");

            // Index for revoked tokens cleanup
            entity.HasIndex(e => new { e.IsRevoked, e.RevokedAt })
                  .HasDatabaseName("IX_RefreshTokens_IsRevoked_RevokedAt");

            // Composite index for active token counting
            entity.HasIndex(e => new { e.UserId, e.IsRevoked, e.ExpiresAt })
                  .HasDatabaseName("IX_RefreshTokens_UserId_IsRevoked_ExpiresAt");
        });
    }
}