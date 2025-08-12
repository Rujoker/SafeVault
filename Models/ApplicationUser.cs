using Microsoft.AspNetCore.Identity;

namespace SafeVault.Models;

public class ApplicationUser : IdentityUser
{
    public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginDate { get; set; }
    public int FailedLoginAttempts { get; set; }
    public DateTime? LockoutEndDateUtc { get; set; }
    public bool IsActive { get; set; } = true;
    
    public string? FirstName { get; set; }
    public string? LastName { get; set; }
    
    public string FullName => $"{FirstName} {LastName}".Trim();
}