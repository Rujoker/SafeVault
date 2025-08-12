using Microsoft.AspNetCore.Identity;

namespace SafeVault.Models;

public class ApplicationRole : IdentityRole
{
    public string Description { get; set; } = string.Empty;
    public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
    public bool IsActive { get; set; } = true;
    
    public ApplicationRole() : base()
    {
    }
    
    public ApplicationRole(string roleName, string description) : base(roleName)
    {
        Description = description;
    }
}

public static class RoleConstants
{
    public const string Admin = "Admin";
    public const string User = "User";
    public const string Guest = "Guest";
    
    public static readonly Dictionary<string, string> RoleDescriptions = new()
    {
        { Admin, "Administrator with full system access" },
        { User, "Regular user with standard access" },
        { Guest, "Guest user with limited read-only access" }
    };
    
    public static string[] GetAllRoles()
    {
        return new[] { Admin, User, Guest };
    }
    
    public static bool IsValidRole(string role)
    {
        return RoleDescriptions.ContainsKey(role);
    }
}