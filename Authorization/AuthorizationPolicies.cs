using SafeVault.Models;

namespace SafeVault.Authorization;

public static class AuthorizationPolicies
{
    // Basic role-based policies
    public const string AdminOnly = "AdminOnlyPolicy";
    public const string UserOrAdmin = "UserOrAdminPolicy";
    public const string AuthenticatedUser = "AuthenticatedUserPolicy";
    
    // Feature-based policies
    public const string CanManageUsers = "CanManageUsersPolicy";
    public const string CanViewReports = "CanViewReportsPolicy";
    public const string CanEditProfile = "CanEditProfilePolicy";
    public const string CanAccessSystem = "CanAccessSystemPolicy";
    
    // Resource-based policies
    public const string CanEditOwnData = "CanEditOwnDataPolicy";
    public const string CanViewUserData = "CanViewUserDataPolicy";
    public const string CanDeleteContent = "CanDeleteContentPolicy";
    
    // Time-based policies
    public const string WorkingHours = "WorkingHoursPolicy";
    public const string RecentlyAuthenticated = "RecentlyAuthenticatedPolicy";
    
    // Security policies
    public const string RequireStrongAuth = "RequireStrongAuthPolicy";
    public const string RequireAdminFromSecureLocation = "RequireAdminFromSecureLocationPolicy";
}

public static class AuthorizationClaimTypes
{
    public const string Permission = "permission";
    public const string Department = "department";
    public const string SecurityLevel = "security_level";
    public const string LastPasswordChange = "last_password_change";
    public const string LoginLocation = "login_location";
    public const string DeviceId = "device_id";
}

public static class AuthorizationPermissions
{
    // User management permissions
    public const string CreateUser = "users.create";
    public const string ReadUser = "users.read";
    public const string UpdateUser = "users.update";
    public const string DeleteUser = "users.delete";
    public const string AssignRoles = "users.assign_roles";
    
    // Data management permissions  
    public const string ReadData = "data.read";
    public const string WriteData = "data.write";
    public const string DeleteData = "data.delete";
    public const string ExportData = "data.export";
    
    // System permissions
    public const string ViewLogs = "system.view_logs";
    public const string ManageSystem = "system.manage";
    public const string ViewReports = "reports.view";
    public const string GenerateReports = "reports.generate";
    
    // Security permissions
    public const string ManageSecurity = "security.manage";
    public const string ViewAuditLogs = "security.view_audit";
    public const string ConfigureAuth = "security.configure_auth";
}

public static class AuthorizationDepartments
{
    public const string IT = "IT";
    public const string HR = "HR";
    public const string Finance = "Finance";
    public const string Operations = "Operations";
    public const string Security = "Security";
}

public static class SecurityLevels
{
    public const string Low = "Low";
    public const string Medium = "Medium";
    public const string High = "High";
    public const string Critical = "Critical";
}