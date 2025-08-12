using Microsoft.AspNetCore.Identity;
using SafeVault.Models;

namespace SafeVault.Services;

public interface IRoleSeederService
{
    Task SeedRolesAsync();
    Task SeedDefaultUsersAsync();
}

public class RoleSeederService : IRoleSeederService
{
    private readonly RoleManager<ApplicationRole> _roleManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ILogger<RoleSeederService> _logger;
    private readonly IConfiguration _configuration;

    public RoleSeederService(
        RoleManager<ApplicationRole> roleManager,
        UserManager<ApplicationUser> userManager,
        ILogger<RoleSeederService> logger,
        IConfiguration configuration)
    {
        _roleManager = roleManager;
        _userManager = userManager;
        _logger = logger;
        _configuration = configuration;
    }

    public async Task SeedRolesAsync()
    {
        try
        {
            foreach (var roleName in RoleConstants.GetAllRoles())
            {
                if (!await _roleManager.RoleExistsAsync(roleName))
                {
                    var role = new ApplicationRole(roleName, RoleConstants.RoleDescriptions[roleName]);
                    var result = await _roleManager.CreateAsync(role);

                    if (result.Succeeded)
                    {
                        _logger.LogInformation("Role '{RoleName}' created successfully", roleName);
                    }
                    else
                    {
                        _logger.LogError("Failed to create role '{RoleName}': {Errors}", 
                            roleName, string.Join(", ", result.Errors.Select(e => e.Description)));
                    }
                }
                else
                {
                    _logger.LogInformation("Role '{RoleName}' already exists", roleName);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error seeding roles");
            throw;
        }
    }

    public async Task SeedDefaultUsersAsync()
    {
        try
        {
            await SeedAdminUserAsync();
            await SeedDefaultUserAsync();
            await SeedGuestUserAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error seeding default users");
            throw;
        }
    }

    private async Task SeedAdminUserAsync()
    {
        const string adminEmail = "admin@safevault.com";
        
        var adminUser = await _userManager.FindByEmailAsync(adminEmail);
        if (adminUser == null)
        {
            adminUser = new ApplicationUser
            {
                UserName = adminEmail,
                Email = adminEmail,
                FirstName = "System",
                LastName = "Administrator",
                EmailConfirmed = true,
                IsActive = true
            };

            var defaultPassword = _configuration["DefaultUsers:AdminPassword"] ?? "Admin@123!";
            var result = await _userManager.CreateAsync(adminUser, defaultPassword);

            if (result.Succeeded)
            {
                await _userManager.AddToRoleAsync(adminUser, RoleConstants.Admin);
                _logger.LogInformation("Admin user created successfully with email: {Email}", adminEmail);
            }
            else
            {
                _logger.LogError("Failed to create admin user: {Errors}", 
                    string.Join(", ", result.Errors.Select(e => e.Description)));
            }
        }
        else
        {
            // Ensure admin has admin role
            if (!await _userManager.IsInRoleAsync(adminUser, RoleConstants.Admin))
            {
                await _userManager.AddToRoleAsync(adminUser, RoleConstants.Admin);
                _logger.LogInformation("Admin role added to existing user: {Email}", adminEmail);
            }
        }
    }

    private async Task SeedDefaultUserAsync()
    {
        const string userEmail = "user@safevault.com";
        
        var defaultUser = await _userManager.FindByEmailAsync(userEmail);
        if (defaultUser == null)
        {
            defaultUser = new ApplicationUser
            {
                UserName = userEmail,
                Email = userEmail,
                FirstName = "Default",
                LastName = "User",
                EmailConfirmed = true,
                IsActive = true
            };

            var defaultPassword = _configuration["DefaultUsers:UserPassword"] ?? "User@123!";
            var result = await _userManager.CreateAsync(defaultUser, defaultPassword);

            if (result.Succeeded)
            {
                await _userManager.AddToRoleAsync(defaultUser, RoleConstants.User);
                _logger.LogInformation("Default user created successfully with email: {Email}", userEmail);
            }
            else
            {
                _logger.LogError("Failed to create default user: {Errors}", 
                    string.Join(", ", result.Errors.Select(e => e.Description)));
            }
        }
        else
        {
            // Ensure user has user role
            if (!await _userManager.IsInRoleAsync(defaultUser, RoleConstants.User))
            {
                await _userManager.AddToRoleAsync(defaultUser, RoleConstants.User);
                _logger.LogInformation("User role added to existing user: {Email}", userEmail);
            }
        }
    }

    private async Task SeedGuestUserAsync()
    {
        const string guestEmail = "guest@safevault.com";
        
        var guestUser = await _userManager.FindByEmailAsync(guestEmail);
        if (guestUser == null)
        {
            guestUser = new ApplicationUser
            {
                UserName = guestEmail,
                Email = guestEmail,
                FirstName = "Guest",
                LastName = "User",
                EmailConfirmed = true,
                IsActive = true
            };

            var defaultPassword = _configuration["DefaultUsers:GuestPassword"] ?? "Guest@123!";
            var result = await _userManager.CreateAsync(guestUser, defaultPassword);

            if (result.Succeeded)
            {
                await _userManager.AddToRoleAsync(guestUser, RoleConstants.Guest);
                _logger.LogInformation("Guest user created successfully with email: {Email}", guestEmail);
            }
            else
            {
                _logger.LogError("Failed to create guest user: {Errors}", 
                    string.Join(", ", result.Errors.Select(e => e.Description)));
            }
        }
        else
        {
            // Ensure guest has guest role
            if (!await _userManager.IsInRoleAsync(guestUser, RoleConstants.Guest))
            {
                await _userManager.AddToRoleAsync(guestUser, RoleConstants.Guest);
                _logger.LogInformation("Guest role added to existing user: {Email}", guestEmail);
            }
        }
    }
}