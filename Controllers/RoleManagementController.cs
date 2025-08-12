using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using System.ComponentModel.DataAnnotations;

namespace SafeVault.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Roles = RoleConstants.Admin)] // Only admins can manage roles
public class RoleManagementController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<ApplicationRole> _roleManager;
    private readonly ILogger<RoleManagementController> _logger;

    public RoleManagementController(
        UserManager<ApplicationUser> userManager,
        RoleManager<ApplicationRole> roleManager,
        ILogger<RoleManagementController> logger)
    {
        _userManager = userManager;
        _roleManager = roleManager;
        _logger = logger;
    }

    [HttpGet("roles")]
    public async Task<IActionResult> GetAllRoles()
    {
        try
        {
            var roles = _roleManager.Roles.Select(r => new
            {
                r.Id,
                r.Name,
                r.Description,
                r.CreatedDate,
                r.IsActive
            }).ToList();

            return Ok(roles);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving roles");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("users/{userId}/roles")]
    public async Task<IActionResult> GetUserRoles(string userId)
    {
        try
        {
            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                return NotFound(new { error = "User not found" });
            }

            var roles = await _userManager.GetRolesAsync(user);
            
            return Ok(new
            {
                userId = user.Id,
                username = user.UserName,
                email = user.Email,
                roles
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user roles for user: {UserId}", userId);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("users/{userId}/roles")]
    public async Task<IActionResult> AssignRoleToUser(string userId, [FromBody] AssignRoleRequest request)
    {
        try
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(ModelState);
            }

            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                return NotFound(new { error = "User not found" });
            }

            if (!RoleConstants.IsValidRole(request.RoleName))
            {
                return BadRequest(new { error = "Invalid role name" });
            }

            var roleExists = await _roleManager.RoleExistsAsync(request.RoleName);
            if (!roleExists)
            {
                return BadRequest(new { error = "Role does not exist" });
            }

            var isUserInRole = await _userManager.IsInRoleAsync(user, request.RoleName);
            if (isUserInRole)
            {
                return BadRequest(new { error = "User is already in this role" });
            }

            var result = await _userManager.AddToRoleAsync(user, request.RoleName);
            if (result.Succeeded)
            {
                _logger.LogInformation("Role '{RoleName}' assigned to user: {UserId}", request.RoleName, userId);
                return Ok(new { message = $"Role '{request.RoleName}' assigned successfully" });
            }

            return BadRequest(new { error = "Failed to assign role", details = result.Errors });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error assigning role to user: {UserId}", userId);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpDelete("users/{userId}/roles/{roleName}")]
    public async Task<IActionResult> RemoveRoleFromUser(string userId, string roleName)
    {
        try
        {
            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                return NotFound(new { error = "User not found" });
            }

            if (!RoleConstants.IsValidRole(roleName))
            {
                return BadRequest(new { error = "Invalid role name" });
            }

            var isUserInRole = await _userManager.IsInRoleAsync(user, roleName);
            if (!isUserInRole)
            {
                return BadRequest(new { error = "User is not in this role" });
            }

            // Prevent removing the last admin role
            if (roleName == RoleConstants.Admin)
            {
                var admins = await _userManager.GetUsersInRoleAsync(RoleConstants.Admin);
                if (admins.Count <= 1)
                {
                    return BadRequest(new { error = "Cannot remove the last admin user" });
                }
            }

            var result = await _userManager.RemoveFromRoleAsync(user, roleName);
            if (result.Succeeded)
            {
                _logger.LogInformation("Role '{RoleName}' removed from user: {UserId}", roleName, userId);
                return Ok(new { message = $"Role '{roleName}' removed successfully" });
            }

            return BadRequest(new { error = "Failed to remove role", details = result.Errors });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error removing role from user: {UserId}", userId);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("users")]
    public async Task<IActionResult> GetAllUsersWithRoles()
    {
        try
        {
            var users = _userManager.Users.ToList();
            var usersWithRoles = new List<object>();

            foreach (var user in users)
            {
                var roles = await _userManager.GetRolesAsync(user);
                usersWithRoles.Add(new
                {
                    id = user.Id,
                    username = user.UserName,
                    email = user.Email,
                    firstName = user.FirstName,
                    lastName = user.LastName,
                    isActive = user.IsActive,
                    createdDate = user.CreatedDate,
                    lastLoginDate = user.LastLoginDate,
                    roles
                });
            }

            return Ok(usersWithRoles);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving users with roles");
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpGet("users/role/{roleName}")]
    public async Task<IActionResult> GetUsersByRole(string roleName)
    {
        try
        {
            if (!RoleConstants.IsValidRole(roleName))
            {
                return BadRequest(new { error = "Invalid role name" });
            }

            var users = await _userManager.GetUsersInRoleAsync(roleName);
            
            var result = users.Select(u => new
            {
                id = u.Id,
                username = u.UserName,
                email = u.Email,
                firstName = u.FirstName,
                lastName = u.LastName,
                isActive = u.IsActive,
                createdDate = u.CreatedDate,
                lastLoginDate = u.LastLoginDate
            }).ToList();

            return Ok(new
            {
                roleName,
                userCount = result.Count,
                users = result
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving users by role: {RoleName}", roleName);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }

    [HttpPost("roles")]
    public async Task<IActionResult> CreateRole([FromBody] CreateRoleRequest request)
    {
        try
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(ModelState);
            }

            var roleExists = await _roleManager.RoleExistsAsync(request.Name);
            if (roleExists)
            {
                return BadRequest(new { error = "Role already exists" });
            }

            var role = new ApplicationRole(request.Name, request.Description);
            var result = await _roleManager.CreateAsync(role);

            if (result.Succeeded)
            {
                _logger.LogInformation("Role '{RoleName}' created successfully", request.Name);
                return Ok(new { message = $"Role '{request.Name}' created successfully", roleId = role.Id });
            }

            return BadRequest(new { error = "Failed to create role", details = result.Errors });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating role: {RoleName}", request.Name);
            return StatusCode(500, new { error = "Internal server error" });
        }
    }
}

public class AssignRoleRequest
{
    [Required]
    [StringLength(256)]
    public string RoleName { get; set; } = string.Empty;
}

public class CreateRoleRequest
{
    [Required]
    [StringLength(256)]
    public string Name { get; set; } = string.Empty;

    [StringLength(500)]
    public string Description { get; set; } = string.Empty;
}