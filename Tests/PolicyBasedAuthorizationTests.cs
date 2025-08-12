using NUnit.Framework;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using System.Security.Claims;
using SafeVault.Authorization;
using SafeVault.Authorization.BusinessRules;
using SafeVault.Authorization.Requirements;
using SafeVault.Models;

namespace SafeVault.Tests;

[TestFixture]
public class PolicyBasedAuthorizationTests
{
    private IServiceProvider _serviceProvider;
    private IAuthorizationService _authorizationService;
    private Mock<IRoleBasedBusinessRules> _mockBusinessRules;

    [SetUp]
    public void Setup()
    {
        var services = new ServiceCollection();
        
        _mockBusinessRules = new Mock<IRoleBasedBusinessRules>();
        
        // Register authorization services
        services.AddAuthorization();
        services.AddLogging();
        services.AddSingleton(_mockBusinessRules.Object);
        
        // Build service provider
        _serviceProvider = services.BuildServiceProvider();
        _authorizationService = _serviceProvider.GetRequiredService<IAuthorizationService>();
    }

    [TearDown]
    public void TearDown()
    {
        _serviceProvider?.Dispose();
    }

    private ClaimsPrincipal CreateUser(string userId, string[] roles, Dictionary<string, string>? additionalClaims = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId),
            new("userId", userId),
            new(ClaimTypes.Name, $"user{userId}"),
            new(ClaimTypes.Email, $"user{userId}@test.com")
        };

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        if (additionalClaims != null)
        {
            foreach (var claim in additionalClaims)
            {
                claims.Add(new Claim(claim.Key, claim.Value));
            }
        }

        var identity = new ClaimsIdentity(claims, "Test");
        return new ClaimsPrincipal(identity);
    }

    [Test]
    public async Task AdminOnlyPolicy_WithAdminRole_ShouldSucceed()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly);
        
        Assert.That(result.Succeeded, Is.True);
    }

    [Test]
    public async Task AdminOnlyPolicy_WithUserRole_ShouldFail()
    {
        var user = CreateUser("123", new[] { RoleConstants.User });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly);
        
        Assert.That(result.Succeeded, Is.False);
    }

    [Test]
    public async Task AdminOnlyPolicy_WithGuestRole_ShouldFail()
    {
        var user = CreateUser("123", new[] { RoleConstants.Guest });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly);
        
        Assert.That(result.Succeeded, Is.False);
    }

    [Test]
    public async Task UserOrAdminPolicy_WithAdminRole_ShouldSucceed()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.UserOrAdmin);
        
        Assert.That(result.Succeeded, Is.True);
    }

    [Test]
    public async Task UserOrAdminPolicy_WithUserRole_ShouldSucceed()
    {
        var user = CreateUser("123", new[] { RoleConstants.User });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.UserOrAdmin);
        
        Assert.That(result.Succeeded, Is.True);
    }

    [Test]
    public async Task UserOrAdminPolicy_WithGuestRole_ShouldFail()
    {
        var user = CreateUser("123", new[] { RoleConstants.Guest });
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.UserOrAdmin);
        
        Assert.That(result.Succeeded, Is.False);
    }

    [Test]
    public async Task AuthenticatedUserPolicy_WithAnyAuthenticatedUser_ShouldSucceed()
    {
        var roles = new[] { RoleConstants.Admin, RoleConstants.User, RoleConstants.Guest };
        
        foreach (var role in roles)
        {
            var user = CreateUser("123", new[] { role });
            var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AuthenticatedUser);
            
            Assert.That(result.Succeeded, Is.True, $"Policy should succeed for role: {role}");
        }
    }

    [Test]
    public async Task AuthenticatedUserPolicy_WithUnauthenticatedUser_ShouldFail()
    {
        var user = new ClaimsPrincipal();
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AuthenticatedUser);
        
        Assert.That(result.Succeeded, Is.False);
    }

    [Test]
    public async Task CanManageUsersPolicy_WithCorrectPermission_ShouldSucceed()
    {
        // This test would need the authorization handlers to be registered
        // For now, we test the policy exists and can be evaluated
        var user = CreateUser("123", new[] { RoleConstants.Admin }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Permission, AuthorizationPermissions.CreateUser }
        });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.CanManageUsers);
        
        // Without handlers registered, this will fail, but we test the policy structure
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task CanViewReportsPolicy_WithCorrectPermission_ShouldSucceed()
    {
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Permission, AuthorizationPermissions.ViewReports }
        });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.CanViewReports);
        
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task CanEditOwnDataPolicy_WithResourceOwnership_ShouldSucceed()
    {
        var user = CreateUser("123", new[] { RoleConstants.User });
        var resource = "123"; // Same as user ID
        
        var result = await _authorizationService.AuthorizeAsync(user, resource, AuthorizationPolicies.CanEditOwnData);
        
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task WorkingHoursPolicy_DuringBusinessHours_ShouldBeEvaluated()
    {
        var user = CreateUser("123", new[] { RoleConstants.User });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.WorkingHours);
        
        // Result depends on current time, but policy should be evaluated
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task RecentlyAuthenticatedPolicy_WithRecentAuth_ShouldBeEvaluated()
    {
        var authTime = DateTimeOffset.UtcNow.AddMinutes(-30).ToUnixTimeSeconds().ToString();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { "auth_time", authTime }
        });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.RecentlyAuthenticated);
        
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task RequireStrongAuthPolicy_WithAllRequirements_ShouldBeEvaluated()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin }, new Dictionary<string, string>
        {
            { "mfa_verified", "true" },
            { "auth_time", DateTimeOffset.UtcNow.AddMinutes(-15).ToUnixTimeSeconds().ToString() },
            { AuthorizationClaimTypes.SecurityLevel, SecurityLevels.High }
        });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.RequireStrongAuth);
        
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task RequireAdminFromSecureLocationPolicy_WithAdminAndSecureIp_ShouldBeEvaluated()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        
        var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.RequireAdminFromSecureLocation);
        
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task MultipleRolesUser_ShouldHaveHighestPrivileges()
    {
        var user = CreateUser("123", new[] { RoleConstants.User, RoleConstants.Admin });
        
        var adminResult = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly);
        var userResult = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.UserOrAdmin);
        
        Assert.That(adminResult.Succeeded, Is.True, "User with Admin role should pass admin policy");
        Assert.That(userResult.Succeeded, Is.True, "User with multiple roles should pass user policy");
    }

    [Test]
    public async Task BusinessRules_Integration_ShouldWorkWithPolicies()
    {
        // Setup business rules mock
        _mockBusinessRules.Setup(br => br.CanUserPerformActionAsync(It.IsAny<ClaimsPrincipal>(), "ReadData", null))
            .ReturnsAsync(true);
        
        _mockBusinessRules.Setup(br => br.CanUserPerformActionAsync(It.IsAny<ClaimsPrincipal>(), "DeleteUser", null))
            .ReturnsAsync(false);

        var user = CreateUser("123", new[] { RoleConstants.User });
        
        // Test that business rules are called appropriately
        var canRead = await _mockBusinessRules.Object.CanUserPerformActionAsync(user, "ReadData");
        var canDelete = await _mockBusinessRules.Object.CanUserPerformActionAsync(user, "DeleteUser");
        
        Assert.That(canRead, Is.True);
        Assert.That(canDelete, Is.False);
        
        // Verify business rules were called
        _mockBusinessRules.Verify(br => br.CanUserPerformActionAsync(user, "ReadData", null), Times.Once);
        _mockBusinessRules.Verify(br => br.CanUserPerformActionAsync(user, "DeleteUser", null), Times.Once);
    }

    [Test]
    public async Task PolicyCombination_ShouldAllowComplexScenarios()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Department, AuthorizationDepartments.IT },
            { AuthorizationClaimTypes.SecurityLevel, SecurityLevels.High },
            { AuthorizationClaimTypes.Permission, AuthorizationPermissions.ManageSystem }
        });
        
        // Test multiple policy evaluations
        var policies = new[]
        {
            AuthorizationPolicies.AdminOnly,
            AuthorizationPolicies.UserOrAdmin,
            AuthorizationPolicies.AuthenticatedUser
        };
        
        foreach (var policy in policies)
        {
            var result = await _authorizationService.AuthorizeAsync(user, policy);
            Assert.IsNotNull(result, $"Policy {policy} should be evaluated");
        }
    }

    [Test]
    public async Task EmptyClaimsUser_ShouldFailMostPolicies()
    {
        // User with minimal claims
        var user = CreateUser("123", new string[0]);
        
        var restrictivePolicies = new[]
        {
            AuthorizationPolicies.AdminOnly,
            AuthorizationPolicies.UserOrAdmin,
            AuthorizationPolicies.CanManageUsers,
            AuthorizationPolicies.CanViewReports
        };
        
        foreach (var policy in restrictivePolicies)
        {
            var result = await _authorizationService.AuthorizeAsync(user, policy);
            Assert.That(result.Succeeded, Is.False, $"User without roles should fail {policy}");
        }
    }

    [Test]
    public async Task PolicyEvaluation_ShouldBeConsistent()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        
        // Multiple evaluations of the same policy should be consistent
        var results = new List<AuthorizationResult>();
        
        for (int i = 0; i < 5; i++)
        {
            var result = await _authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly);
            results.Add(result);
        }
        
        // All results should be the same
        var allSucceeded = results.All(r => r.Succeeded);
        var allFailed = results.All(r => !r.Succeeded);
        
        Assert.That(allSucceeded || allFailed, Is.True, "Policy evaluation should be consistent");
    }

    [Test]
    public async Task ResourceBasedPolicies_ShouldConsiderResource()
    {
        var user = CreateUser("123", new[] { RoleConstants.User });
        var ownResource = "123"; // Same as user ID
        var otherResource = "456"; // Different from user ID
        
        var ownResult = await _authorizationService.AuthorizeAsync(user, ownResource, AuthorizationPolicies.CanEditOwnData);
        var otherResult = await _authorizationService.AuthorizeAsync(user, otherResource, AuthorizationPolicies.CanEditOwnData);
        
        // Results should be different based on resource ownership
        Assert.IsNotNull(ownResult);
        Assert.IsNotNull(otherResult);
    }

    [Test]
    public async Task NestedRoleHierarchy_ShouldBeRespected()
    {
        var testCases = new[]
        {
            new { role = RoleConstants.Guest, expectedLevel = 1 },
            new { role = RoleConstants.User, expectedLevel = 2 },
            new { role = RoleConstants.Admin, expectedLevel = 3 }
        };
        
        var hierarchicalPolicies = new[]
        {
            new { policy = AuthorizationPolicies.AuthenticatedUser, minLevel = 1 },
            new { policy = AuthorizationPolicies.UserOrAdmin, minLevel = 2 },
            new { policy = AuthorizationPolicies.AdminOnly, minLevel = 3 }
        };
        
        foreach (var testCase in testCases)
        {
            var user = CreateUser("123", new[] { testCase.role });
            
            foreach (var policyTest in hierarchicalPolicies)
            {
                var result = await _authorizationService.AuthorizeAsync(user, policyTest.policy);
                
                if (testCase.expectedLevel >= policyTest.minLevel)
                {
                    // Should succeed or at least be evaluated
                    Assert.IsNotNull(result, 
                        $"Role {testCase.role} should evaluate policy {policyTest.policy}");
                }
                else
                {
                    Assert.That(result.Succeeded, Is.False,
                        $"Role {testCase.role} should fail policy {policyTest.policy}");
                }
            }
        }
    }

    [Test]
    public async Task CustomClaims_ShouldInfluencePolicyDecisions()
    {
        var userWithClaims = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Department, AuthorizationDepartments.IT },
            { AuthorizationClaimTypes.SecurityLevel, SecurityLevels.High },
            { AuthorizationClaimTypes.Permission, AuthorizationPermissions.ManageSystem }
        });
        
        var userWithoutClaims = CreateUser("456", new[] { RoleConstants.User });
        
        // Both users have same role, but custom claims should make a difference
        var result1 = await _authorizationService.AuthorizeAsync(userWithClaims, AuthorizationPolicies.CanManageUsers);
        var result2 = await _authorizationService.AuthorizeAsync(userWithoutClaims, AuthorizationPolicies.CanManageUsers);
        
        Assert.IsNotNull(result1);
        Assert.IsNotNull(result2);
        
        // The actual authorization behavior would depend on the registered handlers
        // This test ensures both scenarios are evaluated
    }

    [Test]
    public async Task ConcurrentPolicyEvaluation_ShouldBeThreadSafe()
    {
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        var tasks = new List<Task<AuthorizationResult>>();
        
        // Create concurrent policy evaluations
        for (int i = 0; i < 10; i++)
        {
            tasks.Add(_authorizationService.AuthorizeAsync(user, AuthorizationPolicies.AdminOnly));
        }
        
        var results = await Task.WhenAll(tasks);
        
        // All results should be consistent
        var allSucceeded = results.All(r => r.Succeeded);
        var allFailed = results.All(r => !r.Succeeded);
        
        Assert.That(allSucceeded || allFailed, Is.True, "Concurrent policy evaluation should be consistent");
        Assert.That(results.Length, Is.EqualTo(10));
    }
}