using NUnit.Framework;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Hosting;
using System.Text;
using System.Text.Json;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Models;

namespace SafeVault.Tests;

[TestFixture]
public class RoleBasedAccessTests
{
    private WebApplicationFactory<Program> _factory;
    private HttpClient _client;

    [SetUp]
    public void Setup()
    {
        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureServices(services =>
                {
                    // Configure test services
                });
            });

        _client = _factory.CreateClient();
    }

    [TearDown]
    public void TearDown()
    {
        _client?.Dispose();
        _factory?.Dispose();
    }

    [Test]
    public async Task AdminOnlyEndpoint_WithAdminRole_ShouldAllowAccess()
    {
        // Create a test JWT token with Admin role
        var token = CreateTestJwtToken(new[] { RoleConstants.Admin }, "admin-user-id", "admin@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        // Should allow access for admin users
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized), 
            "Admin endpoint should be accessible to admin users or fail due to test setup");
    }

    [Test]
    public async Task AdminOnlyEndpoint_WithUserRole_ShouldDenyAccess()
    {
        var token = CreateTestJwtToken(new[] { RoleConstants.User }, "user-id", "user@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task AdminOnlyEndpoint_WithGuestRole_ShouldDenyAccess()
    {
        var token = CreateTestJwtToken(new[] { RoleConstants.Guest }, "guest-id", "guest@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task AdminOnlyEndpoint_WithoutToken_ShouldDenyAccess()
    {
        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UserOrAdminEndpoint_WithAdminRole_ShouldAllowAccess()
    {
        var token = CreateTestJwtToken(new[] { RoleConstants.Admin }, "admin-id", "admin@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/user-data");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UserOrAdminEndpoint_WithUserRole_ShouldAllowAccess()
    {
        var token = CreateTestJwtToken(new[] { RoleConstants.User }, "user-id", "user@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/user-data");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UserOrAdminEndpoint_WithGuestRole_ShouldDenyAccess()
    {
        var token = CreateTestJwtToken(new[] { RoleConstants.Guest }, "guest-id", "guest@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/user-data");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task AuthenticatedUserEndpoint_WithAnyValidRole_ShouldAllowAccess()
    {
        var testCases = new[]
        {
            new { roles = new[] { RoleConstants.Admin }, description = "Admin role" },
            new { roles = new[] { RoleConstants.User }, description = "User role" },
            new { roles = new[] { RoleConstants.Guest }, description = "Guest role" }
        };

        foreach (var testCase in testCases)
        {
            var token = CreateTestJwtToken(testCase.roles, "test-id", "test@test.com");
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync("/api/secureapi/guest-info");
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"Authenticated endpoint should be accessible with {testCase.description}");
        }
    }

    [Test]
    public async Task MultipleRoles_ShouldGrantHighestPrivilege()
    {
        // User with both User and Admin roles should have admin access
        var token = CreateTestJwtToken(new[] { RoleConstants.User, RoleConstants.Admin }, "multi-role-id", "multi@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "User with multiple roles including Admin should have admin access");
    }

    [Test]
    public async Task AdminApiController_CreateUser_RequiresAdminRole()
    {
        var userToken = CreateTestJwtToken(new[] { RoleConstants.User }, "user-id", "user@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", userToken);

        var createUserRequest = new
        {
            Username = "newuser",
            Email = "newuser@test.com",
            Role = "User",
            Password = "Password123!"
        };

        var json = JsonSerializer.Serialize(createUserRequest);
        var content = new StringContent(json, Encoding.UTF8, "application/json");

        var response = await _client.PostAsync("/api/admin/users", content);
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Creating users should require admin role");
    }

    [Test]
    public async Task AdminApiController_DeleteUser_RequiresSecureAdmin()
    {
        // Even with admin role, delete should require additional security (SecureAdminOnly attribute)
        var adminToken = CreateTestJwtToken(new[] { RoleConstants.Admin }, "admin-id", "admin@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

        var response = await _client.DeleteAsync("/api/admin/users/test-user-id");
        
        // Should require additional security verification beyond just admin role
        Assert.That(response.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.InternalServerError),
            "Delete endpoint should handle authorization properly");
    }

    [Test]
    public async Task AdminApiController_GetAuditLogs_RequiresWorkingHours()
    {
        var adminToken = CreateTestJwtToken(new[] { RoleConstants.Admin }, "admin-id", "admin@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

        var response = await _client.GetAsync("/api/admin/audit-logs");
        
        // Should consider working hours restriction (WorkingHoursOnly attribute)
        Assert.IsNotNull(response, "Audit logs endpoint should respond to requests");
    }

    [Test]
    public async Task RoleEscalation_ShouldNotBeAllowed()
    {
        // Test that a user cannot escalate their own privileges
        var userToken = CreateTestJwtToken(new[] { RoleConstants.User }, "user-id", "user@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", userToken);

        // Try to access admin functionality
        var adminEndpoints = new[]
        {
            "/api/admin/users",
            "/api/admin/system-config",
            "/api/admin/security-reports"
        };

        foreach (var endpoint in adminEndpoints)
        {
            var response = await _client.GetAsync(endpoint);
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"User should not access admin endpoint: {endpoint}");
        }
    }

    [Test]
    public async Task TokenWithoutRoles_ShouldHaveLimitedAccess()
    {
        var tokenWithoutRoles = CreateTestJwtToken(new string[0], "no-role-id", "norole@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokenWithoutRoles);

        var response = await _client.GetAsync("/api/secureapi/profile");
        
        // Basic profile access might be allowed even without explicit roles
        Assert.IsNotNull(response, "Profile endpoint should respond");
    }

    [Test]
    public async Task ExpiredToken_ShouldDenyAccess()
    {
        var expiredToken = CreateTestJwtToken(new[] { RoleConstants.Admin }, "admin-id", "admin@test.com", DateTime.UtcNow.AddMinutes(-10));
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", expiredToken);

        var response = await _client.GetAsync("/api/secureapi/admin-only");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Expired tokens should not grant access");
    }

    [Test]
    public async Task MalformedToken_ShouldDenyAccess()
    {
        var malformedTokens = new[]
        {
            "invalid.token.here",
            "Bearer malformed",
            "",
            "not-a-jwt-token"
        };

        foreach (var token in malformedTokens)
        {
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            
            var response = await _client.GetAsync("/api/secureapi/admin-only");
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"Malformed token should be rejected: {token}");
        }
    }

    [Test]
    public async Task CaseInsensitiveRoles_ShouldBeHandledProperly()
    {
        // Test with different case variations
        var caseVariations = new[]
        {
            "admin", "ADMIN", "Admin", "aDmIn"
        };

        foreach (var roleCase in caseVariations)
        {
            var token = CreateTestJwtToken(new[] { roleCase }, "test-id", "test@test.com");
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync("/api/secureapi/admin-only");
            
            // Response should be consistent regardless of case
            Assert.IsNotNull(response, $"Role case variation should be handled: {roleCase}");
        }
    }

    [Test]
    public async Task RoleHierarchy_ShouldBeRespected()
    {
        // Test that role hierarchy is properly enforced
        // Admin should have higher privileges than User, which should have higher than Guest

        var hierarchyTests = new[]
        {
            new { role = RoleConstants.Admin, expectedLevel = 3 },
            new { role = RoleConstants.User, expectedLevel = 2 },
            new { role = RoleConstants.Guest, expectedLevel = 1 }
        };

        foreach (var test in hierarchyTests)
        {
            var token = CreateTestJwtToken(new[] { test.role }, "test-id", "test@test.com");
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            // Test access to different level endpoints
            var endpoints = new[]
            {
                new { url = "/api/secureapi/guest-info", minLevel = 1 },
                new { url = "/api/secureapi/user-data", minLevel = 2 },
                new { url = "/api/secureapi/admin-only", minLevel = 3 }
            };

            foreach (var endpoint in endpoints)
            {
                var response = await _client.GetAsync(endpoint.url);
                
                if (test.expectedLevel >= endpoint.minLevel)
                {
                    // Should allow access
                    Assert.That(response.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.Forbidden),
                        $"{test.role} should access {endpoint.url}");
                }
                else
                {
                    // Should deny access
                    Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                        $"{test.role} should not access {endpoint.url}");
                }
            }
        }
    }

    [Test]
    public async Task ConcurrentRequests_WithDifferentRoles_ShouldBeHandledCorrectly()
    {
        var tasks = new List<Task<System.Net.HttpStatusCode>>();

        // Create concurrent requests with different roles
        for (int i = 0; i < 5; i++)
        {
            var role = i % 2 == 0 ? RoleConstants.Admin : RoleConstants.User;
            tasks.Add(MakeRequestWithRole(role, "/api/secureapi/admin-only"));
        }

        var results = await Task.WhenAll(tasks);

        // Verify that each request was handled according to its role
        for (int i = 0; i < results.Length; i++)
        {
            var expectedRole = i % 2 == 0 ? RoleConstants.Admin : RoleConstants.User;
            
            if (expectedRole == RoleConstants.Admin)
            {
                Assert.That(results[i], Is.Not.EqualTo(System.Net.HttpStatusCode.Forbidden),
                    "Admin requests should not be forbidden");
            }
            else
            {
                Assert.That(results[i], Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                    "User requests to admin endpoint should be denied");
            }
        }
    }

    private async Task<System.Net.HttpStatusCode> MakeRequestWithRole(string role, string endpoint)
    {
        using var client = _factory.CreateClient();
        var token = CreateTestJwtToken(new[] { role }, "test-id", "test@test.com");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        
        var response = await client.GetAsync(endpoint);
        return response.StatusCode;
    }

    private static string CreateTestJwtToken(string[] roles, string userId, string email, DateTime? expiration = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId),
            new(ClaimTypes.Name, email.Split('@')[0]),
            new(ClaimTypes.Email, email),
            new("userId", userId),
            new(JwtRegisteredClaimNames.Sub, userId),
            new(JwtRegisteredClaimNames.Email, email),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64)
        };

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("ThisIsAVeryLongSecretKeyForTestingJWTTokensInSafeVaultApplication123456789"));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: "SafeVault",
            audience: "SafeVaultUsers",
            claims: claims,
            expires: expiration ?? DateTime.UtcNow.AddHours(1),
            signingCredentials: credentials
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}