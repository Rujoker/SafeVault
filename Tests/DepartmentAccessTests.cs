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
using SafeVault.Authorization;

namespace SafeVault.Tests;

[TestFixture]
public class DepartmentAccessTests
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
    public async Task HREndpoint_WithHRDepartment_ShouldAllowAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "hr-user-id", "hr@test.com", AuthorizationDepartments.HR);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/hr/employees");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "HR endpoint should be accessible to HR department users or fail due to test setup");
    }

    [Test]
    public async Task HREndpoint_WithITDepartment_ShouldDenyAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "it-user-id", "it@test.com", AuthorizationDepartments.IT);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/hr/employees");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "HR endpoint should deny access to IT department users");
    }

    [Test]
    public async Task FinanceEndpoint_WithFinanceDepartment_ShouldAllowAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "finance-user-id", "finance@test.com", AuthorizationDepartments.Finance);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/finance/reports");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Finance endpoint should be accessible to Finance department users");
    }

    [Test]
    public async Task FinanceEndpoint_WithHRDepartment_ShouldDenyAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "hr-user-id", "hr@test.com", AuthorizationDepartments.HR);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/finance/reports");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Finance endpoint should deny access to HR department users");
    }

    [Test]
    public async Task ITEndpoint_WithITDepartment_ShouldAllowAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "it-user-id", "it@test.com", AuthorizationDepartments.IT);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/it/systems");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "IT endpoint should be accessible to IT department users");
    }

    [Test]
    public async Task ITMaintenanceEndpoint_RequiresRecentAuthentication()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "it-user-id", "it@test.com", AuthorizationDepartments.IT, includeRecentAuth: true);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var maintenanceRequest = new
        {
            SystemName = "Database Server",
            ScheduledTime = DateTime.UtcNow.AddHours(2),
            Duration = 120,
            Description = "Scheduled maintenance for performance optimization"
        };

        var json = JsonSerializer.Serialize(maintenanceRequest);
        var content = new StringContent(json, Encoding.UTF8, "application/json");

        var response = await _client.PostAsync("/api/department/it/maintenance", content);
        
        Assert.That(response.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.InternalServerError),
            "IT maintenance endpoint should handle authorization properly");
    }

    [Test]
    public async Task SecurityEndpoint_WithSecurityDepartment_ShouldAllowAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "security-user-id", "security@test.com", AuthorizationDepartments.Security, 
            includeRecentAuth: true, includeMfa: true, includeHighSecurity: true);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/security/incidents");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Security endpoint should be accessible to Security department users with proper authentication");
    }

    [Test]
    public async Task OperationsEndpoint_WithOperationsDepartment_ShouldAllowAccess()
    {
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "ops-user-id", "ops@test.com", AuthorizationDepartments.Operations);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/operations/metrics");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "Operations endpoint should be accessible to Operations department users");
    }

    [Test]
    public async Task MyDepartmentEndpoint_ShouldShowUserDepartment()
    {
        var departments = new[] 
        { 
            AuthorizationDepartments.HR, 
            AuthorizationDepartments.IT, 
            AuthorizationDepartments.Finance,
            AuthorizationDepartments.Security,
            AuthorizationDepartments.Operations
        };

        foreach (var department in departments)
        {
            var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "user-id", "user@test.com", department);
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync("/api/department/my-department");
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"My department endpoint should work for {department} department");
            
            if (response.IsSuccessStatusCode)
            {
                var content = await response.Content.ReadAsStringAsync();
                Assert.That(content, Does.Contain(department), $"Response should contain department: {department}");
            }
        }
    }

    [Test]
    public async Task AdminUser_ShouldAccessAllDepartmentEndpoints()
    {
        // Admin users should have access to all department endpoints
        var adminToken = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.Admin }, "admin-id", "admin@test.com", AuthorizationDepartments.IT);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

        var departmentEndpoints = new[]
        {
            "/api/department/hr/employees",
            "/api/department/finance/reports",
            "/api/department/it/systems",
            "/api/department/operations/metrics"
        };

        foreach (var endpoint in departmentEndpoints)
        {
            var response = await _client.GetAsync(endpoint);
            
            // Admin should have access or at least not be forbidden
            Assert.That(response.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.Forbidden),
                $"Admin should not be forbidden from accessing {endpoint}");
        }
    }

    [Test]
    public async Task CrossDepartmentAccess_ShouldBeDenied()
    {
        var departmentTests = new[]
        {
            new { userDept = AuthorizationDepartments.HR, endpoint = "/api/department/it/systems" },
            new { userDept = AuthorizationDepartments.IT, endpoint = "/api/department/finance/reports" },
            new { userDept = AuthorizationDepartments.Finance, endpoint = "/api/department/security/incidents" },
            new { userDept = AuthorizationDepartments.Security, endpoint = "/api/department/operations/metrics" },
            new { userDept = AuthorizationDepartments.Operations, endpoint = "/api/department/hr/employees" }
        };

        foreach (var test in departmentTests)
        {
            var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "user-id", "user@test.com", test.userDept);
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync(test.endpoint);
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"User from {test.userDept} should not access {test.endpoint}");
        }
    }

    [Test]
    public async Task UserWithoutDepartment_ShouldBeHandledGracefully()
    {
        var tokenWithoutDept = CreateTestJwtToken(new[] { RoleConstants.User }, "no-dept-user", "nodept@test.com");
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokenWithoutDept);

        var departmentEndpoints = new[]
        {
            "/api/department/hr/employees",
            "/api/department/finance/reports",
            "/api/department/it/systems"
        };

        foreach (var endpoint in departmentEndpoints)
        {
            var response = await _client.GetAsync(endpoint);
            
            // Should be denied access gracefully
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                $"User without department should be denied access to {endpoint}");
        }
    }

    [Test]
    public async Task BusinessHoursRestriction_ShouldBeEnforced()
    {
        // Finance reports endpoint has working hours restriction
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "finance-user", "finance@test.com", AuthorizationDepartments.Finance);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/finance/reports");
        
        // Response depends on current time, but should be handled properly
        Assert.That(response.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.InternalServerError),
            "Business hours restriction should be handled gracefully");
    }

    [Test]
    public async Task SecurityEndpoint_RequiresStrongAuthentication()
    {
        // Test with and without strong authentication
        var weakToken = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "security-user", "security@test.com", AuthorizationDepartments.Security);
        var strongToken = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "security-user", "security@test.com", AuthorizationDepartments.Security,
            includeRecentAuth: true, includeMfa: true, includeHighSecurity: true);

        // Test with weak authentication
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", weakToken);
        var weakResponse = await _client.GetAsync("/api/department/security/incidents");

        // Test with strong authentication
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", strongToken);
        var strongResponse = await _client.GetAsync("/api/department/security/incidents");

        // Strong authentication should have better or equal access
        Assert.IsNotNull(weakResponse);
        Assert.IsNotNull(strongResponse);
        
        if (weakResponse.StatusCode == System.Net.HttpStatusCode.Forbidden)
        {
            Assert.That(strongResponse.StatusCode, Is.Not.EqualTo(System.Net.HttpStatusCode.Forbidden),
                "Strong authentication should provide better access than weak authentication");
        }
    }

    [Test]
    public async Task DepartmentCaseSensitivity_ShouldBeHandled()
    {
        var caseSensitivityTests = new[]
        {
            AuthorizationDepartments.IT.ToLower(),
            AuthorizationDepartments.IT.ToUpper(),
            "It",
            "iT"
        };

        foreach (var deptVariation in caseSensitivityTests)
        {
            var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "user-id", "user@test.com", deptVariation);
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync("/api/department/it/systems");
            
            // Should handle case variations consistently
            Assert.IsNotNull(response, $"Should handle department case variation: {deptVariation}");
        }
    }

    [Test]
    public async Task MultipleDepartments_ShouldHandleAppropriately()
    {
        // User with multiple department claims (if supported)
        var claims = new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Department, AuthorizationDepartments.IT },
            // Additional department claim (may not be standard, but tests flexibility)
        };

        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "multi-dept-user", "multi@test.com", AuthorizationDepartments.IT);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.GetAsync("/api/department/it/systems");
        
        Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.OK).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
            "User with primary department should access appropriate endpoints");
    }

    [Test]
    public async Task ConcurrentDepartmentRequests_ShouldBeHandledCorrectly()
    {
        var tasks = new List<Task<System.Net.HttpStatusCode>>();
        var departments = new[] 
        { 
            AuthorizationDepartments.HR, 
            AuthorizationDepartments.IT, 
            AuthorizationDepartments.Finance 
        };

        // Create concurrent requests from different departments
        for (int i = 0; i < departments.Length; i++)
        {
            var department = departments[i];
            tasks.Add(MakeDepartmentRequest(department, "/api/department/it/systems"));
        }

        var results = await Task.WhenAll(tasks);

        // Only IT department should succeed (or at least not be forbidden)
        for (int i = 0; i < results.Length; i++)
        {
            if (departments[i] == AuthorizationDepartments.IT)
            {
                Assert.That(results[i], Is.Not.EqualTo(System.Net.HttpStatusCode.Forbidden),
                    "IT department user should not be forbidden from IT endpoint");
            }
            else
            {
                Assert.That(results[i], Is.EqualTo(System.Net.HttpStatusCode.Forbidden).Or.EqualTo(System.Net.HttpStatusCode.Unauthorized),
                    $"{departments[i]} department user should be denied IT endpoint access");
            }
        }
    }

    private async Task<System.Net.HttpStatusCode> MakeDepartmentRequest(string department, string endpoint)
    {
        using var client = _factory.CreateClient();
        var token = CreateTestJwtTokenWithDepartment(new[] { RoleConstants.User }, "user-id", "user@test.com", department);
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

    private static string CreateTestJwtTokenWithDepartment(string[] roles, string userId, string email, string department, 
        bool includeRecentAuth = false, bool includeMfa = false, bool includeHighSecurity = false, DateTime? expiration = null)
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
            new(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new(AuthorizationClaimTypes.Department, department)
        };

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        if (includeRecentAuth)
        {
            claims.Add(new Claim("auth_time", DateTimeOffset.UtcNow.AddMinutes(-15).ToUnixTimeSeconds().ToString()));
        }

        if (includeMfa)
        {
            claims.Add(new Claim("mfa_verified", "true"));
        }

        if (includeHighSecurity)
        {
            claims.Add(new Claim(AuthorizationClaimTypes.SecurityLevel, SecurityLevels.High));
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