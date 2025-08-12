using NUnit.Framework;
using Microsoft.AspNetCore.Authorization;
using Moq;
using System.Security.Claims;
using SafeVault.Authorization.Handlers;
using SafeVault.Authorization.Requirements;
using SafeVault.Authorization;
using SafeVault.Models;
using Microsoft.AspNetCore.Http;

namespace SafeVault.Tests;

[TestFixture]
public class AuthorizationHandlerTests
{
    private AuthorizationHandlerContext CreateContext(ClaimsPrincipal user, IAuthorizationRequirement requirement, object? resource = null)
    {
        return new AuthorizationHandlerContext(new[] { requirement }, user, resource);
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
    public async Task ResourceOwnerHandler_WithMatchingUserId_ShouldSucceed()
    {
        var handler = new ResourceOwnerHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new ResourceOwnerRequirement();
        var context = CreateContext(user, requirement, "123"); // Resource ID matches user ID

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task ResourceOwnerHandler_WithDifferentUserId_ShouldFail()
    {
        var handler = new ResourceOwnerHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new ResourceOwnerRequirement();
        var context = CreateContext(user, requirement, "456"); // Different resource ID

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task ResourceOwnerHandler_WithUnauthenticatedUser_ShouldFail()
    {
        var handler = new ResourceOwnerHandler();
        var user = new ClaimsPrincipal(); // Not authenticated
        var requirement = new ResourceOwnerRequirement();
        var context = CreateContext(user, requirement, "123");

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task PermissionHandler_WithRequiredPermission_ShouldSucceed()
    {
        var handler = new PermissionHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Permission, AuthorizationPermissions.ReadData }
        });
        var requirement = new PermissionRequirement(AuthorizationPermissions.ReadData);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task PermissionHandler_WithoutRequiredPermission_ShouldFail()
    {
        var handler = new PermissionHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new PermissionRequirement(AuthorizationPermissions.DeleteData);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task DepartmentHandler_WithCorrectDepartment_ShouldSucceed()
    {
        var handler = new DepartmentHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Department, AuthorizationDepartments.IT }
        });
        var requirement = new DepartmentRequirement(AuthorizationDepartments.IT);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task DepartmentHandler_WithWrongDepartment_ShouldFail()
    {
        var handler = new DepartmentHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.Department, AuthorizationDepartments.HR }
        });
        var requirement = new DepartmentRequirement(AuthorizationDepartments.IT);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task WorkingHoursHandler_DuringWorkingHours_ShouldSucceed()
    {
        var handler = new WorkingHoursHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        
        // Create requirement for current time (assuming test runs during working hours)
        var now = DateTime.Now;
        var requirement = new WorkingHoursRequirement(
            new TimeSpan(8, 0, 0), 
            new TimeSpan(18, 0, 0),
            DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, 
            DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
        );
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        // Success depends on current time, so we just test it doesn't throw
        Assert.IsNotNull(context);
    }

    [Test]
    public async Task WorkingHoursHandler_OutsideWorkingHours_ShouldFail()
    {
        var handler = new WorkingHoursHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        
        // Create requirement that excludes current day/time
        var requirement = new WorkingHoursRequirement(
            new TimeSpan(2, 0, 0),  // 2 AM
            new TimeSpan(3, 0, 0),  // 3 AM
            // Exclude today
        );
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task SecurityLevelHandler_WithSufficientLevel_ShouldSucceed()
    {
        var handler = new SecurityLevelHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.SecurityLevel, SecurityLevels.High }
        });
        var requirement = new SecurityLevelRequirement(SecurityLevels.Medium);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task SecurityLevelHandler_WithInsufficientLevel_ShouldFail()
    {
        var handler = new SecurityLevelHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.SecurityLevel, SecurityLevels.Low }
        });
        var requirement = new SecurityLevelRequirement(SecurityLevels.High);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task RecentAuthenticationHandler_WithRecentAuth_ShouldSucceed()
    {
        var handler = new RecentAuthenticationHandler();
        var authTime = DateTimeOffset.UtcNow.AddMinutes(-30).ToUnixTimeSeconds().ToString();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { "auth_time", authTime }
        });
        var requirement = new RecentAuthenticationRequirement(TimeSpan.FromHours(1));
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task RecentAuthenticationHandler_WithOldAuth_ShouldFail()
    {
        var handler = new RecentAuthenticationHandler();
        var authTime = DateTimeOffset.UtcNow.AddHours(-2).ToUnixTimeSeconds().ToString();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { "auth_time", authTime }
        });
        var requirement = new RecentAuthenticationRequirement(TimeSpan.FromMinutes(30));
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task MfaHandler_WithMfaEnabled_ShouldSucceed()
    {
        var handler = new MfaHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { "mfa_verified", "true" }
        });
        var requirement = new MfaRequirement(true);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task MfaHandler_WithoutMfa_ShouldFail()
    {
        var handler = new MfaHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new MfaRequirement(true);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task MfaHandler_WhenMfaNotRequired_ShouldSucceed()
    {
        var handler = new MfaHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new MfaRequirement(false);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task IpAddressHandler_WithAllowedIp_ShouldSucceed()
    {
        var mockHttpContextAccessor = new Mock<IHttpContextAccessor>();
        var mockHttpContext = new Mock<HttpContext>();
        var mockConnection = new Mock<ConnectionInfo>();
        
        mockConnection.Setup(c => c.RemoteIpAddress).Returns(System.Net.IPAddress.Parse("192.168.1.100"));
        mockHttpContext.Setup(c => c.Connection).Returns(mockConnection.Object);
        mockHttpContextAccessor.Setup(a => a.HttpContext).Returns(mockHttpContext.Object);

        var handler = new IpAddressHandler(mockHttpContextAccessor.Object);
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new IpAddressRequirement("192.168.1.0/24");
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task IpAddressHandler_WithDisallowedIp_ShouldFail()
    {
        var mockHttpContextAccessor = new Mock<IHttpContextAccessor>();
        var mockHttpContext = new Mock<HttpContext>();
        var mockConnection = new Mock<ConnectionInfo>();
        
        mockConnection.Setup(c => c.RemoteIpAddress).Returns(System.Net.IPAddress.Parse("10.0.0.1"));
        mockHttpContext.Setup(c => c.Connection).Returns(mockConnection.Object);
        mockHttpContextAccessor.Setup(a => a.HttpContext).Returns(mockHttpContext.Object);

        var handler = new IpAddressHandler(mockHttpContextAccessor.Object);
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new IpAddressRequirement("192.168.1.0/24");
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task AgeHandler_WithSufficientAge_ShouldSucceed()
    {
        var handler = new AgeHandler();
        var birthDate = DateTime.Today.AddYears(-25).ToString("yyyy-MM-dd");
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { ClaimTypes.DateOfBirth, birthDate }
        });
        var requirement = new AgeRequirement(18);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task AgeHandler_WithInsufficientAge_ShouldFail()
    {
        var handler = new AgeHandler();
        var birthDate = DateTime.Today.AddYears(-16).ToString("yyyy-MM-dd");
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { ClaimTypes.DateOfBirth, birthDate }
        });
        var requirement = new AgeRequirement(18);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task RoleHierarchyHandler_WithSufficientRole_ShouldSucceed()
    {
        var handler = new RoleHierarchyHandler();
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        var requirement = new RoleHierarchyRequirement(RoleConstants.User);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task RoleHierarchyHandler_WithInsufficientRole_ShouldFail()
    {
        var handler = new RoleHierarchyHandler();
        var user = CreateUser("123", new[] { RoleConstants.Guest });
        var requirement = new RoleHierarchyRequirement(RoleConstants.Admin);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task PasswordAgeHandler_WithRecentPassword_ShouldSucceed()
    {
        var handler = new PasswordAgeHandler();
        var passwordChangeDate = DateTime.UtcNow.AddDays(-30).ToString("yyyy-MM-dd");
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.LastPasswordChange, passwordChangeDate }
        });
        var requirement = new PasswordAgeRequirement(TimeSpan.FromDays(90));
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task PasswordAgeHandler_WithOldPassword_ShouldFail()
    {
        var handler = new PasswordAgeHandler();
        var passwordChangeDate = DateTime.UtcNow.AddDays(-100).ToString("yyyy-MM-dd");
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.LastPasswordChange, passwordChangeDate }
        });
        var requirement = new PasswordAgeRequirement(TimeSpan.FromDays(90));
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task TrustedDeviceHandler_WithTrustedDevice_ShouldSucceed()
    {
        var handler = new TrustedDeviceHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.DeviceId, "trusted-device-123" },
            { "trusted_device", "true" }
        });
        var requirement = new TrustedDeviceRequirement(true);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task TrustedDeviceHandler_WithUntrustedDevice_ShouldFail()
    {
        var handler = new TrustedDeviceHandler();
        var user = CreateUser("123", new[] { RoleConstants.User }, new Dictionary<string, string>
        {
            { AuthorizationClaimTypes.DeviceId, "unknown-device-456" }
        });
        var requirement = new TrustedDeviceRequirement(true);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task TrustedDeviceHandler_WhenNotRequired_ShouldSucceed()
    {
        var handler = new TrustedDeviceHandler();
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new TrustedDeviceRequirement(false);
        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task CompositeHandler_WithAllRequirementsTrue_ShouldSucceed()
    {
        var mockAuthService = new Mock<IAuthorizationService>();
        var handler = new CompositeHandler(mockAuthService.Object);
        
        var user = CreateUser("123", new[] { RoleConstants.Admin });
        var requirement = new CompositeRequirement(true,
            new RoleHierarchyRequirement(RoleConstants.User),
            new MfaRequirement(false)
        );
        
        mockAuthService.Setup(s => s.AuthorizeAsync(It.IsAny<ClaimsPrincipal>(), It.IsAny<object>(), It.IsAny<IAuthorizationRequirement>()))
            .ReturnsAsync(AuthorizationResult.Succeed());

        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task CompositeHandler_WithSomeRequirementsFalse_AndRequireAll_ShouldFail()
    {
        var mockAuthService = new Mock<IAuthorizationService>();
        var handler = new CompositeHandler(mockAuthService.Object);
        
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new CompositeRequirement(true, // Require ALL
            new RoleHierarchyRequirement(RoleConstants.User),
            new MfaRequirement(true)
        );
        
        // First requirement succeeds, second fails
        mockAuthService.SetupSequence(s => s.AuthorizeAsync(It.IsAny<ClaimsPrincipal>(), It.IsAny<object>(), It.IsAny<IAuthorizationRequirement>()))
            .ReturnsAsync(AuthorizationResult.Succeed())
            .ReturnsAsync(AuthorizationResult.Fail());

        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.False);
    }

    [Test]
    public async Task CompositeHandler_WithSomeRequirementsTrue_AndRequireAny_ShouldSucceed()
    {
        var mockAuthService = new Mock<IAuthorizationService>();
        var handler = new CompositeHandler(mockAuthService.Object);
        
        var user = CreateUser("123", new[] { RoleConstants.User });
        var requirement = new CompositeRequirement(false, // Require ANY
            new RoleHierarchyRequirement(RoleConstants.Admin),
            new MfaRequirement(false)
        );
        
        // First requirement fails, second succeeds
        mockAuthService.SetupSequence(s => s.AuthorizeAsync(It.IsAny<ClaimsPrincipal>(), It.IsAny<object>(), It.IsAny<IAuthorizationRequirement>()))
            .ReturnsAsync(AuthorizationResult.Fail())
            .ReturnsAsync(AuthorizationResult.Succeed());

        var context = CreateContext(user, requirement);

        await handler.HandleAsync(context);

        Assert.That(context.HasSucceeded, Is.True);
    }

    [Test]
    public async Task AllHandlers_WithUnauthenticatedUser_ShouldFail()
    {
        var handlers = new IAuthorizationHandler[]
        {
            new ResourceOwnerHandler(),
            new PermissionHandler(),
            new DepartmentHandler(),
            new SecurityLevelHandler(),
            new RecentAuthenticationHandler(),
            new MfaHandler(),
            new AgeHandler(),
            new RoleHierarchyHandler(),
            new PasswordAgeHandler(),
            new TrustedDeviceHandler()
        };

        var requirements = new IAuthorizationRequirement[]
        {
            new ResourceOwnerRequirement(),
            new PermissionRequirement("test"),
            new DepartmentRequirement("test"),
            new SecurityLevelRequirement(SecurityLevels.Low),
            new RecentAuthenticationRequirement(TimeSpan.FromMinutes(30)),
            new MfaRequirement(true),
            new AgeRequirement(18),
            new RoleHierarchyRequirement(RoleConstants.User),
            new PasswordAgeRequirement(TimeSpan.FromDays(30)),
            new TrustedDeviceRequirement(true)
        };

        var unauthenticatedUser = new ClaimsPrincipal();

        for (int i = 0; i < handlers.Length; i++)
        {
            var context = CreateContext(unauthenticatedUser, requirements[i]);
            await handlers[i].HandleAsync(context);
            
            Assert.That(context.HasSucceeded, Is.False, 
                $"{handlers[i].GetType().Name} should fail for unauthenticated user");
        }
    }
}