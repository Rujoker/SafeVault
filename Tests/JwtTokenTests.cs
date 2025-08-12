using NUnit.Framework;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Services;
using SafeVault.Models;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace SafeVault.Tests;

[TestFixture]
public class JwtTokenTests
{
    private Mock<IConfiguration> _mockConfiguration;
    private Mock<ILogger<JwtTokenService>> _mockLogger;
    private Mock<IConfigurationSection> _mockJwtSection;
    private JwtTokenService _tokenService;
    private JwtSettings _jwtSettings;

    [SetUp]
    public void Setup()
    {
        _mockConfiguration = new Mock<IConfiguration>();
        _mockLogger = new Mock<ILogger<JwtTokenService>>();
        _mockJwtSection = new Mock<IConfigurationSection>();
        
        _jwtSettings = new JwtSettings
        {
            SecretKey = "ThisIsAVeryLongSecretKeyForJWTTokenGenerationAndValidation123456789",
            Issuer = "SafeVault",
            Audience = "SafeVaultUsers",
            ExpirationMinutes = 60,
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ClockSkew = 5
        };

        _mockConfiguration.Setup(c => c.GetSection("JwtSettings"))
            .Returns(_mockJwtSection.Object);
        
        _mockJwtSection.Setup(s => s.Get<JwtSettings>())
            .Returns(_jwtSettings);

        _tokenService = new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object);
    }

    [Test]
    public void Constructor_WithValidSettings_ShouldSucceed()
    {
        Assert.IsNotNull(_tokenService);
        Assert.DoesNotThrow(() => new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object));
    }

    [Test]
    public void Constructor_WithShortSecretKey_ShouldThrowException()
    {
        _jwtSettings.SecretKey = "short"; // Less than 32 characters
        
        _mockJwtSection.Setup(s => s.Get<JwtSettings>())
            .Returns(_jwtSettings);

        Assert.Throws<InvalidOperationException>(() => 
            new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object));
    }

    [Test]
    public void Constructor_WithEmptySecretKey_ShouldThrowException()
    {
        _jwtSettings.SecretKey = "";
        
        _mockJwtSection.Setup(s => s.Get<JwtSettings>())
            .Returns(_jwtSettings);

        Assert.Throws<InvalidOperationException>(() => 
            new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object));
    }

    [Test]
    public void Constructor_WithNullSettings_ShouldThrowException()
    {
        _mockJwtSection.Setup(s => s.Get<JwtSettings>())
            .Returns((JwtSettings)null);

        Assert.Throws<InvalidOperationException>(() => 
            new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object));
    }

    [Test]
    public void GenerateAccessToken_WithValidUser_ShouldReturnValidToken()
    {
        var user = CreateTestUser();
        var roles = new[] { "User", "Admin" };

        var token = _tokenService.GenerateAccessToken(user, roles);

        Assert.That(token, Is.Not.Null);
        Assert.That(token, Is.Not.Empty);
        Assert.That(token.Split('.').Length, Is.EqualTo(3), "JWT should have 3 parts separated by dots");
    }

    [Test]
    public void GenerateAccessToken_ShouldContainExpectedClaims()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };

        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);

        Assert.That(jsonToken.Claims.Any(c => c.Type == ClaimTypes.NameIdentifier && c.Value == user.Id));
        Assert.That(jsonToken.Claims.Any(c => c.Type == ClaimTypes.Name && c.Value == user.UserName));
        Assert.That(jsonToken.Claims.Any(c => c.Type == ClaimTypes.Email && c.Value == user.Email));
        Assert.That(jsonToken.Claims.Any(c => c.Type == ClaimTypes.Role && c.Value == "User"));
        Assert.That(jsonToken.Claims.Any(c => c.Type == "userId" && c.Value == user.Id));
        Assert.That(jsonToken.Claims.Any(c => c.Type == JwtRegisteredClaimNames.Jti));
        Assert.That(jsonToken.Claims.Any(c => c.Type == JwtRegisteredClaimNames.Iat));
    }

    [Test]
    public void GenerateAccessToken_WithMultipleRoles_ShouldContainAllRoles()
    {
        var user = CreateTestUser();
        var roles = new[] { "User", "Admin", "Guest" };

        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);

        var roleClaims = jsonToken.Claims.Where(c => c.Type == ClaimTypes.Role).Select(c => c.Value);
        
        Assert.That(roleClaims, Contains.Item("User"));
        Assert.That(roleClaims, Contains.Item("Admin"));
        Assert.That(roleClaims, Contains.Item("Guest"));
        Assert.That(roleClaims.Count(), Is.EqualTo(3));
    }

    [Test]
    public void GenerateAccessToken_WithNullUser_ShouldThrowException()
    {
        var roles = new[] { "User" };

        Assert.Throws<NullReferenceException>(() => 
            _tokenService.GenerateAccessToken(null, roles));
    }

    [Test]
    public void GenerateAccessToken_ShouldHaveCorrectExpiration()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };
        var beforeGeneration = DateTime.UtcNow;

        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);

        var expectedExpiration = beforeGeneration.AddMinutes(_jwtSettings.ExpirationMinutes);
        var actualExpiration = jsonToken.ValidTo;

        // Allow for 1 minute tolerance
        var timeDifference = Math.Abs((expectedExpiration - actualExpiration).TotalMinutes);
        Assert.That(timeDifference, Is.LessThan(1));
    }

    [Test]
    public void GenerateRefreshToken_ShouldReturnUniqueTokens()
    {
        var tokens = new HashSet<string>();

        for (int i = 0; i < 100; i++)
        {
            var token = _tokenService.GenerateRefreshToken();
            Assert.That(tokens.Contains(token), Is.False, $"Duplicate refresh token generated: {token}");
            tokens.Add(token);
        }

        Assert.That(tokens.Count, Is.EqualTo(100));
    }

    [Test]
    public void GenerateRefreshToken_ShouldReturnBase64String()
    {
        var token = _tokenService.GenerateRefreshToken();
        
        Assert.That(token, Is.Not.Null);
        Assert.That(token, Is.Not.Empty);
        
        // Should be valid base64
        Assert.DoesNotThrow(() => Convert.FromBase64String(token));
    }

    [Test]
    public void GenerateRefreshToken_ShouldBeSufficientLength()
    {
        var token = _tokenService.GenerateRefreshToken();
        var bytes = Convert.FromBase64String(token);
        
        Assert.That(bytes.Length, Is.EqualTo(64), "Refresh token should be 64 bytes");
    }

    [Test]
    public void ValidateToken_WithValidToken_ShouldReturnTrue()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };
        
        var token = _tokenService.GenerateAccessToken(user, roles);
        var isValid = _tokenService.ValidateToken(token);
        
        Assert.That(isValid, Is.True);
    }

    [Test]
    public void ValidateToken_WithInvalidToken_ShouldReturnFalse()
    {
        var invalidTokens = new[]
        {
            "invalid.token.here",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invalidpayload.invalidsignature",
            "",
            "not.a.token",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.wrongsignature"
        };

        foreach (var invalidToken in invalidTokens)
        {
            var isValid = _tokenService.ValidateToken(invalidToken);
            Assert.That(isValid, Is.False, $"Token should be invalid: {invalidToken}");
        }
    }

    [Test]
    public void ValidateToken_WithExpiredToken_ShouldReturnFalse()
    {
        // Create a token with very short expiration
        _jwtSettings.ExpirationMinutes = -1; // Already expired
        _mockJwtSection.Setup(s => s.Get<JwtSettings>()).Returns(_jwtSettings);
        var shortLivedService = new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object);
        
        var user = CreateTestUser();
        var roles = new[] { "User" };
        var expiredToken = shortLivedService.GenerateAccessToken(user, roles);
        
        // Wait a moment to ensure expiration
        Thread.Sleep(100);
        
        var isValid = _tokenService.ValidateToken(expiredToken);
        Assert.That(isValid, Is.False);
    }

    [Test]
    public void GetPrincipalFromExpiredToken_WithValidExpiredToken_ShouldReturnPrincipal()
    {
        // Create an expired token
        _jwtSettings.ExpirationMinutes = -1;
        _mockJwtSection.Setup(s => s.Get<JwtSettings>()).Returns(_jwtSettings);
        var shortLivedService = new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object);
        
        var user = CreateTestUser();
        var roles = new[] { "User" };
        var expiredToken = shortLivedService.GenerateAccessToken(user, roles);
        
        var principal = _tokenService.GetPrincipalFromExpiredToken(expiredToken);
        
        Assert.That(principal, Is.Not.Null);
        Assert.That(principal.FindFirst(ClaimTypes.NameIdentifier)?.Value, Is.EqualTo(user.Id));
        Assert.That(principal.FindFirst(ClaimTypes.Name)?.Value, Is.EqualTo(user.UserName));
        Assert.That(principal.FindFirst(ClaimTypes.Email)?.Value, Is.EqualTo(user.Email));
    }

    [Test]
    public void GetPrincipalFromExpiredToken_WithInvalidToken_ShouldReturnNull()
    {
        var invalidTokens = new[]
        {
            "invalid.token",
            "",
            "not.a.jwt.token",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invalidpayload.invalidsignature"
        };

        foreach (var invalidToken in invalidTokens)
        {
            var principal = _tokenService.GetPrincipalFromExpiredToken(invalidToken);
            Assert.That(principal, Is.Null, $"Principal should be null for invalid token: {invalidToken}");
        }
    }

    [Test]
    public void TokenSecurity_ShouldUseCorrectAlgorithm()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };
        
        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);
        
        Assert.That(jsonToken.Header.Alg, Is.EqualTo("HS256"));
        Assert.That(jsonToken.Header.Typ, Is.EqualTo("JWT"));
    }

    [Test]
    public void TokenClaims_ShouldNotContainSensitiveInformation()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };
        
        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);
        
        // Ensure no sensitive claims are present
        var sensitiveClaimTypes = new[] { "password", "passwordHash", "salt", "ssn", "creditCard" };
        
        foreach (var sensitiveType in sensitiveClaimTypes)
        {
            var hasSensitiveClaim = jsonToken.Claims.Any(c => 
                c.Type.ToLower().Contains(sensitiveType) || 
                c.Value.ToLower().Contains(sensitiveType));
            
            Assert.That(hasSensitiveClaim, Is.False, $"Token should not contain sensitive claim: {sensitiveType}");
        }
    }

    [Test]
    public void TokenGeneration_ShouldLogSuccessfulGeneration()
    {
        var user = CreateTestUser();
        var roles = new[] { "User" };
        
        _tokenService.GenerateAccessToken(user, roles);
        
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("Access token generated")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.Once);
    }

    [Test]
    public void TokenGeneration_WithUserHavingNullProperties_ShouldHandleGracefully()
    {
        var user = new ApplicationUser
        {
            Id = "123",
            UserName = null,
            Email = null,
            FirstName = null,
            LastName = null
        };
        var roles = new[] { "User" };
        
        Assert.DoesNotThrow(() => _tokenService.GenerateAccessToken(user, roles));
        
        var token = _tokenService.GenerateAccessToken(user, roles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);
        
        // Should have empty string claims instead of null
        var nameClaim = jsonToken.Claims.FirstOrDefault(c => c.Type == ClaimTypes.Name);
        var emailClaim = jsonToken.Claims.FirstOrDefault(c => c.Type == ClaimTypes.Email);
        
        Assert.That(nameClaim?.Value, Is.EqualTo(string.Empty));
        Assert.That(emailClaim?.Value, Is.EqualTo(string.Empty));
    }

    [Test]
    public void TokenGeneration_WithEmptyRoles_ShouldSucceed()
    {
        var user = CreateTestUser();
        var emptyRoles = new string[0];
        
        Assert.DoesNotThrow(() => _tokenService.GenerateAccessToken(user, emptyRoles));
        
        var token = _tokenService.GenerateAccessToken(user, emptyRoles);
        var handler = new JwtSecurityTokenHandler();
        var jsonToken = handler.ReadJwtToken(token);
        
        var roleClaims = jsonToken.Claims.Where(c => c.Type == ClaimTypes.Role);
        Assert.That(roleClaims.Count(), Is.EqualTo(0));
    }

    [Test]
    public void JwtSettings_ValidationShouldWork()
    {
        var settings = new JwtSettings
        {
            SecretKey = "ValidSecretKeyThatIsLongEnoughForSecurity123456789",
            Issuer = "TestIssuer",
            Audience = "TestAudience",
            ExpirationMinutes = 60
        };

        Assert.DoesNotThrow(() => 
        {
            _mockJwtSection.Setup(s => s.Get<JwtSettings>()).Returns(settings);
            new JwtTokenService(_mockConfiguration.Object, _mockLogger.Object);
        });
    }

    private static ApplicationUser CreateTestUser()
    {
        return new ApplicationUser
        {
            Id = "test-user-id-123",
            UserName = "testuser",
            Email = "testuser@example.com",
            FirstName = "Test",
            LastName = "User"
        };
    }
}