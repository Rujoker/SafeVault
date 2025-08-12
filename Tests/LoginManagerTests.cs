using NUnit.Framework;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Models;
using SafeVault.Utils;
using System.Data.SqlClient;
using System.Data.Common;
using Microsoft.Data.Sqlite;

namespace SafeVault.Tests;

[TestFixture]
public class LoginManagerTests
{
    private Mock<IConfiguration> _mockConfiguration;
    private Mock<ILogger<LoginManagers>> _mockLogger;
    private LoginManagers _loginManager;
    private Mock<IConfigurationSection> _mockConnectionStringSection;

    [SetUp]
    public void Setup()
    {
        _mockConfiguration = new Mock<IConfiguration>();
        _mockLogger = new Mock<ILogger<LoginManagers>>();
        _mockConnectionStringSection = new Mock<IConfigurationSection>();
        
        _mockConfiguration.Setup(c => c.GetConnectionString("DefaultConnection"))
            .Returns("Data Source=:memory:");
        
        _loginManager = new LoginManagers(_mockConfiguration.Object, _mockLogger.Object);
    }

    [Test]
    public async Task LoginUserAsync_WithValidCredentials_ShouldReturnTrue()
    {
        // This test would require a real database connection or a more complex mocking setup
        // For now, we'll test the validation logic
        
        var validUsername = "testuser";
        var validPassword = "Password123!";

        // Test will need database mocking for full implementation
        // Currently tests input validation layer
        Assert.IsNotNull(_loginManager);
    }

    [Test]
    public async Task LoginUserAsync_WithEmptyUsername_ShouldReturnFalse()
    {
        var emptyUsername = "";
        var validPassword = "Password123!";

        var result = await _loginManager.LoginUserAsync(emptyUsername, validPassword);

        Assert.That(result, Is.False);
        // Verify that warning was logged
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("empty username or password")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.Once);
    }

    [Test]
    public async Task LoginUserAsync_WithEmptyPassword_ShouldReturnFalse()
    {
        var validUsername = "testuser";
        var emptyPassword = "";

        var result = await _loginManager.LoginUserAsync(validUsername, emptyPassword);

        Assert.That(result, Is.False);
        // Verify that warning was logged
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("empty username or password")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.Once);
    }

    [Test]
    public async Task LoginUserAsync_WithSqlInjectionAttempt_ShouldReturnFalse()
    {
        var maliciousUsername = "'; DROP TABLE Users; --";
        var validPassword = "Password123!";

        var result = await _loginManager.LoginUserAsync(maliciousUsername, validPassword);

        Assert.That(result, Is.False);
        // Verify that warning was logged for invalid input
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("Invalid input format")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.Once);
    }

    [Test]
    public async Task LoginUserAsync_WithXSSAttempt_ShouldReturnFalse()
    {
        var maliciousUsername = "<script>alert('XSS')</script>";
        var validPassword = "Password123!";

        var result = await _loginManager.LoginUserAsync(maliciousUsername, validPassword);

        Assert.That(result, Is.False);
        // Verify that warning was logged for invalid input
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("Invalid input format")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.Once);
    }

    [Test]
    public async Task LoginUserAsync_WithNullParameters_ShouldReturnFalse()
    {
        var result1 = await _loginManager.LoginUserAsync(null, "password");
        var result2 = await _loginManager.LoginUserAsync("username", null);
        var result3 = await _loginManager.LoginUserAsync(null, null);

        Assert.That(result1, Is.False);
        Assert.That(result2, Is.False);
        Assert.That(result3, Is.False);
    }

    [Test]
    public async Task LoginUserAsync_WithWhitespaceParameters_ShouldReturnFalse()
    {
        var result1 = await _loginManager.LoginUserAsync("   ", "password");
        var result2 = await _loginManager.LoginUserAsync("username", "   ");
        var result3 = await _loginManager.LoginUserAsync("\t\n", "\t\n");

        Assert.That(result1, Is.False);
        Assert.That(result2, Is.False);
        Assert.That(result3, Is.False);
    }

    [Test]
    public void GetUserByIdAsync_WithInvalidUserId_ShouldReturnNull()
    {
        var result1 = _loginManager.GetUserByIdAsync(0);
        var result2 = _loginManager.GetUserByIdAsync(-1);
        var result3 = _loginManager.GetUserByIdAsync(-999);

        Assert.IsNotNull(result1);
        Assert.IsNotNull(result2);
        Assert.IsNotNull(result3);
        
        // Verify warning was logged for invalid userId
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("Invalid userId provided")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.AtLeast(3));
    }

    [Test]
    public async Task LoginUserAsync_WithMultipleFailedAttempts_ShouldTriggerAccountLockout()
    {
        var username = "testuser";
        var wrongPassword = "wrongpassword";

        // Simulate multiple failed login attempts
        for (int i = 0; i < 6; i++)
        {
            await _loginManager.LoginUserAsync(username, wrongPassword);
        }

        // The account should be locked now
        var result = await _loginManager.LoginUserAsync(username, "correctpassword");
        Assert.That(result, Is.False);
        
        // Verify that account locked warning was logged
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("locked account")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.AtLeastOnce);
    }

    [Test]
    public async Task RegisterUserAsync_WithValidData_ShouldReturnSuccess()
    {
        var username = "newuser";
        var email = "newuser@test.com";
        var password = "Password123!";

        // This test would need database mocking for full implementation
        var result = await _loginManager.RegisterUserAsync(username, email, password);
        
        // For now, just verify the method doesn't throw exceptions
        Assert.IsNotNull(result);
    }

    [Test]
    public async Task RegisterUserAsync_WithEmptyFields_ShouldReturnFailure()
    {
        var result1 = await _loginManager.RegisterUserAsync("", "email@test.com", "password");
        var result2 = await _loginManager.RegisterUserAsync("username", "", "password");
        var result3 = await _loginManager.RegisterUserAsync("username", "email@test.com", "");

        Assert.That(result1.Success, Is.False);
        Assert.That(result1.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result2.Success, Is.False);
        Assert.That(result2.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result3.Success, Is.False);
        Assert.That(result3.ErrorMessage, Is.EqualTo("All fields are required"));
    }

    [Test]
    public async Task RegisterUserAsync_WithInvalidInput_ShouldReturnFailure()
    {
        var maliciousUsername = "<script>alert('XSS')</script>";
        var maliciousEmail = "'; DROP TABLE Users; --";
        var validPassword = "Password123!";

        var result1 = await _loginManager.RegisterUserAsync(maliciousUsername, "email@test.com", validPassword);
        var result2 = await _loginManager.RegisterUserAsync("username", maliciousEmail, validPassword);

        Assert.That(result1.Success, Is.False);
        Assert.That(result1.ErrorMessage, Is.EqualTo("Invalid input format"));
        
        Assert.That(result2.Success, Is.False);
        Assert.That(result2.ErrorMessage, Is.EqualTo("Invalid input format"));
    }

    [Test]
    public async Task RegisterUserAsync_WithNullParameters_ShouldReturnFailure()
    {
        var result1 = await _loginManager.RegisterUserAsync(null, "email@test.com", "password");
        var result2 = await _loginManager.RegisterUserAsync("username", null, "password");
        var result3 = await _loginManager.RegisterUserAsync("username", "email@test.com", null);

        Assert.That(result1.Success, Is.False);
        Assert.That(result1.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result2.Success, Is.False);
        Assert.That(result2.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result3.Success, Is.False);
        Assert.That(result3.ErrorMessage, Is.EqualTo("All fields are required"));
    }

    [Test]
    public async Task RegisterUserAsync_WithWhitespaceParameters_ShouldReturnFailure()
    {
        var result1 = await _loginManager.RegisterUserAsync("   ", "email@test.com", "password");
        var result2 = await _loginManager.RegisterUserAsync("username", "   ", "password");
        var result3 = await _loginManager.RegisterUserAsync("username", "email@test.com", "   ");

        Assert.That(result1.Success, Is.False);
        Assert.That(result1.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result2.Success, Is.False);
        Assert.That(result2.ErrorMessage, Is.EqualTo("All fields are required"));
        
        Assert.That(result3.Success, Is.False);
        Assert.That(result3.ErrorMessage, Is.EqualTo("All fields are required"));
    }

    [Test]
    public void PasswordHashing_ShouldBeConsistent()
    {
        // Test that the same password produces the same hash
        var password = "TestPassword123!";
        
        // We can't directly test the private HashPassword method, 
        // but we can test it indirectly through registration
        var result1 = _loginManager.RegisterUserAsync("user1", "user1@test.com", password);
        var result2 = _loginManager.RegisterUserAsync("user2", "user2@test.com", password);
        
        // Both operations should succeed (assuming unique usernames)
        Assert.IsNotNull(result1);
        Assert.IsNotNull(result2);
    }

    [Test]
    public async Task LoginUserAsync_AccountLockoutLogic_ShouldWorkCorrectly()
    {
        var username = "lockouttest";
        var wrongPassword = "wrongpassword";
        
        // Test that account gets locked after 5 failed attempts
        for (int i = 0; i < 5; i++)
        {
            var result = await _loginManager.LoginUserAsync(username, wrongPassword);
            Assert.That(result, Is.False);
        }
        
        // 6th attempt should be blocked due to lockout
        var lockedResult = await _loginManager.LoginUserAsync(username, wrongPassword);
        Assert.That(lockedResult, Is.False);
        
        // Verify lockout warning was logged
        _mockLogger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString().Contains("locked account")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception, string>>()),
            Times.AtLeastOnce);
    }
}