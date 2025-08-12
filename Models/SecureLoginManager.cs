using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SafeVault.Utils;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
using System.Text.RegularExpressions;

namespace SafeVault.Models;

public class SecureLoginManager
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<SecureLoginManager> _logger;
    
    // Security constants
    private const int SaltSize = 128 / 8; // 128 bits
    private const int KeySize = 256 / 8; // 256 bits
    private const int Iterations = 100000; // NIST recommended minimum
    private const int MaxFailedAttempts = 5;
    private const int LockoutDurationMinutes = 15;
    
    // Password requirements
    private static readonly Regex PasswordComplexityRegex = new(
        @"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{12,128}$",
        RegexOptions.Compiled);
    
    public SecureLoginManager(IConfiguration configuration, ILogger<SecureLoginManager> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<(bool Success, string? UserId, string ErrorMessage)> AuthenticateUserAsync(string username, string password)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        
        try
        {
            // Input validation with timing protection
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Authentication attempt with empty credentials from IP: {RemoteIp}", 
                    GetClientIpAddress());
                return (false, null, "Invalid credentials");
            }

            // Normalize username to prevent case-based enumeration
            username = username.Trim().ToLowerInvariant();

            // Check account lockout status
            var lockoutResult = await CheckAccountLockoutAsync(username);
            if (!lockoutResult.IsAllowed)
            {
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Authentication blocked due to account lockout: {Username}", username);
                return (false, null, $"Account temporarily locked. Try again in {lockoutResult.RemainingLockoutMinutes} minutes.");
            }

            // Input validation
            if (!ValidationHelpers.IsValidInput(username) || !IsValidPassword(password))
            {
                await RecordFailedAttemptAsync(username);
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Invalid input format in authentication attempt: {Username}", username);
                return (false, null, "Invalid credentials");
            }

            // Database query with timing protection
            var userInfo = await GetUserAuthenticationInfoAsync(username);
            
            if (userInfo == null)
            {
                // Perform dummy hash computation to prevent timing attacks
                _ = HashPasswordSecure("dummy-password", GenerateSecureSalt());
                await RecordFailedAttemptAsync(username);
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Authentication failed - user not found: {Username}", username);
                return (false, null, "Invalid credentials");
            }

            // Check if account is locked in database
            if (userInfo.IsLocked || userInfo.FailedAttempts >= MaxFailedAttempts)
            {
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Authentication blocked - account locked in database: {Username}", username);
                return (false, null, "Account is locked due to security concerns. Contact administrator.");
            }

            // Verify password with constant-time comparison
            var isPasswordValid = VerifyPasswordSecure(password, userInfo.PasswordHash, userInfo.Salt);
            
            if (isPasswordValid)
            {
                await ResetFailedAttemptsAsync(username);
                await LogSuccessfulAuthenticationAsync(userInfo.UserId, username);
                await ConstantTimeDelay(stopwatch);
                _logger.LogInformation("Successful authentication: {Username}", username);
                return (true, userInfo.UserId, string.Empty);
            }
            else
            {
                await RecordFailedAttemptAsync(username);
                await ConstantTimeDelay(stopwatch);
                _logger.LogWarning("Authentication failed - invalid password: {Username}", username);
                return (false, null, "Invalid credentials");
            }
        }
        catch (Exception ex)
        {
            await ConstantTimeDelay(stopwatch);
            _logger.LogError(ex, "Error during authentication for user: {Username}", username);
            return (false, null, "Authentication service temporarily unavailable");
        }
    }

    public async Task<(bool Success, string ErrorMessage)> RegisterUserAsync(string username, string email, string password)
    {
        try
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            {
                return (false, "All fields are required");
            }

            // Normalize inputs
            username = username.Trim().ToLowerInvariant();
            email = email.Trim().ToLowerInvariant();

            // Validate input format
            if (!ValidationHelpers.IsValidInput(username) || !ValidationHelpers.IsValidInput(email))
            {
                _logger.LogWarning("Invalid input format during registration: {Username}, {Email}", username, email);
                return (false, "Invalid input format");
            }

            // Enforce strong password policy
            if (!IsPasswordComplex(password))
            {
                return (false, "Password must be 12-128 characters with uppercase, lowercase, digit, and special character");
            }

            // Check for existing user
            if (await IsUserExistsAsync(username, email))
            {
                return (false, "Username or email already exists");
            }

            // Generate secure salt and hash
            var salt = GenerateSecureSalt();
            var passwordHash = HashPasswordSecure(password, salt);

            // Store user with secure defaults
            var success = await CreateUserAsync(username, email, passwordHash, salt);
            
            if (success)
            {
                _logger.LogInformation("User registered successfully: {Username}", username);
                return (true, string.Empty);
            }

            return (false, "Registration failed");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during user registration for username: {Username}", username);
            return (false, "An error occurred during registration");
        }
    }

    private static string HashPasswordSecure(string password, byte[] salt)
    {
        var hash = KeyDerivation.Pbkdf2(
            password: password,
            salt: salt,
            prf: KeyDerivationPrf.HMACSHA512,
            iterationCount: Iterations,
            numBytesRequested: KeySize);
        
        return Convert.ToBase64String(hash);
    }

    private static bool VerifyPasswordSecure(string password, string storedHash, byte[] salt)
    {
        var hashToVerify = HashPasswordSecure(password, salt);
        
        // Constant-time comparison to prevent timing attacks
        return CryptographicEquals(Convert.FromBase64String(hashToVerify), Convert.FromBase64String(storedHash));
    }

    private static bool CryptographicEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
            return false;

        var result = 0;
        for (int i = 0; i < a.Length; i++)
        {
            result |= a[i] ^ b[i];
        }
        return result == 0;
    }

    private static byte[] GenerateSecureSalt()
    {
        using var rng = RandomNumberGenerator.Create();
        var salt = new byte[SaltSize];
        rng.GetBytes(salt);
        return salt;
    }

    private static bool IsPasswordComplex(string password)
    {
        if (string.IsNullOrEmpty(password))
            return false;

        return PasswordComplexityRegex.IsMatch(password);
    }

    private static bool IsValidPassword(string password)
    {
        // Basic validation to prevent obvious attacks
        if (string.IsNullOrEmpty(password) || password.Length > 128)
            return false;

        // Check for null bytes and other control characters
        return !password.Any(c => char.IsControl(c) && c != '\t' && c != '\n' && c != '\r');
    }

    private async Task<(bool IsAllowed, int RemainingLockoutMinutes)> CheckAccountLockoutAsync(string username)
    {
        const string query = @"
            SELECT FailedAttempts, LastFailedAttempt, IsLocked 
            FROM Users 
            WHERE Username = @Username";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@Username", username);

            await connection.OpenAsync();
            using var reader = await command.ExecuteReaderAsync();

            if (await reader.ReadAsync())
            {
                var failAttemptsOrdinal = reader.GetOrdinal("FailedAttempts");
                var lastFailedAttemptOrdinal = reader.GetOrdinal("LastFailedAttempt");
                var isLockedOrdinal = reader.GetOrdinal("IsLocked");
                
                var failedAttempts = reader.GetInt32(failAttemptsOrdinal);
                var lastFailedAttempt = reader.IsDBNull(lastFailedAttemptOrdinal) ? DateTime.MinValue : reader.GetDateTime(lastFailedAttemptOrdinal);
                var isLocked = reader.GetBoolean(isLockedOrdinal);

                if (isLocked || failedAttempts >= MaxFailedAttempts)
                {
                    var timeSinceLastAttempt = DateTime.UtcNow - lastFailedAttempt;
                    var remainingMinutes = Math.Max(0, LockoutDurationMinutes - (int)timeSinceLastAttempt.TotalMinutes);
                    
                    if (remainingMinutes > 0)
                    {
                        return (false, remainingMinutes);
                    }
                    
                    // Lockout period has expired, reset the account
                    await ResetFailedAttemptsAsync(username);
                }
            }

            return (true, 0);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error checking account lockout for user: {Username}", username);
            // Fail securely - deny access on error
            return (false, LockoutDurationMinutes);
        }
    }

    private async Task<UserAuthenticationInfo?> GetUserAuthenticationInfoAsync(string username)
    {
        const string query = @"
            SELECT Id, PasswordHash, Salt, FailedAttempts, IsLocked
            FROM Users 
            WHERE Username = @Username AND IsActive = 1";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@Username", username);

            await connection.OpenAsync();
            using var reader = await command.ExecuteReaderAsync();

            if (await reader.ReadAsync())
            {
                return new UserAuthenticationInfo
                {
                    UserId = reader.GetString(reader.GetOrdinal("Id")),
                    PasswordHash = reader.GetString(reader.GetOrdinal("PasswordHash")),
                    Salt = Convert.FromBase64String(reader.GetString(reader.GetOrdinal("Salt"))),
                    FailedAttempts = reader.GetInt32(reader.GetOrdinal("FailedAttempts")),
                    IsLocked = reader.GetBoolean(reader.GetOrdinal("IsLocked"))
                };
            }

            return null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user authentication info: {Username}", username);
            return null;
        }
    }

    private async Task RecordFailedAttemptAsync(string username)
    {
        const string query = @"
            UPDATE Users 
            SET FailedAttempts = FailedAttempts + 1,
                LastFailedAttempt = @Timestamp,
                IsLocked = CASE WHEN FailedAttempts >= @MaxAttempts THEN 1 ELSE IsLocked END
            WHERE Username = @Username";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@Username", username);
            command.Parameters.AddWithValue("@Timestamp", DateTime.UtcNow);
            command.Parameters.AddWithValue("@MaxAttempts", MaxFailedAttempts - 1);

            await connection.OpenAsync();
            await command.ExecuteNonQueryAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error recording failed attempt for user: {Username}", username);
        }
    }

    private async Task ResetFailedAttemptsAsync(string username)
    {
        const string query = @"
            UPDATE Users 
            SET FailedAttempts = 0, IsLocked = 0, LastFailedAttempt = NULL
            WHERE Username = @Username";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@Username", username);

            await connection.OpenAsync();
            await command.ExecuteNonQueryAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error resetting failed attempts for user: {Username}", username);
        }
    }

    private async Task<bool> IsUserExistsAsync(string username, string email)
    {
        const string query = "SELECT COUNT(1) FROM Users WHERE Username = @Username OR Email = @Email";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@Username", username);
            command.Parameters.AddWithValue("@Email", email);

            await connection.OpenAsync();
            var count = (int)await command.ExecuteScalarAsync();
            return count > 0;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error checking if user exists: {Username}", username);
            return true; // Fail securely
        }
    }

    private async Task<bool> CreateUserAsync(string username, string email, string passwordHash, byte[] salt)
    {
        const string query = @"
            INSERT INTO Users (Id, Username, Email, PasswordHash, Salt, CreatedDate, IsActive, FailedAttempts, IsLocked)
            VALUES (@Id, @Username, @Email, @PasswordHash, @Salt, @CreatedDate, 1, 0, 0)";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            
            command.Parameters.AddWithValue("@Id", Guid.NewGuid().ToString());
            command.Parameters.AddWithValue("@Username", username);
            command.Parameters.AddWithValue("@Email", email);
            command.Parameters.AddWithValue("@PasswordHash", passwordHash);
            command.Parameters.AddWithValue("@Salt", Convert.ToBase64String(salt));
            command.Parameters.AddWithValue("@CreatedDate", DateTime.UtcNow);

            await connection.OpenAsync();
            var rowsAffected = await command.ExecuteNonQueryAsync();
            return rowsAffected > 0;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating user: {Username}", username);
            return false;
        }
    }

    private async Task LogSuccessfulAuthenticationAsync(string userId, string username)
    {
        const string query = @"
            INSERT INTO AuthenticationLog (UserId, Username, IpAddress, UserAgent, Timestamp, Success)
            VALUES (@UserId, @Username, @IpAddress, @UserAgent, @Timestamp, 1)";

        try
        {
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            
            command.Parameters.AddWithValue("@UserId", userId);
            command.Parameters.AddWithValue("@Username", username);
            command.Parameters.AddWithValue("@IpAddress", GetClientIpAddress() ?? "Unknown");
            command.Parameters.AddWithValue("@UserAgent", GetUserAgent() ?? "Unknown");
            command.Parameters.AddWithValue("@Timestamp", DateTime.UtcNow);

            await connection.OpenAsync();
            await command.ExecuteNonQueryAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error logging successful authentication for user: {Username}", username);
        }
    }

    private async Task ConstantTimeDelay(System.Diagnostics.Stopwatch stopwatch)
    {
        // Ensure minimum response time to prevent timing attacks
        const int MinResponseTimeMs = 100;
        const int MaxResponseTimeMs = 300;
        
        var elapsed = stopwatch.ElapsedMilliseconds;
        var additionalDelay = Random.Shared.Next(MinResponseTimeMs, MaxResponseTimeMs) - elapsed;
        
        if (additionalDelay > 0)
        {
            await Task.Delay((int)additionalDelay);
        }
    }

    private string? GetClientIpAddress()
    {
        // This would be injected in a real implementation
        return "Unknown";
    }

    private string? GetUserAgent()
    {
        // This would be injected in a real implementation  
        return "Unknown";
    }
}

public class UserAuthenticationInfo
{
    public string UserId { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public int FailedAttempts { get; set; }
    public bool IsLocked { get; set; }
}