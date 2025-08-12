using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SafeVault.Utils;
using SafeVault.Services;

namespace SafeVault.Models;

public class LoginManagers
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<LoginManagers> _logger;
    private readonly ISecurePasswordService _passwordService;
    private static readonly Dictionary<string, LoginAttempt> _loginAttempts = new();
    private static readonly object _lockObject = new();
    
    public LoginManagers(IConfiguration configuration, ILogger<LoginManagers> logger, ISecurePasswordService passwordService)
    {
        _configuration = configuration;
        _logger = logger;
        _passwordService = passwordService;
    }
    public async Task<bool> LoginUserAsync(string username, string password)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                _logger.LogWarning("Login attempt with empty username or password");
                return false;
            }

            if (IsAccountLocked(username))
            {
                _logger.LogWarning("Login attempt for locked account: {Username}", username);
                return false;
            }

            string allowedSpecialCharacters = "!@#$%^&*?";
            if (!ValidationHelpers.IsValidInput(username) ||
                !ValidationHelpers.IsValidInput(password, allowedSpecialCharacters))
            {
                RecordFailedAttempt(username);
                _logger.LogWarning("Invalid input format for login attempt: {Username}", username);
                return false;
            }

            string query = "SELECT Id, Username, PasswordHash, Salt, FailedAttempts, IsLocked FROM Users WHERE Username = @Username";
            
            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);
            
            command.Parameters.AddWithValue("@Username", username);
            
            await connection.OpenAsync();
            using var reader = await command.ExecuteReaderAsync();
            
            if (await reader.ReadAsync())
            {
                var passwordHashOrdinal = reader.GetOrdinal("PasswordHash");
                var saltOrdinal = reader.GetOrdinal("Salt");
                var failedAttemptsOrdinal = reader.GetOrdinal("FailedAttempts");
                var isLockedOrdinal = reader.GetOrdinal("IsLocked");
                
                var storedHash = reader.IsDBNull(passwordHashOrdinal) ? string.Empty : reader.GetString(passwordHashOrdinal);
                var salt = reader.IsDBNull(saltOrdinal) ? string.Empty : reader.GetString(saltOrdinal);
                var failedAttempts = reader.IsDBNull(failedAttemptsOrdinal) ? 0 : reader.GetInt32(failedAttemptsOrdinal);
                var isLocked = reader.IsDBNull(isLockedOrdinal) ? false : reader.GetBoolean(isLockedOrdinal);
                
                if (isLocked || failedAttempts >= 5)
                {
                    _logger.LogWarning("Account locked due to failed attempts: {Username}", username);
                    return false;
                }
                
                // Use secure password verification
                var isPasswordValid = await _passwordService.VerifyPasswordAsync(password, storedHash, salt);
                
                if (isPasswordValid)
                {
                    await ResetFailedAttemptsAsync(username);
                    ClearFailedAttempts(username);
                    _logger.LogInformation("Successful login for user: {Username}", username);
                    return true;
                }
            }
            
            RecordFailedAttempt(username);
            await IncrementFailedAttemptsAsync(username);
            _logger.LogWarning("Failed login attempt for user: {Username}", username);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during login attempt for user: {Username}", username);
            return false;
        }
    }
    
    public async Task<User> GetUserByIdAsync(int userId)
    {
        try
        {
            if (userId <= 0)
            {
                _logger.LogWarning("Invalid userId provided: {UserId}", userId);
                return null;
            }

            const string query = "SELECT Id, Username, Email, CreatedDate FROM Users WHERE Id = @UserId";

            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);

            command.Parameters.AddWithValue("@UserId", userId);

            await connection.OpenAsync();
            using var reader = await command.ExecuteReaderAsync();

            if (await reader.ReadAsync())
            {
                var idOrdinal = reader.GetOrdinal("Id");
                var usernameOrdinal = reader.GetOrdinal("Username");
                var emailOrdinal = reader.GetOrdinal("Email");
                var createdDateOrdinal = reader.GetOrdinal("CreatedDate");
                
                return new User
                {
                    Id = reader.GetInt32(idOrdinal),
                    Username = reader.IsDBNull(usernameOrdinal) ? string.Empty : reader.GetString(usernameOrdinal),
                    Email = reader.IsDBNull(emailOrdinal) ? string.Empty : reader.GetString(emailOrdinal),
                    CreatedDate = reader.IsDBNull(createdDateOrdinal) ? DateTime.MinValue : reader.GetDateTime(createdDateOrdinal)
                };
            }

            return null;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user by ID: {UserId}", userId);
            return null;
        }
    }

    [Obsolete("Use ISecurePasswordService for password hashing")]
    private static string HashPassword(string password)
    {
        // This method is deprecated and should not be used for new passwords
        // Kept for backward compatibility during migration
        using var sha256 = SHA256.Create();
        var hashedBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToBase64String(hashedBytes);
    }

    private bool IsAccountLocked(string username)
    {
        lock (_lockObject)
        {
            if (_loginAttempts.TryGetValue(username, out var attempt))
            {
                return attempt.FailedCount >= 5 && 
                       DateTime.UtcNow.Subtract(attempt.LastAttempt).TotalMinutes < 15;
            }
            return false;
        }
    }

    private void RecordFailedAttempt(string username)
    {
        lock (_lockObject)
        {
            if (_loginAttempts.ContainsKey(username))
            {
                _loginAttempts[username].FailedCount++;
                _loginAttempts[username].LastAttempt = DateTime.UtcNow;
            }
            else
            {
                _loginAttempts[username] = new LoginAttempt
                {
                    FailedCount = 1,
                    LastAttempt = DateTime.UtcNow
                };
            }
        }
    }

    private void ClearFailedAttempts(string username)
    {
        lock (_lockObject)
        {
            _loginAttempts.Remove(username);
        }
    }

    private async Task ResetFailedAttemptsAsync(string username)
    {
        const string query = "UPDATE Users SET FailedAttempts = 0, IsLocked = 0 WHERE Username = @Username";
        
        using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
        using var command = new SqlCommand(query, connection);
        
        command.Parameters.AddWithValue("@Username", username);
        
        await connection.OpenAsync();
        await command.ExecuteNonQueryAsync();
    }

    private async Task IncrementFailedAttemptsAsync(string username)
    {
        const string query = @"UPDATE Users 
                              SET FailedAttempts = FailedAttempts + 1,
                                  IsLocked = CASE WHEN FailedAttempts >= 4 THEN 1 ELSE 0 END
                              WHERE Username = @Username";
        
        using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
        using var command = new SqlCommand(query, connection);
        
        command.Parameters.AddWithValue("@Username", username);
        
        await connection.OpenAsync();
        await command.ExecuteNonQueryAsync();
    }

    public async Task<(bool Success, string ErrorMessage)> RegisterUserAsync(string username, string email, string password)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            {
                return (false, "All fields are required");
            }

            if (!ValidationHelpers.IsValidInput(username) || !ValidationHelpers.IsValidInput(email))
            {
                return (false, "Invalid input format");
            }

            // Validate password strength using secure password service
            var passwordStrength = await _passwordService.ValidatePasswordStrengthAsync(password);
            if (!passwordStrength.IsValid)
            {
                var errorMessage = string.Join(". ", passwordStrength.Violations);
                return (false, $"Password does not meet security requirements: {errorMessage}");
            }

            // Check if password is compromised
            var isCompromised = await _passwordService.IsPasswordCompromisedAsync(password);
            if (isCompromised)
            {
                return (false, "Password has been found in known data breaches. Please choose a different password.");
            }

            if (await IsUsernameExistsAsync(username))
            {
                return (false, "Username already exists");
            }

            if (await IsEmailExistsAsync(email))
            {
                return (false, "Email already registered");
            }

            // Use secure password hashing service
            var passwordHashResult = await _passwordService.HashPasswordAsync(password);
            var hashedPassword = passwordHashResult.HashedPassword;
            var salt = passwordHashResult.Salt;

            const string query = @"INSERT INTO Users (Id, Username, Email, PasswordHash, Salt, CreatedDate, FailedAttempts, IsLocked, IsActive, PasswordCreatedDate) 
                                  VALUES (@Id, @Username, @Email, @PasswordHash, @Salt, @CreatedDate, 0, 0, 1, @PasswordCreatedDate)";

            using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
            using var command = new SqlCommand(query, connection);

            command.Parameters.AddWithValue("@Id", Guid.NewGuid().ToString());
            command.Parameters.AddWithValue("@Username", username.Trim().ToLowerInvariant());
            command.Parameters.AddWithValue("@Email", email.Trim().ToLowerInvariant());
            command.Parameters.AddWithValue("@PasswordHash", hashedPassword);
            command.Parameters.AddWithValue("@Salt", salt);
            command.Parameters.AddWithValue("@CreatedDate", DateTime.UtcNow);
            command.Parameters.AddWithValue("@PasswordCreatedDate", DateTime.UtcNow);

            await connection.OpenAsync();
            var rowsAffected = await command.ExecuteNonQueryAsync();

            if (rowsAffected > 0)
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

    private async Task<bool> IsUsernameExistsAsync(string username)
    {
        const string query = "SELECT COUNT(1) FROM Users WHERE Username = @Username";

        using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
        using var command = new SqlCommand(query, connection);

        command.Parameters.AddWithValue("@Username", username);

        await connection.OpenAsync();
        var count = (int)await command.ExecuteScalarAsync();

        return count > 0;
    }

    private async Task<bool> IsEmailExistsAsync(string email)
    {
        const string query = "SELECT COUNT(1) FROM Users WHERE Email = @Email";

        using var connection = new SqlConnection(_configuration.GetConnectionString("DefaultConnection"));
        using var command = new SqlCommand(query, connection);

        command.Parameters.AddWithValue("@Email", email);

        await connection.OpenAsync();
        var count = (int)await command.ExecuteScalarAsync();

        return count > 0;
    }

    private static string GenerateSalt()
    {
        using var rng = RandomNumberGenerator.Create();
        var saltBytes = new byte[32];
        rng.GetBytes(saltBytes);
        return Convert.ToBase64String(saltBytes);
    }

}

public class User
{
    public int Id { get; set; }
    public string Username { get; set; }
    public string Email { get; set; }
    public DateTime CreatedDate { get; set; }
}

public class LoginAttempt
{
    public int FailedCount { get; set; }
    public DateTime LastAttempt { get; set; }
}