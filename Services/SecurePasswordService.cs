using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
using Microsoft.Extensions.Options;
using SafeVault.Models;

namespace SafeVault.Services;

public interface ISecurePasswordService
{
    Task<PasswordHashResult> HashPasswordAsync(string password);
    Task<bool> VerifyPasswordAsync(string password, string hashedPassword, string salt);
    Task<PasswordStrengthResult> ValidatePasswordStrengthAsync(string password);
    Task<bool> IsPasswordCompromisedAsync(string password);
    string GenerateSecureRandomPassword(int length = 16);
}

public class SecurePasswordService : ISecurePasswordService
{
    private readonly PasswordPolicyOptions _passwordPolicy;
    private readonly ILogger<SecurePasswordService> _logger;
    
    // Security constants following OWASP recommendations
    private const int MinSaltSize = 16; // 128 bits minimum
    private const int RecommendedSaltSize = 32; // 256 bits recommended
    private const int MinKeySize = 32; // 256 bits minimum
    private const int RecommendedKeySize = 64; // 512 bits recommended
    private const int MinIterations = 100000; // NIST minimum for PBKDF2
    private const int RecommendedIterations = 600000; // Current OWASP recommendation
    
    // Password policy patterns
    private static readonly Regex LowercaseRegex = new(@"[a-z]", RegexOptions.Compiled);
    private static readonly Regex UppercaseRegex = new(@"[A-Z]", RegexOptions.Compiled);
    private static readonly Regex DigitRegex = new(@"\d", RegexOptions.Compiled);
    private static readonly Regex SpecialCharRegex = new(@"[!@#$%^&*()_+\-=\[\]{}|;':""<>?,.\/\\`~]", RegexOptions.Compiled);
    
    // Common weak password patterns
    private static readonly string[] WeakPatterns = {
        @"^(.)\1+$", // Repeated characters (aaa, 111, etc.)
        @"^(password|admin|user|guest|test|demo)",
        @"^(123|abc|qwerty|asdf)",
        @"(password|admin|login|user|guest)",
        @"^(.{1,2})\1+$", // Simple repetitions (abab, 1212, etc.)
        @"^\d{4,}$", // Only numbers
        @"^[a-zA-Z]+$", // Only letters
        @"^(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)",
        @"(spring|summer|fall|winter|autumn)",
        @"^(love|hate|good|best|nice|cool|awesome|great)",
        @"\b(company|corporation|business|office|work)\b"
    };

    public SecurePasswordService(IOptions<PasswordPolicyOptions> passwordPolicy, ILogger<SecurePasswordService> logger)
    {
        _passwordPolicy = passwordPolicy.Value ?? new PasswordPolicyOptions();
        _logger = logger;
        
        ValidatePasswordPolicy();
    }

    public async Task<PasswordHashResult> HashPasswordAsync(string password)
    {
        try
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password cannot be null or empty", nameof(password));

            // Generate cryptographically secure salt
            var salt = GenerateSecureSalt();
            
            // Hash the password using PBKDF2 with HMAC-SHA512
            var hashedPassword = await Task.Run(() => HashPasswordInternal(password, salt));
            
            // Create additional metadata for security tracking
            var result = new PasswordHashResult
            {
                HashedPassword = hashedPassword,
                Salt = Convert.ToBase64String(salt),
                Algorithm = "PBKDF2_HMAC_SHA512",
                Iterations = _passwordPolicy.Iterations,
                KeyLength = _passwordPolicy.KeySize,
                SaltLength = salt.Length,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _logger.LogDebug("Password hashed successfully with {Algorithm}, {Iterations} iterations", 
                result.Algorithm, result.Iterations);

            return result;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error occurred while hashing password");
            throw new SecurityException("Password hashing failed", ex);
        }
    }

    public async Task<bool> VerifyPasswordAsync(string password, string hashedPassword, string salt)
    {
        try
        {
            if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hashedPassword) || string.IsNullOrEmpty(salt))
                return false;

            var saltBytes = Convert.FromBase64String(salt);
            var hashToVerify = await Task.Run(() => HashPasswordInternal(password, saltBytes));
            
            // Constant-time comparison to prevent timing attacks
            return await Task.Run(() => CryptographicEquals(
                Convert.FromBase64String(hashedPassword), 
                Convert.FromBase64String(hashToVerify)));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error occurred during password verification");
            return false; // Fail securely
        }
    }

    public async Task<PasswordStrengthResult> ValidatePasswordStrengthAsync(string password)
    {
        var result = new PasswordStrengthResult
        {
            IsValid = true,
            Score = 0,
            Violations = new List<string>(),
            Suggestions = new List<string>()
        };

        if (string.IsNullOrEmpty(password))
        {
            result.IsValid = false;
            result.Violations.Add("Password is required");
            return result;
        }

        await Task.Run(() =>
        {
            // Length validation
            if (password.Length < _passwordPolicy.MinLength)
            {
                result.IsValid = false;
                result.Violations.Add($"Password must be at least {_passwordPolicy.MinLength} characters long");
            }
            else if (password.Length >= _passwordPolicy.MinLength)
            {
                result.Score += 10;
            }

            if (password.Length > _passwordPolicy.MaxLength)
            {
                result.IsValid = false;
                result.Violations.Add($"Password must not exceed {_passwordPolicy.MaxLength} characters");
            }

            // Character class requirements
            var hasLower = LowercaseRegex.IsMatch(password);
            var hasUpper = UppercaseRegex.IsMatch(password);
            var hasDigit = DigitRegex.IsMatch(password);
            var hasSpecial = SpecialCharRegex.IsMatch(password);

            if (_passwordPolicy.RequireLowercase && !hasLower)
            {
                result.IsValid = false;
                result.Violations.Add("Password must contain at least one lowercase letter");
            }
            else if (hasLower) result.Score += 10;

            if (_passwordPolicy.RequireUppercase && !hasUpper)
            {
                result.IsValid = false;
                result.Violations.Add("Password must contain at least one uppercase letter");
            }
            else if (hasUpper) result.Score += 10;

            if (_passwordPolicy.RequireDigit && !hasDigit)
            {
                result.IsValid = false;
                result.Violations.Add("Password must contain at least one digit");
            }
            else if (hasDigit) result.Score += 10;

            if (_passwordPolicy.RequireSpecialCharacter && !hasSpecial)
            {
                result.IsValid = false;
                result.Violations.Add("Password must contain at least one special character");
            }
            else if (hasSpecial) result.Score += 10;

            // Character diversity bonus
            var uniqueChars = password.Distinct().Count();
            var diversityRatio = (double)uniqueChars / password.Length;
            if (diversityRatio > 0.7) result.Score += 15;
            else if (diversityRatio > 0.5) result.Score += 10;
            else if (diversityRatio > 0.3) result.Score += 5;

            // Length bonus
            if (password.Length >= 16) result.Score += 10;
            else if (password.Length >= 12) result.Score += 5;

            // Check for weak patterns
            foreach (var pattern in WeakPatterns)
            {
                if (Regex.IsMatch(password.ToLowerInvariant(), pattern, RegexOptions.IgnoreCase))
                {
                    result.Score -= 20;
                    result.Violations.Add("Password contains common weak patterns");
                    result.Suggestions.Add("Avoid common words, patterns, or predictable sequences");
                    break;
                }
            }

            // Check for sequential characters
            if (HasSequentialCharacters(password))
            {
                result.Score -= 10;
                result.Suggestions.Add("Avoid sequential characters (abc, 123, etc.)");
            }

            // Check for repeated characters
            if (HasExcessiveRepeatedCharacters(password))
            {
                result.Score -= 15;
                result.Suggestions.Add("Avoid excessive repeated characters");
            }

            // Check for keyboard patterns
            if (HasKeyboardPatterns(password))
            {
                result.Score -= 15;
                result.Suggestions.Add("Avoid keyboard patterns (qwerty, asdf, etc.)");
            }

            // Ensure score is within bounds
            result.Score = Math.Max(0, Math.Min(100, result.Score));
        });

        // Add suggestions based on violations
        if (!result.IsValid)
        {
            result.Suggestions.Add("Consider using a passphrase with multiple random words");
            result.Suggestions.Add("Use a password manager to generate and store strong passwords");
        }

        return result;
    }

    public async Task<bool> IsPasswordCompromisedAsync(string password)
    {
        try
        {
            // Check against common passwords list
            var commonPasswords = await GetCommonPasswordsAsync();
            if (commonPasswords.Contains(password.ToLowerInvariant()))
            {
                _logger.LogWarning("Password found in common passwords list");
                return true;
            }

            // In production, you would integrate with HaveIBeenPwned API or similar service
            // For security, we don't send the actual password but use k-anonymity
            var sha1Hash = ComputeSHA1Hash(password);
            var hashPrefix = sha1Hash.Substring(0, 5);
            
            // This is where you'd make the API call to check breach databases
            // For now, we'll return false to avoid false positives in development
            
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error checking password compromise status");
            return false; // Fail open for compromise check to not block legitimate users
        }
    }

    public string GenerateSecureRandomPassword(int length = 16)
    {
        if (length < 8) length = 8;
        if (length > 128) length = 128;

        const string lowercase = "abcdefghijklmnopqrstuvwxyz";
        const string uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const string digits = "0123456789";
        const string special = "!@#$%^&*()_+-=[]{}|;:,.<>?";
        
        var allChars = lowercase + uppercase + digits + special;
        
        using var rng = RandomNumberGenerator.Create();
        var password = new StringBuilder(length);
        
        // Ensure at least one character from each required class
        password.Append(GetRandomChar(lowercase, rng));
        password.Append(GetRandomChar(uppercase, rng));
        password.Append(GetRandomChar(digits, rng));
        password.Append(GetRandomChar(special, rng));
        
        // Fill the rest randomly
        for (int i = 4; i < length; i++)
        {
            password.Append(GetRandomChar(allChars, rng));
        }
        
        // Shuffle the password to avoid predictable patterns
        return ShuffleString(password.ToString(), rng);
    }

    private string HashPasswordInternal(string password, byte[] salt)
    {
        var hash = KeyDerivation.Pbkdf2(
            password: password,
            salt: salt,
            prf: KeyDerivationPrf.HMACSHA512, // More secure than SHA256
            iterationCount: _passwordPolicy.Iterations,
            numBytesRequested: _passwordPolicy.KeySize);

        return Convert.ToBase64String(hash);
    }

    private byte[] GenerateSecureSalt()
    {
        using var rng = RandomNumberGenerator.Create();
        var salt = new byte[_passwordPolicy.SaltSize];
        rng.GetBytes(salt);
        return salt;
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

    private static bool HasSequentialCharacters(string password)
    {
        for (int i = 0; i < password.Length - 2; i++)
        {
            var char1 = password[i];
            var char2 = password[i + 1];
            var char3 = password[i + 2];

            if (char2 == char1 + 1 && char3 == char2 + 1)
                return true;

            if (char2 == char1 - 1 && char3 == char2 - 1)
                return true;
        }
        return false;
    }

    private static bool HasExcessiveRepeatedCharacters(string password)
    {
        var maxRepeated = password.GroupBy(c => c).Max(g => g.Count());
        return maxRepeated > Math.Max(2, password.Length / 4);
    }

    private static bool HasKeyboardPatterns(string password)
    {
        var keyboardPatterns = new[]
        {
            "qwerty", "asdfgh", "zxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm",
            "1234567890", "0987654321", "abcdef", "fedcba"
        };

        var lowerPassword = password.ToLowerInvariant();
        return keyboardPatterns.Any(pattern => 
            lowerPassword.Contains(pattern) || lowerPassword.Contains(ReverseString(pattern)));
    }

    private static string ReverseString(string str)
    {
        return new string(str.Reverse().ToArray());
    }

    private char GetRandomChar(string chars, RandomNumberGenerator rng)
    {
        var bytes = new byte[4];
        rng.GetBytes(bytes);
        var randomIndex = Math.Abs(BitConverter.ToInt32(bytes, 0)) % chars.Length;
        return chars[randomIndex];
    }

    private string ShuffleString(string str, RandomNumberGenerator rng)
    {
        var chars = str.ToCharArray();
        var bytes = new byte[4];
        
        for (int i = chars.Length - 1; i > 0; i--)
        {
            rng.GetBytes(bytes);
            var randomIndex = Math.Abs(BitConverter.ToInt32(bytes, 0)) % (i + 1);
            (chars[i], chars[randomIndex]) = (chars[randomIndex], chars[i]);
        }
        
        return new string(chars);
    }

    private string ComputeSHA1Hash(string input)
    {
        using var sha1 = SHA1.Create();
        var hash = sha1.ComputeHash(Encoding.UTF8.GetBytes(input));
        return BitConverter.ToString(hash).Replace("-", "").ToUpperInvariant();
    }

    private async Task<HashSet<string>> GetCommonPasswordsAsync()
    {
        // In production, this would load from a database or file
        // Here's a small sample of common passwords
        return new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "password", "123456", "password123", "admin", "qwerty", "letmein",
            "welcome", "monkey", "dragon", "1234567890", "football", "iloveyou",
            "princess", "1234567", "login", "welcome123", "solo", "1qaz2wsx",
            "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
            "batman", "passw0rd", "zaq1zaq1", "password1", "superman"
        };
    }

    private void ValidatePasswordPolicy()
    {
        if (_passwordPolicy.MinLength < 8)
            throw new InvalidOperationException("Minimum password length must be at least 8 characters");
        
        if (_passwordPolicy.MaxLength > 256)
            throw new InvalidOperationException("Maximum password length cannot exceed 256 characters");
        
        if (_passwordPolicy.Iterations < MinIterations)
            throw new InvalidOperationException($"Password iterations must be at least {MinIterations}");
        
        if (_passwordPolicy.SaltSize < MinSaltSize)
            throw new InvalidOperationException($"Salt size must be at least {MinSaltSize} bytes");
        
        if (_passwordPolicy.KeySize < MinKeySize)
            throw new InvalidOperationException($"Key size must be at least {MinKeySize} bytes");
    }
}

public class PasswordHashResult
{
    public string HashedPassword { get; set; } = string.Empty;
    public string Salt { get; set; } = string.Empty;
    public string Algorithm { get; set; } = string.Empty;
    public int Iterations { get; set; }
    public int KeyLength { get; set; }
    public int SaltLength { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public class PasswordStrengthResult
{
    public bool IsValid { get; set; }
    public int Score { get; set; } // 0-100
    public List<string> Violations { get; set; } = new();
    public List<string> Suggestions { get; set; } = new();
}

public class PasswordPolicyOptions
{
    public int MinLength { get; set; } = 12;
    public int MaxLength { get; set; } = 128;
    public bool RequireLowercase { get; set; } = true;
    public bool RequireUppercase { get; set; } = true;
    public bool RequireDigit { get; set; } = true;
    public bool RequireSpecialCharacter { get; set; } = true;
    public int Iterations { get; set; } = 600000; // Current OWASP recommendation
    public int SaltSize { get; set; } = 32; // 256 bits
    public int KeySize { get; set; } = 64; // 512 bits
}