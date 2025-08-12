using SafeVault.Utils;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace SafeVault.Attributes;

/// <summary>
/// Validates that the input does not contain SQL injection patterns
/// </summary>
public class NoSqlInjectionAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidSqlInput(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains potential SQL injection patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input does not contain XSS patterns
/// </summary>
public class NoXssAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidXssInput(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains potential XSS patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input does not contain path traversal patterns
/// </summary>
public class SafePathAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidPath(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains potential path traversal patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input does not contain command injection patterns
/// </summary>
public class NoCommandInjectionAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidCommand(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains potential command injection patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input does not contain LDAP injection patterns
/// </summary>
public class NoLdapInjectionAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidLdapInput(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains potential LDAP injection patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input is safe text without malicious patterns
/// </summary>
public class SafeTextAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsSafeText(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Input contains unsafe characters or patterns.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input is a valid and safe identifier (ID, username, etc.)
/// </summary>
public class SafeIdentifierAttribute : ValidationAttribute
{
    private readonly bool _allowGuids;
    private readonly bool _allowIntegers;
    private readonly int _maxLength;

    public SafeIdentifierAttribute(bool allowGuids = true, bool allowIntegers = true, int maxLength = 100)
    {
        _allowGuids = allowGuids;
        _allowIntegers = allowIntegers;
        _maxLength = maxLength;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        // Length check
        if (input.Length > _maxLength)
        {
            return new ValidationResult(
                ErrorMessage ?? $"Identifier cannot be longer than {_maxLength} characters.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        // Basic security validation
        if (!EnhancedValidationHelpers.IsValidInput(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Identifier contains invalid characters.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        // Check if it matches expected identifier patterns
        bool isValid = false;

        if (_allowGuids && Guid.TryParse(input, out _))
        {
            isValid = true;
        }
        else if (_allowIntegers && int.TryParse(input, out _))
        {
            isValid = true;
        }
        else
        {
            // Check for alphanumeric identifier pattern
            var identifierPattern = @"^[a-zA-Z0-9][a-zA-Z0-9_\-\.]*[a-zA-Z0-9]$";
            if (input.Length == 1)
            {
                identifierPattern = @"^[a-zA-Z0-9]$";
            }
            
            isValid = Regex.IsMatch(input, identifierPattern);
        }

        if (!isValid)
        {
            return new ValidationResult(
                ErrorMessage ?? "Invalid identifier format.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates email addresses with enhanced security checks
/// </summary>
public class SecureEmailAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidEmail(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Invalid email address format or contains unsafe characters.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates phone numbers with security checks
/// </summary>
public class SecurePhoneAttribute : ValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidPhoneNumber(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Invalid phone number format.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates URLs with enhanced security checks
/// </summary>
public class SecureUrlAttribute : ValidationAttribute
{
    private readonly bool _requireHttps;

    public SecureUrlAttribute(bool requireHttps = false)
    {
        _requireHttps = requireHttps;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidUrl(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Invalid URL format.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        if (_requireHttps && Uri.TryCreate(input, UriKind.Absolute, out var uri))
        {
            if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                return new ValidationResult(
                    ErrorMessage ?? "URL must use HTTPS.",
                    new[] { validationContext.MemberName ?? "Unknown" });
            }
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates IP addresses with security checks
/// </summary>
public class ValidIpAddressAttribute : ValidationAttribute
{
    private readonly bool _allowPrivate;

    public ValidIpAddressAttribute(bool allowPrivate = true)
    {
        _allowPrivate = allowPrivate;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        if (!EnhancedValidationHelpers.IsValidIpAddress(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Invalid IP address format.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        if (!_allowPrivate && EnhancedValidationHelpers.IsPrivateIpAddress(input))
        {
            return new ValidationResult(
                ErrorMessage ?? "Private IP addresses are not allowed.",
                new[] { validationContext.MemberName ?? "Unknown" });
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input does not contain null bytes or control characters
/// </summary>
public class NoControlCharactersAttribute : ValidationAttribute
{
    private readonly bool _allowWhitespace;

    public NoControlCharactersAttribute(bool allowWhitespace = true)
    {
        _allowWhitespace = allowWhitespace;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        
        foreach (char c in input)
        {
            if (char.IsControl(c))
            {
                // Allow certain whitespace characters if configured
                if (_allowWhitespace && (c == '\t' || c == '\n' || c == '\r'))
                {
                    continue;
                }
                
                return new ValidationResult(
                    ErrorMessage ?? "Input contains control characters.",
                    new[] { validationContext.MemberName ?? "Unknown" });
            }
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Validates that the input matches only allowed characters
/// </summary>
public class AllowedCharactersAttribute : ValidationAttribute
{
    private readonly string _allowedCharacters;
    private readonly bool _caseSensitive;

    public AllowedCharactersAttribute(string allowedCharacters, bool caseSensitive = true)
    {
        _allowedCharacters = allowedCharacters ?? throw new ArgumentNullException(nameof(allowedCharacters));
        _caseSensitive = caseSensitive;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        var allowedSet = new HashSet<char>(_allowedCharacters);
        
        foreach (char c in input)
        {
            var checkChar = _caseSensitive ? c : char.ToLowerInvariant(c);
            
            if (!allowedSet.Contains(checkChar))
            {
                return new ValidationResult(
                    ErrorMessage ?? $"Input contains characters not in the allowed set: {_allowedCharacters}",
                    new[] { validationContext.MemberName ?? "Unknown" });
            }
        }

        return ValidationResult.Success;
    }
}

/// <summary>
/// Comprehensive validation attribute that combines multiple security checks
/// </summary>
public class SecureInputAttribute : ValidationAttribute
{
    private readonly bool _checkSqlInjection;
    private readonly bool _checkXss;
    private readonly bool _checkPathTraversal;
    private readonly bool _checkCommandInjection;
    private readonly bool _checkLdapInjection;

    public SecureInputAttribute(
        bool checkSqlInjection = true,
        bool checkXss = true,
        bool checkPathTraversal = true,
        bool checkCommandInjection = true,
        bool checkLdapInjection = true)
    {
        _checkSqlInjection = checkSqlInjection;
        _checkXss = checkXss;
        _checkPathTraversal = checkPathTraversal;
        _checkCommandInjection = checkCommandInjection;
        _checkLdapInjection = checkLdapInjection;
    }

    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value == null || string.IsNullOrEmpty(value.ToString()))
        {
            return ValidationResult.Success;
        }

        var input = value.ToString()!;
        var fieldName = validationContext.MemberName ?? "Unknown";
        
        if (_checkSqlInjection && !EnhancedValidationHelpers.IsValidSqlInput(input))
        {
            return new ValidationResult("Input contains potential SQL injection patterns.", new[] { fieldName });
        }

        if (_checkXss && !EnhancedValidationHelpers.IsValidXssInput(input))
        {
            return new ValidationResult("Input contains potential XSS patterns.", new[] { fieldName });
        }

        if (_checkPathTraversal && !EnhancedValidationHelpers.IsValidPath(input))
        {
            return new ValidationResult("Input contains potential path traversal patterns.", new[] { fieldName });
        }

        if (_checkCommandInjection && !EnhancedValidationHelpers.IsValidCommand(input))
        {
            return new ValidationResult("Input contains potential command injection patterns.", new[] { fieldName });
        }

        if (_checkLdapInjection && !EnhancedValidationHelpers.IsValidLdapInput(input))
        {
            return new ValidationResult("Input contains potential LDAP injection patterns.", new[] { fieldName });
        }

        // General input validation
        if (!EnhancedValidationHelpers.IsValidInput(input))
        {
            return new ValidationResult("Input contains invalid or unsafe characters.", new[] { fieldName });
        }

        return ValidationResult.Success;
    }
}