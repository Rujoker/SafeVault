using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Utils;

public static class ValidationHelpers
{
    public static bool IsValidInput(string input, string allowedSpecialCharacters = "")
    {
        if (string.IsNullOrEmpty(input))
        {
            return false;
        }

        var validCharacters = allowedSpecialCharacters.ToHashSet();
        return input.All(c => char.IsLetterOrDigit(c) || validCharacters.Contains(c));
    }
    
    public static bool IsValidSqlInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var sqlInjectionPatterns = new[]
        {
            @"'.*--",
            @"';.*DROP",
            @"';.*DELETE",
            @"';.*UPDATE",
            @"';.*INSERT",
            @"';.*EXEC",
            @"UNION.*SELECT",
            @"1'\s*OR\s*'1'\s*=\s*'1",
            @"\bOR\b.*=.*",
            @"\bAND\b.*=.*",
            @"xp_cmdshell",
            @"sp_executesql"
        };

        foreach (var pattern in sqlInjectionPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidXssInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return true;
        }

        var xssPatterns = new[]
        {
            @"<script[^>]*>.*?</script>",
            @"<iframe[^>]*>.*?</iframe>",
            @"javascript:\s*",
            @"on\w+\s*=\s*[""'][^""']*[""']",
            @"<img[^>]*onerror[^>]*>",
            @"<svg[^>]*onload[^>]*>",
            @"<.*?javascript:.*?>",
            @"eval\s*\(",
            @"document\.cookie",
            @"window\.location"
        };

        foreach (var pattern in xssPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidXSSInput(string input)
    {
        return IsValidXssInput(input);
    }

    public static bool IsValidPath(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var pathTraversalPatterns = new[]
        {
            @"\.\./",
            @"\.\.\\",
            @"%2e%2e%2f",
            @"%2e%2e%5c",
            @"\.\.\/",
            @"\.\.%2f",
            @"\.\.%5c",
            @"\.\.\.\.//",
            @"/etc/passwd",
            @"\\windows\\system32",
            @"%00"
        };

        foreach (var pattern in pathTraversalPatterns)
        {
            if (input.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        var decodedInput = HttpUtility.UrlDecode(input);
        if (decodedInput != input)
        {
            return IsValidPath(decodedInput);
        }

        return true;
    }

    public static bool IsValidCommand(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var commandInjectionPatterns = new[]
        {
            @";\s*rm\s+-rf",
            @";\s*shutdown",
            @"\|\s*\w+",
            @"&&\s*\w+",
            @"`.*`",
            @"\$\(.*\)",
            @";\s*cat\s+/etc/passwd",
            @";\s*ls\s+",
            @";\s*ps\s+",
            @";\s*whoami",
            @";\s*id\s*$",
            @"\|\s*nc\s+",
            @"\|\s*netcat\s+",
            @";\s*curl\s+",
            @";\s*wget\s+"
        };

        foreach (var pattern in commandInjectionPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidLdapInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return true;
        }

        var ldapInjectionPatterns = new[]
        {
            @"\*\)\(",
            @"\*\)\|\(",
            @"\)\(&\(",
            @"\*\)\)\|",
            @"\*\)\)%00",
            @"uid=\*",
            @"password=\*",
            @"cn=\*",
            @"\(\|\(",
            @"\)\(\|",
            @"\(&\("
        };

        foreach (var pattern in ldapInjectionPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
            {
                return false;
            }
        }

        return true;
    }
}