using System.Text.RegularExpressions;
using System.Net.Mail;

namespace SafeVault.Utils;

public static class EnhancedValidationHelpers
{
    // Enhanced input validation patterns
    private static readonly Regex UsernameRegex = new(
        @"^[a-zA-Z0-9._@+-]{3,50}$", 
        RegexOptions.Compiled);

    private static readonly Regex EmailRegex = new(
        @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", 
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SafeTextRegex = new(
        @"^[a-zA-Z0-9\s\.,!?@#$%^&*()_+=\-\[\]{}|;:'""/\\<>~`]{1,500}$", 
        RegexOptions.Compiled);

    // Known dangerous patterns
    private static readonly string[] SqlInjectionPatterns = {
        @"(\b(ALTER|CREATE|DELETE|DROP|EXEC(UTE)?|INSERT( +INTO)?|MERGE|SELECT|UNION( +ALL)?|UPDATE)\b)",
        @"(\b(AND|OR)\b.{1,6}?(=|>|<|\!=|<>|<=|>=))",
        @"(\b(AND|OR|NOT)\b.{1,6}?\b(IS( +NOT)?( +NULL)?|(NULL|FALSE|TRUE))\b)",
        @"(\b(GRANT|REVOKE)\b.{1,60}\b(ON|TO)\b)",
        @"(\b(GROUP_CONCAT|CONCAT|LOAD_FILE|HAS_PERMS_BY_NAME)\s*\()",
        @"(\bCONVERT\s*\(\s*int\s*,)",
        @"(\bCAST\s*\()",
        @"(\bCHAR\s*\(\s*[0-9])",
        @"(\bALTER\s+LOGIN\s+.{1,100}\s+(ENABLE|DISABLE))",
        @"(\bEXEC\s+(sp_addlogin|sp_addsrvrolemember|xp_cmdshell))",
        @"('(\s*or\s*|\s*and\s*|\||&)?'?\s*(=|>|<|\!=|<>|<=|>=))",
        @"(\*|;|\+|--|\||\/\*|\*\/|@|@@|#)",
        @"(\b(SP_|XP_|MS_)\w+)",
        @"(\b(OPENROWSET|OPENQUERY|OPENXML)\b)",
        @"(\b(SQLOLEDB|MSDASQL)\b)"
    };

    private static readonly string[] XssPatterns = {
        @"<script[^>]*>.*?</script>",
        @"<iframe[^>]*>.*?</iframe>",
        @"<object[^>]*>.*?</object>",
        @"<embed[^>]*>.*?</embed>",
        @"<applet[^>]*>.*?</applet>",
        @"<meta[^>]*>",
        @"<link[^>]*>",
        @"<style[^>]*>.*?</style>",
        @"javascript:",
        @"vbscript:",
        @"data:",
        @"on\w+\s*=",
        @"expression\s*\(",
        @"behavior\s*:",
        @"@import",
        @"&#x?[0-9a-f]+;?",
        @"&[a-z]+;?",
        @"%[0-9a-f]{2}"
    };

    private static readonly string[] PathTraversalPatterns = {
        @"\.\.(/|\\)",
        @"~(/|\\)",
        @"(^|[^a-z])\.\.(%2f|%5c)",
        @"%2e%2e(%2f|%5c)",
        @"\.{2,}",
        @"(\\|/)\.{2,}(\\|/)",
        @"%c0%af",
        @"%c1%9c",
        @"\x00"
    };

    private static readonly string[] CommandInjectionPatterns = {
        @"[;&|`$()\[\]{}]",
        @"(\b(cat|ls|dir|type|more|less|head|tail|grep|find|locate)\b)",
        @"(\b(wget|curl|nc|netcat|telnet|ssh|ftp)\b)",
        @"(\b(chmod|chown|rm|del|rmdir|mkdir|md|rd)\b)",
        @"(\b(ps|top|kill|killall|tasklist|taskkill)\b)",
        @"(\b(su|sudo|runas)\b)",
        @"(\b(ping|nslookup|dig|host|nmap)\b)",
        @"(\b(python|perl|ruby|php|node|bash|sh|cmd|powershell)\b)",
        @"(\$\(|\$\{|`)",
        @"(&&|\|\||>>|<<|\||&)"
    };

    private static readonly string[] LdapInjectionPatterns = {
        @"(\*|\(|\)|\||&|=|!|<|>|~|\\)",
        @"(\x00|\x04|\x05|\x06|\x07|\x08|\x09|\x0A|\x0B|\x0C|\x0D|\x0E|\x0F)",
        @"(\x10|\x11|\x12|\x13|\x14|\x15|\x16|\x17|\x18|\x19|\x1A|\x1B|\x1C|\x1D|\x1E|\x1F)",
        @"(\x7F|\x80|\x81|\x82|\x83|\x84|\x85|\x86|\x87|\x88|\x89|\x8A|\x8B|\x8C|\x8D|\x8E|\x8F)",
        @"(\x90|\x91|\x92|\x93|\x94|\x95|\x96|\x97|\x98|\x99|\x9A|\x9B|\x9C|\x9D|\x9E|\x9F)"
    };

    public static bool IsValidInput(string input, string? allowedSpecialCharacters = null)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        // Length check
        if (input.Length > 1000)
            return false;

        // Null byte check
        if (input.Contains('\0'))
            return false;

        // Basic security checks
        if (ContainsSqlInjection(input) || ContainsXss(input) || ContainsPathTraversal(input) || 
            ContainsCommandInjection(input) || ContainsLdapInjection(input))
            return false;

        return true;
    }

    public static bool IsValidUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
            return false;

        // Length and format check
        if (!UsernameRegex.IsMatch(username))
            return false;

        // Additional security checks
        if (ContainsSqlInjection(username) || ContainsXss(username))
            return false;

        // Reserved username check
        var reservedNames = new[] { "admin", "administrator", "root", "system", "guest", "null", "undefined" };
        if (reservedNames.Contains(username.ToLowerInvariant()))
            return false;

        return true;
    }

    public static bool IsValidEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        // Length check
        if (email.Length > 254)
            return false;

        // Basic format check
        if (!EmailRegex.IsMatch(email))
            return false;

        // Additional validation using .NET built-in
        try
        {
            var mailAddress = new MailAddress(email);
            if (mailAddress.Address != email.ToLowerInvariant())
                return false;
        }
        catch
        {
            return false;
        }

        // Security checks
        if (ContainsSqlInjection(email) || ContainsXss(email))
            return false;

        return true;
    }

    public static bool IsValidSqlInput(string input)
    {
        if (string.IsNullOrEmpty(input))
            return true; // Empty input is safe

        return !ContainsSqlInjection(input);
    }

    public static bool IsValidXssInput(string input)
    {
        if (string.IsNullOrEmpty(input))
            return true;

        return !ContainsXss(input);
    }

    public static bool IsValidPath(string path)
    {
        if (string.IsNullOrEmpty(path))
            return false;

        return !ContainsPathTraversal(path);
    }

    public static bool IsValidCommand(string command)
    {
        if (string.IsNullOrEmpty(command))
            return false;

        return !ContainsCommandInjection(command);
    }

    public static bool IsValidLdapInput(string input)
    {
        if (string.IsNullOrEmpty(input))
            return true;

        return !ContainsLdapInjection(input);
    }

    public static bool IsSafeText(string text)
    {
        if (string.IsNullOrEmpty(text))
            return true;

        // Format check
        if (!SafeTextRegex.IsMatch(text))
            return false;

        // Security checks
        return IsValidInput(text);
    }

    public static string SanitizeInput(string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        // Remove null bytes
        var sanitized = input.Replace('\0', ' ');

        // Remove other control characters except tab, newline, carriage return
        sanitized = new string(sanitized.Where(c => !char.IsControl(c) || c == '\t' || c == '\n' || c == '\r').ToArray());

        // Trim and limit length
        sanitized = sanitized.Trim();
        if (sanitized.Length > 1000)
            sanitized = sanitized.Substring(0, 1000);

        return sanitized;
    }

    public static string HtmlEncode(string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        return System.Web.HttpUtility.HtmlEncode(input);
    }

    public static string UrlEncode(string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        return System.Web.HttpUtility.UrlEncode(input);
    }

    private static bool ContainsSqlInjection(string input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        var inputLower = input.ToLowerInvariant();
        
        foreach (var pattern in SqlInjectionPatterns)
        {
            if (Regex.IsMatch(inputLower, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        return false;
    }

    private static bool ContainsXss(string input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        var inputLower = input.ToLowerInvariant();
        
        foreach (var pattern in XssPatterns)
        {
            if (Regex.IsMatch(inputLower, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        return false;
    }

    private static bool ContainsPathTraversal(string input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        var inputLower = input.ToLowerInvariant();
        
        foreach (var pattern in PathTraversalPatterns)
        {
            if (Regex.IsMatch(inputLower, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        return false;
    }

    private static bool ContainsCommandInjection(string input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        foreach (var pattern in CommandInjectionPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        return false;
    }

    private static bool ContainsLdapInjection(string input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        foreach (var pattern in LdapInjectionPatterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                return true;
        }

        return false;
    }

    public static bool IsValidIpAddress(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
            return false;

        return System.Net.IPAddress.TryParse(ipAddress, out _);
    }

    public static bool IsPrivateIpAddress(string ipAddress)
    {
        if (!IsValidIpAddress(ipAddress))
            return false;

        var ip = System.Net.IPAddress.Parse(ipAddress);
        var bytes = ip.GetAddressBytes();

        return ip.AddressFamily switch
        {
            System.Net.Sockets.AddressFamily.InterNetwork => IsPrivateIPv4(bytes),
            System.Net.Sockets.AddressFamily.InterNetworkV6 => IsPrivateIPv6(ip),
            _ => false
        };
    }

    private static bool IsPrivateIPv4(byte[] bytes)
    {
        return bytes[0] switch
        {
            10 => true,
            172 => bytes[1] >= 16 && bytes[1] <= 31,
            192 => bytes[1] == 168,
            127 => true, // localhost
            169 => bytes[1] == 254, // link-local
            _ => false
        };
    }

    private static bool IsPrivateIPv6(System.Net.IPAddress ip)
    {
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || System.Net.IPAddress.IsLoopback(ip))
            return true;

        var bytes = ip.GetAddressBytes();
        return bytes[0] == 0xFD || bytes[0] == 0xFC; // Unique local addresses
    }

    public static bool IsValidPhoneNumber(string phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber))
            return false;

        // Remove common formatting characters
        var cleaned = phoneNumber.Replace("-", "").Replace("(", "").Replace(")", "").Replace(" ", "").Replace(".", "");
        
        // Basic validation - adjust regex based on your requirements
        return Regex.IsMatch(cleaned, @"^\+?[1-9]\d{1,14}$");
    }

    public static bool IsValidUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return false;

        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps;
        }

        return false;
    }
}