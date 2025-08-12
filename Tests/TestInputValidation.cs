using SafeVault.Utils;

namespace SafeVault.Tests;

// Tests/TestInputValidation.cs
using NUnit.Framework;

[TestFixture]
public class TestInputValidation {
    [Test]
    public void TestForSqlInjection() 
    {
        var sqlInjectionPayloads = new[]
        {
            "'; DROP TABLE Users; --",
            "1' OR '1'='1",
            "admin'--",
            "1; EXEC xp_cmdshell('dir'); --",
            "UNION SELECT * FROM Users",
            "'; UPDATE Users SET password='hacked' WHERE '1'='1'; --"
        };

        foreach (var payload in sqlInjectionPayloads)
        {
            bool isValid = ValidationHelpers.IsValidSqlInput(payload);
            Assert.That(isValid, Is.False, $"SQL injection payload should be blocked: {payload}");
        }
    }
    
    [Test]
    public void TestForXss() 
    {
        var xssPayloads = new[]
        {
            "<script>alert('XSS');</script>",
            "<img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')",
            "<svg onload=alert('XSS')>",
            "<iframe src=javascript:alert('XSS')></iframe>",
            "';alert('XSS');//"
        };

        foreach (var payload in xssPayloads)
        {
            bool isValid = ValidationHelpers.IsValidXssInput(payload);
            Assert.That(isValid, Is.False, $"XSS payload should be blocked: {payload}");
        }
    }

    [Test]
    public void TestForPathTraversal()
    {
        var pathTraversalPayloads = new[]
        {
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\config\\sam",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..%2F..%2F..%2Fetc%2Fpasswd"
        };

        foreach (var payload in pathTraversalPayloads)
        {
            bool isValid = ValidationHelpers.IsValidPath(payload);
            Assert.That(isValid, Is.False, $"Path traversal payload should be blocked: {payload}");
        }
    }

    [Test]
    public void TestForCommandInjection()
    {
        var commandInjectionPayloads = new[]
        {
            "; rm -rf /",
            "| whoami",
            "&& cat /etc/passwd",
            "`id`",
            "$(uname -a)",
            "; shutdown -h now"
        };

        foreach (var payload in commandInjectionPayloads)
        {
            bool isValid = ValidationHelpers.IsValidCommand(payload);
            Assert.That(isValid, Is.False, $"Command injection payload should be blocked: {payload}");
        }
    }

    [Test]
    public void TestForLdapInjection()
    {
        var ldapInjectionPayloads = new[]
        {
            "*)(uid=*",
            "*)(|(password=*))",
            "admin)(&(password=*)",
            "*))(|(cn=*",
            "*))%00"
        };

        foreach (var payload in ldapInjectionPayloads)
        {
            bool isValid = ValidationHelpers.IsValidLdapInput(payload);
            Assert.That(isValid, Is.False, $"LDAP injection payload should be blocked: {payload}");
        }
    }
}