using SafeVault.Helpers;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    // --- SQL Injection payloads should never pass the allowlist regex ---
    [TestCase("'; DROP TABLE Users; --")]
    [TestCase("' OR '1'='1")]
    [TestCase("admin'--")]
    [TestCase("1; SELECT * FROM Users")]
    [TestCase("Robert'); DROP TABLE Students;--")]
    public void SanitizeUsername_RejectsSqlInjectionPayloads(string payload)
    {
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(payload));
    }
    
    // --- XSS payloads should also fail, since < > / ( ) etc. aren't in the allowlist ---
    [TestCase("<script>alert('xss')</script>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    [TestCase("javascript:alert(1)")]
    [TestCase("<svg/onload=alert(1)>")]
    public void SanitizeUsername_RejectsXssPayloads(string payload)
    {
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(payload));
    }

    [TestCase("valid_user123")]
    [TestCase("abc")]
    [TestCase("Test_User_42")]
    public void SanitizeUsername_AcceptsValidUsernames(string validInput)
    {
        var result = InputValidator.SanitizeUsername(validInput);
        Assert.That(result, Is.EqualTo(validInput));
    }

    [Test]
    public void SanitizeUsername_NullOrEmptyOrWhitespace_Throws()
    {
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(""));
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername("   "));
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeUsername(null!));
    }

    // --- Email: malicious/invalid input ---
    [TestCase("test' OR '1'='1@example.com")]
    [TestCase("<script>alert(1)</script>@example.com")]
    [TestCase("not-an-email")]
    [TestCase("@example.com")]        // missing local part
    [TestCase("user@")]               // missing domain
    [TestCase("user@@example.com")]   // double @
    public void SanitizeEmail_RejectsMaliciousOrInvalidInput(string payload)
    {
        Assert.Throws<ArgumentException>(() => InputValidator.SanitizeEmail(payload));
    }

    [TestCase("user@example.com")]
    [TestCase("first.last+tag@sub.example.co.uk")]
    public void SanitizeEmail_AcceptsValidEmails(string validInput)
    {
        var result = InputValidator.SanitizeEmail(validInput);
        Assert.That(result, Is.EqualTo(validInput));
    }
}
