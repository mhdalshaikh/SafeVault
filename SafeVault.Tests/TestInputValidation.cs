using NUnit.Framework;
using SafeVault.Web.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    private IInputValidationService _validationService = null!;

    [SetUp]
    public void Setup()
    {
        _validationService = new InputValidationService();
    }

    #region SQL Injection Tests

    [Test]
    public void TestForSQLInjection_BasicInjection_ShouldRejectUsername()
    {
        // Classic SQL injection attempt
        var maliciousInput = "admin'; DROP TABLE Users;--";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "SQL injection attempt should be rejected");
    }

    [Test]
    public void TestForSQLInjection_UnionBased_ShouldRejectUsername()
    {
        // Union-based SQL injection
        var maliciousInput = "' UNION SELECT * FROM Users--";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Union-based SQL injection should be rejected");
    }

    [Test]
    public void TestForSQLInjection_OrBased_ShouldRejectUsername()
    {
        // OR-based SQL injection to bypass authentication
        var maliciousInput = "admin' OR '1'='1";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "OR-based SQL injection should be rejected");
    }

    [Test]
    public void TestForSQLInjection_CommentBased_ShouldRejectUsername()
    {
        // Comment-based injection
        var maliciousInput = "admin'/*";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Comment-based SQL injection should be rejected");
    }

    [Test]
    public void TestForSQLInjection_InEmail_ShouldRejectEmail()
    {
        // SQL injection in email field
        var maliciousEmail = "test@test.com'; DELETE FROM Users;--";

        var isValid = _validationService.IsValidEmail(maliciousEmail);

        Assert.That(isValid, Is.False, "SQL injection in email should be rejected");
    }

    [Test]
    public void TestForSQLInjection_HexEncoded_ShouldRejectUsername()
    {
        // Hex-encoded injection attempt
        var maliciousInput = "0x27 OR 0x31=0x31";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Hex-encoded injection should be rejected");
    }

    #endregion

    #region XSS (Cross-Site Scripting) Tests

    [Test]
    public void TestForXSS_BasicScriptTag_ShouldRejectUsername()
    {
        // Basic XSS with script tag
        var maliciousInput = "<script>alert('XSS')</script>";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Script tag XSS should be rejected");
    }

    [Test]
    public void TestForXSS_EventHandler_ShouldRejectUsername()
    {
        // XSS via event handler
        var maliciousInput = "<img onerror='alert(1)' src='x'>";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Event handler XSS should be rejected");
    }

    [Test]
    public void TestForXSS_JavascriptProtocol_ShouldRejectUsername()
    {
        // XSS via javascript: protocol
        var maliciousInput = "javascript:alert('XSS')";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Javascript protocol XSS should be rejected");
    }

    [Test]
    public void TestForXSS_IframeInjection_ShouldRejectUsername()
    {
        // XSS via iframe injection
        var maliciousInput = "<iframe src='malicious.com'></iframe>";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Iframe injection should be rejected");
    }

    [Test]
    public void TestForXSS_OnMouseOver_ShouldRejectUsername()
    {
        // XSS via onmouseover
        var maliciousInput = "<div onmouseover='alert(1)'>test</div>";

        var isValid = _validationService.IsValidUsername(maliciousInput);

        Assert.That(isValid, Is.False, "Onmouseover XSS should be rejected");
    }

    [Test]
    public void TestForXSS_InEmail_ShouldRejectEmail()
    {
        // XSS in email field
        var maliciousEmail = "<script>document.cookie</script>@test.com";

        var isValid = _validationService.IsValidEmail(maliciousEmail);

        Assert.That(isValid, Is.False, "XSS in email should be rejected");
    }

    [Test]
    public void TestForXSS_SanitizeInput_ShouldEncodeScriptTags()
    {
        // Test that sanitization encodes dangerous characters
        var maliciousInput = "<script>alert('XSS')</script>";

        var sanitized = _validationService.SanitizeInput(maliciousInput);

        Assert.That(sanitized, Does.Not.Contain("<script>"));
        Assert.That(sanitized, Does.Contain("&lt;script&gt;"));
    }

    [Test]
    public void TestForXSS_SanitizeInput_ShouldEncodeHtmlEntities()
    {
        // Test HTML entity encoding
        var maliciousInput = "<img src=\"x\" onerror=\"alert('XSS')\">";

        var sanitized = _validationService.SanitizeInput(maliciousInput);

        // HTML encoding converts < and > to &lt; and &gt;
        // This prevents the browser from interpreting it as HTML
        Assert.That(sanitized, Does.Not.Contain("<img"));
        Assert.That(sanitized, Does.Contain("&lt;img"));
        Assert.That(sanitized, Does.Not.Contain("<"));
        Assert.That(sanitized, Does.Not.Contain(">"));
    }

    #endregion

    #region Valid Input Tests

    [Test]
    public void TestValidUsername_ShouldAccept()
    {
        var validUsernames = new[] { "john_doe", "user123", "Alice", "Bob_Smith_99" };

        foreach (var username in validUsernames)
        {
            var isValid = _validationService.IsValidUsername(username);
            Assert.That(isValid, Is.True, $"Valid username '{username}' should be accepted");
        }
    }

    [Test]
    public void TestValidEmail_ShouldAccept()
    {
        var validEmails = new[]
        {
            "test@example.com",
            "user.name@domain.org",
            "user+tag@company.co.uk"
        };

        foreach (var email in validEmails)
        {
            var isValid = _validationService.IsValidEmail(email);
            Assert.That(isValid, Is.True, $"Valid email '{email}' should be accepted");
        }
    }

    [Test]
    public void TestSanitizeInput_ValidInput_ShouldRemainUnchanged()
    {
        var validInput = "JohnDoe123";

        var sanitized = _validationService.SanitizeInput(validInput);

        Assert.That(sanitized, Is.EqualTo(validInput));
    }

    #endregion

    #region Edge Cases

    [Test]
    public void TestEmptyInput_ShouldReject()
    {
        Assert.That(_validationService.IsValidUsername(""), Is.False);
        Assert.That(_validationService.IsValidUsername(null!), Is.False);
        Assert.That(_validationService.IsValidEmail(""), Is.False);
        Assert.That(_validationService.IsValidEmail(null!), Is.False);
    }

    [Test]
    public void TestWhitespaceInput_ShouldReject()
    {
        Assert.That(_validationService.IsValidUsername("   "), Is.False);
        Assert.That(_validationService.IsValidEmail("   "), Is.False);
    }

    [Test]
    public void TestUsernameTooShort_ShouldReject()
    {
        Assert.That(_validationService.IsValidUsername("ab"), Is.False);
    }

    [Test]
    public void TestUsernameTooLong_ShouldReject()
    {
        var longUsername = new string('a', 51);
        Assert.That(_validationService.IsValidUsername(longUsername), Is.False);
    }

    [Test]
    public void TestValidateUserInput_InvalidBoth_ShouldReturnMultipleErrors()
    {
        var result = _validationService.ValidateUserInput(
            "<script>alert('xss')</script>",
            "invalid-email");

        Assert.That(result.IsValid, Is.False);
        Assert.That(result.Errors.Count, Is.EqualTo(2));
    }

    #endregion
}
