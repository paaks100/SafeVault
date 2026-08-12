using Microsoft.Extensions.Configuration;
using MySql.Data.MySqlClient;
using SafeVault.Services;

namespace SafeVault.Tests;

[TestFixture]
[Category("Integration")]
public class TestAuthIntegration
{
    private AuthService _authService = null!;

    [OneTimeSetUp]
    public void Setup()
    {
        const string testConnString =
            "server=localhost;port=3306;database=safevaultdb_test;uid=root;pwd=YOUR_PASSWORD;";

        try
        {
            using var conn = new MySqlConnection(testConnString);
            conn.Open();
        }
        catch
        {
            Assert.Ignore("No test database reachable at safevaultdb_test — skipping integration tests.");
        }

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:SafeVaultConnection"] = testConnString
            })
            .Build();

        _authService = new AuthService(config);
    }
    
    [Test]
    public void ValidateCredentials_CorrectPassword_ReturnsUser()
    {
        var uname = $"authtest_{Guid.NewGuid():N}".Substring(0, 20);
        _authService.CreateUser(uname, $"{uname}@example.com", "CorrectPassword123");

        var result = _authService.ValidateCredentials(uname, "CorrectPassword123");

        Assert.That(result, Is.Not.Null);
        Assert.That(result!.Role, Is.EqualTo("user")); // default role
    }

    [Test]
    public void ValidateCredentials_WrongPassword_ReturnsNull()
    {
        var uname = $"authtest_{Guid.NewGuid():N}".Substring(0, 20);
        _authService.CreateUser(uname, $"{uname}@example.com", "CorrectPassword123");

        var result = _authService.ValidateCredentials(uname, "WrongPassword");

        Assert.That(result, Is.Null);
    }

    [Test]
    public void ValidateCredentials_NonexistentUsername_ReturnsNull()
    {
        var result = _authService.ValidateCredentials("no_such_user_xyz", "AnyPassword123");
        Assert.That(result, Is.Null);
    }

    [TestCase("' OR '1'='1")]
    [TestCase("admin'--")]
    public void ValidateCredentials_InjectionInUsername_DoesNotBypassAuth(string payload)
    {
        var result = _authService.ValidateCredentials(payload, "anything");
        Assert.That(result, Is.Null, "Injection payload in username must never authenticate.");
    }
}