using Microsoft.Extensions.Configuration;
using MySql.Data.MySqlClient;
using SafeVault.Services;

namespace SafeVault.Tests;

[TestFixture]
[Category("Integration")]
public class TestSqlInjectionIntegration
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

    [TestCase("' OR '1'='1")]
    [TestCase("'; DROP TABLE Users; --")]
    [TestCase("nonexistent'; SELECT * FROM Users; --")]
    public void GetUserByUsername_WithInjectionPayload_TreatsItAsLiteralString(string payload)
    {
        // Bypassing InputValidator on purpose here — this simulates an attacker
        // who somehow got a raw payload to UserService. The parameterized query
        // must treat it as a literal value, not executable SQL.
        var result = _authService.GetUserByUsername(payload);
        Assert.That(result, Is.Null, "Injection payload should not match a real user or execute as SQL.");
    }

    [Test]
    public void UsersTable_SurvivesInjectionAttempts()
    {
        // If any DROP TABLE payload above had actually executed, this would throw.
        Assert.DoesNotThrow(() => _authService.UserExists("probe_user", "probe@example.com"));
    }
}
