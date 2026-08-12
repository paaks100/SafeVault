using SafeVault.Helpers;

namespace SafeVault.Tests;

[TestFixture]
public class TestPasswordHasher
{
    [Test]
    public void HashPassword_ThenVerify_Succeeds()
    {
        var hash = PasswordHasher.HashPassword("Str0ngP@ssw0rd!");
        Assert.That(PasswordHasher.VerifyPassword("Str0ngP@ssw0rd!", hash), Is.True);
    }

    [Test]
    public void VerifyPassword_WrongPassword_Fails()
    {
        var hash = PasswordHasher.HashPassword("Str0ngP@ssw0rd!");
        Assert.That(PasswordHasher.VerifyPassword("WrongPassword", hash), Is.False);
    }

    [Test]
    public void HashPassword_SamePasswordTwice_ProducesDifferentHashes()
    {
        // Argon2 salts each hash randomly — identical inputs must not produce identical output
        var h1 = PasswordHasher.HashPassword("SamePassword123");
        var h2 = PasswordHasher.HashPassword("SamePassword123");
        Assert.That(h1, Is.Not.EqualTo(h2));
    }
}