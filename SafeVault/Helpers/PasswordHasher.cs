using Isopoh.Cryptography.Argon2;

namespace SafeVault.Helpers;

public static class PasswordHasher
{
    public static string HashPassword(string password) => Argon2.Hash(password);
    
    public static bool VerifyPassword(string password, string hash) => Argon2.Verify(hash, password);
}
