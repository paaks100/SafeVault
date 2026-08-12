using MySql.Data.MySqlClient;
using SafeVault.Helpers;
using SafeVault.Models;

namespace SafeVault.Services;

public class AuthService
{
    private readonly string _connectionString;

    public AuthService(IConfiguration config)
    {
        _connectionString = config.GetConnectionString("SafeVaultConnection")!;
    }

    public void CreateUser(string username, string email, string password, string role="user")
    {
        var hash = PasswordHasher.HashPassword(password);
        
        const string sql = @"INSERT INTO Users (Username, Email, PasswordHash, Role)
                            VALUES (@Username, @Email, @PasswordHash, @Role)";
        using var conn = new MySqlConnection(_connectionString);
        using var cmd=new MySqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Username", username);
        cmd.Parameters.AddWithValue("@Email", email);
        cmd.Parameters.AddWithValue("@PasswordHash", hash);
        cmd.Parameters.AddWithValue("@Role", role);
        
        conn.Open();
        cmd.ExecuteNonQuery();
    }
    
    public User? GetUserByUsername(string username)
    {
        const string sql = @"SELECT * FROM Users WHERE Username = @Username";
        using var conn = new MySqlConnection(_connectionString);
        using var cmd=new MySqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Username", username);
        
        conn.Open();

        using var reader = cmd.ExecuteReader();

        if (reader.Read())
            return new User
            {
                UserId = reader.GetInt32("UserID"),
                Username = reader.GetString("Username"),
                Email = reader.GetString("Email"),
                PasswordHash = reader.GetString("PasswordHash"),
                Role = reader.GetString("Role")
            };
        
        return null;
    }

    public bool UserExists(string username, string email)
    {
        const string sql = @"SELECT COUNT(*) FROM Users WHERE Username = @Username OR Email = @Email";
        using var conn = new MySqlConnection(_connectionString);
        using var cmd=new MySqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Username", username);
        cmd.Parameters.AddWithValue("@Email", email);
        
        conn.Open();
        var count = Convert.ToInt32(cmd.ExecuteScalar());
        return count > 0;
    }

    public User? ValidateCredentials(string username, string password)
    {
        var user = GetUserByUsername(username);
        if (user is null)
        {
            // Run a dummy verify anyway so failed lookups take roughly the same
            // time as failed password checks — reduces (doesn't eliminate) timing-based enumeration.
            PasswordHasher.VerifyPassword(password, "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            return null;
        }

        return PasswordHasher.VerifyPassword(password, user.PasswordHash) ? user : null;
    }
}
