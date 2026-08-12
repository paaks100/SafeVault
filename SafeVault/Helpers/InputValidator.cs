using System.Net;
using System.Net.Mail;
using System.Text.RegularExpressions;

namespace SafeVault.Helpers;

public static class InputValidator
{
    private static readonly Regex UsernameRegex = new Regex(@"^[a-zA-Z0-9_]{3,30}$");

    public static string SanitizeUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentException("Username required");

        if (!UsernameRegex.IsMatch(username))
            throw new ArgumentException("Invalid username");

        return WebUtility.HtmlEncode(username);
    }

    public static string SanitizeEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            throw new ArgumentException("Email required");

        try
        {
            var mailAddress = new MailAddress(email);
            
            if (mailAddress.Address != email)
                throw new ArgumentException("Invalid email");
            
            return WebUtility.HtmlEncode(email.Trim());
        }
        catch
        {
            throw new ArgumentException("Invalid email format");
        }
    }
}
